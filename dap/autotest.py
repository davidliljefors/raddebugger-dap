"""Drives raddbg-dapd over stdin/stdout against dap/example and asserts the flow."""
import json, os, queue, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
DAPD = os.path.join(HERE, "..", "build", "raddbg-dapd.exe")
EXAMPLE = os.path.join(HERE, "..", "build", "dap_example.exe")
SOURCE = os.path.join(HERE, "example", "main.c").replace("\\", "/")


class Dapd:
    def __init__(self):
        self.p = subprocess.Popen([DAPD, "--line"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.q = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.p.stdout:
            line = line.strip()
            if line.startswith("{"):
                self.q.put(json.loads(line))

    def send(self, cmd):
        self.p.stdin.write(cmd + "\n")
        self.p.stdin.flush()

    def wait(self, name, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            try:
                ev = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            if ev["event"] == name:
                return ev
        raise TimeoutError(f"no '{name}' event within {timeout}s")

    def close(self):
        try:
            self.send("quit")
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        raise SystemExit(1)


def main():
    for path in (DAPD, EXAMPLE):
        if not os.path.exists(path):
            sys.exit(f"missing {path}; build dap (release) and dap/example first")
    d = Dapd()
    try:
        d.wait("ready")
        d.send(f"launch_stop {EXAMPLE}")
        ev = d.wait("stopped")
        check(ev["cause"] == 3, "stops at entry point")

        d.send(f"break {SOURCE}:5")
        d.wait("breakpoint_set")
        d.send("continue")
        ev = d.wait("stopped")
        check(ev["has_line"] and ev["line"] == 5 and ev["file"].endswith("main.c"), "breakpoint hit at main.c:5")

        d.send("threads")
        ev = d.wait("threads")
        check(len(ev["threads"]) >= 1 and ev["selected"] in [t["id"] for t in ev["threads"]], "threads lists the stopped thread")

        d.send("stack")
        ev = d.wait("stack")
        names = [f["name"] for f in ev["frames"]]
        check(names[:2] == ["square", "main"], f"stack starts square, main (got {names[:3]})")
        check(ev["frames"][0]["line"] == 5 and ev["frames"][1]["line"] == 14, "stack frame lines are 5 and 14")

        d.send("locals 0")
        ev = d.wait("locals")
        vars0 = {v["name"]: v for v in ev["variables"]}
        check(vars0.get("x", {}).get("value") == "1", "square: x == 1")
        check("r" in vars0 and vars0["r"]["type"] == "int32", f"square: r is int32 ({ev['variables']})")

        d.send("locals 1")
        ev = d.wait("locals")
        vars1 = {v["name"]: v["value"] for v in ev["variables"]}
        check(vars1.get("total") == "0" and vars1.get("i") == "1", "main: total == 0, i == 1")

        d.send("eval 0 x * 10 + 2")
        ev = d.wait("eval")
        check(ev["value"] == "12", "eval x * 10 + 2 == 12")

        d.send("next")
        ev = d.wait("stopped")
        check(ev["line"] == 6, "next steps to main.c:6")

        d.send("clear_breaks")
        d.wait("breakpoints_cleared")
        d.send("continue")
        ev = d.wait("stopped")
        check(ev["cause"] == 1, "process exits")
    finally:
        d.close()
    print("all passed")


if __name__ == "__main__":
    main()

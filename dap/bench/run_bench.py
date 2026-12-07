"""Performance benchmark & regression harness for raddbg-dapd (P0-5)."""
import argparse
import json
import os
import queue
import shutil
import statistics
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
DAPD = os.path.join(ROOT, "build", "raddbg-dapd.exe")
FIXTURE_SRC = os.path.join(HERE, "bench_fixture.cpp")
FIXTURE_EXE = os.path.join(ROOT, "build", "dap_bench.exe")
NATVIS_500 = os.path.join(ROOT, "build", "bench_500.natvis")


def find_marker_line(path, marker):
    with open(path, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            if marker in line:
                return idx
    raise RuntimeError(f"marker {marker} not found in {path}")


def ensure_fixture():
    if os.path.exists(FIXTURE_EXE) and os.path.getmtime(FIXTURE_EXE) >= os.path.getmtime(FIXTURE_SRC):
        return
    clang = shutil.which("clang++") or r"C:\Program Files\LLVM\bin\clang++.exe"
    if not os.path.exists(clang):
        raise RuntimeError("clang++ not found; install LLVM or add clang++ to PATH")
    os.makedirs(os.path.dirname(FIXTURE_EXE), exist_ok=True)
    cmd = [
        clang, "-g", "-gcodeview", "-O0",
        "-Wl,/STACK:16777216", "-Wl,/DEBUG",
        FIXTURE_SRC, "-o", FIXTURE_EXE,
    ]
    subprocess.run(cmd, check=True)


def ensure_natvis_500():
    lines = ['<?xml version="1.0" encoding="utf-8"?>', '<AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010">']
    for i in range(498):
        lines.append(f'  <Type Name="Synth::DummyType_{i}&lt;*&gt;"><DisplayString>dummy {i}</DisplayString></Type>')
    lines.append('  <Type Name="BenchVec"><DisplayString>size={count}</DisplayString><Expand><ArrayItems><Size>count</Size><ValuePointer>data</ValuePointer></ArrayItems></Expand></Type>')
    lines.append('  <Type Name="BenchList"><DisplayString>list size={count}</DisplayString><Expand><LinkedListItems><Size>count</Size><HeadPointer>head</HeadPointer><NextPointer>next</NextPointer><ValueNode>value</ValueNode></LinkedListItems></Expand></Type>')
    lines.append('</AutoVisualizer>')
    with open(NATVIS_500, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


class DapClient:
    def __init__(self):
        self.p = subprocess.Popen([DAPD], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.seq = 0
        self.events = queue.Queue()
        self.responses = {}
        self.cv = threading.Condition()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        out = self.p.stdout
        while True:
            length = None
            while True:
                line = out.readline()
                if not line:
                    return
                line = line.strip()
                if not line:
                    break
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":")[1])
            if length is None:
                continue
            msg = json.loads(out.read(length))
            if msg["type"] == "event":
                self.events.put(msg)
            else:
                with self.cv:
                    self.responses[msg["request_seq"]] = msg
                    self.cv.notify_all()

    def request(self, command, arguments=None, timeout=60):
        self.seq += 1
        seq = self.seq
        body = json.dumps({"seq": seq, "type": "request", "command": command, "arguments": arguments or {}}).encode()
        self.p.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
        self.p.stdin.flush()
        end = time.time() + timeout
        with self.cv:
            while seq not in self.responses:
                if time.time() > end:
                    raise TimeoutError(f"no response to {command}")
                self.cv.wait(0.2)
            return self.responses.pop(seq)

    def event(self, name, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            try:
                ev = self.events.get(timeout=0.2)
            except queue.Empty:
                continue
            if ev["event"] == name:
                return ev["body"]
        raise TimeoutError(f"no '{name}' event within {timeout}s")

    def close(self):
        try:
            self.request("disconnect", timeout=10)
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


def percentile(samples, p):
    if not samples:
        return 0.0
    s = sorted(samples)
    idx = min(len(s) - 1, int((p / 100.0) * len(s)))
    return s[idx]


def launch_to_line(c, args, marker, extra_launch=None, bp_extra=None):
    c.request("initialize", {"adapterID": "raddbg", "supportsProgressReporting": True})
    largs = {"program": FIXTURE_EXE, "args": args, "cwd": os.path.dirname(FIXTURE_EXE)}
    if extra_launch:
        largs.update(extra_launch)
    c.request("launch", largs)
    c.event("initialized")
    bp = {"line": find_marker_line(FIXTURE_SRC, marker)}
    if bp_extra:
        bp.update(bp_extra)
    c.request("setBreakpoints", {"source": {"path": FIXTURE_SRC}, "breakpoints": [bp]})
    c.request("configurationDone")
    return c.event("stopped")


def bench_step_latency(steps=50):
    c = DapClient()
    try:
        ev = launch_to_line(c, ["step"], "BENCH_STEP_LINE")
        tid = ev["threadId"]
        # Clear BP so `next` doesn't collide with it
        c.request("setBreakpoints", {"source": {"path": FIXTURE_SRC}, "breakpoints": []})
        samples = []
        for _ in range(steps):
            t0 = time.perf_counter()
            c.request("next", {"threadId": tid})
            c.event("stopped")
            samples.append((time.perf_counter() - t0) * 1000.0)
        ps = c.request("raddbg/perfStats")["body"]
        return {
            "name": "step_latency",
            "metric": "p95_ms",
            "value": round(percentile(samples, 95), 2),
            "p50_ms": round(statistics.median(samples), 2),
            "p95_ms": round(percentile(samples, 95), 2),
            "p99_ms": round(percentile(samples, 99), 2),
            "budget_ms": 25.0,
            "enforced": True,
            "perfStats": ps,
        }
    finally:
        c.close()


def bench_big_stack(depth=1500):
    c = DapClient()
    try:
        ev = launch_to_line(c, ["big_stack", str(depth)], "BENCH_STACK_LINE")
        tid = ev["threadId"]
        t0 = time.perf_counter()
        r = c.request("stackTrace", {"threadId": tid, "startFrame": 0, "levels": 64})
        first64_ms = (time.perf_counter() - t0) * 1000.0
        total = r["body"]["totalFrames"]
        ps = c.request("raddbg/perfStats")["body"]
        return {
            "name": "big_stack_64",
            "metric": "first64_ms",
            "value": round(first64_ms, 2),
            "totalFrames": total,
            "budget_ms": 10.0,
            "enforced": False,  # enforced once lazy unwind / stack cache lands in Phase 2
            "perfStats": ps,
        }
    finally:
        c.close()


def bench_big_array():
    c = DapClient()
    try:
        ev = launch_to_line(c, ["big_array"], "BENCH_ARRAY_LINE", extra_launch={"natvis": [NATVIS_500]})
        tid = ev["threadId"]
        fid = c.request("stackTrace", {"threadId": tid, "levels": 1})["body"]["stackFrames"][0]["id"]
        loc_ref = c.request("scopes", {"frameId": fid})["body"]["scopes"][0]["variablesReference"]
        vars_list = c.request("variables", {"variablesReference": loc_ref})["body"]["variables"]
        by_name = {v["name"]: v for v in vars_list}
        ref = by_name["big_vec"]["variablesReference"]
        indexed_total = by_name["big_vec"].get("indexedVariables", 0)
        t0 = time.perf_counter()
        r = c.request("variables", {"variablesReference": ref, "start": 125000, "count": 100, "filter": "indexed"})
        page_ms = (time.perf_counter() - t0) * 1000.0
        vs = r["body"]["variables"]
        ok_slice = (indexed_total == 250000 and len(vs) == 100 and vs[0]["name"] == "[125000]" and vs[99]["name"] == "[125099]")
        return {
            "name": "big_array_page",
            "metric": "page100_ms",
            "value": round(page_ms, 2) if ok_slice else 9999.0,
            "indexedVariables": indexed_total,
            "returned": len(vs),
            "budget_ms": 10.0,
            "enforced": True,
        }
    finally:
        c.close()


def bench_big_natvis():
    c = DapClient()
    try:
        ev = launch_to_line(c, ["big_natvis"], "BENCH_NATVIS_LINE", extra_launch={"natvis": [NATVIS_500]})
        tid = ev["threadId"]
        fid = c.request("stackTrace", {"threadId": tid, "levels": 1})["body"]["stackFrames"][0]["id"]
        loc_ref = c.request("scopes", {"frameId": fid})["body"]["scopes"][0]["variablesReference"]
        vs = {v["name"]: v for v in c.request("variables", {"variablesReference": loc_ref})["body"]["variables"]}
        vec_ref = vs["nv_vec"]["variablesReference"]
        t0 = time.perf_counter()
        r = c.request("variables", {"variablesReference": vec_ref, "start": 0, "count": 100, "filter": "indexed"})
        page_ms = (time.perf_counter() - t0) * 1000.0
        nvars = max(1, len(r["body"]["variables"]))
        ps = c.request("raddbg/perfStats")["body"]
        hit_rate = ps.get("natvisCacheHitRate", 0.0)
        ok = (nvars == 100 and hit_rate >= 0.95)
        return {
            "name": "big_natvis_500",
            "metric": "ms_per_var",
            "value": round(page_ms / nvars, 3) if ok else 9999.0,
            "page_ms": round(page_ms, 2),
            "var_count": nvars,
            "cache_hit_rate": hit_rate,
            "budget_ms": 0.05,
            "enforced": True,
        }
    finally:
        c.close()


def bench_parallel_stacks(thread_count=256):
    c = DapClient()
    try:
        launch_to_line(c, ["parallel_stacks", str(thread_count)], "BENCH_THREADS_LINE")
        t0 = time.perf_counter()
        r = c.request("raddbg/parallelStacks", {"maxDepth": 64, "maxThreads": 2048, "groupBy": "callstack"})
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        body = r.get("body", {})
        ok = r.get("success") and body.get("sampledThreads", 0) >= thread_count and len(body.get("nodes", [])) > 0
        return {
            "name": "parallel_stacks",
            "metric": "dag_ms",
            "value": round(elapsed_ms, 2) if ok else 9999.0,
            "threads": body.get("sampledThreads", 0),
            "nodes": len(body.get("nodes", [])),
            "budget_ms": 150.0,
            "enforced": True,
        }
    finally:
        c.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget", action="store_true", help="Fail with exit code 1 if enforced budgets are exceeded")
    ap.add_argument("--out", help="Write JSON results to path")
    ap.add_argument("--steps", type=int, default=50)
    args = ap.parse_args()

    if not os.path.exists(DAPD):
        sys.exit(f"missing {DAPD}; build raddbg_dapd first")
    ensure_fixture()
    ensure_natvis_500()

    results = [
        bench_step_latency(args.steps),
        bench_big_stack(),
        bench_big_array(),
        bench_big_natvis(),
        bench_parallel_stacks(512),
    ]

    failed = False
    print(f"{'Benchmark':<18} {'Metric':<12} {'Value':>10} {'Budget':>10} {'Status':<10}")
    print("-" * 64)
    for r in results:
        ok = r["value"] <= r["budget_ms"]
        status = "PASS" if ok else ("FAIL" if r["enforced"] else "BASELINE")
        if not ok and r["enforced"]:
            failed = True
        print(f"{r['name']:<18} {r['metric']:<12} {r['value']:>10.3f} {r['budget_ms']:>10.3f} {status:<10}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump({"timestamp": time.time(), "results": results}, f, indent=2)

    if args.budget and failed:
        sys.exit(1)


if __name__ == "__main__":
    main()

"""Drives raddbg-dapd --dap with Content-Length framed DAP, the way VS Code does."""
import json, os, queue, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
DAPD = os.path.join(HERE, "..", "build", "raddbg-dapd.exe")
EXAMPLE = os.path.join(HERE, "..", "build", "dap_example.exe")
SOURCE = os.path.join(HERE, "example", "main.c")
HOT_SOURCE = os.path.join(HERE, "example", "hot.c")


class Client:
    def __init__(self, extra_args=()):
        self.p = subprocess.Popen([DAPD, *extra_args], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.seq = 0
        self.events = queue.Queue()
        self.responses = {}
        self.cv = threading.Condition()
        self.garbage = False
        self.stdout_text = ""
        self.console_text = ""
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
                else:
                    self.garbage = True
            if length is None:
                self.garbage = True
                continue
            msg = json.loads(out.read(length))
            if msg["type"] == "event":
                if msg["event"] == "output" and msg["body"]["category"] == "stdout":
                    self.stdout_text += msg["body"]["output"]
                if msg["event"] == "output" and msg["body"]["category"] == "console":
                    self.console_text += msg["body"]["output"]
                self.events.put(msg)
            else:
                with self.cv:
                    self.responses[msg["request_seq"]] = msg
                    self.cv.notify_all()

    def send_async(self, command, arguments=None):
        self.seq += 1
        seq = self.seq
        body = json.dumps({"seq": seq, "type": "request", "command": command, "arguments": arguments or {}}).encode()
        return seq, b"Content-Length: %d\r\n\r\n" % len(body) + body

    def wait_response(self, seq, command="", timeout=60):
        end = time.time() + timeout
        with self.cv:
            while seq not in self.responses:
                if time.time() > end:
                    raise TimeoutError(f"no response to {command}")
                self.cv.wait(0.5)
            return self.responses.pop(seq)

    def request(self, command, arguments=None, timeout=60):
        seq, wire = self.send_async(command, arguments)
        self.p.stdin.write(wire)
        self.p.stdin.flush()
        return self.wait_response(seq, command, timeout)

    def event(self, name, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            try:
                ev = self.events.get(timeout=0.5)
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


def check(cond, msg):
    print(("ok   " if cond else "FAIL ") + msg)
    if not cond:
        raise SystemExit(1)


def disconnect_while_stopped():
    c = Client(("--dap",))
    try:
        r = c.request("initialize", {"adapterID": "raddbg"})
        check(r["success"], "--dap alias still speaks DAP")
        c.request("launch", {"program": EXAMPLE, "stopOnEntry": True})
        c.event("initialized")
        c.request("configurationDone")
        ev = c.event("stopped")
        check(ev["reason"] == "entry", f"stopOnEntry stops at entry (got {ev['reason']})")
    finally:
        c.close()
    time.sleep(1)
    left = subprocess.run(["tasklist", "/FI", "IMAGENAME eq dap_example.exe"], capture_output=True, text=True).stdout
    check("dap_example.exe" not in left, "disconnect kills the debuggee")


def main():
    for path in (DAPD, EXAMPLE):
        if not os.path.exists(path):
            sys.exit(f"missing {path}; build dap (release) and dap/example first")
    full_session()
    disconnect_while_stopped()
    expansion()
    fn_pointer_struct_members()
    conditional_breakpoints()
    launch_env()
    logpoints()
    exception_filters()
    goto_line()
    disassembly()
    launch_stdin()
    data_breakpoint_and_freeze()
    attach_and_detach()
    attach_variants()
    cancel_and_perf_stats()
    breakpoint_verification_and_locations()
    source_file_map()
    single_thread_and_run_to_line()
    step_filters()
    step_in_targets()
    inline_values()
    editing_completions_and_return_value()
    parallel_stacks()
    thread_control()
    natvis_hardening()
    natvis_dynamic_api()
    modules_memory_and_sources()
    visualize_viewers()
    restart_and_live_output()
    step_over_call_heavy_line()
    chained_unary_operators()
    natvis_eastl()
    natvis_from_pdb()
    print("all passed")


def natvis_from_pdb():
    exe = os.path.join(HERE, "..", "build", "msvc-link.exe")
    if not os.path.exists(exe):
        print("skip natvis_from_pdb (run example-eastl/link_msvc.ps1)")
        return
    src = os.path.join(HERE, "example-eastl", "main.cpp")
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": exe})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": src}, "breakpoints": [{"line": 31}]})
        c.request("configurationDone")
        ev = c.event("stopped", 120)
        fid = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]["id"]
        r = c.request("evaluate", {"expression": "numbers", "frameId": fid, "context": "watch"})["body"]
        check(r["result"] == "[5] { 1, 2, 3, 4, 5 }", f"natvis embedded in the PDB is found without configuration ({r['result']})")
        c.request("disconnect", {"terminateDebuggee": True})
    finally:
        c.close()


EASTL_EXE = os.path.join(HERE, "..", "build", "dap_example_eastl.exe")
EASTL_NATVIS = os.path.join(HERE, "build", "eastl", "doc", "EASTL.natvis")


def natvis_eastl():
    if not (os.path.exists(EASTL_EXE) and os.path.exists(EASTL_NATVIS)):
        print("skip natvis_eastl (fixture or EASTL.natvis missing)")
        return
    src = os.path.join(HERE, "example-eastl", "main.cpp")
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EASTL_EXE, "natvis": EASTL_NATVIS})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": src}, "breakpoints": [{"line": 31}]})
        c.request("configurationDone")
        ev = c.event("stopped", 120)
        fid = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]["id"]
        scopes = c.request("scopes", {"frameId": fid})["body"]["scopes"]
        top = {v["name"]: v for v in c.request("variables", {"variablesReference": scopes[0]["variablesReference"]})["body"]["variables"]}

        def kids(v):
            vs = c.request("variables", {"variablesReference": v["variablesReference"]})["body"]["variables"]
            return {k["name"]: k for k in vs}

        check(top["numbers"]["value"] == "[5] { 1, 2, 3, 4, 5 }", f"vector display ({top['numbers']['value']})")
        check(kids(top["numbers"])["[4]"]["value"] == "5", "vector items")
        check(top["small"]["value"] == '"hello"', f"sso string ({top['small']['value']})")
        check(top["big"]["value"].startswith('"a string that is definitely'), "heap string")
        check(top["fixed"]["value"] == "[3] { 4, 5, 6 }", "array display")
        check(top["pr"]["value"] == "(3, 4.5)", "pair display")
        tk = kids(top["table"])
        check(tk['["two"]']["value"] == "2", f"hash_map items keyed by string ({list(tk)})")
        mk = kids(top["tree"])
        check(mk["[1]"]["value"] == "(2, 2.5)", "map in-order items")
        lk = kids(top["items"])
        check([lk["[0]"]["value"], lk["[1]"]["value"], lk["[2]"]["value"]] == ["7", "8", "9"], "list items")
        check("[Raw View]" in kids(top["numbers"]), "raw view child")
        p0 = c.request("variables", {"variablesReference": top["numbers"]["variablesReference"], "start": 0, "count": 2})["body"]["variables"]
        p1 = c.request("variables", {"variablesReference": top["numbers"]["variablesReference"], "start": 2, "count": 2})["body"]["variables"]
        check(any(v["name"] == "[Raw View]" for v in p0) and not any(v["name"] == "[Raw View]" for v in p1),
              f"paged natvis emits [Raw View] on page 0 only ({[v['name'] for v in p0]} / {[v['name'] for v in p1]})")
        num_var = top["numbers"]
        reported = num_var.get("indexedVariables", 0) + num_var.get("namedVariables", 0)
        actual = [v for v in c.request("variables", {"variablesReference": num_var["variablesReference"]})["body"]["variables"] if v["name"] != "[Raw View]"]
        check(reported == len(actual) and num_var.get("namedVariables", 0) > 0,
              f"natvis indexed+named matches paged total ({reported} vs {len(actual)}, named={num_var.get('namedVariables', 0)})")
        r = c.request("evaluate", {"expression": "names", "frameId": fid, "context": "watch"})["body"]
        check(r["result"] == '[2] { "ann", "bob" }' and r["variablesReference"] != 0, "evaluate uses natvis and is expandable")
        c.request("disconnect", {"terminateDebuggee": True})
    finally:
        c.close()


def full_session():
    c = Client()
    try:
        r = c.request("initialize", {"adapterID": "raddbg", "linesStartAt1": True, "columnsStartAt1": True})
        check(r["success"] and r["body"]["supportsConfigurationDoneRequest"], "initialize advertises capabilities")

        r = c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "stopOnEntry": False})
        check(r["success"], "launch accepted")
        c.event("initialized")

        # VS Code sends Windows paths with a lowercase drive letter and backslashes
        path = SOURCE[0].lower() + SOURCE[1:]
        r = c.request("setBreakpoints", {"source": {"path": path}, "breakpoints": [{"line": 5}]})
        check(r["success"] and not r["body"]["breakpoints"][0]["verified"] and r["body"]["breakpoints"][0].get("reason") == "pending",
              "pre-launch setBreakpoints reports pending until symbols load")
        r = c.request("setExceptionBreakpoints", {"filters": []})
        check(r["success"], "setExceptionBreakpoints")
        r = c.request("configurationDone")
        check(r["success"], "configurationDone")

        ev = c.event("stopped")
        check(ev["reason"] == "breakpoint", f"stopped on breakpoint (got {ev['reason']})")
        tid = ev["threadId"]

        r = c.request("threads")
        check(any(t["id"] == tid for t in r["body"]["threads"]), "threads contains the stopped thread")

        r = c.request("stackTrace", {"threadId": tid})
        frames = r["body"]["stackFrames"]
        check([f["name"] for f in frames[:2]] == ["square", "main"], "stackTrace starts square, main")
        check(frames[0]["line"] == 5 and frames[0]["source"]["name"] == "main.c", "frame 0 at main.c:5 with source")
        total = r["body"]["totalFrames"]
        r1 = c.request("stackTrace", {"threadId": tid, "levels": 1})
        check(len(r1["body"]["stackFrames"]) == 1 and r1["body"]["totalFrames"] == total and total == len(frames), "stackTrace levels=1 returns one frame, totalFrames kept")
        r2 = c.request("stackTrace", {"threadId": tid, "startFrame": 1, "levels": 1})
        check(r2["body"]["stackFrames"][0]["name"] == "main", "stackTrace startFrame=1 returns main")
        r = c.request("scopes", {"frameId": frames[0]["id"]})
        ref = r["body"]["scopes"][0]["variablesReference"]
        r = c.request("variables", {"variablesReference": ref})
        v = {x["name"]: x for x in r["body"]["variables"]}
        check(v["x"]["value"] == "1" and v["x"]["type"] == "int32", "variables: x == 1")

        r = c.request("scopes", {"frameId": frames[1]["id"]})
        r = c.request("variables", {"variablesReference": r["body"]["scopes"][0]["variablesReference"]})
        v = {x["name"]: x["value"] for x in r["body"]["variables"]}
        check(v.get("total") == "0" and v.get("i") == "1", "variables in caller: total == 0, i == 1")

        r = c.request("evaluate", {"expression": "x * 10 + 2", "frameId": frames[0]["id"], "context": "repl"})
        check(r["success"] and r["body"]["result"] == "12", "evaluate x * 10 + 2 == 12")
        r = c.request("evaluate", {"expression": "nosuchvar", "frameId": frames[0]["id"], "context": "hover"})
        check(not r["success"], "evaluate of an unknown name fails cleanly")

        r = c.request("next", {"threadId": tid})
        check(r["success"], "next accepted")
        cev = c.event("continued")
        check(cev["threadId"] == tid and cev["allThreadsContinued"], "continued emitted on next")
        ev = c.event("stopped")
        check(ev["reason"] == "step", "stopped after next")
        r = c.request("stackTrace", {"threadId": tid})
        top = r["body"]["stackFrames"][0]
        check(top["line"] == 6, f"next landed on main.c:6 (got {top['name']}:{top['line']})")
        # P1-2: r mutated from 0 -> 1 across the step; x stayed 1
        sc = c.request("scopes", {"frameId": top["id"]})["body"]["scopes"][0]["variablesReference"]
        v_after = {x["name"]: x for x in c.request("variables", {"variablesReference": sc})["body"]["variables"]}
        check(v_after["r"].get("changed") is True and not v_after["x"].get("changed"),
              f"changed delta marks mutated local r only (r={v_after['r']}, x={v_after['x']})")

        r = c.request("setBreakpoints", {"source": {"path": path}, "breakpoints": []})
        check(r["success"], "breakpoints cleared")
        r = c.request("continue", {"threadId": tid})
        check(r["success"] and r["body"]["allThreadsContinued"], "continue accepted")
        cev = c.event("continued")
        check(cev["threadId"] == tid and cev["allThreadsContinued"], "continued emitted on continue")

        ev = c.event("exited")
        check(ev["exitCode"] == 0, "exited with code 0")
        c.event("terminated")
        check("total=14" in c.stdout_text, "debuggee stdout forwarded as output events")
        check(not c.garbage, "stdout carried only framed messages")
    finally:
        c.close()


def expansion():
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "stopOnEntry": False})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 19}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        r = c.request("stackTrace", {"threadId": ev["threadId"]})
        fid = r["body"]["stackFrames"][0]["id"]
        r = c.request("scopes", {"frameId": fid})
        r = c.request("variables", {"variablesReference": r["body"]["scopes"][0]["variablesReference"]})
        v = {x["name"]: x for x in r["body"]["variables"]}
        check(v["total"]["variablesReference"] == 0, "scalar is not expandable")
        check(v["pair"]["variablesReference"] > 0 and v["arr"]["variablesReference"] > 0 and v["pp"]["variablesReference"] > 0,
              "struct, array and pointer are expandable")
        check(v["arr"].get("indexedVariables") == 3 and v["arr"].get("evaluateName") == "arr" and v["arr"].get("memoryReference", "").startswith("0x"),
              f"array variable emits indexedVariables, evaluateName, memoryReference ({v['arr']})")
        check(v["pair"].get("namedVariables") == 2 and v["pp"].get("memoryReference", "").startswith("0x"),
              f"struct/ptr emit namedVariables and memoryReference (pair={v['pair']}, pp={v['pp']})")
        ev_arr = c.request("evaluate", {"expression": "arr", "frameId": fid})["body"]
        check(ev_arr.get("indexedVariables") == 3 and ev_arr.get("memoryReference", "").startswith("0x"),
              f"evaluate emits indexedVariables and memoryReference ({ev_arr})")

        r = c.request("variables", {"variablesReference": v["pair"]["variablesReference"]})
        m = {x["name"]: x["value"] for x in r["body"]["variables"]}
        check(m == {"a": "7", "b": "8"}, f"struct members (got {m})")

        r = c.request("variables", {"variablesReference": v["arr"]["variablesReference"]})
        e = [x["value"] for x in r["body"]["variables"]]
        check(e == ["10", "20", "30"], f"array elements (got {e})")
        # P1-3: start/count/filter paging on array
        r_slice = c.request("variables", {"variablesReference": v["arr"]["variablesReference"], "start": 1, "count": 2, "filter": "indexed"})
        check([x["name"] for x in r_slice["body"]["variables"]] == ["[1]", "[2]"] and
              [x["value"] for x in r_slice["body"]["variables"]] == ["20", "30"],
              f"array paging start=1 count=2 ({r_slice['body']['variables']})")
        r_named = c.request("variables", {"variablesReference": v["arr"]["variablesReference"], "filter": "named"})
        check(len(r_named["body"]["variables"]) == 0, "array filter=named returns empty")

        r = c.request("variables", {"variablesReference": v["pp"]["variablesReference"]})
        d = r["body"]["variables"]
        check(len(d) == 1 and d[0]["name"] == "*" and d[0]["variablesReference"] > 0, "pointer has a deref child that expands")
        r = c.request("variables", {"variablesReference": d[0]["variablesReference"]})
        m = {x["name"]: x["value"] for x in r["body"]["variables"]}
        check(m == {"a": "7", "b": "8"}, f"pointee members (got {m})")

        r = c.request("setVariable", {"variablesReference": v["pair"]["variablesReference"], "name": "a", "value": "42"})
        check(r["success"] and r["body"]["value"] == "42", f"setVariable struct member ({r})")
        r = c.request("setVariable", {"variablesReference": v["arr"]["variablesReference"], "name": "[1]", "value": "5 + 6"})
        check(r["success"] and r["body"]["value"] == "11", f"setVariable array element ({r})")
        scope = c.request("scopes", {"frameId": fid})["body"]["scopes"][0]["variablesReference"]
        r = c.request("setVariable", {"variablesReference": scope, "name": "total", "value": "99"})
        check(r["success"] and r["body"]["value"] == "99", f"setVariable local ({r})")
        r = c.request("evaluate", {"expression": "pair.a + arr[1] + total", "frameId": fid})
        check(r["body"]["result"] == str(42 + 11 + 99), f"values persist ({r['body']['result']})")
        r = c.request("setVariable", {"variablesReference": scope, "name": "pair", "value": "1"})
        check(not r["success"], "setVariable rejects non-scalars")
        scopes = c.request("scopes", {"frameId": fid})["body"]["scopes"]
        check([s["name"] for s in scopes] == ["Locals", "Autos", "Globals", "Registers"], "Locals, Autos, Globals, Registers scopes")
        reg_ref = [s["variablesReference"] for s in scopes if s["name"] == "Registers"][0]
        regs = {x["name"]: x["value"] for x in c.request("variables", {"variablesReference": reg_ref})["body"]["variables"]}
        check("rip" in regs and "rsp" in regs and regs["rip"].startswith("0x") and int(regs["rip"], 16) != 0, f"registers ({list(regs)[:4]}...)")

        import base64, struct
        addr = c.request("evaluate", {"expression": "&pair", "frameId": fid})["body"]["result"].split()[0]
        r = c.request("readMemory", {"memoryReference": addr, "count": 8})
        check(r["success"] and struct.unpack("<ii", base64.b64decode(r["body"]["data"])) == (42, 8), f"readMemory ({r['body']})")
        r = c.request("writeMemory", {"memoryReference": addr, "data": base64.b64encode(struct.pack("<i", 5)).decode()})
        check(r["success"] and r["body"]["bytesWritten"] == 4, "writeMemory")
        r = c.request("evaluate", {"expression": "pair.a", "frameId": fid})
        check(r["body"]["result"] == "5", f"writeMemory visible to evaluate ({r['body']['result']})")
        r = c.request("evaluate", {"expression": "total", "frameId": fid, "format": {"hex": True}})
        check(r["body"]["result"].lower() == "0x63", f"hex format ({r['body']['result']})")
        # P1-6: format specifiers + ptr,N slice + evaluate contexts
        check(c.request("evaluate", {"expression": "total,x", "frameId": fid, "context": "watch"})["body"]["result"] == "0x63", "format ,x")
        check(c.request("evaluate", {"expression": "total,X", "frameId": fid, "context": "repl"})["body"]["result"] == "0x63" or
              c.request("evaluate", {"expression": "total,X", "frameId": fid, "context": "repl"})["body"]["result"] == "0x63".upper().replace("0X", "0x"), "format ,X")
        check(c.request("evaluate", {"expression": "total,d", "frameId": fid, "context": "hover"})["body"]["result"] == "99", "format ,d (hover)")
        check(c.request("evaluate", {"expression": "total,u", "frameId": fid})["body"]["result"] == "99", "format ,u")
        check(c.request("evaluate", {"expression": "total,o", "frameId": fid})["body"]["result"] == "0143", "format ,o")
        check(c.request("evaluate", {"expression": "total,b", "frameId": fid})["body"]["result"] == "0b00000000000000000000000001100011", "format ,b")
        check(c.request("evaluate", {"expression": "total,c", "frameId": fid})["body"]["result"] == "99 'c'", "format ,c")
        check(c.request("evaluate", {"expression": "0x8007000E,hr", "frameId": fid})["body"]["result"] == "0x8007000e (E_OUTOFMEMORY)", "format ,hr")
        na_val = c.request("evaluate", {"expression": "arr,na", "frameId": fid})["body"]["result"]
        check(not na_val.startswith("0x") and "11" in na_val, f"format ,na strips address ({na_val})")
        arr_val = c.request("evaluate", {"expression": "arr", "frameId": fid, "context": "watch"})["body"]["result"]
        check(not arr_val.startswith("0x") and "11" in arr_val, f"array default omits leading address ({arr_val})")
        hover_ptr = c.request("evaluate", {"expression": "&pair", "frameId": fid, "context": "hover"})["body"]["result"]
        watch_ptr = c.request("evaluate", {"expression": "&pair", "frameId": fid, "context": "watch"})["body"]["result"]
        check(not hover_ptr.startswith("0x") and "5" in hover_ptr and watch_ptr.startswith("0x"),
              f"hover strips pointer addr while watch keeps it (hover={hover_ptr!r}, watch={watch_ptr!r})")
        sl = c.request("evaluate", {"expression": "&arr[0],3", "frameId": fid, "context": "watch"})["body"]
        check(sl.get("indexedVariables") == 3 and sl["variablesReference"] > 0, f"ptr,N slice expandable ({sl})")
        sl_vars = c.request("variables", {"variablesReference": sl["variablesReference"], "start": 1, "count": 2})["body"]["variables"]
        check([(x["name"], x["value"]) for x in sl_vars] == [("[1]", "11"), ("[2]", "30")], f"ptr,N paged slice ({sl_vars})")
        r = c.request("readMemory", {"memoryReference": "0x8", "count": 4})
        check(not r["success"], "readMemory of unmapped memory fails")
        mods = c.request("modules", {})["body"]["modules"]
        check(any(m["name"].lower() == "dap_example.exe" and m["symbolStatus"] == "Symbols loaded." for m in mods), f"modules ({[m['name'] for m in mods][:3]}...)")
        c.request("disconnect", {"terminateDebuggee": True})
    finally:
        c.close()


def conditional_breakpoints():
    def first_x(bp):
        c = Client()
        try:
            c.request("initialize", {"adapterID": "raddbg"})
            c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "stopOnEntry": False})
            c.event("initialized")
            r = c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [dict(line=5, **bp)]})
            check(r["success"] and r["body"]["breakpoints"][0]["id"] > 0, f"setBreakpoints {bp}")
            c.request("configurationDone")
            ev = c.event("stopped")
            r = c.request("stackTrace", {"threadId": ev["threadId"]})
            r = c.request("evaluate", {"expression": "x", "frameId": r["body"]["stackFrames"][0]["id"]})
            c.request("disconnect", {"terminateDebuggee": True})
            return r["body"]["result"]
        finally:
            c.close()

    check(first_x({"condition": "x == 2"}) == "2", "condition x == 2 skips the first call")
    check(first_x({"hitCondition": "3"}) == "3", "hitCondition 3 stops on the third call")
    check(first_x({"hitCondition": ">=2"}) == "2", "hitCondition >=2 stops on the second call")

    def first_fn_rcx(fbp):
        c = Client()
        try:
            c.request("initialize", {"adapterID": "raddbg"})
            c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "stopOnEntry": False})
            c.event("initialized")
            r = c.request("setFunctionBreakpoints", {"breakpoints": [dict(name="square", **fbp)]})
            check(r["success"] and r["body"]["breakpoints"][0]["id"] > 0, f"setFunctionBreakpoints {fbp}")
            c.request("configurationDone")
            ev = c.event("stopped")
            r = c.request("stackTrace", {"threadId": ev["threadId"]})
            r = c.request("evaluate", {"expression": "rcx", "frameId": r["body"]["stackFrames"][0]["id"]})
            c.request("disconnect", {"terminateDebuggee": True})
            return r["body"]["result"]
        finally:
            c.close()

    check(first_fn_rcx({"condition": "rcx == 3"}) == "3", "function BP condition rcx == 3 skips to third call")
    check(first_fn_rcx({"hitCondition": "2"}) == "2", "function BP hitCondition 2 stops on second call")


def logpoints():
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5, "logMessage": "sq x={x}"}]})
        c.request("configurationDone")
        c.event("terminated")
        check("sq x=1\n" in c.console_text and "sq x=2\n" in c.console_text, "logpoint prints expressions without stopping")
    finally:
        c.close()


def exception_filters():
    def run(exc_args):
        c = Client()
        try:
            init = c.request("initialize", {"adapterID": "raddbg"})["body"]
            check(init.get("supportsExceptionInfoRequest") is True and init.get("supportsExceptionFilterOptions") is True,
                  "initialize advertises exceptionInfo and filterOptions")
            c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "env": {"DAP_EXAMPLE_RAISE": "1"}})
            c.event("initialized")
            c.request("setExceptionBreakpoints", exc_args)
            c.request("configurationDone")
            end = time.time() + 30
            while time.time() < end:
                try:
                    ev = c.events.get(timeout=0.5)
                except queue.Empty:
                    continue
                if ev["event"] == "stopped":
                    info = c.request("exceptionInfo", {"threadId": ev["body"]["threadId"]})
                    c.request("disconnect", {"terminateDebuggee": True})
                    return ev["body"].get("text", ""), info
                if ev["event"] == "terminated":
                    return None, None
            return None, None
        finally:
            c.close()

    text, _ = run({"filters": []})
    check(text is None, "first-chance exception is ignored without a filter")
    text, info = run({"filters": ["all"]})
    check(text is not None and "Division By Zero" in text, f"'all' filter stops on first-chance exception ({text})")
    check(info is not None and info["success"] and info["body"]["exceptionId"].upper() == "0XC0000094" and "Division By Zero" in info["body"]["description"],
          f"exceptionInfo returns code and description ({info})")
    text, _ = run({"filters": [], "filterOptions": [{"filterId": "win32", "condition": "0xC0000005"}]})
    check(text is None, "unrelated per-code Win32 filter ignores 0xC0000094")
    text, info = run({"filters": [], "filterOptions": [{"filterId": "win32", "condition": "0xC0000094"}]})
    check(text is not None and info["success"] and info["body"]["exceptionId"].upper() == "0XC0000094",
          f"filterOptions win32 0xC0000094 catches div-by-zero ({info})")
    text, info = run({"filters": [], "exceptionOptions": [{"path": [{"names": ["0xC0000094"]}], "breakMode": "always"}]})
    check(text is not None and info["success"] and info["body"]["exceptionId"].upper() == "0XC0000094",
          f"exceptionOptions catches 0xC0000094 ({info})")


def goto_line():
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        r = c.request("gotoTargets", {"source": {"path": SOURCE}, "line": 6})
        t = r["body"]["targets"]
        check(len(t) >= 1 and t[0]["line"] == 6, f"gotoTargets resolves line 6 ({t})")
        r = c.request("goto", {"threadId": ev["threadId"], "targetId": t[0]["id"]})
        check(r["success"], "goto accepted")
        c.event("stopped")
        r = c.request("stackTrace", {"threadId": ev["threadId"]})
        check(r["body"]["stackFrames"][0]["line"] == 6, f"IP moved to line 6 (got {r['body']['stackFrames'][0]['line']})")
        c.request("disconnect", {"terminateDebuggee": True})
    finally:
        c.close()


def disassembly():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsInstructionBreakpoints") is True, "initialize advertises supportsInstructionBreakpoints")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        top = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]
        ip = top["instructionPointerReference"]
        r = c.request("disassemble", {"memoryReference": ip, "instructionOffset": 0, "instructionCount": 6})
        ins = r["body"]["instructions"]
        check(len(ins) == 6 and int(ins[0]["address"], 16) == int(ip, 16) and ins[0].get("line") == 5, f"disassemble from ip ({ins[0]})")
        check(ins[0].get("symbol", "").startswith("square"), f"disassemble emits symbol label ({ins[0].get('symbol')})")
        check(all(i["instruction"] and i["instruction"] != "??" for i in ins), "instructions decoded")
        r = c.request("disassemble", {"memoryReference": ip, "instructionOffset": -3, "instructionCount": 6})
        ins2 = r["body"]["instructions"]
        check(len(ins2) == 6 and int(ins2[3]["address"], 16) == int(ip, 16), "backward disassembly lands on ip")
        c.request("stepIn", {"threadId": ev["threadId"], "granularity": "instruction"})
        c.event("stopped")
        top2 = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]
        check(int(top2["instructionPointerReference"], 16) == int(ins[1]["address"], 16), "instruction step advances one instruction")
        # Instruction breakpoint at ins[3]
        target_addr = ins[3]["address"]
        ibp = c.request("setInstructionBreakpoints", {"breakpoints": [{"instructionReference": target_addr}]})
        check(ibp["success"] and ibp["body"]["breakpoints"][0]["verified"] is True, f"setInstructionBreakpoints verified ({ibp})")
        c.request("continue", {"threadId": ev["threadId"]})
        ev_ibp = c.event("stopped")
        top3 = c.request("stackTrace", {"threadId": ev_ibp["threadId"]})["body"]["stackFrames"][0]
        check(ev_ibp["reason"] == "breakpoint" and int(top3["instructionPointerReference"], 16) == int(target_addr, 16),
              f"instruction BP hits exact vaddr ({top3['instructionPointerReference']} vs {target_addr})")
        c.request("disconnect", {"terminateDebuggee": True})
    finally:
        c.close()


def launch_stdin():
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "env": {"DAP_EXAMPLE_STDIN": "1"}, "stdin": "typed input\n"})
        c.event("initialized")
        c.request("configurationDone")
        c.event("terminated")
        check("stdin=typed input" in c.stdout_text, f"stdin reaches the debuggee ({c.stdout_text!r})")
    finally:
        c.close()


def data_breakpoint_and_freeze():
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 12}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        tid = ev["threadId"]
        fid = c.request("stackTrace", {"threadId": tid})["body"]["stackFrames"][0]["id"]
        r = c.request("dataBreakpointInfo", {"name": "total", "frameId": fid})
        data_id = r["body"]["dataId"]
        check(data_id is not None and data_id.endswith(":4"), f"dataBreakpointInfo for total ({r['body']})")
        r = c.request("dataBreakpointInfo", {"name": "no_such_var", "frameId": fid})
        check(r["body"]["dataId"] is None, "dataBreakpointInfo rejects unknown names")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": []})
        r = c.request("setDataBreakpoints", {"breakpoints": [{"dataId": data_id, "accessType": "write"}]})
        check(r["body"]["breakpoints"][0]["verified"], "data breakpoint verified")
        # freezing and thawing a thread is reflected in the thread list
        c.request("freezeThread", {"threadId": tid})
        names = [t["name"] for t in c.request("threads")["body"]["threads"]]
        check(any("(frozen)" in n for n in names), f"frozen thread is marked ({names})")
        c.request("thawThread", {"threadId": tid})
        names = [t["name"] for t in c.request("threads")["body"]["threads"]]
        check(not any("(frozen)" in n for n in names), "thawed thread is unmarked")
        c.request("continue", {"threadId": tid})
        ev = c.event("stopped")
        check(ev["reason"] == "data breakpoint", f"write to total stops ({ev['reason']})")
        fid = c.request("stackTrace", {"threadId": tid})["body"]["stackFrames"][0]["id"]
        r = c.request("evaluate", {"expression": "total", "frameId": fid})
        check(r["body"]["result"] == "1", f"total written ({r['body']['result']})")
        c.request("setDataBreakpoints", {"breakpoints": [{"dataId": data_id, "accessType": "write", "hitCondition": "2"}]})
        c.request("continue", {"threadId": tid})
        ev = c.event("stopped")
        check(ev["reason"] == "data breakpoint", f"data BP hitCondition 2 stops ({ev['reason']})")
        fid = c.request("stackTrace", {"threadId": tid})["body"]["stackFrames"][0]["id"]
        r = c.request("evaluate", {"expression": "total", "frameId": fid})
        check(r["body"]["result"] == "14", f"data BP hitCondition 2 skipped to total==14 ({r['body']['result']})")
        c.request("setDataBreakpoints", {"breakpoints": []})
        c.request("continue", {"threadId": tid})
        c.event("terminated")
    finally:
        c.close()


def attach_and_detach():
    env = dict(os.environ, DAP_EXAMPLE_WAIT="1")
    target = subprocess.Popen([EXAMPLE], env=env, stdout=subprocess.DEVNULL)
    c = Client()
    try:
        time.sleep(0.5)
        c.request("initialize", {"adapterID": "raddbg"})
        check(c.request("attach", {"processId": target.pid})["success"], "attach accepted")
        c.event("initialized")
        c.request("configurationDone")
        deadline = time.time() + 20
        threads = []
        while time.time() < deadline and not threads:
            time.sleep(0.2)
            threads = c.request("threads")["body"]["threads"]
        check(len(threads) >= 1, f"attached process has threads ({len(threads)})")
        c.request("pause", {"threadId": threads[0]["id"]})
        ev = c.event("stopped")
        check(ev["reason"] == "pause", f"pause stops the attached process ({ev['reason']})")
        r = c.request("stackTrace", {"threadId": ev["threadId"]})
        check(len(r["body"]["stackFrames"]) >= 1, "attached stack readable")
        c.request("disconnect", {"terminateDebuggee": False})
        c.p.wait(timeout=10)
        time.sleep(0.5)
        check(target.poll() is None, "detach leaves the debuggee running")
    finally:
        c.close()
        target.kill()


def attach_variants():
    env = dict(os.environ, DAP_EXAMPLE_WAIT="1")
    t1 = subprocess.Popen([EXAMPLE], env=env, stdout=subprocess.DEVNULL)
    t2 = None
    try:
        time.sleep(0.5)
        # attach by `pid` (lldb-dap style)
        c = Client()
        try:
            c.request("initialize", {"adapterID": "raddbg"})
            check(c.request("attach", {"pid": t1.pid})["success"], "attach by pid accepted")
            c.event("initialized")
            c.request("configurationDone")
            deadline = time.time() + 20
            threads = []
            while time.time() < deadline and not threads:
                time.sleep(0.2)
                threads = c.request("threads")["body"]["threads"]
            check(len(threads) >= 1, "attach by pid sees threads")
            c.request("disconnect", {"terminateDebuggee": False})
            c.p.wait(timeout=10)
        finally:
            c.close()
        # attach by `processName` (single match)
        c = Client()
        try:
            c.request("initialize", {"adapterID": "raddbg"})
            check(c.request("attach", {"processName": "dap_example.exe"})["success"], "attach by processName accepted")
            c.event("initialized")
            c.request("configurationDone")
            deadline = time.time() + 20
            threads = []
            while time.time() < deadline and not threads:
                time.sleep(0.2)
                threads = c.request("threads")["body"]["threads"]
            check(len(threads) >= 1, "attach by processName sees threads")
            c.request("disconnect", {"terminateDebuggee": False})
            c.p.wait(timeout=10)
        finally:
            c.close()
        # ambiguous `processName` reports matching PIDs
        t2 = subprocess.Popen([EXAMPLE], env=env, stdout=subprocess.DEVNULL)
        time.sleep(0.5)
        c = Client()
        try:
            c.request("initialize", {"adapterID": "raddbg"})
            r = c.request("attach", {"processName": "dap_example"})
            msg = r.get("message", "")
            check(not r["success"] and str(t1.pid) in msg and str(t2.pid) in msg,
                  f"ambiguous processName lists matching PIDs ({msg})")
        finally:
            c.close()
    finally:
        t1.kill()
        if t2 is not None:
            t2.kill()


def breakpoint_verification_and_locations():
    c = Client()
    try:
        r = c.request("initialize", {"adapterID": "raddbg"})
        check(r["body"].get("supportsBreakpointLocationsRequest"), "initialize advertises breakpointLocations")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        # pre-launch BP is unverified/pending
        r = c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}]})
        bp0 = r["body"]["breakpoints"][0]
        check(not bp0["verified"] and bp0.get("reason") == "pending", "unloaded BP returns verified=false, reason=pending")
        c.request("configurationDone")
        # once module symbols load, adapter emits breakpoint changed event with verified=true
        bev = c.event("breakpoint")
        check(bev["reason"] == "changed" and bev["breakpoint"]["id"] == bp0["id"] and bev["breakpoint"]["verified"] and bev["breakpoint"]["line"] == 5,
              f"breakpoint event resolves pending BP on module load ({bev})")
        c.event("stopped")
        # setting a BP now (with symbols loaded) verifies immediately
        r2 = c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 6}]})
        check(r2["body"]["breakpoints"][0]["verified"] and r2["body"]["breakpoints"][0]["line"] == 6,
              "setBreakpoints verifies immediately when symbols are loaded")
        # breakpointLocations over lines 4..8
        loc = c.request("breakpointLocations", {"source": {"path": SOURCE}, "line": 4, "endLine": 8})
        lines = [b["line"] for b in loc["body"]["breakpoints"]]
        check(loc["success"] and 5 in lines and 6 in lines, f"breakpointLocations returns valid lines ({lines})")
    finally:
        c.close()


def cancel_and_perf_stats():
    c = Client()
    try:
        r = c.request("initialize", {"adapterID": "raddbg", "supportsProgressReporting": True})
        body = r["body"]
        check(body.get("supportsCancelRequest") and body.get("supportsRaddbgExtensions") and body.get("supportsRaddbgDiagnostics"),
              "initialize advertises cancel & raddbg diagnostics capabilities")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        tid = ev["threadId"]

        # pipeline a cancel for a future request seq before it is dequeued
        c.request("cancel", {"requestId": c.seq + 2})
        r_cancel_hit = c.request("threads")
        check(not r_cancel_hit["success"] and r_cancel_hit.get("message") == "cancelled",
              f"cancel aborts target request ({r_cancel_hit})")

        c.request("next", {"threadId": tid})
        c.event("stopped")
        c.request("stackTrace", {"threadId": tid})
        ps = c.request("raddbg/perfStats")
        pb = ps["body"]
        check(ps["success"] and pb["lastStepMs"] > 0 and pb["lastUnwindMs"] >= 0 and pb["loadedModules"] >= 1 and pb["hostArenaBytes"] > 0,
              f"raddbg/perfStats reports timings and module counts ({pb})")
    finally:
        c.close()


def source_file_map():
    c = Client()
    try:
        src_dir = os.path.dirname(SOURCE).replace("\\", "/")
        mapped_path = "X:/virtual_src/main.c"
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {
            "program": EXAMPLE,
            "args": [],
            "cwd": os.path.dirname(EXAMPLE),
            "sourceFileMap": {src_dir: "X:/virtual_src"},
            "symbolPaths": [os.path.dirname(EXAMPLE)],
            "autoDownloadSymbols": False,
        })
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": mapped_path}, "breakpoints": [{"line": 5}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        check(ev["reason"] == "breakpoint", f"remapped sourceFileMap BP hits ({ev['reason']})")
        top = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]
        check(top["source"]["path"].lower() == mapped_path.lower() and top["line"] == 5,
              f"stackTrace returns remapped path ({top['source']})")
        locs = c.request("breakpointLocations", {"source": {"path": mapped_path}, "line": 5, "endLine": 5})["body"]["breakpoints"]
        check(any(x["line"] == 5 for x in locs), f"breakpointLocations resolves remapped path ({locs})")
    finally:
        c.close()


def single_thread_and_run_to_line():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsSingleThreadExecutionRequests") is True and init.get("supportsRaddbgRunToLine") is True,
              "initialize advertises singleThread and raddbg/runToLine")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 12}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        tid = ev["threadId"]
        c.request("next", {"threadId": tid, "singleThread": True})
        cont = c.event("continued")
        check(cont.get("allThreadsContinued") is False, f"singleThread next emits allThreadsContinued=false ({cont})")
        c.event("stopped")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": []})
        r = c.request("raddbg/runToLine", {"threadId": tid, "source": {"path": SOURCE}, "line": 16})
        check(r["success"], f"raddbg/runToLine succeeds ({r})")
        c.event("continued")
        ev2 = c.event("stopped")
        top = c.request("stackTrace", {"threadId": ev2["threadId"]})["body"]["stackFrames"][0]
        check(top["line"] == 16, f"raddbg/runToLine stops at line 16 (got {top['line']})")
    finally:
        c.close()


def step_filters():
    tmp_dir = os.path.dirname(EXAMPLE)
    sf_path = os.path.join(tmp_dir, "test_skip.natstepfilter")
    jmc_path = os.path.join(tmp_dir, "test_skip.natjmc")
    os.makedirs(os.path.dirname(sf_path), exist_ok=True)
    with open(sf_path, "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0"?><StepFilter><Function><Name>squ.*</Name><Action>NoStepInto</Action></Function></StepFilter>')
    with open(jmc_path, "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0"?><NonUserCode><Function Name="sq*"/></NonUserCode>')
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsRaddbgStepFilters") is True, "initialize advertises raddbg step filters")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 14}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        tid = ev["threadId"]
        lr = c.request("raddbg/loadStepFilters", {"paths": [sf_path], "replace": True})
        check(lr["success"] and lr["body"]["ruleCount"] == 1, f"loadStepFilters loads .natstepfilter ({lr})")
        c.request("stepIn", {"threadId": tid})
        ev2 = c.event("stopped")
        top = c.request("stackTrace", {"threadId": ev2["threadId"]})["body"]["stackFrames"][0]
        check(top["name"] != "square", f".natstepfilter regex skips stepIn into square (at {top['name']}:{top['line']})")
        lr2 = c.request("raddbg/loadStepFilters", {"paths": [jmc_path], "replace": True})
        check(lr2["success"] and lr2["body"]["ruleCount"] == 1, f"loadStepFilters loads .natjmc ({lr2})")
        # Toggle built-in JMC defaults on and off without losing loaded .natjmc file
        jmc_on = c.request("raddbg/loadStepFilters", {"justMyCode": True})
        jmc_off = c.request("raddbg/loadStepFilters", {"justMyCode": False})
        check(jmc_on["success"] and jmc_on["body"]["ruleCount"] > 1 and
              jmc_off["success"] and jmc_off["body"]["ruleCount"] == 1,
              f"loadStepFilters toggles justMyCode on/off cleanly ({jmc_on}, {jmc_off})")
        c.request("continue", {"threadId": tid})
        ev3 = c.event("stopped")
        c.request("stepIn", {"threadId": ev3["threadId"]})
        ev4 = c.event("stopped")
        top2 = c.request("stackTrace", {"threadId": ev4["threadId"]})["body"]["stackFrames"][0]
        check(top2["name"] != "square", f".natjmc wildcard skips stepIn into square (at {top2['name']}:{top2['line']})")
    finally:
        c.close()
        for p in (sf_path, jmc_path):
            if os.path.exists(p):
                os.remove(p)


def step_in_targets():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsStepInTargetsRequest") is True, "initialize advertises stepInTargets")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 14}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        tid = ev["threadId"]
        fid = c.request("stackTrace", {"threadId": tid})["body"]["stackFrames"][0]["id"]
        tr = c.request("stepInTargets", {"frameId": fid})["body"]["targets"]
        sq = [t for t in tr if t["label"] == "square"]
        check(len(sq) >= 1, f"stepInTargets finds square callee ({tr})")
        c.request("stepIn", {"threadId": tid, "targetId": sq[0]["id"]})
        ev2 = c.event("stopped")
        top = c.request("stackTrace", {"threadId": ev2["threadId"]})["body"]["stackFrames"][0]
        check(top["name"] == "square", f"stepIn with targetId enters square (got {top['name']}:{top['line']})")
    finally:
        c.close()


def inline_values():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsRaddbgInlineValues") is True, "initialize advertises raddbg/inlineValues")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        tid = ev["threadId"]
        fid = c.request("stackTrace", {"threadId": tid})["body"]["stackFrames"][0]["id"]
        t0 = time.perf_counter()
        iv1 = c.request("raddbg/inlineValues", {
            "frameId": fid, "startLine": 1, "endLine": 60,
            "identifiers": [
                {"line": 5, "name": "x"},
                {"line": 5, "name": "r"},
                {"line": 5, "name": "square(1)"},  # pure-only guard must skip function calls
            ],
        })
        dt_ms = (time.perf_counter() - t0) * 1000.0
        items1 = {it["name"]: it for it in iv1["body"]["items"]}
        check(iv1["success"] and items1["x"]["value"] == "1" and "square(1)" not in items1 and dt_ms < 50.0,
              f"raddbg/inlineValues batches viewport and skips calls ({items1}, {dt_ms:.2f}ms)")
        c.request("next", {"threadId": tid})
        ev2 = c.event("stopped")
        fid2 = c.request("stackTrace", {"threadId": ev2["threadId"]})["body"]["stackFrames"][0]["id"]
        iv2 = c.request("raddbg/inlineValues", {"frameId": fid2, "startLine": 1, "endLine": 60})
        items2 = {it["name"]: it for it in iv2["body"]["items"]}
        lines_for_r = sorted({it["line"] for it in iv2["body"]["items"] if it["name"] == "r"})
        check(items2["r"]["value"] == "1" and items2["r"]["changed"] is True and items2["x"]["changed"] is False and len(lines_for_r) >= 2,
              f"raddbg/inlineValues fallback maps locals to matching source lines with delta ({items2}, lines_r={lines_for_r})")
        utf8_src = os.path.join(os.path.dirname(EXAMPLE), "café_inline.c")
        try:
            with open(SOURCE, "rb") as f_in, open(utf8_src, "wb") as f_out:
                f_out.write(f_in.read())
            iv_u = c.request("raddbg/inlineValues", {"frameId": fid2, "source": {"path": utf8_src}, "startLine": 1, "endLine": 60})
            lines_u = sorted({it["line"] for it in iv_u["body"]["items"] if it["name"] == "r"})
            check(iv_u["success"] and len(lines_u) >= 2, f"raddbg/inlineValues handles non-ASCII UTF-8 path (lines_r={lines_u})")
        finally:
            if os.path.exists(utf8_src):
                os.remove(utf8_src)
    finally:
        c.close()


def editing_completions_and_return_value():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsSetExpression") is True and init.get("supportsCompletionsRequest") is True,
              "initialize advertises setExpression and completions")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}, {"line": 19}]})
        c.request("configurationDone")
        # 1) Stop in square(1), stepOut -> capture $ReturnValue == 1
        ev = c.event("stopped")
        tid = ev["threadId"]
        c.request("stepOut", {"threadId": tid})
        ev2 = c.event("stopped")
        fid2 = c.request("stackTrace", {"threadId": ev2["threadId"]})["body"]["stackFrames"][0]["id"]
        rv = c.request("evaluate", {"frameId": fid2, "expression": "$ReturnValue"})
        check(rv["success"] and rv["body"]["result"] == "1", f"$ReturnValue after stepOut from square(1) == 1 ({rv})")
        # 2) Continue to line 19 (after pair, arr, pp initialized)
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 19}]})
        c.request("continue", {"threadId": tid})
        ev3 = c.event("stopped")
        fid3 = c.request("stackTrace", {"threadId": ev3["threadId"]})["body"]["stackFrames"][0]["id"]
        # setExpression
        se = c.request("setExpression", {"frameId": fid3, "expression": "pair.a", "value": "77"})
        check(se["success"] and se["body"]["value"] == "77", f"setExpression mutates pair.a ({se})")
        # register editing in setVariable
        scopes = c.request("scopes", {"frameId": fid3})["body"]["scopes"]
        reg_ref = [s["variablesReference"] for s in scopes if s["name"] == "Registers"][0]
        old_r10 = {x["name"]: x["value"] for x in c.request("variables", {"variablesReference": reg_ref})["body"]["variables"]}["r10"]
        sr = c.request("setVariable", {"variablesReference": reg_ref, "name": "r10", "value": "0x12345"})
        new_r10 = {x["name"]: x["value"] for x in c.request("variables", {"variablesReference": reg_ref})["body"]["variables"]}["r10"]
        check(sr["success"] and new_r10 == "0x0000000000012345", f"setVariable edits CPU register r10 ({sr}, {new_r10})")
        c.request("setVariable", {"variablesReference": reg_ref, "name": "r10", "value": old_r10})
        # completions: local prefix + struct member (including text/start/length replacement range)
        comp1_raw = c.request("completions", {"frameId": fid3, "text": "pa", "column": 3})["body"]["targets"]
        comp2_raw = c.request("completions", {"frameId": fid3, "text": "pair.", "column": 6})["body"]["targets"]
        comp1 = [t["label"] for t in comp1_raw]
        comp2 = [t["label"] for t in comp2_raw]
        t_pair = next((t for t in comp1_raw if t["label"] == "pair"), {})
        t_a = next((t for t in comp2_raw if t["label"] == "a"), {})
        check("pair" in comp1 and "a" in comp2 and "b" in comp2 and
              t_pair.get("text") == "pair" and t_pair.get("start") == 1 and t_pair.get("length") == 2 and
              t_a.get("text") == "a" and t_a.get("start") == 6 and t_a.get("length") == 0,
              f"completions resolves locals and members with ranges ({t_pair}, {t_a})")
        # Object ID ($1)
        oid = c.request("raddbg/makeObjectId", {"frameId": fid3, "expression": "pp"})
        check(oid["success"] and oid["body"]["id"] == "$1", f"raddbg/makeObjectId pins $1 ({oid})")
        ev_oid = c.request("evaluate", {"frameId": fid3, "expression": "$1->a"})
        check(ev_oid["success"] and ev_oid["body"]["result"] == "77", f"$1->a evaluates pinned object ({ev_oid})")
    finally:
        c.close()


def parallel_stacks():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsRaddbgParallelStacks") is True, "initialize advertises supportsRaddbgParallelStacks")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}]})
        c.request("configurationDone")
        c.event("stopped")
        ps = c.request("raddbg/parallelStacks", {"maxDepth": 32, "groupBy": "callstack"})
        body = ps["body"]
        check(ps["success"] and body["totalThreads"] >= 1 and body["sampledThreads"] == body["totalThreads"],
              f"raddbg/parallelStacks returns thread counts ({body.get('totalThreads')})")
        names = [n["name"] for n in body["nodes"]]
        check("square" in names and any(n["parentId"] != 0 for n in body["nodes"]),
              f"raddbg/parallelStacks builds parent->child DAG ({names})")
        sq = [n for n in body["nodes"] if n["name"] == "square"][0]
        sc = c.request("scopes", {"frameId": sq["sampleFrameId"]})
        check(sc["success"] and len(sc["body"]["scopes"]) >= 2, f"sampleFrameId works with scopes ({sq})")
        ps_mod = c.request("raddbg/parallelStacks", {"groupBy": "module"})
        ps_top = c.request("raddbg/parallelStacks", {"groupBy": "topFunction"})
        check(ps_mod["success"] and len(ps_mod["body"]["nodes"]) >= 1 and ps_top["success"],
              "raddbg/parallelStacks supports module and topFunction grouping")
    finally:
        c.close()


def thread_control():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsRaddbgThreadControl") is True, "initialize advertises supportsRaddbgThreadControl")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        bps = c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 5}]})["body"]["breakpoints"]
        bp_id = bps[0]["id"]
        c.request("configurationDone")
        ev = c.event("stopped")
        tid = ev["threadId"]
        # Batch freeze / thaw (pipelined with threads in one write to verify immediate visibility)
        s1, w1 = c.send_async("raddbg/freezeThread", {"threadIds": [tid]})
        s2, w2 = c.send_async("threads")
        c.p.stdin.write(w1 + w2)
        c.p.stdin.flush()
        fr = c.wait_response(s1, "raddbg/freezeThread")
        th_frozen = [t for t in c.wait_response(s2, "threads")["body"]["threads"] if t["id"] == tid][0]
        check(fr["success"] and fr["body"]["affected"] == [tid] and th_frozen["frozen"] is True,
              f"raddbg/freezeThread freezes threadIds immediately ({fr}, {th_frozen})")
        s3, w3 = c.send_async("raddbg/thawThread", {"threadIds": [tid]})
        s4, w4 = c.send_async("threads")
        c.p.stdin.write(w3 + w4)
        c.p.stdin.flush()
        thw = c.wait_response(s3, "raddbg/thawThread")
        th_thawed = [t for t in c.wait_response(s4, "threads")["body"]["threads"] if t["id"] == tid][0]
        check(thw["success"] and thw["body"]["affected"] == [tid] and th_thawed["frozen"] is False,
              f"raddbg/thawThread thaws threadIds immediately ({thw}, {th_thawed})")
        # Flag thread -> reflected in threads & parallelStacks(filter=flagged)
        fl = c.request("raddbg/flagThread", {"threadId": tid, "flagged": True})
        th_fl = [t for t in c.request("threads")["body"]["threads"] if t["id"] == tid][0]
        ps_fl = c.request("raddbg/parallelStacks", {"filter": "flagged"})["body"]
        check(fl["success"] and th_fl["flagged"] is True and ps_fl["sampledThreads"] == 1 and ps_fl["threads"][0]["flagged"] is True,
              f"raddbg/flagThread reflected in threads & parallelStacks ({th_fl}, {ps_fl})")
        c.request("raddbg/flagThread", {"threadId": tid, "flagged": False})
        ps_none = c.request("raddbg/parallelStacks", {"filter": "flagged"})["body"]
        check(ps_none["sampledThreads"] == 0, f"unflagged thread excluded by filter=flagged ({ps_none})")
        # Thread-scoped breakpoint: filter to non-existent thread ID -> skips remaining hits & exits
        sf = c.request("raddbg/setThreadFilter", {"breakpointId": bp_id, "threadIds": [999999999]})
        check(sf["success"] and sf["body"]["verified"] is True, f"raddbg/setThreadFilter succeeds ({sf})")
        c.request("continue", {"threadId": tid})
        ev_exit = c.event("exited")
        check(ev_exit["exitCode"] == 0, f"thread-filtered BP skipped non-matching thread ({ev_exit})")
    finally:
        c.close()


def natvis_hardening():
    nv_path = os.path.join(HERE, "..", "build", "test_hardening.natvis")
    with open(nv_path, "w", encoding="utf-8") as f:
        f.write('''<?xml version="1.0" encoding="utf-8"?>
<AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010">
  <Type Name="Pair">
    <DisplayString Optional="true">bad={nonexistent_field}</DisplayString>
    <DisplayString IncludeView="compact">P({a},{b})</DisplayString>
    <DisplayString ExcludeView="compact">Pair a={a} b={b}</DisplayString>
    <Expand>
      <Item Name="sum">a + b</Item>
      <Item Name="opt_bad" Optional="true">nonexistent_field</Item>
      <Item Name="only_compact" IncludeView="compact">a</Item>
      <ArrayItems>
        <Rank>2</Rank>
        <Size>$i == 0 ? 1 : 2</Size>
        <ValuePointer>&amp;a</ValuePointer>
      </ArrayItems>
    </Expand>
  </Type>
</AutoVisualizer>
''')
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "natvis": [nv_path]})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 19}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        fid = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]["id"]
        r_def = c.request("evaluate", {"frameId": fid, "expression": "pair"})["body"]["result"]
        r_cmp = c.request("evaluate", {"frameId": fid, "expression": "pair,view(compact)"})["body"]["result"]
        check(r_def == "Pair a=7 b=8", f"Optional DisplayString falls through + ExcludeView ({r_def!r})")
        check(r_cmp == "P(7,8)", f"IncludeView=compact rendered via ,view(compact) ({r_cmp!r})")
        loc_ref = c.request("scopes", {"frameId": fid})["body"]["scopes"][0]["variablesReference"]
        vs = {v["name"]: v for v in c.request("variables", {"variablesReference": loc_ref})["body"]["variables"]}
        kids = {v["name"]: v["value"] for v in c.request("variables", {"variablesReference": vs["pair"]["variablesReference"]})["body"]["variables"]}
        check(kids.get("sum") == "15" and "opt_bad" not in kids and "only_compact" not in kids,
              f"Optional Item skipped and IncludeView respected ({kids})")
        check(kids.get("[0, 0]") == "7" and kids.get("[0, 1]") == "8",
              f"Multi-dim ArrayItems Rank=2 names [0, 0] and [0, 1] ({kids})")
        ps = c.request("raddbg/perfStats")["body"]
        check(ps.get("natvisCacheHitRate", 0.0) > 0.5, f"natvisCacheHitRate reported ({ps})")
    finally:
        c.close()
        if os.path.exists(nv_path):
            os.remove(nv_path)


def natvis_dynamic_api():
    nv_path = os.path.join(os.path.dirname(EXAMPLE), "test_dynamic.natvis")
    v1_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<AutoVisualizer xmlns="http://schemas.microsoft.com/vstudio/debugger/natvis/2010">\n'
        '  <Type Name="Pair">\n'
        '    <DisplayString>v1({a}, {b})</DisplayString>\n'
        '  </Type>\n'
        '</AutoVisualizer>\n'
    )
    v2_xml = v1_xml.replace("v1({a}, {b})", "v2({a}, {b})")
    with open(nv_path, "w", encoding="utf-8") as f:
        f.write(v1_xml)
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsRaddbgNatvis") is True, "initialize advertises supportsRaddbgNatvis")
        c.request("launch", {
            "program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE),
            "visualizerFiles": [nv_path],
            "natvisFromPdb": False, "natvisAutoDiscover": False, "natvisHotReload": True,
        })
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 31}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        fid = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]["id"]
        # 1. listVisualizers sees visualizerFiles entry
        lv = c.request("raddbg/listVisualizers")["body"]
        check(any(x["source"] == "file" and x["typeCount"] == 1 and x.get("diagnosticCount") == 0 for x in lv["natvis"]),
              f"listVisualizers reports visualizerFiles entry with diagnosticCount ({lv})")
        r1 = c.request("evaluate", {"frameId": fid, "expression": "pair"})["body"]["result"]
        check(r1 == "v1(7, 8)", f"visualizerFiles DisplayString applied (got {r1})")
        # 2. loadNatvis inlineXml with priorityOverride High overrides file rule
        inline_xml = (
            '<AutoVisualizer>'
            '<Type Name="Pair"><DisplayString>inline({a}+{b})</DisplayString></Type>'
            '</AutoVisualizer>'
        )
        lr = c.request("raddbg/loadNatvis", {
            "inlineXml": [{"id": "inline-pair", "xml": inline_xml}],
            "priorityOverride": "High",
        })
        check(lr["success"] and len(lr["body"]["loaded"]) == 1 and len(lr["body"]["diagnostics"]) == 0,
              f"raddbg/loadNatvis loads inlineXml ({lr})")
        r2 = c.request("evaluate", {"frameId": fid, "expression": "pair"})["body"]["result"]
        check(r2 == "inline(7+8)", f"inlineXml High priority overrides file rule (got {r2})")
        # 3. unloadNatvis removes inline rule and reverts to file rule
        ur = c.request("raddbg/unloadNatvis", {"ids": ["inline-pair"]})
        check(ur["success"] and ur["body"]["removedCount"] == 1, f"raddbg/unloadNatvis removes inline-pair ({ur})")
        r3 = c.request("evaluate", {"frameId": fid, "expression": "pair"})["body"]["result"]
        check(r3 == "v1(7, 8)", f"unloading inline rule reverts to v1 (got {r3})")
        # 4. Hot reload on disk edit
        time.sleep(0.05)
        with open(nv_path, "w", encoding="utf-8") as f:
            f.write(v2_xml)
        # Ensure mtime advances even on coarse filesystem timestamps
        now_t = time.time() + 2.0
        os.utime(nv_path, (now_t, now_t))
        time.sleep(0.35)
        r4 = c.request("evaluate", {"frameId": fid, "expression": "pair"})["body"]["result"]
        check(r4 == "v2(7, 8)", f"natvisHotReload picks up file edit automatically (got {r4})")
        # 5. Malformed XML emits raddbg/visualizerDiagnostic with exact line/column
        bad_xml = '<AutoVisualizer>\n  <Type Name="Bad">\n    <DisplayString>oops</WrongTag>\n  </Type>\n</AutoVisualizer>'
        br = c.request("raddbg/loadNatvis", {"inlineXml": [{"id": "bad.natvis", "xml": bad_xml}]})
        diags = br["body"]["diagnostics"]
        check(len(diags) >= 1 and diags[0]["line"] == 3 and diags[0]["column"] > 0 and diags[0]["severity"] == "error",
              f"loadNatvis returns exact line/col diagnostic ({diags})")
        ev_diag = c.event("raddbg/visualizerDiagnostic")
        check(ev_diag["file"] == "bad.natvis" and ev_diag["line"] == 3 and ev_diag["severity"] == "error",
              f"raddbg/visualizerDiagnostic event emitted ({ev_diag})")
    finally:
        c.close()
        if os.path.exists(nv_path):
            os.remove(nv_path)


def modules_memory_and_sources():
    import base64, struct
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsMemoryEvent") is True and init.get("supportsLoadedSourcesRequest") is True,
              "initialize advertises supportsMemoryEvent and supportsLoadedSourcesRequest")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 31}]})
        c.request("configurationDone")
        mod_events = []
        ev = None
        end = time.time() + 30
        while time.time() < end and ev is None:
            e = c.events.get(timeout=5)
            if e["event"] == "module":
                mod_events.append(e["body"])
            elif e["event"] == "stopped":
                ev = e["body"]
        # 1. module events (new + changed with symbolFilePath)
        check(any(m["reason"] == "new" for m in mod_events), f"module 'new' events emitted ({len(mod_events)})")
        check(any(m["reason"] == "changed" and m["module"]["name"].lower() == "dap_example.exe" and m["module"].get("symbolFilePath") for m in mod_events),
              f"module 'changed' event with symbolFilePath emitted for exe ({mod_events[:4]})")
        # 2. modules paging + symbolFilePath
        m_all = c.request("modules")["body"]
        m_page = c.request("modules", {"startModule": 1, "moduleCount": 2})["body"]
        check(m_page["totalModules"] == m_all["totalModules"] and len(m_page["modules"]) == 2,
              f"modules paging works (total={m_page['totalModules']}, page={len(m_page['modules'])})")
        exe_mod = [m for m in m_all["modules"] if m["name"].lower() == "dap_example.exe"][0]
        check(bool(exe_mod.get("symbolFilePath")), f"modules includes symbolFilePath ({exe_mod})")
        # 3. loadedSources + source
        ls = c.request("loadedSources")["body"]["sources"]
        main_src = [s for s in ls if s["name"].lower() == "main.c"]
        check(len(main_src) >= 1, f"loadedSources includes main.c ({len(ls)} sources)")
        src_resp = c.request("source", {"source": {"path": main_src[0]["path"]}})
        check(src_resp["success"] and "square" in src_resp["body"]["content"], "source returns main.c content")
        # 4. memory event on writeMemory and setVariable
        fid = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]["id"]
        loc_ref = c.request("scopes", {"frameId": fid})["body"]["scopes"][0]["variablesReference"]
        vs = {v["name"]: v for v in c.request("variables", {"variablesReference": loc_ref})["body"]["variables"]}
        mem_ref = vs["pair"]["memoryReference"]
        c.request("writeMemory", {"memoryReference": mem_ref, "offset": 0, "data": base64.b64encode(struct.pack("<i", 55)).decode()})
        mev1 = c.event("memory")
        check(mev1["memoryReference"] == mem_ref and mev1["count"] == 4, f"writeMemory emits memory event ({mev1})")
        c.request("setVariable", {"variablesReference": vs["pair"]["variablesReference"], "name": "b", "value": "88"})
        mev2 = c.event("memory")
        check(mev2["count"] == 4, f"setVariable emits memory event ({mev2})")
    finally:
        c.close()


def visualize_viewers():
    import base64, struct
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsRaddbgVisualizers") is True, "initialize advertises supportsRaddbgVisualizers")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 31}]})
        c.request("configurationDone")
        ev = c.event("stopped")
        check(0 < ev["threadId"] <= 0xFFFFFFFF, f"stopped threadId fits in u32 OS TID ({ev['threadId']})")
        th_list = c.request("threads")["body"]["threads"]
        check(all(0 < t["id"] <= 0xFFFFFFFF for t in th_list), f"threads IDs fit in u32 OS TID ({th_list})")
        fid = c.request("stackTrace", {"threadId": ev["threadId"]})["body"]["stackFrames"][0]["id"]
        # 1. listViewers on array and struct
        lv_arr = c.request("raddbg/listViewers", {"frameId": fid, "expression": "arr"})["body"]["viewers"]
        lv_pair = c.request("raddbg/listViewers", {"frameId": fid, "expression": "pair"})["body"]["viewers"]
        check("plot" in lv_arr and "matrix" in lv_arr and "memory" in lv_arr, f"listViewers for arr ({lv_arr})")
        check("memory" in lv_pair and "raw" in lv_pair, f"listViewers for pair ({lv_pair})")
        # 2. plot on arr [10, 20, 30]
        pl = c.request("raddbg/visualize", {"frameId": fid, "expression": "arr", "viewer": "plot"})["body"]
        check(pl["kind"] == "plot" and pl["values"] == [10, 20, 30] and pl["min"] == 10 and pl["max"] == 30,
              f"visualize plot ({pl})")
        # 3. matrix on arr as 1x3 i32
        mx = c.request("raddbg/visualize", {"frameId": fid, "expression": "arr", "viewer": "matrix", "params": {"rows": 1, "cols": 3}})["body"]
        check(mx["kind"] == "matrix" and mx["dtype"] == "i32" and mx["values"] == [10, 20, 30], f"visualize matrix ({mx})")
        # 4. image (base64 + maxBytes clamping + 2 MiB default cap) on arr
        im = c.request("raddbg/visualize", {"frameId": fid, "expression": "arr", "viewer": "image",
                                            "params": {"width": 3, "height": 1, "format": "RGBA8", "maxBytes": 8}})["body"]
        raw = base64.b64decode(im["data"])
        check(im["kind"] == "image" and im["encoding"] == "base64" and len(raw) == 8 and struct.unpack("<2i", raw) == (10, 20),
              f"visualize image base64 + maxBytes ({len(raw)}B)")
        im_cap = c.request("raddbg/visualize", {"frameId": fid, "expression": "arr", "viewer": "image",
                                                "params": {"width": 1024, "height": 1024, "format": "RGBA8"}})["body"]
        raw_cap = base64.b64decode(im_cap["data"])
        check(len(raw_cap) <= 2 * 1024 * 1024, f"visualize default maxBytes capped at 2 MiB ({len(raw_cap)}B)")
        # 5. memory with struct annotations on pair
        mm = c.request("raddbg/visualize", {"frameId": fid, "expression": "pair", "viewer": "memory"})["body"]
        ann_labels = [(a["label"], a["offset"], a["size"]) for a in mm["annotations"]]
        check(mm["kind"] == "memory" and mm["size"] == 8 and ann_labels == [("a", 0, 4), ("b", 4, 4)],
              f"visualize memory with struct annotations ({ann_labels})")
        # 6. color on packed u32
        col = c.request("raddbg/visualize", {"frameId": fid, "expression": "(unsigned int)0xff804020", "viewer": "color"})["body"]
        check(col["kind"] == "color" and col["hex"] == "#204080ff", f"visualize color ({col})")
        # 7. string on char*
        st = c.request("raddbg/visualize", {"frameId": fid, "expression": "(char*)\"{\\\"k\\\":1}\"", "viewer": "string"})
        # fallback: test string viewer on env_val or literal if addressable
        if st["success"]:
            check(st["body"]["kind"] == "string" and st["body"]["mimeHint"] == "application/json", f"visualize string ({st['body']})")
    finally:
        c.close()


def restart_and_live_output():
    c = Client()
    try:
        init = c.request("initialize", {"adapterID": "raddbg"})["body"]
        check(init.get("supportsRestartRequest") is True, "initialize advertises supportsRestartRequest")
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE)})
        c.event("initialized")
        nv_xml = '<AutoVisualizer><Type Name="Pair"><DisplayString>P({a},{b})</DisplayString></Type></AutoVisualizer>'
        c.request("raddbg/loadNatvis", {"inlineXml": [{"id": "restart_nv", "xml": nv_xml}]})
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 31}]})
        c.request("configurationDone")
        ev1 = c.event("stopped")
        check(ev1["reason"] == "breakpoint", f"pre-restart hits breakpoint ({ev1})")
        # restart while stopped: must preserve breakpoints & Natvis and NOT emit terminated
        c.request("restart", {})
        ev2 = c.event("stopped")
        check(ev2["reason"] == "breakpoint", f"post-restart hits preserved breakpoint ({ev2})")
        vis = c.request("raddbg/listVisualizers", {})["body"]["natvis"]
        check(any(v["id"] == "restart_nv" for v in vis), f"post-restart preserves Natvis ({vis})")
        # continue to exit and verify named-pipe stdout arrived
        c.request("continue", {"threadId": ev2["threadId"]})
        c.event("terminated")
        check("total=14" in c.stdout_text, f"named-pipe stdout streamed cleanly ({c.stdout_text!r})")
    finally:
        c.close()


def fn_pointer_struct_members():
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 24}]})
        c.request("configurationDone")
        st = c.event("stopped")
        fid = c.request("stackTrace", {"threadId": st["threadId"]})["body"]["stackFrames"][0]["id"]
        sc_ref = c.request("scopes", {"frameId": fid})["body"]["scopes"][0]["variablesReference"]
        locs = {v["name"]: v for v in c.request("variables", {"variablesReference": sc_ref})["body"]["variables"]}
        check("fns" in locs and "???" not in locs["fns"]["value"] and "dap_example.exe!square(int32)" in locs["fns"]["value"],
              f"struct summary formats fn ptr VS-style without ??? ({locs.get('fns')})")
        kids_full = {v["name"]: v for v in c.request("variables", {"variablesReference": locs["fns"]["variablesReference"]})["body"]["variables"]}
        kids = {k: v["value"] for k, v in kids_full.items()}
        check(kids.get("fn", "").endswith("-> dap_example.exe!square(int32)"), f"fn member resolves module!func(sig) ({kids.get('fn')})")
        check(kids.get("null_fn") == "0", f"null fn ptr formats as 0 without ??? ({kids.get('null_fn')})")
        check(kids.get("bad_fn") == "0x1234 -> <no symbol>", f"unmapped fn ptr formats as <no symbol> ({kids.get('bad_fn')})")
        check(kids.get("ext_fn", "").endswith("-> dap_example.exe!Sleep"), f"ext fn member resolves module!name ({kids.get('ext_fn')})")
        # Standard DAP valueLocationReference + locations request for function pointers
        fn_loc_ref = kids_full["fn"].get("valueLocationReference", 0)
        check(fn_loc_ref > 0, f"fn member has valueLocationReference ({kids_full['fn']})")
        check(kids_full["null_fn"].get("valueLocationReference", 0) == 0, "null fn ptr has no valueLocationReference")
        check(kids_full["bad_fn"].get("valueLocationReference", 0) == 0, "unmapped fn ptr has no valueLocationReference")
        loc_body = c.request("locations", {"locationReference": fn_loc_ref})["body"]
        check(loc_body.get("source", {}).get("name", "").lower() == "main.c" and 4 <= loc_body.get("line", 0) <= 7,
              f"locations resolves fn ptr to square() in main.c ({loc_body})")
        # Raw editValue + readOnly presentationHint + setVariable/setExpression round-trip
        fns_attrs = locs["fns"].get("presentationHint", {}).get("attributes", [])
        check("readOnly" in fns_attrs and "editValue" not in locs["fns"], f"struct is readOnly without editValue ({locs['fns']})")
        fn_edit = kids_full["fn"].get("editValue", "")
        check(fn_edit.startswith("0x") and "->" not in fn_edit, f"fn ptr editValue is raw hex address ({fn_edit!r})")
        check("editValue" in locs.get("total", {}) and locs["total"]["editValue"] == "14",
              f"int scalar editValue is raw number ({locs.get('total')})")
        h_fn_body = c.request("evaluate", {"expression": "fns.fn", "frameId": fid, "context": "hover"})["body"]
        h_fn = h_fn_body["result"]
        check(h_fn_body.get("valueLocationReference", 0) > 0 and h_fn_body.get("editValue") == fn_edit,
              f"evaluate hover returns valueLocationReference and editValue ({h_fn_body})")
        h_null = c.request("evaluate", {"expression": "fns.null_fn", "frameId": fid, "context": "hover"})["body"]["result"]
        h_bad = c.request("evaluate", {"expression": "fns.bad_fn", "frameId": fid, "context": "hover"})["body"]["result"]
        check(h_fn == "dap_example.exe!square(int32)", f"hover fn ptr ({h_fn})")
        check(h_null == "0", f"hover null fn ptr ({h_null})")
        check(h_bad == "<no symbol>", f"hover unresolved fn ptr ({h_bad})")
        sv = c.request("setVariable", {"variablesReference": sc_ref, "name": "total", "value": "99"})["body"]
        check(sv.get("value") == "99" and sv.get("editValue") == "99", f"setVariable round-trip ({sv})")
        se = c.request("setExpression", {"frameId": fid, "expression": "fns.null_fn", "value": fn_edit})["body"]
        check(se.get("value", "").endswith("-> dap_example.exe!square(int32)") and se.get("valueLocationReference", 0) > 0 and se.get("editValue") == fn_edit,
              f"setExpression round-trip with raw hex editValue ({se})")
        iv = c.request("raddbg/inlineValues", {"frameId": fid, "startLine": 21, "endLine": 24})
        items = [x for x in iv["body"]["items"] if x["name"] == "fns"]
        check(len(items) >= 1 and "dap_example.exe!square(int32)" in items[0]["value"] and "???" not in items[0]["value"],
              f"inlineValues formats fn ptr struct without ??? ({items})")
    finally:
        c.close()


def launch_env():
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "args": [], "cwd": os.path.dirname(EXAMPLE), "env": {"DAP_EXAMPLE_ENV": "hello"}})
        c.event("initialized")
        c.request("configurationDone")
        c.event("terminated")
        check("env=hello" in c.stdout_text, "launch env reaches the debuggee")
    finally:
        c.close()


def step_over_call_heavy_line():
    # Divergence in d_trap_net_from_thread__step_over_line: trapping every call on the line costs two debug
    # events per call; 300000 calls on one line must still step over in well under the timeout.
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE, "env": {"DAP_EXAMPLE_HOT": "1"}})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": HOT_SOURCE}, "breakpoints": [{"line": 8}]})
        c.request("configurationDone")
        st = c.event("stopped")
        tid = st["threadId"]

        def step():
            c.request("next", {"threadId": tid})
            ev = c.event("stopped", 60)
            return ev, c.request("stackTrace", {"threadId": tid})["body"]["stackFrames"][0]["line"]

        check(step()[1] == 9, "next reaches the loop line")
        start = time.time()
        ev, line = step()
        check(ev["reason"] == "step" and line == 10, f"next over a line with 300000 calls lands on line 10 ({line})")
        check(time.time() - start < 10, f"stepping over a call-heavy line is fast ({time.time() - start:.1f}s)")
        c.request("disconnect", {"terminateDebuggee": True})
    finally:
        c.close()

def chained_unary_operators():
    # Divergence in e_push_parse_from_string_tokens__prec: prefix operators must chain
    c = Client()
    try:
        c.request("initialize", {"adapterID": "raddbg"})
        c.request("launch", {"program": EXAMPLE})
        c.event("initialized")
        c.request("setBreakpoints", {"source": {"path": SOURCE}, "breakpoints": [{"line": 24}]})
        c.request("configurationDone")
        st = c.event("stopped")
        fid = c.request("stackTrace", {"threadId": st["threadId"]})["body"]["stackFrames"][0]["id"]
        for expr, want in (("!total", "false"), ("!!total", "true"), ("!!!total", "false"), ("- -total", "14"), ("~~total", "14")):
            r = c.request("evaluate", {"expression": expr, "frameId": fid, "context": "repl"})
            check(r["success"] and r["body"]["result"] == want, f"evaluate {expr} == {want} ({r.get('body', r.get('message'))})")
        c.request("disconnect", {"terminateDebuggee": True})
    finally:
        c.close()


if __name__ == "__main__":
    main()

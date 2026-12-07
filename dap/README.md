# raddbg-dapd

Headless debugger host built on the RAD Debugger engine (`demon` + `dbg_engine`), no windows.
Build with `build raddbg_dapd release` from the repo root (clang on PATH or a VS developer prompt); this gives `build\raddbg-dapd.exe`.

## Modes

- `raddbg-dapd` (or `raddbg-dapd --dap`): Debug Adapter Protocol over stdin/stdout (`Content-Length` framing). Default mode; used by VS Code and Sudoku.
- `raddbg-dapd --line`: line commands in, one JSON event per line out. Handy for scripts and agents.
  Commands: `launch <exe> [args]`, `launch_stop`, `break file:line`, `breakfn expr`, `clear_breaks`,
  `continue`, `next`, `step`, `out`, `halt`, `kill`, `quit`, `threads`, `stack [tid]`, `locals [frame [tid]]`, `eval <frame> <expr>`.

## DAP support

Requests: initialize, launch (`program`, `args`, `cwd`, `env`, `stopOnEntry`, `stdin` text or `stdinFile` path),
attach (`processId`; disconnect detaches unless `terminateDebuggee`), setBreakpoints (`condition`, `hitCondition`
as `N`/`==N`/`>N`/`>=N`/`<N`/`<=N`/`%N`, `logMessage` with `{expr}`), setFunctionBreakpoints,
setExceptionBreakpoints (filters `default` and `all`), dataBreakpointInfo/setDataBreakpoints (1/2/4/8 byte
write or readWrite via debug registers), configurationDone, threads, stackTrace (`startFrame`, `levels`),
scopes (Locals, Registers), variables, setVariable (scalars), evaluate, continue, next, stepIn, stepOut
(`granularity: instruction` supported), pause, gotoTargets/goto, readMemory/writeMemory, modules, disassemble,
terminate, disconnect. `format: {hex: true}` is honored.
Custom requests: `freezeThread` / `thawThread` (`threadId`); frozen threads are named `... (frozen)`.
Events: initialized, stopped (breakpoint, data breakpoint, step, pause, entry, exception, goto), thread, output
(debuggee stdout/stderr, logpoints), exited, terminated.

Variables expand structs (members), arrays (first 256 elements) and pointers (one `*` child).
Stepping into code without line info steps out automatically.
Debuggee stdout is redirected to a temp file and forwarded, so the C runtime block-buffers it.
Set `--log:<path>` or `RADDBG_DAPD_LOG` for a timed protocol log.

## Natvis

launch takes `natvis` (a path or an array of paths). Natvis files embedded in the PDBs of loaded modules (link.exe `/NATVIS`)
are found automatically, so no configuration is needed; only the PDB directory and the named streams are read, never the
whole file (`natvisFromPdb: false` turns that off). `*.natvis` files next to the program and in `cwd` are loaded too
(`natvisAutoDiscover: false` turns that off). lld-link does not embed natvis files; use `natvis` or the loose-file discovery then. DisplayString, Item, ExpandedItem, Synthetic, ArrayItems, IndexListItems,
LinkedListItems, TreeItems, CustomListItems, Intrinsic, AlternativeType, Priority and Condition are supported, as are the
common format specifiers (`sb`, `s`, `su`, `x`, `d`, `[n]`). Every natvis-expanded value has a `[Raw View]` child.
setVariable does not work on natvis items.

## Upstream divergences

Everything under `dap/` is ours. The few edits to upstream RAD sources are each tagged `DAP-DIVERGENCE:` so they
survive merges and can be re-applied or upstreamed: `git grep -n DAP-DIVERGENCE src`. Edits that change or remove
upstream lines are guarded with `#if DAP_DIVERGENCE ... #else <original> #endif` (the switch defaults to 1 in
`base_core.h`), and `dap\check_divergence.ps1` builds with `DAP_DIVERGENCE=0` to prove the stock code path still
compiles. Never copy upstream author
tags (`rjf:`) into our code; our section comments use `//- dap:`.

## Testing

Build `dap` (release) and `dap/example` (debug), then:

    python dap/autotest.py        # line mode
    python dap/dap_autotest.py    # DAP, mimics VS Code

## VS Code

    code --extensionDevelopmentPath C:\dev\raddebugger-dap\dap\vscode C:\dev\raddebugger-dap\dap\example

Open `main.c`, set a breakpoint, press F5 (configuration "Debug dap-example").
Set `raddbg.adapterPath` to use a different `raddbg-dapd.exe`.

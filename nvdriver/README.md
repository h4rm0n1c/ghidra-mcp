# nvdriver/

Ghidra MCP server for x86-64 Linux ELF programs. Use it for relocatable
objects, kernel modules and executables that use the System V AMD64 ABI. It
also identifies indirect calls through kernel retpoline thunks
(`__x86_indirect_thunk_*`).

This variant was developed and validated during the nvdriver project
(reverse engineering of a Linux GPU kernel object). The folder name and the
instance name come from that project. The tools are not specific to it.

The variant is derived from `creatures/` at f1cbf63. Commit 07e6dfe is the
baseline: exact copies of the files of the first running instance.
`BASELINE.sha256` lists their hashes. The changes after the baseline are in
the commits that follow it.

## Instance

| Item | Value |
| --- | --- |
| MCP client name | `ghidra-mcp-nvdriver` |
| REST backend | `http://127.0.0.1:8086` (`ghidra_headless_server.py`) |
| MCP bridge | `http://127.0.0.1:8087/mcp` (Streamable HTTP) and `/sse` (`serve_mcp.py`) |
| Instance name | `GHIDRA_MCP_INSTANCE_NAME=ghidra-mcp-nvdriver` |

Both ports listen on 127.0.0.1 only. The read-only instance has its own pair, 8090 and 8091 by default
(see "Read-only instance for workers" below).

## Requirements

- Ghidra 12.1 (`GHIDRA_INSTALL_DIR`; the control scripts default to `/opt/ghidra_12.1_PUBLIC`)
- A JDK that Ghidra 12.1 accepts (tested with JDK 23)
- Python 3.10 or later, in a venv with `requirements.txt`:

  ```sh
  python3 -m venv venv
  venv/bin/pip install -r requirements.txt
  ```

- `bwrap` (bubblewrap) only for the read-only instance (`ghidra-mcp-nvdriver-ro.ctl`), for example
  `apt install bubblewrap` on Debian or Ubuntu
- `capstone` and `unicorn` only to build the optional NVIDIA indexes (`nv_receiver_index.py`,
  `nv_insn_index.py`): `venv/bin/pip install capstone unicorn`. The backend and the bridge do not use them.

## Service

`ghidra-mcp-nvdriver.ctl` is the control script of the administrative
instance; `ghidra-mcp-nvdriver-ro.ctl` is the read-only one (see below).
Both read `NVDRIVER_RE_DIR` and can be run from any directory. The
administrative script expects this layout:

```
$NVDRIVER_RE_DIR/
  venv/                     Python venv with requirements.txt (Requirements)
  runtime/                  this folder's *.py files and projects.json
  runtime/scripts/          GhidraScripts (scripts/ScanDisplacement.java)
  ghidra/                   the Ghidra project (nvdriver.gpr, nvdriver.rep)
  state/                    PID files, logs, user.home, XDG dirs
  state/ro/                 the read-only instance's state
  runtime-ro/               the read-only instance's *.py files and projects.json
```

```sh
case=/path/to/case
mkdir -p "$case/runtime/scripts" "$case/state"
cp *.py "$case/runtime/"
cp scripts/*.java "$case/runtime/scripts/"
cp projects.example.json "$case/runtime/projects.json"   # then set the paths in it
```

```sh
NVDRIVER_RE_DIR=/path/to/case ./ghidra-mcp-nvdriver.ctl start|stop|restart|status
```

The script sets `user.home` and the XDG directories inside `state/`, so the
instance does not share Ghidra preferences with other instances. Ghidra's
launcher reads the JDK path from
`state/config/ghidra/ghidra_12.1_PUBLIC/java_home.save`, or from `JAVA_HOME`.

`projects.json` (copied from `projects.example.json`) names each project's
directory and program, and its `scripts` key sets the GhidraScript folder for
`run_script` and `list_scripts`.

The read-only script wants the same files and a `projects.json` in
`runtime-ro/`, and writes to `state/ro/` (see "Read-only instance for
workers" below).

## Client configuration

### Optional NVIDIA analysis layer

`nv_decompile` returns the decompiled C with names added as `/*@name*/`
comments (object classes, fields, HAL targets, registers, controls, status
codes) and a footer with the counts of what has no name and every conflict.
Offsets are never replaced: removing the `/*@..*/` comments gives the raw text.
`?` marks an inferred name. `disassemble_function`,
`search_function_disassembly` and `disassemble_range` use the same names.

It needs two things; without them the tools say why and return plain output.

- `GHIDRA_MCP_VBIOS_LAB_DIR`: a vbios-lab checkout (field registry, read only).
  Configure the checkout as vbios-lab's own README says (its first-time
  setup): it must know the stock object, the nvdriver source and a Python
  with unicorn for the HAL runs.
- The receiver index, a SQLite file at `GHIDRA_MCP_NV_INDEX` (default
  `~/.cache/ghidra-mcp-nvdriver/nv-receivers.sqlite`; the read-only control
  script defaults it to `$NVDRIVER_RE_DIR/state/nv-receivers.sqlite`). Build
  it once for each vbios-lab release, with a Python that has capstone and
  unicorn:

```sh
OGKM_TREE=/path/to/open-gpu-kernel-modules   # optional: control, status and NVOC class names
python3 nv_receiver_index.py --vbios-lab "$GHIDRA_MCP_VBIOS_LAB_DIR" --ogkm "$OGKM_TREE" --out INDEX.sqlite
```

Export `GHIDRA_MCP_VBIOS_LAB_DIR` (and `GHIDRA_MCP_NV_INDEX`,
`GHIDRA_MCP_NV_SEARCH_INDEX` if the indexes are not in the default places)
before starting the service: the control scripts pass their environment on.

A class is given to an argument only when it follows from a GPU HAL binding, an
exported control handler, the register aperture, a child pointer load or a
caller, and no other site disagrees. `nv_decompile(detail="param_1")` shows the
chain.

`nv_search` searches the whole driver: a constant, a range, a function's callers,
operand text, the data tables that hold a function, or an object field such as `ClockManager+0x1090`. For a field it
also follows a pointer into the object (`lea rcx, [obj+0x1050]`) through calls
and HAL slots, shows the chain, and lists what it could not follow. It reads
only a second SQLite file, `GHIDRA_MCP_NV_SEARCH_INDEX` (default
`~/.cache/ghidra-mcp-nvdriver/nv-instructions.sqlite`; the read-only control
script defaults it to `$NVDRIVER_RE_DIR/state/nv-instructions.sqlite`), never
the backend, so
it works during a long decompile and does not depend on the open program; each
reply names its driver file. With
`kind="callers"` it goes up from a function to every entry point (RM control,
named symbol, table) and gives one path each. `static` means that each call is
in the code with a known target; `candidate` means that a class was inferred on
the way; neither shows that a call runs. RM control ids below 0x10000 are shown
as table entries only. Build it after the receiver index (about a
minute):

```sh
python3 nv_insn_index.py --vbios-lab "$GHIDRA_MCP_VBIOS_LAB_DIR" --receivers INDEX.sqlite --out NV-INSTRUCTIONS.sqlite
```

`nv_apply` defaults to `dry_run=true`; other runs write plate comments and
append to `~/.local/state/ghidra-mcp-nvdriver/nv-apply.jsonl`
(`GHIDRA_MCP_NV_APPLY_LEDGER`).

Claude Code:

```sh
claude mcp add --scope user --transport http ghidra-mcp-nvdriver http://127.0.0.1:8087/mcp
```

Codex (`.codex/config.toml`):

```toml
[mcp_servers.ghidra-mcp-nvdriver]
url = "http://127.0.0.1:8087/mcp"
```

A client loads a new MCP server only when it starts. Restart the client, or
reconnect with `/mcp` in Claude Code, after you add the server or restart
the bridge.

## Changes from creatures/

### Architecture

The creatures tools were written for 32-bit x86 MSVC programs. This variant
checks the program before it runs a tool.

These tools work on 32-bit x86 MSVC/PE programs only. On any other program
they return `{"error": ..., "unsupported": true, "architecture": {...}}`:

- `get_seh_frame_info` (MSVC SEH prologue)
- `materialize_ecx_thiscall_callback`, `materialize_ecx_thiscall_receiver`,
  `set_this_type` (ECX `this`)
- `get_allocation_site_info`, `get_abi_summary` (PUSH arguments, RET purge)
- `resolve_switch_dispatch`, `trace_vtable_assignments`,
  `find_thunk_candidates`, `classify_function_inventory` (32-bit encodings)

These tools were changed for x86-64:

| Tool | x86-64 behaviour |
| --- | --- |
| `read_pointer_array` | Reads 8-byte pointers (the program's pointer size). |
| `find_vtable_candidates` | Scans 8-byte aligned, 8-byte values. |
| `get_stack_depth` | Returns Ghidra's resolved stack offset. The hand-simulated ESP walk is 32-bit only; on x86-64 `stack_depth_at_target` is null and `simulation` says unsupported. |
| `resolve_call_site_context` | Resolves the System V register arguments (RDI, RSI, RDX, RCX, R8, R9) from straight-line code before the call. Each value is `zero`, `immediate`, `register_copy`, `expression` or `not_set_in_straight_line_code`. Values set on another path are not resolved. |

The other read-only tools (listing, decompile, disassembly, xrefs, bytes,
basic blocks, strings, exact facts) do not depend on the architecture.

Not changed: tools that are not in the lists above were not audited for
x86-64 one by one. Check results against the disassembly.

### run_script is read-only by default

`run_script` has a `read_only` argument. The default is `true`: the script
runs in a transaction that is always rolled back, so it cannot change the
database. Use `read_only=false` only on a disposable project copy.

### No save without changes

The creatures server saves the program when it releases it (shutdown,
program or project switch). Ghidra writes a new database version on that
save even when nothing changed, so each restart rewrote the project. This
variant saves only when `program.isChanged()` is true. Intentional writes
are still saved (auto-save every 10 writes, `save`, release).

### scripts/

`ScanDisplacement.java <displacement> [limit]` lists every instruction with a
memory operand that uses the displacement. It reads Ghidra's analysed
operands, so it covers all encodings. Each line has the address, function,
kind and instruction:

- `call`: `CALL [reg + displacement]`
- `indirect_call`: a load, then within 8 instructions a call to an
  `__x86_indirect_thunk_*` retpoline; `call_via=` gives the call
- `write`: a MOV-family instruction with the memory operand as destination
- `read`: other uses

The script is read-only.

### Preserved from the baseline

The decompiler size limit, structured errors, paging (`offset`/`limit`) and
the asynchronous decompile jobs (`decompile_jobs.py`) are unchanged. The
regression suite tests them.

## Tests

`tests/run_regression.py` starts an isolated server and bridge on ports
18086/18087 with a temporary project, user.home and `projects.json`. It
imports the fixtures in `fixtures/` and does not touch any other project.
`--part read-only` runs only the read-only instance checks (ports
18096/18097); the default `--part main` runs the rest.

```sh
GHIDRA_INSTALL_DIR=/opt/ghidra_12.1_PUBLIC \
  /path/to/venv/bin/python tests/run_regression.py \
  --python /path/to/venv/bin/python --java-home /usr/lib/jvm/jdk-23
```

`fixtures/fixture.c` is a small program with a method pointer at +0x470 and
a field at +0x1090. The unit tests need no Ghidra: `python3 -m pytest tests -q`
(the search tests are skipped without capstone). `fixtures/make_fixtures.sh` builds a plain and a
retpoline (`-mindirect-branch=thunk-extern`) x86-64 ELF object.
`fixtures/SHA256SUMS` has the hashes of the committed objects.

`tests/scripts/` has the test scripts. `WriteMarker.java` writes to the
program (it tests rollback and commit). Do not copy it to a real project's
script folder.

The last check stops the server, starts it again with the program open,
makes read-only calls, stops it and compares the project file hashes.

Results on 2026-12-10: 26/26 pass. The baseline (07e6dfe) passes 13/26; the
architecture, read-only script and unchanged-on-restart checks fail there.

## Read-only instance for workers

`ghidra-mcp-nvdriver-ro.ctl start` runs a second backend and bridge beside the administrative pair, on the same
project: backend `http://127.0.0.1:8090`, bridge `http://127.0.0.1:8091/mcp` (and `/sse`). These are the script's
defaults; `GHIDRA_RO_BACKEND_PORT` and `GHIDRA_RO_BRIDGE_PORT` change them, and `GHIDRA_RO_PROJECT_DIR` /
`GHIDRA_RO_PROJECT_NAME` change the project. It needs `bwrap`, its code in `$NVDRIVER_RE_DIR/runtime-ro` with a
`projects.json`, and writes its own state to `$NVDRIVER_RE_DIR/state/ro`.
`read_only.py` lists what it offers and why some harmless-sounding tools are left out; everything else is refused, on
the backend port as well. The program is an immutable copy, so requests run in parallel. Changes that the
administrative server saves appear on the next call; unsaved ones do not.

It does not protect the administrative ports: a process of the same user that connects to 8086 or 8087 can write.
With `GHIDRA_MCP_REFUSE_WORKERS=1` the administrative pair refuses a client whose environment, or a parent's, has
`CLI_SUBAGENTS_JOB_ID` (`worker_guard.py`) and names the read-only address, at the bridge port that
`GHIDRA_RO_BRIDGE_PORT` sets (8091 by default). That stops a worker with the wrong address
by accident. It is not a security boundary: a client that it cannot identify is served.

# ghidra-mcp

Four MCP server implementations for headless Ghidra. Each one has two parts:

- `ghidra_headless_server.py` starts Ghidra's JVM through PyGhidra, opens a
  Ghidra project and serves a REST API.
- `bridge_mcp_ghidra.py` is a FastMCP server. It exposes the REST API as MCP
  tools.

No Ghidra GUI or Java plugin is necessary. The REST API is compatible with the
GhidraMCP plugin API, and the server adds many more endpoints.

## Variants

| Folder | Instance | REST port | MCP | Target programs |
| --- | --- | --- | --- | --- |
| `flextalk/` | `ghidra-mcp` | 8080 | stdio, or SSE on 8081 | 32-bit x86 Windows (PE, MSVC) |
| `creatures/` | `ghidra-mcp-2` | 8082 | stdio, or SSE on 8083 | 32-bit x86 Windows (PE, MSVC) |
| `classic-mac/` | `oldmac-re` | 8084 | stdio | Classic Macintosh 68k |
| `nvdriver/` | `ghidra-mcp-nvdriver` | 8086 | Streamable HTTP (`/mcp`) and SSE (`/sse`) on 8087 | x86-64 Linux ELF (System V AMD64) |

All ports listen on 127.0.0.1.

### flextalk/

The first implementation. It was made for the FlexTalk text-to-speech
reverse-engineering project. It opens one project.

### creatures/

An isolated second instance, made for the Creatures reverse-engineering work.
It adds:

- a project registry (`projects.json`) with more than one project
- program import and map-file symbols
- GhidraScript runs and a capability catalog
- tools for 32-bit x86 MSVC code: vtables, ECX `this` receivers, SEH, x87
  stack and switch dispatch

These tools assume 32-bit x86 MSVC code. Do not use them on other
architectures.

### classic-mac/

A Classic Macintosh 68k variant. It is merged from `flextalk/` and
`creatures/` (see `merge-manifest.json`). The x86-only tools are removed and
Mac resource-fork tools are added. It includes the `ClassicMacLoader` Ghidra
extension.

### nvdriver/

An x86-64 Linux ELF variant, derived from `creatures/`. Use it for
relocatable objects, kernel modules and executables. It was developed and
validated during the nvdriver project (a Linux GPU kernel object). The tools
are not specific to that project. It adds:

- System V AMD64 argument recovery at call sites (RDI, RSI, RDX, RCX, R8, R9)
- pointer-size reads (8 bytes on x86-64) for pointer arrays and vtable scans
- an architecture check: the 32-bit x86 MSVC tools return an `unsupported`
  error on other programs
- `run_script` in read-only mode by default
- `scripts/ScanDisplacement.java`: all uses of a structure offset, with
  retpoline indirect calls identified
- no database save at shutdown unless the program changed
- x86-64 ELF fixtures and a regression suite

Not all tools were audited one by one for x86-64. `nvdriver/README.md` lists
the tools that were changed and the tools that are not supported.

## Requirements

- Ghidra 12.1 (set `GHIDRA_INSTALL_DIR`)
- Python 3.10 or later, in a venv with `pyghidra`, `mcp>=1.2.0,<2` and
  `requests`
- `nvdriver/` also needs `uvicorn`. See `nvdriver/requirements.txt`.

## Run

```sh
export GHIDRA_INSTALL_DIR=/opt/ghidra_12.1_PUBLIC
python ghidra_headless_server.py --port 8082
python bridge_mcp_ghidra.py --ghidra-server http://127.0.0.1:8082/
```

The `*.init` files are the SysV init scripts used to run `flextalk/` and
`creatures/` as services. They contain local paths. Change them before you
use them.

### creatures/

`instance_config.py` reads its settings from `GHIDRA_MCP_*` environment
variables. The server reads the project registry from `projects.json` next to
the script. Copy `projects.example.json` to `projects.json` and set your
project paths.

### classic-mac/

`mcp_server.py` is the MCP entry point. It loads `vendor/bridge_mcp_ghidra.py`
and adds the Mac tools. `service_manager.py` starts the REST server. It expects
the original workspace layout (`MacRE/projects`), so you must change it for a
different layout. Read `GUIDANCE.md` and `ADAPTATION.md` before you extend the
tools. `fixtures/` has small 68k test binaries.

### nvdriver/

`ghidra-mcp-nvdriver.ctl start|stop|restart|status` runs the REST server and
the MCP bridge (`serve_mcp.py`). Set `NVDRIVER_RE_DIR` to the case directory.
`nvdriver/README.md` gives the directory layout, the client configuration and
the test command.

## Attribution

- `bridge_mcp_ghidra.py` and the REST API come from
  [LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP)
  (Apache-2.0). They have been extended.
- `classic-mac/ClassicMacLoader/` is a modified copy of the Classic Mac
  resource-fork loader from
  [hippietrail/RetroGhidra](https://github.com/hippietrail/RetroGhidra).

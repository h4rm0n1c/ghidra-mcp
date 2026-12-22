#!/usr/bin/env python3
"""Regression tests for the nvdriver variant, on disposable x86-64 ELF fixtures.

Starts an isolated server instance (its own temporary Ghidra project, state and ports),
imports the fixtures, checks the x86-64 behaviour, the architecture gate, the read-only
script mode, the decompiler improvements and the MCP bridge, then stops the instance.
Nothing here opens any other project.

Usage: GHIDRA_INSTALL_DIR=/opt/ghidra_12.1_PUBLIC python tests/run_regression.py
  [--python /path/to/venv/bin/python] [--port 18086] [--mcp-port 18087] [--keep]
"""

import argparse
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VARIANT = os.path.dirname(HERE)
FIXTURES = os.path.join(VARIANT, "fixtures")

results = []


def check(name, condition, detail=""):
    results.append((name, bool(condition), detail))
    print(("PASS " if condition else "FAIL ") + name + ("" if condition else f"  -- {detail}"))


class Server:
    def __init__(self, base):
        self.base = base

    def get(self, path, timeout=600, **params):
        url = f"{self.base}/{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read().decode())

    def post(self, path, payload, timeout=1800):
        req = urllib.request.Request(f"{self.base}/{path}", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())


def wait_ready(srv, seconds):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            srv.get("guidance", timeout=10)
            return True
        except Exception:
            time.sleep(2)
    return False


def function_address(srv, name):
    found = srv.get("searchFunctions", query=name)
    items = found.get("functions", found) if isinstance(found, dict) else found
    for item in items:
        text = item if isinstance(item, str) else json.dumps(item)
        if isinstance(item, dict) and item.get("name") == name:
            return item.get("address") or item.get("entry")
        if isinstance(item, str) and item.startswith(name + " "):
            return item.split("@")[-1].strip()
    raise RuntimeError(f"function {name} not found: {found}")


def scan(srv, displacement):
    out = srv.post("run_script", {"script": "ScanDisplacement", "args": displacement})
    lines = [l.split("\t") for l in out.get("output", "").splitlines() if "\t" in l]
    return out, lines


def run(args):
    work = tempfile.mkdtemp(prefix="nvdriver-mcp-test-")
    project_dir = os.path.join(work, "project")
    state = os.path.join(work, "state")
    scripts = os.path.join(HERE, "scripts")
    os.makedirs(project_dir)
    os.makedirs(state)
    for sub in ("home", "cache", "data"):
        os.makedirs(os.path.join(state, sub))
    projects = {"default": "fixture", "projects": {"fixture": {
        "description": "disposable x86-64 ELF fixture project (tests)",
        "dir": project_dir, "name": "fixture", "create": True,
        "import_roots": [FIXTURES], "scripts": scripts}}}
    projects_file = os.path.join(work, "projects.json")
    with open(projects_file, "w") as f:
        json.dump(projects, f)
    if not args.java_home:
        raise SystemExit("set JAVA_HOME or pass --java-home (the JDK Ghidra should use)")
    ghidra_version = os.path.basename(os.path.normpath(os.environ.get("GHIDRA_INSTALL_DIR", "ghidra")))
    save_dir = os.path.join(state, "config", "ghidra", ghidra_version)
    os.makedirs(save_dir)
    with open(os.path.join(save_dir, "java_home.save"), "w") as f:
        f.write(args.java_home + "\n")
    env = dict(os.environ)
    env.update({
        "JAVA_HOME": args.java_home,
        "GHIDRA_MCP_INSTANCE_NAME": "ghidra-mcp-nvdriver-test",
        "GHIDRA_MCP_PROJECTS_FILE": projects_file,
        "GHIDRA_MCP_VBIOS_LAB_DIR": "", "GHIDRA_MCP_NV_SEARCH_INDEX": os.path.join(work, "none"),
        "XDG_CONFIG_HOME": os.path.join(state, "config"), "XDG_CACHE_HOME": os.path.join(state, "cache"),
        "XDG_DATA_HOME": os.path.join(state, "data"),
        "JAVA_TOOL_OPTIONS": f"-Duser.home={os.path.join(state, 'home')} -Xmx2g",
    })
    log = open(os.path.join(work, "server.log"), "w")
    backend_cmd = [args.python, os.path.join(VARIANT, "ghidra_headless_server.py"),
                   "--port", str(args.port), "--project-dir", project_dir, "--project-name", "fixture"]
    backend = subprocess.Popen(backend_cmd, cwd=VARIANT, env=env, stdout=log, stderr=subprocess.STDOUT)
    bridge = None
    srv = Server(f"http://127.0.0.1:{args.port}")
    try:
        if not wait_ready(srv, 300):
            check("server starts", False, f"see {work}/server.log")
            return
        check("server starts", True)
        identity = srv.get("guidance")
        check("server identity", identity.get("service") == "ghidra-headless",
              json.dumps(identity)[:200])

        # Plain indirect calls.
        imported = srv.post("import_program", {"path": os.path.join(FIXTURES, "fixture_x86_64.o"),
                                               "analyze": True})
        check("import x86-64 ELF fixture", not imported.get("error"), json.dumps(imported)[:300])

        impl_a = function_address(srv, "impl_a")
        call_method = function_address(srv, "call_method")

        # Architecture gate: MSVC-only tools refuse explicitly.
        for endpoint in ("get_seh_frame_info", "abi_summary", "trace_vtable_assignments"):
            r = srv.get(endpoint, address=impl_a, start=impl_a, end=impl_a)
            check(f"{endpoint} reports unsupported on x86-64 ELF",
                  r.get("unsupported") is True and "x86" in json.dumps(r.get("architecture", {})),
                  json.dumps(r)[:200])

        # Stack depth: no 32-bit ESP simulation on x86-64.
        r = srv.get("stack_depth", address=impl_a)
        check("stack_depth marks the 32-bit simulation unsupported",
              "unsupported" in str(r.get("simulation", "")) and r.get("stack_depth_at_target") is None,
              json.dumps(r)[:200])

        # Script scan over analysed instructions.
        out, lines = scan(srv, "0x470")
        kinds = {(l[1], l[2]) for l in lines}
        check("ScanDisplacement 0x470 finds the binder store", ("bind", "write") in kinds, out.get("output", "")[:400])
        check("ScanDisplacement 0x470 finds the call", ("call_method", "call") in kinds, out.get("output", "")[:400])
        out, lines = scan(srv, "0x1090")
        kinds = {(l[1], l[2]) for l in lines}
        check("ScanDisplacement 0x1090 finds the field write and read",
              ("set_field", "write") in kinds and ("impl_a", "read") in kinds, out.get("output", "")[:400])

        # System V argument recovery at the call.
        call_addr = next(l[0] for l in lines_of(srv, "0x470") if l[2] == "call")
        r = srv.get("resolve_call_site_context", address=call_addr)
        args_by_reg = {a["register"]: a for a in r.get("arguments", [])}
        check("resolve_call_site_context recovers ESI = 1",
              args_by_reg.get("RSI", {}).get("resolved") == "immediate"
              and "0x1" in json.dumps(args_by_reg.get("RSI")), json.dumps(r)[:500])
        check("resolve_call_site_context recovers EDX = 0x12345",
              "0x12345" in json.dumps(args_by_reg.get("RDX", {})), json.dumps(r)[:500])
        check("resolve_call_site_context recovers ECX = 0",
              args_by_reg.get("RCX", {}).get("resolved") in ("zero", "immediate"), json.dumps(r)[:500])
        check("resolve_call_site_context notes System V", "System V" in r.get("note", ""), r.get("note", ""))

        # 8-byte pointer table.
        table = find_symbol(srv, "method_table")
        r = srv.get("read_pointer_array", address=table, count=3)
        pointers = r.get("pointers", [])
        check("read_pointer_array reads 8-byte pointers",
              len(pointers) == 3 and all(len(p.get("pointer_hex", "")) == 18 for p in pointers),
              json.dumps(r)[:400])
        names = json.dumps(pointers)
        check("read_pointer_array resolves the table to impl_a/b/c",
              all(n in names for n in ("impl_a", "impl_b", "impl_c")), names[:400])
        r = srv.get("find_vtable_candidates", start=table, end=hex(int(table, 16) + 0x40), min_slots=3)
        check("find_vtable_candidates finds the 3-slot table",
              any(c.get("slot_count") == 3 for c in r.get("candidates", [])), json.dumps(r)[:300])

        # Decompiler improvements preserved.
        r = srv.get("decompile_function", name="impl_a", offset=0, limit=3)
        text = r.get("decompiled") if isinstance(r, dict) else str(r)
        check("decompile_function by name with paging", text is not None and "impl_a" in json.dumps(r),
              json.dumps(r)[:300])
        r = srv.post("batch_decompile", {"addresses": [impl_a, call_method]})
        check("batch_decompile", len(r.get("functions", [])) == 2, json.dumps(r)[:300])

        # Read-only script mode rolls back; read_only=false commits (disposable project only).
        a = srv.post("run_script", {"script": "WriteMarker", "args": "impl_b"})
        b = srv.post("run_script", {"script": "WriteMarker", "args": "impl_b"})
        check("run_script read_only rolls back",
              "before=null" in a.get("output", "") and "before=null" in b.get("output", ""),
              json.dumps([a, b])[:400])
        srv.post("run_script", {"script": "WriteMarker", "args": "impl_c", "read_only": False})
        c = srv.post("run_script", {"script": "WriteMarker", "args": "impl_c"})
        check("run_script read_only=false commits", "before=test-marker" in c.get("output", ""),
              json.dumps(c)[:300])

        # Retpoline build: indirect call through __x86_indirect_thunk_*.
        imported = srv.post("import_program", {"path": os.path.join(FIXTURES, "fixture_x86_64_retpoline.o"),
                                               "analyze": True})
        check("import retpoline fixture", not imported.get("error"), json.dumps(imported)[:300])
        out, lines = scan(srv, "0x470")
        check("ScanDisplacement classifies the retpoline call",
              any(l[1] == "call_method" and l[2] == "indirect_call" and "__x86_indirect_thunk" in l[-1]
                  for l in lines), out.get("output", "")[:500])

        # Targeted disassembly: matches with context, what sits behind the thunk, and the count left out.
        call_method = function_address(srv, "call_method")
        r = srv.get("search_function_disassembly", address=call_method, operand_pattern="0x470", context=1)
        rows = r.get("instructions", [])
        check("search_function_disassembly returns matches, context and counts",
              r.get("total_matched", 0) >= 1 and any(i.get("match") and "0x470" in i["operands"] for i in rows)
              and len(rows) < r.get("total_scanned", 0), json.dumps(r)[:500])
        r = srv.get("search_function_disassembly", address=call_method, operand_pattern="indirect_thunk", context=0)
        rows = r.get("instructions", [])
        check("search_function_disassembly matches call target names and shows the slot behind the thunk",
              len(rows) == 1 and "0x470" in rows[0].get("via", ""), json.dumps(r)[:500])
        at = rows[0]["address"] if rows else "0"
        r = srv.get("disassemble_range", address=at, count=1)
        check("disassemble_range returns the range only",
              [i["address"] for i in r.get("instructions", [])] == [at], json.dumps(r)[:300])

        # MCP bridge over Streamable HTTP.
        bridge = subprocess.Popen([args.python, os.path.join(VARIANT, "serve_mcp.py"),
                                   "--ghidra-server", f"http://127.0.0.1:{args.port}/",
                                   "--port", str(args.mcp_port)],
                                  cwd=VARIANT, env=env, stdout=log, stderr=subprocess.STDOUT)
        check_mcp(args)
        check_foreign_switch(args, srv)

        # A fresh open, read-only use and shutdown must not write a new
        # database version (the shared project is read-only). Open the
        # program by default as the live registry does; one settling cycle
        # first, because the first reopen after creation rewrites the
        # project index.
        bridge.send_signal(signal.SIGTERM)
        bridge.wait(60)
        bridge = None
        backend.send_signal(signal.SIGTERM)
        backend.wait(120)
        projects["projects"]["fixture"]["default_program"] = "/fixture_x86_64_retpoline.o"
        with open(projects_file, "w") as f:
            json.dump(projects, f)
        for cycle in ("settle", "measure"):
            before = project_hashes(project_dir)
            backend = subprocess.Popen(backend_cmd, cwd=VARIANT, env=env, stdout=log, stderr=subprocess.STDOUT)
            reopened = wait_ready(srv, 300)
            listed = srv.get("list_programs") if reopened else {}
            decompiled = srv.get("decompile_function", name="call_method") if reopened else {}
            backend.send_signal(signal.SIGTERM)
            backend.wait(120)
            after = project_hashes(project_dir)
        active = [p.get("path") for p in listed.get("programs", []) if p.get("active")]
        check("reopen with read-only use leaves the program database unchanged",
              reopened and before and before == after and active == ["/fixture_x86_64_retpoline.o"]
              and "call_method" in json.dumps(decompiled),
              json.dumps({"active": active,
                          "changed": sorted(set(before.items()) ^ set(after.items()))})[:400])
    finally:
        for proc in (bridge, backend):
            if proc is not None and proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(60)
                except subprocess.TimeoutExpired:
                    proc.kill()
        log.close()
        if args.keep or not all(ok for _, ok, _ in results):
            print(f"work directory kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


def project_hashes(project_dir):
    """SHA-256 of the project files, without lock files and Ghidra temp files."""
    hashes = {}
    for root, _, files in os.walk(project_dir):
        for name in files:
            if ".lock" in name or (name.startswith("tmp") and name.endswith(".ps")):
                continue
            path = os.path.join(root, name)
            with open(path, "rb") as f:
                hashes[os.path.relpath(path, project_dir)] = hashlib.sha256(f.read()).hexdigest()
    return hashes


def lines_of(srv, displacement):
    return scan(srv, displacement)[1]


def find_symbol(srv, name):
    out = srv.post("run_script", {"script": "SymbolAddress", "args": name}).get("output", "")
    for line in out.splitlines():
        if line.startswith("address=") and line != "address=none":
            return line.split("=", 1)[1].strip()
    raise RuntimeError(f"symbol {name} not found: {out[:200]}")


def check_mcp(args):
    import asyncio
    try:
        from mcp import ClientSession
        from mcp.client.streamable_http import streamablehttp_client
    except Exception as error:
        check("MCP client library available", False, repr(error))
        return

    async def go():
        url = f"http://127.0.0.1:{args.mcp_port}/mcp"
        for _ in range(60):
            try:
                async with streamablehttp_client(url) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        tools = await session.list_tools()
                        names = {t.name for t in tools.tools}
                        result = await session.call_tool("list_functions", {"offset": 0, "limit": 5})
                        nv_result = await session.call_tool("nv_decompile", {"name": "call_method"})
                        found = await session.call_tool("nv_search", {"value": "0x470"})
                        return names, result, nv_result, found
            except Exception:
                await asyncio.sleep(2)
        return None, None, None, None

    names, result, nv_result, found = asyncio.run(go())
    nv_tools = {"nv_decompile", "nv_opacity", "nv_search", "nv_apply", "search_function_disassembly", "disassemble_range"}
    check("MCP bridge lists tools", bool(names) and "run_script" in names and "resolve_call_site_context" in names and nv_tools <= names,
          str(sorted(names or []))[:300])
    text = "".join(getattr(c, "text", "") for c in (result.content if result else []))
    check("MCP bridge read-only tool call", "impl" in text or "bind" in text, text[:300])
    nv_text = "".join(getattr(c, "text", "") for c in (nv_result.content if nv_result else []))
    check("without vbios-lab, nv_decompile gives the plain decompile and the reason",
          "disabled" in nv_text and "call_method" in nv_text, nv_text[:300])
    text = "".join(getattr(c, "text", "") for c in (found.content if found else []))
    check("without an instruction index, nv_search says so", "driver-wide search is not available" in text, text[:300])


def check_foreign_switch(args, srv):
    """Another client switches the backend's program directly; the bridge is not told."""
    import asyncio
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    def sha(name):
        with open(os.path.join(FIXTURES, name), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]

    async def go():
        seen = []
        async with streamablehttp_client(f"http://127.0.0.1:{args.mcp_port}/mcp") as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                for name in ("fixture_x86_64_retpoline.o", "fixture_x86_64.o", "fixture_x86_64_retpoline.o"):
                    srv.post("switch_program", {"program": "/" + name})
                    reply = await session.call_tool("decompile_function", {"name": "call_method"})
                    seen.append((json.loads(reply.content[0].text)["result"].get("program"), sha(name)))
        return seen

    seen = asyncio.run(go())
    check("after a switch by another client, a decompile comes from the program that is open now",
          all(got == want for got, want in seen) and seen[0][1] != seen[1][1], str(seen))
    address = function_address(srv, "call_method")
    req = urllib.request.Request(f"{srv.base}/batch_set_comments", method="POST",
                                 data=json.dumps({"comments": [{"address": address, "comment": "WRONG", "type": "plate"}]}).encode(),
                                 headers={"Content-Type": "application/json", "X-Ghidra-Expect-Program": seen[1][1]})
    try:
        status = urllib.request.urlopen(req, timeout=60).status
    except urllib.error.HTTPError as error:
        status = error.code
    after = srv.post("get_comments", {"address": address})
    check("a write meant for another program is refused and changes nothing",
          status == 409 and "WRONG" not in json.dumps(after), f"{status} {json.dumps(after)[:200]}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--port", type=int, default=18086)
    parser.add_argument("--mcp-port", type=int, default=18087)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME"))
    a = parser.parse_args()
    run(a)
    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    sys.exit(1 if failed else 0)

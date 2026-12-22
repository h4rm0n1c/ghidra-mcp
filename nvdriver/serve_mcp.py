"""Serve the nvdriver bridge over Streamable HTTP and legacy SSE."""

import argparse

import uvicorn

import bridge_mcp_ghidra as bridge
from read_only import restrict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-server", required=True)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--read-only", action="store_true", help="offer the reading tools of read_only.py only")
    args = parser.parse_args()

    bridge.ghidra_server_url = args.ghidra_server
    if args.read_only:
        restrict(bridge.mcp)
        bridge.decompile_jobs.busy = lambda: None   # the read-only backend answers while it decompiles
    app = bridge.mcp.streamable_http_app()
    app.routes.extend(bridge.mcp.sse_app().routes)
    uvicorn.run(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()

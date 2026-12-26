"""Refuse CLI-Subagents workers at the administrative ports; they have the read-only instance.

A worker with edit access has a shell and the network of the user, so its MCP configuration alone does not keep it off
these ports. The process at the other end of a loopback connection is looked up in /proc; it is a worker when it or a
parent has CLI_SUBAGENTS_JOB_ID. This stops mistakes. It is not a security boundary: a process of the same user can hide
the mark, and a caller that cannot be identified is let through, so that administrative use never depends on /proc.

On only with GHIDRA_MCP_REFUSE_WORKERS=1: a worker may run a server of its own for tests.
"""
import os

MARK = b"CLI_SUBAGENTS_JOB_ID="
_last = [0]                                     # nearly every call to the backend comes from the bridge


def enabled():
    return os.environ.get("GHIDRA_MCP_REFUSE_WORKERS") == "1"


def _inode(client_port, server_port):
    with open("/proc/net/tcp") as table:
        next(table)
        for line in table:
            part = line.split()
            if part[1].endswith(":%04X" % client_port) and part[2].endswith(":%04X" % server_port):
                return part[9]
    return None


def _holds(pid, link):
    try:
        with os.scandir(f"/proc/{pid}/fd") as fds:
            for fd in fds:
                try:
                    if os.readlink(fd.path) == link:
                        return True
                except OSError:
                    pass
    except OSError:
        pass
    return False


def job_of(client_port, server_port):
    """The csa job id of the process that opened this connection, or None."""
    try:
        inode = _inode(client_port, server_port)
        if not inode or inode == "0":
            return None
        link = f"socket:[{inode}]"
        pids = [_last[0]] if _last[0] else []
        pids += sorted((int(p) for p in os.listdir("/proc") if p.isdigit()), reverse=True)
        pid = next((p for p in pids if _holds(p, link)), None)
        if pid is None:
            return None
        _last[0] = pid
        for _ in range(64):
            with open(f"/proc/{pid}/environ", "rb") as env:
                for item in env.read().split(b"\0"):
                    if item.startswith(MARK):
                        return item[len(MARK):].decode(errors="replace")
            with open(f"/proc/{pid}/stat") as stat:
                pid = int(stat.read().rsplit(")", 1)[1].split()[1])
            if pid <= 1:
                return None
    except (OSError, ValueError, IndexError):
        pass
    return None


def refusal(job):
    port = os.environ.get("GHIDRA_RO_BRIDGE_PORT") or "8091"     # the read-only bridge's port, as its control script sets it
    return (f"csa job {job}: this is the administrative Ghidra server and it does not serve workers. "
            f"Use the read-only one, http://127.0.0.1:{port}/mcp.")


def asgi(app, server_port, log):
    """The bridge application with the check in front of every HTTP request."""
    async def guarded(scope, receive, send):
        if scope["type"] == "http" and scope.get("client"):
            job = job_of(scope["client"][1], server_port)
            if job:
                log("refused %s %s from csa job %s", scope["method"], scope["path"], job)
                body = refusal(job).encode()
                await send({"type": "http.response.start", "status": 403,
                            "headers": [(b"content-type", b"text/plain"), (b"content-length", str(len(body)).encode())]})
                return await send({"type": "http.response.body", "body": body})
        await app(scope, receive, send)
    return guarded

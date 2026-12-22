#!/bin/sh
set -eu
umask 077

case_dir=${NVDRIVER_RE_DIR:?set NVDRIVER_RE_DIR to the case directory}
# The read-only instance for workers. It has its own code, state and ports, and shares only the project files with the
# administrative instance, which it cannot write: see sandboxed().
runtime=$case_dir/runtime-ro
state=$case_dir/state/ro
project_dir=${GHIDRA_RO_PROJECT_DIR:-$case_dir/ghidra}
project_name=${GHIDRA_RO_PROJECT_NAME:-nvdriver}
backend_port=${GHIDRA_RO_BACKEND_PORT:-8090}
bridge_port=${GHIDRA_RO_BRIDGE_PORT:-8091}
python=$case_dir/venv/bin/python
backend=$runtime/ghidra_headless_server.py
bridge=$runtime/serve_mcp.py
backend_url=http://127.0.0.1:$backend_port
mcp_url=http://127.0.0.1:$bridge_port

export GHIDRA_INSTALL_DIR=${GHIDRA_INSTALL_DIR:-/opt/ghidra_12.1_PUBLIC}
export GHIDRA_MCP_INSTANCE_NAME=ghidra-mcp-nvdriver-ro
export GHIDRA_MCP_NV_INDEX=${GHIDRA_MCP_NV_INDEX:-$case_dir/state/nv-receivers.sqlite}
export GHIDRA_MCP_NV_SEARCH_INDEX=${GHIDRA_MCP_NV_SEARCH_INDEX:-$case_dir/state/nv-instructions.sqlite}
export GHIDRA_MCP_PROJECTS_FILE=$runtime/projects.json
export XDG_CONFIG_HOME=$state/config XDG_CACHE_HOME=$state/cache XDG_DATA_HOME=$state/data
export JAVA_TOOL_OPTIONS="-Duser.home=$state/home -XX:ActiveProcessorCount=4 -Xmx8g"

# No writable path but the instance's own state and a private /tmp and /run: whatever the server does, the kernel refuses a
# change to the project.
sandboxed() {
    exec setsid nohup bwrap --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run --bind "$state" "$state" \
        --cap-drop ALL "$@"
}

running() {
    [ -s "$state/$1.pid" ] || return 1
    pid=$(cat "$state/$1.pid")
    case "$pid" in ''|*[!0-9]*) return 1 ;; esac
    script=$2
    ps -p "$pid" -o args= | awk -v python="$python" -v script="$script" '
        $1 == python && $2 == script { found=1 }
        END { exit !found }
    '
}

start_one() {
    role=$1
    script=$2
    shift 2
    if running "$role" "$script"; then return; fi
    # bwrap stays as the parent of the server, so the server's own PID is written from inside.
    sandboxed sh -c 'echo $$ > "$0"; exec "$@"' "$state/$role.pid" "$python" "$script" "$@" \
        >> "$state/$role.log" 2>&1 </dev/null 9>&- &
}

stop_one() {
    if running "$1" "$2"; then
        kill -TERM "$pid"
        tries=0
        while running "$1" "$2"; do
            tries=$((tries + 1))
            if [ "$tries" -ge 60 ]; then
                printf '%s did not shut down. PID file retained.\n' "$1" >&2
                return 1
            fi
            sleep 1
        done
    fi
    rm -f "$state/$1.pid"
}

ready() {
    role=$1
    script=$2
    endpoint=$3
    tries=0
    until curl -sS --max-time 2 "$endpoint" >/dev/null 2>&1; do
        tries=$((tries + 1))
        # In the first seconds the PID file may not be there yet.
        if { [ "$tries" -gt 3 ] && ! running "$role" "$script"; } || [ "$tries" -ge 60 ]; then
            tail -25 "$state/$role.log" >&2
            return 1
        fi
        sleep 1
    done
}

start() {
    [ -f "$runtime/projects.json" ]
    mkdir -p "$state/home" "$state/config" "$state/cache" "$state/data"
    start_one backend "$backend" --read-only --port "$backend_port" \
        --project-dir "$project_dir" --project-name "$project_name"
    ready backend "$backend" "$backend_url/list_programs"
    start_one bridge "$bridge" --ghidra-server "$backend_url/" --read-only --port "$bridge_port"
    ready bridge "$bridge" "$mcp_url/mcp"
    status
}

stop() {
    stop_one bridge "$bridge"
    stop_one backend "$backend"
}

status() {
    if running backend "$backend"; then
        printf 'read-only nvdriver Ghidra backend running on %s (PID %s)\n' "$backend_url" "$pid"
    else
        printf 'read-only nvdriver Ghidra backend stopped\n'
    fi
    if running bridge "$bridge"; then
        printf 'read-only nvdriver MCP bridge running on %s/mcp and /sse (PID %s)\n' "$mcp_url" "$pid"
    else
        printf 'read-only nvdriver MCP bridge stopped\n'
    fi
}

exec 9>"$state/service.lock"
flock 9
case "${1:-}" in
    start) start ;;
    stop) stop ;;
    restart) stop; start ;;
    status) status ;;
    *) printf 'Usage: %s {start|stop|restart|status}\n' "$0" >&2; exit 2 ;;
esac

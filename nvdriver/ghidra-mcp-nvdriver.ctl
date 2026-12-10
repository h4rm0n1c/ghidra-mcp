#!/bin/sh
set -eu
umask 077

case_dir=${NVDRIVER_RE_DIR:?set NVDRIVER_RE_DIR to the case directory}
runtime=$case_dir/runtime
state=$case_dir/state
python=$case_dir/venv/bin/python
backend=$runtime/ghidra_headless_server.py
bridge=$runtime/serve_mcp.py
backend_url=http://127.0.0.1:8086
mcp_url=http://127.0.0.1:8087

export GHIDRA_INSTALL_DIR=${GHIDRA_INSTALL_DIR:-/opt/ghidra_12.1_PUBLIC}
export GHIDRA_MCP_INSTANCE_NAME=ghidra-mcp-nvdriver
export GHIDRA_MCP_PROJECTS_FILE=$runtime/projects.json
export XDG_CONFIG_HOME=$state/config XDG_CACHE_HOME=$state/cache XDG_DATA_HOME=$state/data
export JAVA_TOOL_OPTIONS="-Duser.home=$state/home -XX:ActiveProcessorCount=4 -Xmx8g"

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
    setsid nohup "$python" "$script" "$@" >> "$state/$role.log" 2>&1 </dev/null 9>&- &
    printf '%s\n' "$!" > "$state/$role.pid"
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
        if ! running "$role" "$script" || [ "$tries" -ge 60 ]; then
            tail -25 "$state/$role.log" >&2
            return 1
        fi
        sleep 1
    done
}

start() {
    [ -f "$runtime/projects.json" ]
    start_one backend "$backend" --port 8086 --project-dir "$case_dir/ghidra" --project-name nvdriver
    ready backend "$backend" "$backend_url/list_projects"
    start_one bridge "$bridge" --ghidra-server "$backend_url/" --port 8087
    ready bridge "$bridge" "$mcp_url/mcp"
    status
}

stop() {
    stop_one bridge "$bridge"
    stop_one backend "$backend"
}

status() {
    if running backend "$backend"; then
        printf 'nvdriver Ghidra backend running on %s (PID %s)\n' "$backend_url" "$pid"
    else
        printf 'nvdriver Ghidra backend stopped\n'
    fi
    if running bridge "$bridge"; then
        printf 'nvdriver MCP bridge running on %s/mcp and /sse (PID %s)\n' "$mcp_url" "$pid"
    else
        printf 'nvdriver MCP bridge stopped\n'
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

"""Try to change a project through the read-only GhidraAPI itself, below the endpoint list. Prints one JSON object.

    read_only_probe.py PROJECT_DIR PROJECT_NAME PROGRAM_PATH ADDRESS TABLE_ADDRESS
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pyghidra  # noqa: E402

import ghidra_headless_server as server  # noqa: E402

directory, name, program_path, address, table = sys.argv[1:]
pyghidra.start()
server._init_java_classes()
api = server.GhidraAPI(read_only=True)
api.set_registry({"projects": {"p": {"dir": directory, "name": name, "create": True}}})
api.switch_project("p", program_path)
program = api._program


def outcome(action):
    try:
        return "returned: " + str(action())[:200]
    except BaseException as error:  # Java exceptions included
        return "refused: " + type(error).__name__ + ": " + str(error)[:200]


def comment():
    api._listing.setComment(api._flat.toAddr(address), server.CodeUnit.PLATE_COMMENT, "HIDDEN WRITE")


def in_own_transaction():
    tx = program.startTransaction("hidden")
    try:
        comment()
    finally:
        program.endTransaction(tx, True)
    program.getDomainFile().save(server.jpype.JClass("ghidra.util.task.TaskMonitor").DUMMY)


out = {
    "resolve_vtable": outcome(lambda: api.resolve_vtable(table, 3)),
    "run_script": outcome(lambda: api._with_rollback("run_script", lambda: "ran")),
    "save": outcome(api.save),
    "hidden write without a transaction": outcome(comment),
    "changed so far": bool(program.isChanged()),
    "hidden write in its own transaction, saved": outcome(in_own_transaction),
    "set_read_only_flag": outcome(lambda: program.getDomainFile().setReadOnly(True)),
    "delete": outcome(lambda: program.getDomainFile().delete()),
}
print("PROBE " + json.dumps(out), flush=True)
os._exit(0)

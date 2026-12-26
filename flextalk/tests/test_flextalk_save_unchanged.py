import importlib.util
import sys
import types
import unittest
from pathlib import Path


def load_module():
    jpype = types.ModuleType("jpype")
    jpype.JClass = lambda name: type(name, (), {})
    sys.modules.setdefault("jpype", jpype)
    sys.modules.setdefault("pyghidra", types.ModuleType("pyghidra"))
    # Stub ghidra.util.task.ConsoleTaskMonitor imported inside switch_program.
    ghidra = types.ModuleType("ghidra")
    util = types.ModuleType("ghidra.util")
    task = types.ModuleType("ghidra.util.task")
    task.ConsoleTaskMonitor = type("ConsoleTaskMonitor", (), {})
    ghidra.util = util
    util.task = task
    sys.modules.setdefault("ghidra", ghidra)
    sys.modules.setdefault("ghidra.util", util)
    sys.modules.setdefault("ghidra.util.task", task)
    cfg = types.ModuleType("instance_config")
    cfg.DEFAULT_CATEGORY = "Types"
    cfg.DEFAULT_PROGRAM_PATH = ""
    cfg.PROJECT_DIR = ""
    cfg.PROJECT_NAME = ""
    cfg.PROJECTS_FILE = "/tmp/no-projects.json"
    sys.modules.setdefault("instance_config", cfg)
    name = "flextalk_ghidra_headless_server_test"
    path = Path(__file__).resolve().parents[1] / "ghidra_headless_server.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeProgram:
    def __init__(self, changed):
        self._changed = changed
        self.released = False

    def isChanged(self):
        return self._changed

    def release(self, consumer):
        self.released = True

    def getDomainFile(self):
        return self

    def save(self, mon):
        raise AssertionError("save() should not be called for unchanged program")


class Sentinel(Exception):
    pass


class FakeProjectData:
    def getFile(self, path):
        raise Sentinel("reached open")


class FakeProject:
    def getProjectData(self):
        return FakeProjectData()


class SaveUnchangedTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        # switch_program needs JObjectClass global to be a real class
        self.mod.JObjectClass = type("JObjectClass", (), {})

    def make_api(self, changed):
        api = self.mod.GhidraAPI.__new__(self.mod.GhidraAPI)
        api._program = FakeProgram(changed)
        api._project = FakeProject()
        api._flat = object()
        api._function_manager = object()
        api._ref_manager = object()
        api._listing = object()
        api._current_program_path = "/p"
        api._write_count = 0
        calls = []
        api._do_save = lambda: calls.append("save")
        return api, calls

    def test_switch_program_skips_save_when_unchanged(self):
        api, calls = self.make_api(changed=False)
        program = api._program
        with self.assertRaises(Sentinel):
            api.switch_program("/new")
        self.assertEqual(calls, [])
        self.assertTrue(program.released)

    def test_switch_program_saves_when_changed(self):
        api, calls = self.make_api(changed=True)
        program = api._program
        with self.assertRaises(Sentinel):
            api.switch_program("/new")
        self.assertEqual(calls, ["save"])
        self.assertTrue(program.released)


if __name__ == "__main__":
    unittest.main()
import importlib.util
import sys
import types
import unittest
from pathlib import Path


def load_module():
    jpype = types.ModuleType("jpype")
    jpype.JClass = lambda name: type(name, (), {})
    sys.modules.setdefault("jpype", jpype)
    sys.modules.setdefault("pyghidra", types.ModuleType("pyghidra"))
    # Stub ghidra.util.task.ConsoleTaskMonitor imported inside switch_program.
    ghidra = types.ModuleType("ghidra")
    util = types.ModuleType("ghidra.util")
    task = types.ModuleType("ghidra.util.task")
    task.ConsoleTaskMonitor = type("ConsoleTaskMonitor", (), {})
    ghidra.util = util
    util.task = task
    sys.modules.setdefault("ghidra", ghidra)
    sys.modules.setdefault("ghidra.util", util)
    sys.modules.setdefault("ghidra.util.task", task)
    cfg = types.ModuleType("instance_config")
    cfg.DEFAULT_CATEGORY = "Types"
    cfg.DEFAULT_PROGRAM_PATH = ""
    cfg.PROJECT_DIR = ""
    cfg.PROJECT_NAME = ""
    cfg.PROJECTS_FILE = "/tmp/no-projects.json"
    sys.modules.setdefault("instance_config", cfg)
    name = "flextalk_ghidra_headless_server_test"
    path = Path(__file__).resolve().parents[1] / "ghidra_headless_server.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeProgram:
    def __init__(self, changed):
        self._changed = changed
        self.released = False

    def isChanged(self):
        return self._changed

    def release(self, consumer):
        self.released = True

    def getDomainFile(self):
        return self

    def save(self, mon):
        raise AssertionError("save() should not be called for unchanged program")


class Sentinel(Exception):
    pass


class FakeProjectData:
    def getFile(self, path):
        raise Sentinel("reached open")


class FakeProject:
    def getProjectData(self):
        return FakeProjectData()


class SaveUnchangedTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        # switch_program needs JObjectClass global to be a real class
        self.mod.JObjectClass = type("JObjectClass", (), {})

    def make_api(self, changed):
        api = self.mod.GhidraAPI.__new__(self.mod.GhidraAPI)
        api._program = FakeProgram(changed)
        api._project = FakeProject()
        api._flat = object()
        api._function_manager = object()
        api._ref_manager = object()
        api._listing = object()
        api._current_program_path = "/p"
        api._write_count = 0
        calls = []
        api._do_save = lambda: calls.append("save")
        return api, calls

    def test_switch_program_skips_save_when_unchanged(self):
        api, calls = self.make_api(changed=False)
        program = api._program
        with self.assertRaises(Sentinel):
            api.switch_program("/new")
        self.assertEqual(calls, [])
        self.assertTrue(program.released)

    def test_switch_program_saves_when_changed(self):
        api, calls = self.make_api(changed=True)
        program = api._program
        with self.assertRaises(Sentinel):
            api.switch_program("/new")
        self.assertEqual(calls, ["save"])
        self.assertTrue(program.released)


if __name__ == "__main__":
    unittest.main()

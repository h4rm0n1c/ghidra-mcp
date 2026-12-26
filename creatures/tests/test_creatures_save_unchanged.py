import importlib.util
import sys
import types
import unittest
from pathlib import Path


def load_module():
    # Stub Ghidra/PyGhidra so the server module imports without a JVM.
    jpype = types.ModuleType("jpype")
    jpype.JClass = lambda name: type(name, (), {})
    sys.modules.setdefault("jpype", jpype)
    sys.modules.setdefault("pyghidra", types.ModuleType("pyghidra"))
    # Minimal instance_config stub used by some variants; harmless if unused.
    cfg = types.ModuleType("instance_config")
    cfg.DEFAULT_CATEGORY = "Types"
    cfg.DEFAULT_PROGRAM_PATH = ""
    cfg.PROJECT_DIR = ""
    cfg.PROJECT_NAME = ""
    cfg.PROJECTS_FILE = "/tmp/no-projects.json"
    sys.modules.setdefault("instance_config", cfg)
    name = "creatures_ghidra_headless_server_test"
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


class SaveUnchangedTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()

    def make_api(self, changed):
        api = self.mod.GhidraAPI.__new__(self.mod.GhidraAPI)
        api._program = FakeProgram(changed)
        api._program_consumer = object()
        api._flat = object()
        api._function_manager = object()
        api._ref_manager = object()
        api._listing = object()
        api._current_program_path = "/p"
        calls = []
        api._do_save = lambda: calls.append("save")
        return api, calls

    def test_release_skips_save_when_unchanged(self):
        api, calls = self.make_api(changed=False)
        api._release_program()
        self.assertEqual(calls, [])
        self.assertIsNone(api._program)

    def test_release_saves_when_changed(self):
        api, calls = self.make_api(changed=True)
        api._release_program()
        self.assertEqual(calls, ["save"])
        self.assertIsNone(api._program)


if __name__ == "__main__":
    unittest.main()
import importlib.util
import sys
import types
import unittest
from pathlib import Path


def load_module():
    # Stub Ghidra/PyGhidra so the server module imports without a JVM.
    jpype = types.ModuleType("jpype")
    jpype.JClass = lambda name: type(name, (), {})
    sys.modules.setdefault("jpype", jpype)
    sys.modules.setdefault("pyghidra", types.ModuleType("pyghidra"))
    # Minimal instance_config stub used by some variants; harmless if unused.
    cfg = types.ModuleType("instance_config")
    cfg.DEFAULT_CATEGORY = "Types"
    cfg.DEFAULT_PROGRAM_PATH = ""
    cfg.PROJECT_DIR = ""
    cfg.PROJECT_NAME = ""
    cfg.PROJECTS_FILE = "/tmp/no-projects.json"
    sys.modules.setdefault("instance_config", cfg)
    name = "creatures_ghidra_headless_server_test"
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


class SaveUnchangedTests(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()

    def make_api(self, changed):
        api = self.mod.GhidraAPI.__new__(self.mod.GhidraAPI)
        api._program = FakeProgram(changed)
        api._program_consumer = object()
        api._flat = object()
        api._function_manager = object()
        api._ref_manager = object()
        api._listing = object()
        api._current_program_path = "/p"
        calls = []
        api._do_save = lambda: calls.append("save")
        return api, calls

    def test_release_skips_save_when_unchanged(self):
        api, calls = self.make_api(changed=False)
        api._release_program()
        self.assertEqual(calls, [])
        self.assertIsNone(api._program)

    def test_release_saves_when_changed(self):
        api, calls = self.make_api(changed=True)
        api._release_program()
        self.assertEqual(calls, ["save"])
        self.assertIsNone(api._program)


if __name__ == "__main__":
    unittest.main()

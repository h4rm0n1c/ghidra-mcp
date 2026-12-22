import importlib
import os
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The bridge's MCP dependency is an optional runtime dependency in this repo.
# Stub only its decorator surface so these tests exercise the real tool logic.
try:
    import mcp.server.fastmcp  # noqa: F401
except ImportError:
    mcp = types.ModuleType("mcp")
    server = types.ModuleType("mcp.server")
    fastmcp = types.ModuleType("mcp.server.fastmcp")
    class FastMCP:
        def __init__(self, *args, **kwargs): pass
        def tool(self, *args, **kwargs): return lambda fn: fn
        def resource(self, *args, **kwargs): return lambda fn: fn
    fastmcp.FastMCP = FastMCP
    sys.modules.update({"mcp": mcp, "mcp.server": server, "mcp.server.fastmcp": fastmcp})

bridge = importlib.import_module("bridge_mcp_ghidra")


class NvBridgeTests(unittest.TestCase):
    def _run_apply(self, requested="0x663ca010", previous="Prior comment", replace=False):
        raw = {"name": "_nv040294rm", "address": requested, "decompiled": "original body",
               "program": "aa" * 8}
        batches, reads = [], []
        def post(endpoint, payload, program):
            self.assertEqual(program, "aa" * 8)      # the backend refuses the write on any other file
            if endpoint == "get_comments":
                reads.append(payload["address"])
                return {"comments": {"plate": previous}}
            batches.append(payload["comments"])
            return {"status": "ok"}
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(bridge, "_nv_knowledge", return_value=object()), \
             patch.object(bridge, "_nv_get_text", return_value=raw), \
             patch.object(bridge.nv_analysis, "plate", return_value=["/* generated field note */"]), \
             patch.object(bridge, "_nv_resolve_entry", return_value={"address": "0x066829a0", "name": "_nv040294rm"}), \
             patch.object(bridge, "safe_post_json_result", side_effect=post), \
             patch.dict(os.environ, {"GHIDRA_MCP_NV_APPLY_LEDGER": os.path.join(directory, "ledger.jsonl")}):
            result = bridge.nv_apply([requested], dry_run=False, replace_existing=replace)
            with open(os.path.join(directory, "ledger.jsonl"), encoding="utf-8") as stream:
                ledger = stream.read()
        return result, batches, reads, ledger

    def test_nv_apply_uses_structured_comments_and_function_entry(self):
        result, batches, reads, ledger = self._run_apply()
        comment = batches[0][0]
        self.assertEqual(comment["address"], "0x066829a0")
        self.assertIn("Prior comment", comment["comment"])
        self.assertIn("/* generated field note */", comment["comment"])
        self.assertEqual(reads, ["0x066829a0"])
        self.assertIn('"previous_plate_comment": "Prior comment"', ledger)

    def test_nv_apply_replace_requires_explicit_flag(self):
        _, batches, _, _ = self._run_apply(replace=True)
        self.assertEqual(batches[0][0]["comment"], "/* generated field note */")

    def test_nv_opacity_rejects_oversized_input_before_decompiling(self):
        with patch.object(bridge, "_nv_get_text") as decompile:
            result = bridge.nv_opacity([f"f{i}" for i in range(11)])
        self.assertIn("limited to 10", result["error"])
        decompile.assert_not_called()

    def test_nv_opacity_ranks_failed_rows_after_measured_rows(self):
        with patch.object(bridge, "_nv_knowledge", return_value=object()), \
             patch.object(bridge.decompile_jobs, "start", side_effect=[
                 {"accepted": True, "job_id": "failed"}, {"accepted": True, "job_id": "ok"}]), \
             patch.object(bridge.nv_analysis, "wait_job", side_effect=[
                 {"error": "timeout"}, {"decompiled": "code", "name": "measured"}]), \
             patch.object(bridge.nv_analysis, "Function") as function:
            function.return_value.counts.return_value = ({"offsets": {"unknown": 4}, "calls": {}}, {})
            result = bridge.nv_opacity(["bad", "measured"])
        self.assertEqual([row["function"] for row in result["functions"]], ["measured", "bad"])

    def test_nv_opacity_wait_is_bounded_by_total_budget(self):
        with patch.object(bridge, "_nv_knowledge", return_value=object()), \
             patch.object(bridge.decompile_jobs, "start", return_value={"accepted": True, "job_id": "j"}), \
             patch.object(bridge.nv_analysis.time, "monotonic", return_value=0), \
             patch.object(bridge.nv_analysis, "wait_job", return_value={"error": "timeout"}) as wait:
            bridge.nv_opacity("f")
        self.assertEqual(wait.call_args.kwargs["timeout"], 60)

    def test_without_vbios_lab_nv_decompile_gives_the_plain_decompile_and_the_reason(self):
        with patch.object(bridge, "_NV_KNOWLEDGE", None), patch.object(bridge, "VBIOS_LAB_DIR", ""), \
             patch.object(bridge, "_nv_get_text", return_value={"name": "f", "decompiled": "int f(void)\n\n{\n}\n"}):
            text = bridge.nv_decompile(name="f")
            self.assertEqual(bridge.nv_decompile(name="f", raw=True), "int f(void)\n\n{\n}\n")
        self.assertTrue(text.startswith("int f(void)\n\n{\n}\n"))
        self.assertIn("GHIDRA_MCP_VBIOS_LAB_DIR is not set", text)

    def test_names_follow_the_program_that_gave_each_reply(self):
        """Another client may switch the backend at any time; this bridge never hears of it."""
        knowledge = bridge.nv_analysis.Knowledge.__new__(bridge.nv_analysis.Knowledge)
        knowledge.meta = {"object_sha256": "aa" * 32}
        opened = {"sha": "aa" * 32}
        def get(url, params=None, timeout=None):
            reply = types.SimpleNamespace(ok=True, headers={"X-Ghidra-Program": opened["sha"]}, encoding="")
            reply.raise_for_status = lambda: None
            reply.json = lambda: {"name": "f", "decompiled": "code of " + opened["sha"][:2], "instructions": []}
            return reply
        with patch.object(bridge, "_NV_KNOWLEDGE", knowledge), \
             patch.object(bridge, "decompile_jobs", bridge.DecompileJobs(start_wait=5)), \
             patch.object(bridge.requests, "get", side_effect=get), \
             patch.object(bridge.nv_analysis, "render_instructions", side_effect=lambda rows, names: names), \
             patch.object(bridge.nv_analysis, "render", side_effect=lambda text, *_a: "named " + text):
            self.assertEqual(bridge.nv_decompile(name="f"), "named code of aa")
            self.assertIs(bridge.disassemble_function("0x1")["instructions"], knowledge)
            opened["sha"] = "bb" * 32
            text = bridge.nv_decompile(name="f")
            self.assertTrue(text.startswith("code of bb"), text)       # neither the old code nor its names
            self.assertIn("this reply is from bbbbbbbbbbbbbbbb", text)
            self.assertIsNone(bridge.disassemble_function("0x1")["instructions"])
            self.assertIn("not used", bridge.nv_apply("f", dry_run=False)["error"])
            self.assertIn("not used", bridge.nv_opacity("f")["functions"][0]["error"])
            opened["sha"] = ""
            self.assertIn("without a recorded sha256", bridge.nv_decompile(name="f"))
            opened["sha"] = "aa" * 32
            self.assertEqual(bridge.nv_decompile(name="f"), "named code of aa")

    def test_an_annotation_failure_still_gives_the_plain_decompile(self):
        with patch.object(bridge, "_nv_knowledge", return_value=object()), \
             patch.object(bridge, "_nv_get_text", return_value={"name": "f", "decompiled": "int f(void)"}), \
             patch.object(bridge.nv_analysis, "render", side_effect=KeyError("x")):
            text = bridge.nv_decompile(name="f")
        self.assertIn("int f(void)", text)
        self.assertIn("Annotation failed", text)


if __name__ == "__main__":
    unittest.main()

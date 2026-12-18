import unittest
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nv_analysis


class FakeKnowledge:
    def gpu_children(self):
        return {"tags": {
            "ChipA": {"children": [{"gpu_offset": "0x500", "name": "Widget"}]},
            "ChipB": {"children": [{"gpu_offset": "0x500", "name": "Widget"}]},
        }}

    def callsites(self, caller):
        return {"callsites": [{"displacement": "0x48", "receiver": {"class": "Widget"}}]}

    def hal_slot(self, object_name, slot):
        return {"tags": {"ChipA": "fn_target"}}

    def register(self, address):
        return {"name": "SYNTH_REG", "address": address}

    def registers(self, addresses):
        return {str(address): {"ChipA": {"name": "SYNTH_REG"}} for address in addresses}

    def register_refs(self, caller):
        return [{"address": 0x900, "caller": caller, "helper": "fn_helper", "status": "constant"}]


class NvAnalysisTests(unittest.TestCase):
    def test_disabled_by_default(self):
        with self.assertRaisesRegex(RuntimeError, "disabled"):
            nv_analysis.VbiosKnowledge("")

    def test_resolves_child_slot_and_register_with_provenance(self):
        code = """void f(long *param_1) {
  x = *(long *)(param_1 + 0x500);
  (**(code **)(param_1 + 0x48))(x);
  REG_READ(0x00000900);
}"""
        facts, annotations = nv_analysis.facts_for(code, "f", FakeKnowledge())
        child = next(f for f in facts if f["kind"] == "objgpu_child")
        call = next(f for f in facts if f["kind"] == "indirect_call")
        register = next(f for f in facts if f["kind"] == "register")
        self.assertTrue(child["resolved"])
        self.assertEqual(child["classes_by_chip"], {"ChipA": "Widget", "ChipB": "Widget"})
        self.assertTrue(call["resolved"])
        self.assertEqual(call["bindings"][0]["function"], "fn_target")
        self.assertTrue(register["resolved"])
        self.assertTrue(all("provenance" in fact for fact in facts))
        self.assertGreater(len(annotations), 0)

    def test_opacity_counts_only_unresolved_patterns(self):
        facts = [{"kind": "objgpu_child", "offset": "0x500", "resolved": True},
                 {"kind": "indirect_call", "slot": "0x48", "resolved": False},
                 {"kind": "register", "address": "0x900", "resolved": False}]
        score = nv_analysis.opacity("*(long *)(param_1 + 0x500); param_2; REG_READ(0x900); (**(code **)(param_1 + 0x48))(0);", facts)
        self.assertEqual(score["unresolved_raw_offset_dereferences"], 0)
        self.assertEqual(score["unresolved_indirect_calls"], 1)
        self.assertEqual(score["unnamed_register_constants"], 1)
        self.assertEqual(score["untyped_receivers"], 2)

    def test_chip_disagreement_is_explicit(self):
        class Split(FakeKnowledge):
            def gpu_children(self):
                return {"tags": {"ChipA": {"children": [{"gpu_offset": "0x700", "name": "Widget"}]},
                                  "ChipB": {"children": [{"gpu_offset": "0x700", "name": "Other"}]}}}
        facts, _ = nv_analysis.facts_for("*(long *)(param_1 + 0x700)", "f", Split())
        self.assertTrue(facts[0]["chip_disagreement"])


if __name__ == "__main__":
    unittest.main()

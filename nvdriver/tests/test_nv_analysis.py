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

    def stock_fields(self, object_name, offset):
        facts = {("OBJDCB", "0x17c"): "dcb_header_version", ("OBJVBIOS", "0x510"): "dcb_header_version"}
        facts.update({("KernelFifo", "0x44c"): "capability_flag_44c",
                      ("KernelFifo", "0x44d"): "capability_flag_44d",
                      ("KernelGmmu", "0x6728"): "bHugePageSupported"})
        if object_name is None:
            candidates = {0x44c: "KernelFifo", 0x44d: "KernelFifo"}
            cls = candidates.get(int(offset, 0))
            return {"fields": ([{"object": cls, "offset": offset}] if cls else [])}
        if offset is None:
            return {"fields": [{"object": obj, "offset": off, "name": name, "evidence_tag": "D"}
                               for (obj, off), name in facts.items() if obj == object_name]}
        name = facts.get((object_name, offset))
        return {"fields": ([{"name": name, "evidence_tag": "D"}] if name else [])}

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

    def test_object_relative_field_fact_and_decompile_annotation(self):
        code = """void f(long param_1) {
  lVar1 = *(long *)(param_1 + 0x20d0);
  x = *(uint *)(lVar1 + 0x17c);
}"""
        class WithFields(FakeKnowledge):
            def gpu_children(self):
                return {"tags": {"ChipA": {"children": [{"gpu_offset": "0x20d0", "name": "OBJDCB"}]}}}
        knowledge = WithFields()
        facts, _ = nv_analysis.facts_for(code, "f", knowledge)
        field = next(f for f in facts if f.get("kind") == "object_field")
        self.assertEqual((field["object"], field["offset"], field["fields"][0]["name"]),
                         ("OBJDCB", "0x17c", "dcb_header_version"))
        annotated = nv_analysis.annotate(code, "f", knowledge)
        self.assertIn("lVar1->dcb_header_version /* dcb_header_version [D] */", annotated["decompile"])
        self.assertGreater(annotated["opacity_before"]["unresolved_object_fields"], 0)
        self.assertGreater(annotated["opacity"]["resolved_object_fields"], 0)

    def test_unique_registry_offsets_infer_untyped_parameter_receiver(self):
        code = """void f(long param_2) {
  a = *(char *)(param_2 + 0x44c);
  b = *(char *)(param_2 + 0x44d);
  c = *(char *)(param_2 + 0x452);
  d = *(char *)(param_2 + 0x453);
  e = *(char *)(param_2 + 0x454);
}"""
        facts, _ = nv_analysis.facts_for(code, "f", FakeKnowledge())
        fields = [f for f in facts if f.get("kind") == "object_field"]
        self.assertEqual({f["object"] for f in fields}, {"KernelFifo"})
        self.assertEqual({f["offset"] for f in fields if f["resolved"]}, {"0x44c", "0x44d"})
        self.assertTrue(all("[I]" in f["receiver_basis"] for f in fields))

    def test_verified_call_chain_resolves_kernel_fifo_argument(self):
        code = "x = *(char *)(param_2 + 0x44c); y = *(char *)(param_2 + 0x44d);"
        facts, _ = nv_analysis.facts_for(code, "_nv040294rm", FakeKnowledge())
        fields = [f for f in facts if f.get("kind") == "object_field" and f.get("resolved")]
        self.assertEqual({f["object"] for f in fields}, {"KernelFifo"})
        self.assertTrue(all("_nv013941rm" in f["receiver_basis"] for f in fields))

    def test_typed_field_names_count_as_resolved_registry_facts(self):
        code = """void f(KernelGmmu *pKVar2) {
  if (pKVar2->bHugePageSupported != 0) return;
}"""
        facts, _ = nv_analysis.facts_for(code, "f", FakeKnowledge())
        field = next(f for f in facts if f.get("kind") == "object_field")
        self.assertEqual((field["object"], field["offset"], field["resolved"]),
                         ("KernelGmmu", "0x6728", True))


if __name__ == "__main__":
    unittest.main()

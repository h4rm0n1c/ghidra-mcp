import unittest
import os
import sys
import tempfile
from unittest.mock import patch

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

    def test_vbioslab_path_is_appended(self):
        with tempfile.TemporaryDirectory() as root:
            os.mkdir(os.path.join(root, "vbioslab"))
            module = object()
            added_path = os.path.join(root, "vbioslab")
            with patch.object(nv_analysis.importlib, "import_module", return_value=module):
                knowledge = nv_analysis.VbiosKnowledge(root)
            self.assertEqual(sys.path[-1], added_path)
            self.assertIs(knowledge.server, module)
            sys.path.remove(added_path)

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

    def test_alias_reassignment_by_pointer_arithmetic_is_not_annotated(self):
        class DcbKnowledge(FakeKnowledge):
            def gpu_children(self):
                return {"tags": {"ChipA": {"children": [{"gpu_offset": "0x20d0", "name": "OBJDCB"}]}}}
            def stock_fields(self, object_name, offset):
                if object_name is None and offset == "0x17c":
                    return {"fields": [{"object": "OBJDCB"}]}
                return super().stock_fields(object_name, offset)
        code = """void f(long param_1) {
  lVar1 = *(long *)(param_1 + 0x20d0);
  lVar1 = lVar1 + 0x10;
  x = *(uint *)(lVar1 + 0x17c);
}"""
        facts, _ = nv_analysis.facts_for(code, "f", DcbKnowledge())
        self.assertFalse(any(f.get("kind") == "object_field" and f.get("resolved") for f in facts))

    def test_multiple_alias_definitions_are_not_annotated(self):
        class DcbKnowledge(FakeKnowledge):
            def gpu_children(self):
                return {"tags": {"ChipA": {"children": [
                    {"gpu_offset": "0x20d0", "name": "OBJDCB"},
                    {"gpu_offset": "0x20c8", "name": "OBJVBIOS"}]}}}
        code = """void f(long param_1) {
  if (c) lVar1 = *(long *)(param_1 + 0x20d0); else lVar1 = *(long *)(param_1 + 0x20c8);
  x = *(uint *)(lVar1 + 0x17c);
}"""
        facts, _ = nv_analysis.facts_for(code, "f", DcbKnowledge())
        self.assertFalse(any(f.get("kind") == "object_field" and f.get("resolved") for f in facts))

    def test_malformed_and_unnamed_records_are_reported_as_skipped(self):
        class Malformed(FakeKnowledge):
            def gpu_children(self):
                return {"tags": {"ChipA": {"children": [
                    {"gpu_offset": "0x500", "name": None},
                    {"gpu_offset": "broken", "name": "Bad"},
                    {"gpu_offset": "0x20d0", "name": "OBJDCB"}]}}}
            def stock_fields(self, object_name, offset):
                if object_name == "OBJDCB" and offset == "0x17c":
                    return {"fields": [None, {"name": None}, {"name": "dcb_header_version"}]}
                return super().stock_fields(object_name, offset)
        result = nv_analysis.annotate(
            "x = *(long *)(param_1 + 0x20d0); y = *(uint *)(x + 0x17c);", "f", Malformed())
        self.assertEqual(len(result["skipped"]), 4)
        self.assertIn("dcb_header_version", result["decompile"])

    def test_annotation_returns_structured_comment_list(self):
        result = nv_analysis.annotate("*(long *)(param_1 + 0x500);", "f", FakeKnowledge())
        self.assertTrue(result["comments"])
        self.assertTrue(result["decompile"].endswith("\n".join(result["comments"])))

    def test_plate_comment_merge_preserves_text_and_is_idempotent(self):
        original = "Prior analyst notes"
        first = nv_analysis.merge_plate_comment(original, "generated one")
        second = nv_analysis.merge_plate_comment(first, "generated two")
        self.assertTrue(second.startswith(original + "\n\n"))
        self.assertEqual(second.count(nv_analysis.PLATE_START), 1)
        self.assertIn("generated two", second)
        self.assertNotIn("generated one", second)
        self.assertEqual(nv_analysis.merge_plate_comment(original, "replacement", True), "replacement")

    def test_rm_control_requires_exact_control_id_candidate(self):
        class ControlKnowledge(FakeKnowledge):
            def control(self, value):
                return {"controls": [{"id": value, "handler": "known"}]} if value == "0x801234" else {"controls": []}
        facts, _ = nv_analysis.facts_for("x = 0x00801234; y = 0x00800000; z = 0x00801234abcd;", "f", ControlKnowledge())
        controls = [fact for fact in facts if fact["kind"] == "rm_control"]
        self.assertEqual([fact["id"] for fact in controls], ["0x801234"])

    def test_register_disagreement_is_rendered_per_chip(self):
        class SplitRegister(FakeKnowledge):
            def registers(self, addresses):
                return {str(a): {"ChipA": {"name": "REG_A"}, "ChipB": {"name": "REG_B"}} for a in addresses}
        result = nv_analysis.annotate("REG_READ(0x00000900);", "f", SplitRegister())
        self.assertTrue(any("ChipA:REG_A" in comment and "ChipB:REG_B" in comment
                            for comment in result["comments"]))


if __name__ == "__main__":
    unittest.main()

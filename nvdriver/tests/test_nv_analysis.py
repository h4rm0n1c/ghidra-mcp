import json
import os
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nv_analysis
import nv_receiver_index as index

FIELDS = '''
ROWS = [("OBJVBIOS", 0x10, "header_version", "D"), ("OBJGPU", 0x915, "IS_CONNECTED", "I"),
        ("OBJVBIOS", 0x20, "name_a", "D"), ("OBJVBIOS", 0x20, "name_b", "D")]
def lookup(object=None, offset=None, chip=None):
    return [{"object": o, "offset": hex(f), "name": n, "evidence_tag": t, "meaning": "m", "citation": "c"}
            for o, f, n, t in ROWS if o == object and (offset is None or f == int(offset, 0))]
'''


def call(target, *args, value=None, at=1):
    return (at, target, value, [(a, 0) if isinstance(a, str) else a for a in args] + [None] * (6 - len(args)))


def func(mem=(), calls=(), rets=()):
    return (0, {"mem": [(at, base, off, size, rw) for at, base, off, size, rw in mem], "calls": list(calls),
                "rets": list(rets)})


SCAN = {
    # bound in the GPU HAL: p0 is OBJGPU; passes its VBIOS child on, with a leftover value in the third register
    "root": func([(0x10, "p0", 0x20c8, 8, "r")], [call("child", "p0", "[p0+20c8]", "[p0+1f70]", at=0x14)]),
    "child": func([(0x20, "p0", 0x915, 1, "r"), (0x21, "p1", 0x10, 4, "r"), (0x22, "p1", 0x20, 4, "r"),
                   (0x23, "p1", 0x30, 4, "w"), (0x24, "?", 0x40, 4, "r")],
                  [call(None, "p0", "p1", value=("[p1+138]", 0), at=0x25),
                   call(None, "p0", "p1", value=("[p1+200]", 0), at=0x26)]),
    # called with two different classes
    "mixed": func([(0x30, "p0", 0x10, 4, "r")]),
    "caller": func((), [call("mixed", "p0"), call("mixed", "[p0+20c8]"), call("child", "p0", "[p0+20c8]")]),
}
SLOTS = {"OBJGPU": {0x2e0: {"root", "caller"}}, "OBJVBIOS": {0x138: {"_nv1rm", "hal_b"}}}

CODE = """
int child(long param_1,long param_2,int *param_3)

{
  long lVar1;

  if (*(char *)(param_1 + 0x915) != '\\0') {
    lVar1 = *(long *)(param_1 + 0x20c8);
    *(uint *)(param_2 + 0x30) = *(uint *)(param_2 + 0x10);
  }
  (**(code **)(param_2 + 0x138))(param_1,param_2);
  (**(code **)(param_2 + 0x200))(param_1,param_2);
  return *(int *)(param_3 + 0x40) + *(int *)(param_2 + 0x20);
}
"""


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        root = self.dir.name
        os.makedirs(os.path.join(root, "vbioslab"))
        with open(os.path.join(root, "vbioslab", "stock_fields.py"), "w") as f:
            f.write(FIELDS)
        self.types = index.Types(SCAN, {0x20c8: "OBJVBIOS", 0x1f70: "OBJDISP"}, SLOTS,
                                 {("root", "p0"): ("OBJGPU", "GPU HAL binding"),
                                  ("caller", "p0"): ("OBJGPU", "GPU HAL binding")})
        self.path = os.path.join(root, "index.sqlite")
        slots = {"OBJGPU": {0x2e0: {"GM107": "root", "GV100": "root"}},
                 "OBJVBIOS": {0x138: {"GM107": "_nv1rm", "GV100": "hal_b"}}}
        names = {"child": [(0x20c8, "OBJVBIOS", "GM107,GV100"), (0x1f70, "OBJDISP", "GM107,GV100")], "regref": [],
                 "regname": [], "control": [(0x20800123, "handler", "CMD_A", "ctrl:Subdevice"), (0x102, "handler_b", "CMD_B", "ctrl:Rm")],
                 "status": []}
        index.write(self.path, SCAN, self.types, slots, {"OBJGPU": "verified", "OBJVBIOS": "inferred"}, names, 0,
                    {"schema": index.SCHEMA, "vbios_lab": os.path.basename(root)})
        sys.modules.pop("stock_fields", None)
        self.knowledge = nv_analysis.Knowledge(root, self.path)
        self.addCleanup(self._forget, os.path.join(root, "vbioslab"))

    def edited(self, *statements):
        """A second reader on the index, after these changes to it."""
        db = sqlite3.connect(self.path)
        for statement in statements:
            db.execute(statement)
        db.commit()
        db.close()
        knowledge = nv_analysis.Knowledge(self.dir.name, self.path)
        self.addCleanup(knowledge.db.close)
        return knowledge

    def _forget(self, path):
        self.knowledge.db.close()
        sys.modules.pop("stock_fields", None)
        sys.path[:] = [p for p in sys.path if os.path.realpath(p) != os.path.realpath(path)]


class ReceiverTypes(Base):
    def test_a_class_that_rests_on_an_inference_says_so(self):
        # nv_receiver_index.py of this repository writes no such table; an index from a newer writer can have one.
        k = self.edited("CREATE TABLE guess(func TEXT, idx INT)",
                        "UPDATE param SET rule='inferred: a b', sure=0 WHERE func='child' AND idx=0",
                        "INSERT INTO guess VALUES('child', 0)")
        f = nv_analysis.Function(CODE, "child", k)
        self.assertIn("inferred: a b", f.chain("child", 0)[0])
        self.assertIn("not proven", f.chain("child", 0)[0])
        self.assertNotIn("not proven", f.chain("child", 1)[0])
        notes = [line for line in f.footer().split("\n") if line.startswith(("param_1:", "param_2:"))]
        self.assertEqual([("not proven" in line) for line in notes], [True, False], notes)

    def test_rules_of_a_newer_index_are_explained_or_shown_as_they_are(self):
        for rule, text in (("executed", "seen in an offline start of the driver"),
                           ("executed in a sweep", "seen when the function ran alone, offline"),
                           ("class cast", "the cast at this call names the class"),
                           ("executed: parent of the live objects", "the objects that it created offline have this parent"),
                           ("a later rule", "a later rule")):
            k = self.edited(f"UPDATE param SET rule='{rule}' WHERE func='child' AND idx=0")
            line = nv_analysis.Function(CODE, "child", k).chain("child", 0)[0]
            self.assertIn(f"child arg1 = OBJGPU: {text}", line)

    def test_the_chain_follows_the_result_of_one_call(self):
        k = self.edited("UPDATE param SET value='[R:helper#1a2b+8]' WHERE func='child' AND idx=1",
                        "INSERT INTO param VALUES('helper#1a2b', -1, 'OBJVBIOS', 'returns', 0, NULL, NULL, NULL, 0, 1)")
        chain = nv_analysis.Function(CODE, "child", k).chain("child", 1)
        self.assertEqual(len(chain), 2, chain)
        self.assertIn("helper#1a2b result = OBJVBIOS", chain[1])

    def test_class_reaches_the_callee_but_a_leftover_register_does_not(self):
        self.assertEqual(self.types.type[("child", "p0")], "OBJGPU")
        self.assertEqual(self.types.type[("child", "p1")], "OBJVBIOS")
        self.assertNotIn(("child", "p2"), self.types.type)      # child never dereferences it

    def test_a_caller_of_unknown_class_leaves_a_candidate(self):
        scan = dict(SCAN, other=func((), [call("child", "p0", "[p3+8]")]),
                    root=func([(0x10, "p0", 0x20c8, 8, "r")], [call("child", "p0", "[p0+20c8]", at=0x14)]))
        types = index.Types(scan, {0x20c8: "OBJVBIOS"}, {}, {("root", "p0"): ("OBJGPU", "GPU HAL binding")})
        self.assertEqual(types.type[("child", "p1")], "OBJVBIOS")
        self.assertNotIn(("child", "p1"), types.sure)
        self.assertIn(("child", "p1"), self.types.sure)

    def test_one_known_use_does_not_type_an_allocator(self):
        scan = dict(SCAN, alloc=func(), user=func((), [call("child", "p0", "R:alloc")]))
        types = index.Types(scan, {0x20c8: "OBJVBIOS"}, {}, {("root", "p0"): ("OBJGPU", "GPU HAL binding")})
        self.assertNotIn(("alloc", "ret"), types.type)

    def test_two_classes_for_one_parameter_give_no_class(self):
        self.assertNotIn(("mixed", "p0"), self.types.type)
        self.assertEqual(self.types.conflicts[("mixed", "p0")], {"OBJGPU": 1, "OBJVBIOS": 1})


class Annotation(Base):
    def f(self, code=CODE, name="child"):
        return nv_analysis.Function(code, name, self.knowledge)

    def test_names_are_added_and_the_raw_text_is_recoverable(self):
        text = self.f().annotated()
        self.assertEqual(nv_analysis.strip(text), CODE)
        self.assertIn("(param_1 + 0x20c8 /*@OBJVBIOS*/)", text)
        self.assertIn("(param_2 + 0x10 /*@header_version*/)", text)
        self.assertIn("param_1 + 0x915 /*@IS_CONNECTED?*/", text)          # evidence tag I
        self.assertIn("0x138 /*@OBJVBIOS: GM107 _nv1rm?, GV100 hal_b?*/", text)   # unverified binder form

    def test_counts_and_conflicts_are_explicit(self):
        f = self.f()
        count, _state = f.counts()
        self.assertEqual(dict(count["offsets"]), {"named": 2, "candidate": 2, "unnamed": 1, "unknown": 1})
        self.assertEqual(dict(count["calls"]), {"candidate": 1, "unnamed": 1})
        footer = f.footer()
        self.assertIn("CONFLICT OBJVBIOS+0x20: sources name it name_a and name_b", footer)
        self.assertIn("no field name: OBJVBIOS +0x30", footer)
        self.assertIn("+0x200", footer)

    def test_unknown_receiver_is_never_named(self):
        for code, name in ((CODE, "not_in_the_index"), (CODE.replace("long param_2", "long param_9"), "mixed")):
            text = self.f(code, name).annotated()
            self.assertNotIn("/*@", text)
        self.assertIn("conflicting votes", self.f(CODE, "mixed").detail("param_1"))

    def test_pointer_arithmetic_uses_the_element_size(self):
        site = next(s for s in self.f().sites if s.var == "param_3")
        self.assertEqual(site.off, 0x100)

    def test_a_small_constant_is_not_a_control_id(self):
        text = self.f(CODE.replace("return *", "f(0x20800123,0x102,x & 0x20800123);\n  return *")).annotated()
        self.assertIn("f(0x20800123 /*@CMD_A, handler handler*/,0x102,x & 0x20800123)", text)

    def test_a_reassigned_parameter_loses_its_class(self):
        code = CODE.replace("  if (*(char", "  param_2 = lVar1 + 8;\n  if (*(char").replace("0x10)", "0x40)")
        site = next(s for s in self.f(code).sites if s.off == 0x40)
        self.assertIsNone(site.cls)

    def test_names_from_the_database_are_not_repeated(self):
        code = "\nvoid child(OBJGPU *pGpu)\n\n{\n  pGpu->pVBIOS->field_0x10 = pGpu->field_0x30;\n  (*(code *)v->hal_a)(v);\n}\n"
        code = code.replace("{\n", "{\n  OBJVBIOS *v;\n").replace("hal_a", "_nv1rm")
        f = self.f(code)
        # the typed text hides the offsets of named members, so those are given back
        self.assertIn("pGpu->pVBIOS /*@+0x20c8*/->field_0x10 /*@header_version*/ = pGpu->field_0x30;", f.annotated())
        self.assertIn("v->_nv1rm /*@+0x138 GM107 _nv1rm?, GV100 hal_b?*/)(v)", f.annotated())
        self.assertEqual(nv_analysis.strip(f.annotated()), code)
        self.assertEqual(dict(f.counts()[0]["offsets"]), {"named": 2, "unnamed": 1})

    def test_evidence_on_request(self):
        text = nv_analysis.render(CODE, "child", self.knowledge, detail="0x30")
        self.assertIn("0x23 write 4 bytes, object p1 = OBJVBIOS", text)
        self.assertIn("written in 1 functions on an established OBJVBIOS: child", text)
        self.assertIn("root passes [p0+20c8] at 0x14", nv_analysis.render(CODE, "child", self.knowledge, detail="param_2"))

    def test_partial_output_says_so(self):
        self.assertRegex(nv_analysis.render(CODE, "child", self.knowledge, lines="0x138"), r"shown: \d+ of \d+ lines")
        big = CODE.replace("  long lVar1;\n", "  long lVar1;\n" + "  /* filler */\n" * 5000)
        self.assertIn("TRUNCATED: lines 1-", nv_analysis.render(big, "child", self.knowledge))

    def test_missing_knowledge_is_named(self):
        for lab, path, reason in (("", self.path, "disabled"), ("/nonexistent", self.path, "not a vbios-lab checkout"),
                                  (self.dir.name, "/nonexistent", "no receiver index")):
            with self.assertRaisesRegex(RuntimeError, reason):
                nv_analysis.Knowledge(lab, path)


class Disassembly(Base):
    def test_compact_lines_name_calls_and_fields(self):
        rows = [{"address": "00000021", "mnemonic": "MOV", "operands": "EAX, dword ptr [RSI + 0x10]", "match": True},
                {"address": "00000025", "mnemonic": "CALL", "operands": "0x99", "target": "__x86_indirect_thunk_rax",
                 "via": "qword ptr [RSI + 0x138] @00000022"}]
        text = nv_analysis.render_instructions(rows, self.knowledge).split("\n")
        self.assertEqual(text[0], "> 00000021 MOV EAX, dword ptr [RSI + 0x10] ; OBJVBIOS+0x10 header_version")
        self.assertIn("<- qword ptr [RSI + 0x138]", text[1])
        self.assertIn("OBJVBIOS slot 0x138: GM107 _nv1rm?, GV100 hal_b?", text[1])


class PlateComment(unittest.TestCase):
    def test_merge_preserves_text_and_is_idempotent(self):
        original = "Prior analyst notes"
        first = nv_analysis.merge_plate_comment(original, "generated one")
        second = nv_analysis.merge_plate_comment(first, "generated two")
        self.assertTrue(second.startswith(original + "\n\n"))
        self.assertEqual(second.count(nv_analysis.PLATE_START), 1)
        self.assertIn("generated two", second)
        self.assertNotIn("generated one", second)
        self.assertEqual(nv_analysis.merge_plate_comment(original, "replacement", True), "replacement")


try:
    import capstone  # noqa: F401
except ImportError:
    capstone = None


@unittest.skipUnless(capstone, "capstone is not installed")
class Scan(unittest.TestCase):
    def scan(self, code, relocs=None):
        from nv_receiver_scan import Scanner
        return Scanner().scan(bytes.fromhex(code.replace(" ", "")), 0, relocs or {})

    def test_child_load_through_a_saved_register_and_a_thunk_call(self):
        # push rbx; mov rbx,rdi; mov rsi,[rdi+0x20c8]; mov rax,[rsi+0x138]; mov rdi,rbx; call thunk; pop rbx; ret
        out = self.scan("53 4889fb 488bb7c8200000 488b8638010000 4889df e800000000 5b c3",
                        {0x16: "__x86_indirect_thunk_rax"})
        self.assertIn((4, "p0", 0x20c8, 8, "r"), out["mem"])
        addr, symbol, value, args = out["calls"][0]
        self.assertEqual((addr, symbol, value, args[:2]),
                         (0x15, None, ("[[p0+20c8]+138]", 0), [("p0", 0), ("[p0+20c8]", 0)]))

    def test_paths_that_disagree_make_the_value_unknown(self):
        # test edx,edx; je +3; mov rdi,rsi; mov eax,[rdi+0x10]; ret
        out = self.scan("85d2 7403 4889f7 8b4710 c3")
        self.assertEqual(out["mem"], [(7, "?", 0x10, 4, "r")])




class Threads(Base):
    def test_parallel_lookups_never_mix_their_rows(self):
        """The read-only bridge runs calls in threads; without a lock rows of another query came back."""
        from concurrent.futures import ThreadPoolExecutor
        k = nv_analysis.Knowledge(self.dir.name, self.path)
        ask = [lambda: k.targets("OBJVBIOS", 0x138), lambda: k.targets("OBJGPU", 0x2e0), lambda: k.param("child", 1),
               lambda: k.rows("SELECT func, idx FROM param ORDER BY func, idx"), lambda: k.targets("OBJGPU", 1)]
        want = [f() for f in ask]
        with ThreadPoolExecutor(16) as pool:
            got = list(pool.map(lambda i: ask[i % len(ask)]() == want[i % len(ask)], range(20000)))
        self.assertTrue(all(got), f"{got.count(False)} of {len(got)} lookups differ")


if __name__ == "__main__":
    unittest.main()

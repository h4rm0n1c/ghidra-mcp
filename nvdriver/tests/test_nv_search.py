"""Driver-wide search: the builder on small machine-code functions, the queries on what it wrote."""
import asyncio
import importlib.util
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nv_insn_index as builder
import nv_search
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_nv_bridge_analysis
bridge = test_nv_bridge_analysis.bridge

BASE = 0x1000


def rel(*parts):
    """Machine code from hex strings; a tuple (symbol, kind) is a 4-byte relocated field."""
    code, fields = b"", {}
    for part in parts:
        if isinstance(part, tuple):
            fields[len(code)] = part
            code += bytes(4)
        else:
            code += bytes.fromhex(part.replace(" ", ""))
    return code, fields


CALL, JMP, PC, ABS = "e8", "e9", 2, 11
CODE = {
    # rsi is Clock. One arm of a branch takes &obj->rec (+0x1050), the other passes NULL; they meet before the call.
    "take": rel("85d2", "7409", "488d8e50100000", "eb02", "31c9", CALL, ("write", PC), "c3"),
    # rcx is the record: writes +0x40 (4 bytes), clears 8 bytes at +0x3c, and tail-calls with the pointer moved on
    "write": rel("894140", "48c7413c00000000", "4883c110", JMP, ("deep", PC)),
    "deep": rel("8b4130", "c3"),                                              # record+0x10+0x30 is the same field
    "direct": rel("8b8690100000", "48c7c7", ("data", ABS), "8b048504af1000", "ba04701300", "c3"),
    "getter": rel("488d8650100000", "c3"),                                    # returns &obj->rec
    "user": rel("53", "4889f3", CALL, ("getter", PC), "c7404001000000", "5b", "c3"),
    "store": rel("488d8650100000", "488907", "c3"),                           # keeps the pointer: cannot be followed
    "virtual": rel("488d9650100000", "488b8628020000", "ffd0", "c3"),         # call [obj+0x228]
    "unknown": rel("488d9650100000", "488b07", "ffd0", "c3"),                 # call target not known
    "hal_a": rel("8b4240", "c3"),
    "stranger": rel("8b8790100000", "c3"),                                    # same displacement, object not known
}


@unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone is not installed")
class SearchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.dir.cleanup)
        text, functions, starts = b"", {}, {}
        for name, (code, _fields) in CODE.items():
            text += b"\xcc" * (-len(text) % 16)
            starts[name] = len(text)
            functions[(len(text), len(code))] = name
            text += code
        at = {v: k for k, v in starts.items()}
        relocs, kinds = {}, {}
        for name, (_code, fields) in CODE.items():
            for off, (symbol, kind) in fields.items():
                where = starts[name] + off
                kinds[where] = kind
                relocs[where] = lambda tail, s=symbol: (s, starts.get(s))
        cls.starts = {k: v + BASE for k, v in starts.items()}
        cls.receivers = sqlite3.connect(":memory:")
        cls.receivers.executescript("""
            CREATE TABLE meta(key, value); INSERT INTO meta VALUES('resource_offsets','{}');
            CREATE TABLE param(func, idx, class, sure); CREATE TABLE child(off, class); CREATE TABLE form(class, status);
            CREATE TABLE hal(class, slot, chip, func); INSERT INTO form VALUES('Clock','verified');
            INSERT INTO hal VALUES('Clock',0x228,'GM107','hal_a'),('Clock',0x228,'GV100','hal_a');
            CREATE TABLE icall(func, at, class, slot, base, sure);
            INSERT INTO icall VALUES('virtual',0x5000,'Clock',0x228,'p1',0),('direct',0x4000,'Clock',0x228,'p1',1),
                ('user',0x6000,NULL,0x228,'p1',0),('user',0x7000,'Clock',0x230,'p1',1);""")
        cls.receivers.executemany("INSERT INTO param VALUES(?,1,'Clock',?)",
                                  [(n, n != "virtual") for n in ("take", "direct", "getter", "user", "store", "virtual", "unknown")])
        cls.facts = builder.scan(text, relocs, kinds, functions, at, BASE, 1)
        cls.path = os.path.join(cls.dir.name, "i.sqlite")
        cls.meta = builder.write(cls.path, cls.facts, cls.receivers, BASE, {"object": "o 1.2", "object_sha256": "aa" * 32},
                                 [("take", "methods", 0x28, 0x20800123), ("store", "vtable", 8, None)])
        cls.index = nv_search.Index(cls.path)

    def find(self, value="", **kw):
        return nv_search.search(self.index, value, **kw)

    def test_field_writers_through_a_pointer_that_only_one_branch_takes(self):
        text = self.find("Clock+0x1090", kind="write")
        self.assertIn("0 direct accesses", text)
        self.assertIn("write: when called as below, argument 4 (rcx) points to Clock+0x1050, inside the object; +0x40 from there is the field", text)
        self.assertIn("dword ptr [rcx + 0x40], eax   ; write", text)
        self.assertIn("8 bytes from 0x4 before the field", text)            # the wide clear covers it
        self.assertIn(f"by take {self.starts['take'] + 0xf:#x} on some path", text)
        self.assertNotIn("deep:", text)                                     # it only reads
        self.assertIn("user: when called as below, the result of getter points to Clock+0x1050", text)

    def test_field_readers_follow_a_moved_pointer_and_a_hal_slot(self):
        text = self.find("clock+0x1090", kind="read")
        self.assertIn("deep: when called as below, argument 4 (rcx) points to Clock+0x1060, inside the object; +0x30 from there is the field", text)
        self.assertIn("<- take", text)
        self.assertIn("hal_a [Clock HAL +0x228: GM107-GV100]: when called as below, argument 3 (rdx) points to Clock+0x1050", text)
        self.assertIn("(Clock HAL +0x228?)", text)                          # the receiver is only a candidate
        self.assertIn("1 direct accesses in 1 functions", text)

    def test_what_cannot_be_followed_is_listed(self):
        text = self.find("Clock+0x1090")
        self.assertIn("a pointer 0x40 before the field is stored", text)
        self.assertRegex(text, r"unknown 0x\w+  call rax: argument 3 points 0x40 before the field, call target not known")
        self.assertIn("Object not known: 1 more accesses at +0x1090 in 1 functions", text)
        self.assertIn("Not covered at all: pointers passed on the stack", text)

    def test_depth_limit_is_reported(self):
        text = self.find("Clock+0x1090", kind="read", depth=1)
        self.assertNotIn("deep:", text)
        self.assertIn("1 calls lie beyond depth 1 and were not followed", text)

    def test_neighbouring_field_is_not_a_hit(self):
        text = self.find("Clock+0x1094")
        self.assertIn("0 direct accesses in 0 functions, 0 through", text)
        self.assertIn("0 direct accesses", self.find("Clock+0x1098", kind="write"))

    def test_values_ranges_and_kinds(self):
        self.assertIn("mov edx, 0x137004", self.find("0x137004"))
        self.assertTrue(self.find("0x137005").startswith("0 instructions in 0 functions"))
        self.assertIn("lea rdx, [rsi + 0x1050]   ; Clock+0x1050", self.find("0x1000..0x1100", kind="lea", function="unknown"))
        self.assertTrue(self.find("0x1050", kind="read").startswith("0 instructions"))
        self.assertIn("[rax*4 + 0x10af04]", self.find("0x10af04"))           # a register array has no base register
        self.assertIn("2 instructions in 2 functions", self.find("0x1090", kind="read"))
        self.assertIn("1 instructions in 1 functions", self.find("0x1090", cls="Clock"))

    def test_relocated_fields_show_the_symbol_and_never_match_their_placeholder(self):
        text = self.find(function="direct", pattern="data")
        self.assertIn("; data", text)
        self.assertNotIn("direct", self.find("0x0", kind="imm"))

    def test_function_name_gives_callers(self):
        text = self.find("write")
        self.assertIn(f"{self.starts['take'] + 0xf:#x}  call write", text)
        self.assertTrue(text.startswith("1 instructions"))
        self.assertIn("jmp deep", self.find("deep", kind="call"))            # a tail call is a call

    def test_function_name_gives_calls_through_its_hal_slot(self):
        text = self.find("hal_a")
        self.assertIn("Clock HAL slot 0x228, 2 known calls", text)
        self.assertIn("  direct 0x4000\n  virtual 0x5000 ?\n  1 more calls use slot 0x228", text)
        self.assertNotIn("0x7000", text)
        self.assertNotIn("HAL slot", self.find("write"))

    def test_paths_up_end_at_a_control_and_mark_candidate_steps(self):
        text = self.find("deep", kind="callers")
        self.assertIn(f"static  [named symbol, RM control 0x20800123] take {self.starts['take'] + 0xf:#x} -> write ", text)
        self.assertRegex(text, r"\[named symbol\] write 0x[0-9a-f]+ -> deep\n")
        text = self.find("hal_a", kind="callers")
        self.assertIn("static  [named symbol] direct 0x4000 (Clock HAL +0x228) -> hal_a", text)
        self.assertIn("candidate  [named symbol] virtual 0x5000 (Clock HAL +0x228?) -> hal_a", text)
        self.assertIn("NOT followed: calls through the same slot number on an object of unknown class (hal_a 1)", text)
        with self.assertRaisesRegex(nv_search.SearchError, "needs value=FUNCTION"):
            self.find("deep", kind="callers", function="take")

    def test_callers_agree_with_a_walk_for_each_chip(self):
        """Independent of callers(): plain reachability on one chip at a time, then the union."""
        with self.index.open() as q:
            for (name,) in q.rows("SELECT name FROM func WHERE name!=''"):
                want = set()
                for chip in self.index.chips:
                    todo, seen = [name], set()
                    while todo:
                        func = todo.pop()
                        if func in seen:
                            continue
                        seen.add(func)
                        edges, _unknown, installed = q.edges(func)
                        up = [e for e in edges if e[3] is None or chip in e[3]]
                        if q.held(func) or not func.startswith("_nv") or not up and (not installed or chip in installed):
                            want.add(func)
                        todo += [e[0] for e in up]
                text = self.find(name, kind="callers", limit=200)
                got = {line.split("] ", 1)[1].split()[0] for line in text.split("\n") if line.startswith(("static  [", "candidate  ["))}
                self.assertEqual(want, got, name)

    def test_function_name_gives_the_tables_that_hold_it(self):
        self.assertIn("In data tables, 1: RM control 0x20800123", self.find("take"))
        self.assertIn("In data tables, 1: table vtable+0x8", self.find("store"))

    def test_paging_covers_everything_once(self):
        whole = [l for l in self.find(mnemonic="mov", limit=200).splitlines() if l.startswith("  0x")]
        pages = []
        for offset in range(0, len(whole), 3):
            pages += [l for l in self.find(mnemonic="mov", limit=3, offset=offset).splitlines() if l.startswith("  0x")]
        self.assertEqual(pages, whole)
        self.assertGreater(len(whole), 6)

    def test_bad_requests_say_why(self):
        for kw, reason in ((dict(), "give a value"), (dict(pattern="(a+)+$"), "repeat inside a repeat"), (dict(pattern="["), "not a regular"),
                           (dict(value="Clok+0x10"), "similar: Clock"), (dict(value="nothing"), "no function"),
                           (dict(value="0x20..0x10"), "empty range"), (dict(kind="write", pattern="x"), "kind needs a value"),
                           (dict(value="0x10", kind="touch"), "kind must be"), (dict(pattern=r"(a)\1"), "back reference"),
                           (dict(value="0x1" + "0" * 16), "64 bits"), (dict(mnemonic="mov", offset=-1), "offset")):
            with self.subTest(kw), self.assertRaisesRegex(nv_search.SearchError, reason):
                self.find(**kw)

    def test_pattern_and_names_are_data_not_sql(self):
        for text in ("' OR 1=1 --", "x'; DROP TABLE insn; --"):
            self.assertTrue(self.find(pattern=text).startswith("0 instructions"))
            with self.assertRaises(nv_search.SearchError):
                self.find(text)

    def test_reply_names_its_object_and_warns_about_another_open_program(self):
        self.assertIn("driver file o 1.2 sha256 aaaaaaaaaaaaaaaa", self.find("0x137004"))
        self.assertNotIn("WARNING", self.find("0x137004", program="aa" * 8))
        self.assertIn("WARNING: Ghidra last answered for another file (sha256 bbbb", self.find("0x137004", program="bb" * 8))

    def test_an_index_with_another_schema_is_refused(self):
        path = os.path.join(self.dir.name, "old.sqlite")
        with patch.object(builder, "SCHEMA", 99):
            builder.write(path, self.facts, self.receivers, BASE, {"object": "o", "object_sha256": "aa"})
        with self.assertRaisesRegex(nv_search.SearchError, "schema 99"):
            nv_search.Index(path)

    def test_bridge_tool_needs_no_backend_and_does_not_block_other_requests(self):
        ran, release = threading.Event(), threading.Event()
        def slow(*_a, **_k):
            ran.set()
            release.wait(10)
            return "slow"
        async def go():
            first = asyncio.create_task(bridge.nv_search(value="0x137004"))
            await asyncio.to_thread(ran.wait, 10)
            release.set()                                                    # reached only if the loop stayed free
            return await first
        with patch.object(bridge, "NV_SEARCH_INDEX", self.path), patch.object(bridge, "_NV_SEARCH", None), \
             patch.object(bridge.requests, "get", side_effect=AssertionError("backend used")), \
             patch.object(bridge.requests, "post", side_effect=AssertionError("backend used")), \
             patch.object(bridge.decompile_jobs, "busy", side_effect=AssertionError("queue used")):
            self.assertIn("0x137004", asyncio.run(bridge.nv_search(value="0x137004")))
            with patch.object(bridge.driver_search, "search", side_effect=slow):
                self.assertEqual(asyncio.run(go()), "slow")

    def test_bridge_tool_without_an_index_gives_the_reason(self):
        with patch.object(bridge, "NV_SEARCH_INDEX", "/nonexistent/i"), patch.object(bridge, "_NV_SEARCH", None):
            self.assertIn("error: driver-wide search is not available", asyncio.run(bridge.nv_search(value="0x1")))


if __name__ == "__main__":
    unittest.main()

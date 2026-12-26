#!/usr/bin/env python3
"""Build the driver-wide instruction index: every instruction, constant and pointer flow of the stock object.

    python3 nv_insn_index.py --vbios-lab DIR --receivers nv-receivers.sqlite --out FILE.sqlite [--jobs N]

Needs capstone and the vbios-lab checkout, like nv_receiver_index.py, whose classes it reuses. Run it once per stock
object, outside the MCP bridge; nv_search.py only reads the result.

Pointer flow is a MAY analysis over the disassembly: a register or stack slot holds the set of values it can have on
some path ("p1+0x1050", or unknown on another path), so `lea r15,[obj+K]` in one arm of a switch still reaches the call
behind the join. nv_receiver_scan.py keeps only what holds on every path. A set of more than MAX_VALUES is given up
("TOP") and the function is recorded in `gap` if its analysis did not converge.
"""
import argparse
import bisect
import collections
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
from multiprocessing import Pool
from pathlib import Path

from nv_receiver_index import RET, split_load, ROOT_PARAM

SCHEMA = 3
MAX_VALUES = 12
MAX_VISITS = 60
UNKNOWN = frozenset([None])
TOP = frozenset(["TOP"])
FRAMES = ("S", "T")
_JOB = {}


def to_sql(value):
    """An unsigned 64-bit constant as SQLite's signed integer."""
    value &= (1 << 64) - 1
    return value - (1 << 64) if value >> 63 else value


def join(a, b):
    if a == TOP or b == TOP or len(a | b) > MAX_VALUES + 1:
        return TOP
    return a | b


def known(values):
    return [v for v in values if v is not None and v != "TOP"]


def make_flow():
    """The class is made here because it needs capstone, which the bridge does not have."""
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
    from nv_receiver_scan import ARGS, CALLER_SAVED, MAX_BASE, PLAIN, _WIDE, Scanner

    class Flow(Scanner):
        """Values are sets here. Blocks, branches and symbols are the Scanner's."""

        def flow(self, ins, start, relocs):
            self.relocs = relocs
            blocks, succ, order = self._blocks(ins, start)
            entry = {reg: frozenset([("p%d" % i, 0)]) for i, reg in enumerate(ARGS)}
            entry.update(rbp=frozenset([("S", 0)]), rsp=frozenset([("T", 0)]))
            states, work, visits, stuck = {start: entry}, [start], collections.Counter(), False
            while work:
                addr = work.pop()
                visits[addr] += 1
                if visits[addr] > MAX_VISITS:
                    stuck = True
                    continue
                state = dict(states[addr])
                for i in blocks[addr]:
                    self._one(i, state, None)
                for s in succ[addr]:
                    old = states.get(s)
                    if old is None:
                        new = dict(state)
                    else:
                        new = {k: join(old.get(k, UNKNOWN), state.get(k, UNKNOWN)) for k in old.keys() | state.keys()}
                        new = {k: v for k, v in new.items() if v != UNKNOWN}
                    if new != old:
                        states[s] = new
                        work.append(s)
            out = {"mem": [], "args": [], "calls": [], "esc": [], "gaps": []}
            if stuck:
                out["gaps"].append("pointer flow did not converge")
            missed = [a for a in order if a not in states and any("nop" not in i.mnemonic for i in blocks[a])]
            if missed:
                out["gaps"].append("%d of %d blocks not reached" % (len(missed), len(order)))
            for addr in order:
                if addr in states:
                    state = dict(states[addr])
                    for i in blocks[addr]:
                        self._one(i, state, out)
            return out

        @staticmethod
        def _refs(i, mem, state):
            """[(base, offset, indexed)], and whether that is the only possibility."""
            if not mem.base or (mem.index and mem.scale != 8):
                return [], False
            values = state.get(i.reg_name(mem.base), UNKNOWN)
            return [(v[0], v[1] + mem.disp, bool(mem.index)) for v in known(values)], len(values) == 1

        def _slot(self, i, mem, state):
            refs, only = self._refs(i, mem, state)
            return refs[0][:2] if only and refs and refs[0][0] in FRAMES and not refs[0][2] else None

        def _read(self, i, mem, state):
            slot = self._slot(i, mem, state)
            if slot:
                return state.get(slot, UNKNOWN)
            refs, only = self._refs(i, mem, state)
            out = set() if only else {None}
            for base, off, indexed in refs:
                text = "[%s%+x%s]" % (base, off, "*8" if indexed else "")
                out.add((text, 0) if base not in FRAMES and len(text) <= MAX_BASE else None)
            return frozenset(out) or UNKNOWN

        @staticmethod
        def _put(state, key, values):
            if key is None:
                return
            if values == UNKNOWN:
                state.pop(key, None)
            else:
                state[key] = values

        def _write_slot(self, state, slot, values, size):
            for delta in range(-7, max(size, 1)):
                if delta:
                    state.pop((slot[0], slot[1] + delta), None)
            self._put(state, slot, values)

        def _one(self, i, state, out):
            m, ops = i.mnemonic.removeprefix("notrack "), i.operands
            if out is not None and m not in ("lea", "nop", "endbr64"):
                for op in ops:
                    if op.type == X86_OP_MEM:
                        refs, only = self._refs(i, op.mem, state)
                        rw = ("w" if op.access & 2 else "") + ("r" if op.access & 1 else "")
                        for base, off, indexed in refs:
                            if base not in FRAMES:
                                out["mem"].append((i.address, base, off, op.size, rw, int(only and not indexed)))
                        if not only and op.mem.base and op.mem.disp and i.reg_name(op.mem.base) != "rip":
                            out["mem"].append((i.address, "?", op.mem.disp, op.size, rw, 0))
            if m in ("call", "jmp") and ops:
                return self._leave(i, m, ops[0], state, out)
            if m == "ret":
                if out is not None:
                    self._escape(i, state.get("rax", UNKNOWN), "returned", out)
                return
            if m[0] == "j":
                return
            reg = _WIDE.get(i.reg_name(ops[0].reg)) if ops and ops[0].type == X86_OP_REG else None
            if m in ("push", "pop"):
                sp = state.get("rsp", UNKNOWN)
                sp = next(iter(sp)) if len(sp) == 1 and known(sp) else None
                if m == "push" and sp:
                    sp = (sp[0], sp[1] - 8)
                    self._write_slot(state, sp, state.get(reg, UNKNOWN) if reg else UNKNOWN, 8)
                    state["rsp"] = frozenset([sp])
                elif m == "pop":
                    self._put(state, reg, state.get(sp, UNKNOWN) if sp else UNKNOWN)
                    if sp:
                        state["rsp"] = frozenset([(sp[0], sp[1] + 8)])
                return
            if len(ops) == 2 and reg:
                src, size = ops[1], ops[0].size
                if m == "mov" and size == 8 and src.type in (X86_OP_REG, X86_OP_MEM):
                    return self._put(state, reg, state.get(i.reg_name(src.reg), UNKNOWN) if src.type == X86_OP_REG
                                     else self._read(i, src.mem, state))
                if m == "lea" and size == 8:
                    refs, only = self._refs(i, src.mem, state)
                    if out is not None:
                        out["mem"] += [(i.address, r[0], r[1], 8, "a", int(only)) for r in refs if r[0] not in FRAMES and not r[2]]
                    return self._put(state, reg, frozenset([None if r[2] else r[:2] for r in refs] +
                                                           ([] if only else [None])) or UNKNOWN)
                if m.startswith("cmov") and size == 8 and src.type in (X86_OP_REG, X86_OP_MEM):
                    new = state.get(i.reg_name(src.reg), UNKNOWN) if src.type == X86_OP_REG else self._read(i, src.mem, state)
                    return self._put(state, reg, join(state.get(reg, UNKNOWN), new))
                if m in ("add", "sub") and size == 8 and src.type == X86_OP_IMM:
                    step = src.imm if m == "add" else -src.imm
                    return self._put(state, reg, frozenset((v[0], v[1] + step) if isinstance(v, tuple) else v
                                                           for v in state.get(reg, UNKNOWN)))
            if ops and ops[0].type == X86_OP_MEM and ops[0].access & 2:
                value = state.get(i.reg_name(ops[1].reg), UNKNOWN) \
                    if m == "mov" and ops[0].size == 8 and ops[1].type == X86_OP_REG else UNKNOWN
                slot = self._slot(i, ops[0].mem, state)
                if slot:
                    self._write_slot(state, slot, value, ops[0].size)
                elif out is not None:
                    self._escape(i, value, "stored", out)
            if m in PLAIN or m.startswith(("set", "cmov")):
                if reg and ops[0].access & 2:
                    state.pop(reg, None)
                return
            for r in i.regs_access()[1]:
                state.pop(_WIDE.get(i.reg_name(r)), None)

        @staticmethod
        def _escape(i, values, how, out):
            out["esc"] += [(i.address, how, v[0], v[1], int(len(values) == 1)) for v in known(values) if v[0] not in FRAMES and v[1]]

        def _leave(self, i, m, op, state, out):
            symbol, values = self._symbol(i) if op.type == X86_OP_IMM else None, UNKNOWN
            if op.type == X86_OP_REG:
                values = state.get(i.reg_name(op.reg), UNKNOWN)
            elif op.type == X86_OP_MEM:
                values = self._read(i, op.mem, state)
            elif symbol and symbol.startswith("__x86_indirect_thunk_"):
                values, symbol = state.get(symbol.rsplit("_", 1)[-1], UNKNOWN), None
            elif symbol is None and m == "jmp":
                return
            if out is not None:
                out["calls"].append((i.address, symbol, [v[0] for v in known(values) if v[1] == 0 and v[0][0] == "["],
                                     int(len(values) == 1)))
                for k, reg in enumerate(ARGS):
                    held = state.get(reg, UNKNOWN)
                    out["args"] += [(i.address, k, v[0], v[1], int(len(held) == 1)) for v in known(held)
                                    if v[0] not in FRAMES]
            if m == "jmp":
                return
            low = [v[1] for r in ARGS for v in known(state.get(r, ())) if v[0] == "S"]
            if low:                  # the callee may write the frame slots it was given
                for key in [k for k in state if isinstance(k, tuple) and k[0] == "S" and k[1] >= min(low)]:
                    state[key] = join(state[key], UNKNOWN)
            for r in CALLER_SAVED:
                state.pop(r, None)
            if symbol:
                state["rax"] = frozenset([("R:" + symbol, 0)])

    return Flow


def describe(i, relocs, targets, base):
    """(operand text, [(value, kind, width)]) of one instruction. A relocated field has the symbol, not its 0 or addend;
    kinds: r, w, rw (memory displacement), lea, imm, call (call, tail jump), jmp (branch inside the function)."""
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM
    text, values, notes = i.op_str, [], []
    end = i.address + i.size
    at = {f: relocs.get(i.address + f) for f in (i.disp_offset, i.imm_offset) if f}
    m = i.mnemonic.removeprefix("notrack ")
    branch = m == "call" or m[0] == "j"
    if branch and i.operands and i.operands[0].type == X86_OP_IMM:
        found = relocs.get(end - 4)
        if found:
            name, address = found(4)
            return name, [(address + base, "call", 8)] if address is not None else []
        target = i.operands[0].imm
        return targets.get(target, hex(target + base)), [(target + base, "call" if m == "call" else "jmp", 8)]
    for op in i.operands:
        if op.type == X86_OP_MEM:
            kind = "call" if branch else "lea" if m == "lea" else ("r" if op.access & 1 else "") + ("w" if op.access & 2 else "")
            kind = {"rw": "rw", "": "r"}.get(kind, kind)
            found = at.get(i.disp_offset) if i.disp_offset else None
            if found:
                name, address = found(end - i.address - i.disp_offset if i.reg_name(op.mem.base) == "rip" else 0)
                notes.append(name)
                if address is not None:
                    values.append((address + base, kind, op.size))
            elif i.disp_offset:
                values.append((op.mem.disp, kind, op.size))
        elif op.type == X86_OP_IMM:
            found = at.get(i.imm_offset) if i.imm_offset else None
            if found:
                name, address = found(0)
                notes.append(name)
                if address is not None:
                    values.append((address + base, "imm", op.size))
            else:
                values.append((op.imm & ((1 << 8 * op.size) - 1), "imm", op.size))
    return text + ("  ; " + ", ".join(notes) if notes else ""), values


def _index_chunk(chunk):
    if "flow" not in _JOB:
        _JOB["flow"] = make_flow()()
    flow, text, keys, relocs, base = _JOB["flow"], _JOB["text"], _JOB["keys"], _JOB["relocs"], _JOB["base"]
    out = []
    for start, size, name in chunk:
        ins = list(flow.md.disasm(text[start:start + size], start))
        fields = keys[bisect.bisect_left(keys, start):bisect.bisect_left(keys, start + size)]
        near = {k: relocs[k] for k in fields}
        rows = []
        for i in ins:
            if "nop" not in i.mnemonic:
                rows.append((i.address, i.mnemonic, *describe(i, near, _JOB["at"], base)))
        covered = ins[-1].address + ins[-1].size - start if ins else 0
        facts = flow.flow(ins, start, {k: near[k](4)[0] for k in fields if _JOB["kinds"][k] in (2, 4)}) if ins and name else \
            {"mem": [], "args": [], "calls": [], "esc": [], "gaps": []}
        if covered < size:
            facts["gaps"].append("disassembly stopped %d of %d bytes in" % (covered, size))
        out.append((name, start, size, rows, facts))
    return out


def load_object(path):
    from _pf_hal_channel_elf import parse_elf64_rm_object
    elf = parse_elf64_rm_object(Path(path), verify_digest=False)
    index, _ = elf["sections"][".text"]
    sections = {i: n for n, (i, _h) in elf["sections"].items()}
    functions = {}
    for s in elf["symbols"]:
        if s["name"] and s["st_type"] == 2 and s["st_shndx"] == index and s["st_size"]:
            key = (s["st_value"], s["st_size"])
            if key not in functions or s["name"].startswith("_nv"):
                functions[key] = s["name"]
    at = {start: name for (start, _size), name in functions.items()}

    def resolver(symbol, addend, pc):
        def resolve(tail):
            """(shown name, .text offset or None); tail: bytes from the field to the end of a pc-relative instruction."""
            extra = addend + (tail if pc else 0)
            if symbol["st_shndx"] == index:
                offset = symbol["st_value"] + extra
                return at.get(offset) or ((symbol["name"] or ".text") + "%+#x" % extra), offset
            name = symbol["name"] or sections.get(symbol["st_shndx"], "?")
            return name + ("%+#x" % extra if extra else ""), None
        return resolve

    relocs, kinds = {}, {}
    for off, sym, kind, addend in elf["iter_relocations"](".rela.text"):
        relocs[off], kinds[off] = resolver(elf["symbols"][sym], addend, kind in (2, 4)), kind
    return elf["section_bytes"](".text"), relocs, kinds, functions, at


def table_refs(path, at):
    """(function, symbol that holds the pointer, offset in it, RM control id or None) of every function pointer in data."""
    from _pf_hal_channel_elf import parse_elf64_rm_object
    elf = parse_elf64_rm_object(Path(path), verify_digest=False)
    code, out, tables = elf["sections"][".text"][0], [], {elf["sections"][n][0] for n in (".rodata", ".data")}
    for section in (".rodata", ".data"):
        body, number = elf["section_bytes"](section), elf["sections"][section][0]
        owners = sorted((s["st_value"], s["st_size"], s["name"]) for s in elf["symbols"]
                        if s["st_shndx"] == number and s["st_type"] == 1 and s["st_size"])
        starts = [o[0] for o in owners]
        fields = {off: (elf["symbols"][sym], add) for off, sym, kind, add in elf["iter_relocations"](".rela" + section)
                  if kind == 1}                 # R_X86_64_64
        for off, (sym, add) in sorted(fields.items()):
            func = at.get(sym["st_value"] + add) if sym["st_shndx"] == code else None
            if not func:
                continue
            i = bisect.bisect_right(starts, off) - 1
            held = i >= 0 and off < starts[i] + owners[i][1]
            # NVOC_EXPORTED_METHOD_DEF: handler, flags, access right, method id (+0x10), size, class info (+0x18), name (+0x20)
            method = int.from_bytes(body[off + 0x10:off + 0x14], "little")
            link = fields.get(off + 0x18)
            control = method if method >> 16 and link and link[0]["st_shndx"] in tables else None
            out.append((func, owners[i][2] if held else section, off - starts[i] if held else off, control))
    return out


def cover(functions, length):
    """The functions, and the stretches of .text that no function symbol covers (name "")."""
    out, end = [], 0
    for (start, size), name in sorted(functions.items()):
        if start > end:
            out.append((end, start - end, ""))
        if start >= end:                        # a second symbol inside a function does not index it twice
            out.append((start, size, name))
        end = max(end, start + size)
    return out + ([(end, length - end, "")] if end < length else [])


class Classes:
    """Class of a value from the finished receiver index: nv_receiver_index.Types.of, read from its tables."""

    def __init__(self, db):
        meta = {k: json.loads(v) for k, v in db.execute("SELECT key, value FROM meta")}
        self.param = {(f, "ret" if i == RET else "p%d" % i): (c, bool(s))
                      for f, i, c, s in db.execute("SELECT func, idx, class, sure FROM param")}
        self.members = {"OBJGPU": dict(db.execute("SELECT off, class FROM child")), "GpuResource": {0xe0: "OBJGPU"}}
        self.members.update({c: {int(o, 16): "GpuResource"} for c, o in meta["resource_offsets"].items()})
        self.memo = {}

    def of(self, func, base):
        """(class, sure) or (None, False)."""
        if base[0] == "?":
            return None, False
        if base[0] == "[":
            inner, off, _indexed = split_load(base)
            cls, sure = self.of(func, inner)
            child = self.members.get(cls, {}).get(off)
            return (child, sure) if child else (None, False)
        return self.param.get((base[2:], "ret") if base[:2] == "R:" else (func, base), (None, False))


def used_params(facts):
    """Parameters a function dereferences, or hands to one that is dereferenced; other registers hold leftovers."""
    used, passes = set(), collections.defaultdict(set)
    for name, _start, _size, _rows, f in facts:
        for row in f["mem"]:
            m = ROOT_PARAM.match(row[1])
            if m and row[4] != "a":
                used.add((name, m.group(1)))
        symbols = {c[0]: c[1] for c in f["calls"]}
        for at, k, base, _off, _only in f["args"]:
            m = ROOT_PARAM.match(base)
            if m and symbols[at]:
                passes[(symbols[at], "p%d" % k)].add((name, m.group(1)))
    work = list(used)
    while work:
        for caller in passes.get(work.pop(), ()):
            if caller not in used:
                used.add(caller)
                work.append(caller)
    return used


def write(path, facts, receivers, base, meta, tables=()):
    """receivers: connection to the receiver index of the same object."""
    tmp = Path(str(path) + ".tmp")
    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript("""
        PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE func(id INTEGER PRIMARY KEY, name TEXT, start INT, size INT);
        CREATE TABLE text(id INTEGER PRIMARY KEY, mnem TEXT, ops TEXT);
        CREATE TABLE insn(at INTEGER PRIMARY KEY, func INT, text INT);
        CREATE TABLE val(value INT, at INT, kind TEXT, width INT, PRIMARY KEY(value, at, kind)) WITHOUT ROWID;
        CREATE TABLE mem(func INT, base TEXT, off INT, at INT, width INT, rw TEXT, class TEXT, sure INT, only INT); -- rw "a": address taken
        CREATE TABLE arg(func INT, base TEXT, off INT, at INT, k INT, target TEXT, slotclass TEXT, slot INT,
                         class TEXT, sure INT, only INT, typed INT);
        CREATE TABLE esc(func INT, base TEXT, off INT, at INT, how TEXT, class TEXT, sure INT, only INT);
        CREATE TABLE gap(func INT, reason TEXT);
        CREATE TABLE hal(class TEXT, slot INT, chip TEXT, func TEXT);
        CREATE TABLE icall(func TEXT, at INT, class TEXT, slot INT, sure INT);
        CREATE TABLE form(class TEXT, status TEXT);
        CREATE TABLE tableref(func TEXT, holder TEXT, off INT, control INT); -- a pointer to func in .rodata or .data
    """)
    many, classes = db.executemany, Classes(receivers)
    names, used, texts = {row[0] for row in facts}, used_params(facts), {}
    slots = collections.defaultdict(set)
    hal = receivers.execute("SELECT class, slot, chip, func FROM hal").fetchall()
    for cls, slot, _chip, func in hal:
        slots[(cls, slot)].add(func)
    many("INSERT INTO hal VALUES(?,?,?,?)", hal)
    many("INSERT INTO icall VALUES(?,?,?,?,?)",
         receivers.execute("SELECT func, at, class, slot, sure FROM icall"))
    many("INSERT INTO tableref VALUES(?,?,?,?)", tables)
    many("INSERT INTO form VALUES(?,?)", receivers.execute("SELECT class, status FROM form").fetchall())
    for ident, (name, start, size, rows, f) in enumerate(facts, 1):
        db.execute("INSERT INTO func VALUES(?,?,?,?)", (ident, name, start + base, size))
        many("INSERT INTO insn VALUES(?,?,?)", [(at + base, ident, texts.setdefault((mnem, ops), len(texts) + 1))
                                              for at, mnem, ops, _v in rows])
        many("INSERT OR IGNORE INTO val VALUES(?,?,?,?)",
             [(to_sql(v), at + base, kind, width) for at, _m, _o, values in rows for v, kind, width in values])
        many("INSERT INTO mem VALUES(?,?,?,?,?,?,?,?,?)",
             [(ident, b, to_sql(off), at + base, width, rw, *classes.of(name, b), only)
              for at, b, off, width, rw, only in f["mem"]])
        many("INSERT INTO esc VALUES(?,?,?,?,?,?,?,?)",
             [(ident, b, to_sql(off), at + base, how, *classes.of(name, b), only) for at, how, b, off, only in f["esc"]])
        many("INSERT INTO gap VALUES(?,?)", [(ident, reason) for reason in f["gaps"]])
        calls = {c[0]: c for c in f["calls"]}
        out = []
        for at, k, b, off, only in f["args"]:
            _at, symbol, values, _only = calls[at]
            cls, sure = classes.of(name, b)
            if symbol:
                if symbol in names and (symbol, "p%d" % k) not in used:
                    continue
                if symbol not in names and not off:
                    continue
                typed = cls is not None and classes.param.get((symbol, "p%d" % k), (None,))[0] == cls
                out.append((ident, b, to_sql(off), at + base, k, symbol, None, None, cls, sure, only, typed))
                continue
            found = []
            for v in values:
                inner, slot, indexed = split_load(v)
                owner = classes.of(name, inner)[0]
                if owner and not indexed and (owner, slot) in slots:
                    found.append((owner, slot))
            if not found and off:
                out.append((ident, b, to_sql(off), at + base, k, None, None, None, cls, sure, only, 0))
            for owner, slot in found:
                takes = [t for t in slots[(owner, slot)] if (t, "p%d" % k) in used]
                typed = all(classes.param.get((t, "p%d" % k), (None,))[0] == cls for t in takes) if cls else False
                if takes:
                    out.append((ident, b, to_sql(off), at + base, k, None, owner, slot, cls, sure, only, typed))
        many("INSERT INTO arg VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", out)
    many("INSERT INTO text VALUES(?,?,?)", [(i, m, o) for (m, o), i in texts.items()])
    count = lambda sql: db.execute(sql).fetchone()[0]
    meta = {**meta, "schema": SCHEMA, "functions": count("SELECT COUNT(*) FROM func WHERE name != ''"),
            "instructions": count("SELECT COUNT(*) FROM insn"), "constants": count("SELECT COUNT(*) FROM val"),
            "not_in_a_function": count("SELECT COUNT(*) FROM insn JOIN func ON func.id=insn.func WHERE name=''"),
            "gaps": dict(db.execute("SELECT CASE WHEN reason LIKE '%blocks%' THEN 'blocks not reached' WHEN reason LIKE 'dis%' "
                                    "THEN 'disassembly stopped' ELSE reason END r, COUNT(*) FROM gap GROUP BY r"))}
    many("INSERT INTO meta VALUES(?,?)", [(k, json.dumps(v)) for k, v in meta.items()])
    db.executescript("""
        CREATE INDEX func_name ON func(name); CREATE INDEX insn_text ON insn(text); CREATE INDEX insn_func ON insn(func);
        CREATE INDEX mem_base ON mem(func, base, off); CREATE INDEX mem_field ON mem(class, off); CREATE INDEX mem_at ON mem(at);
        CREATE INDEX mem_unknown ON mem(off) WHERE class IS NULL;
        CREATE INDEX arg_base ON arg(func, base, off); CREATE INDEX arg_field ON arg(class, off);
        CREATE INDEX esc_base ON esc(func, base, off); CREATE INDEX esc_field ON esc(class, off);
        CREATE INDEX hal_slot ON hal(class, slot); CREATE INDEX hal_func ON hal(func); CREATE INDEX tableref_func ON tableref(func); CREATE INDEX icall_slot ON icall(slot, class); CREATE INDEX gap_func ON gap(func); ANALYZE;
    """)
    db.commit()
    db.close()
    os.replace(tmp, path)
    return meta


def scan(text, relocs, kinds, functions, at, base, jobs):
    _JOB.update(text=text, relocs=relocs, kinds=kinds, keys=sorted(relocs), at=at, base=base)
    todo = cover(functions, len(text))
    with Pool(jobs) as pool:
        return [row for part in pool.imap(_index_chunk, [todo[i:i + 300] for i in range(0, len(todo), 300)]) for row in part]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vbios-lab", required=True)
    ap.add_argument("--receivers", required=True, help="output of nv_receiver_index.py for the same object")
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    args = ap.parse_args()
    sys.dont_write_bytecode = True
    lab = Path(args.vbios_lab).expanduser().resolve()
    sys.path.append(str(lab / "vbioslab"))
    import evidence_index
    import stockhal
    paths = stockhal.configured()
    sys.path.append(os.path.join(paths["nvdriver"], "tools"))
    smap = evidence_index._symbol_map()
    if smap.get("status") != "available":
        raise SystemExit("vbios-lab symbol map is not available: %s" % smap.get("status"))
    receivers = sqlite3.connect(f"file:{Path(args.receivers).resolve()}?mode=ro&immutable=1", uri=True)
    digest = hashlib.sha256(Path(paths["stock_object"]).read_bytes()).hexdigest()
    built = json.loads(receivers.execute("SELECT value FROM meta WHERE key='object_sha256'").fetchone()[0])
    if built != digest:
        raise SystemExit(f"the receiver index is for object {built[:16]}, the configured stock object is {digest[:16]}")
    here = os.path.dirname(os.path.abspath(__file__))
    commit = subprocess.run(["git", "-C", here, "describe", "--always", "--dirty", "--exclude=*"],
                            capture_output=True, text=True).stdout.strip()
    base = int(smap["image_base"])
    text, relocs, kinds, functions, at = load_object(paths["stock_object"])
    facts = scan(text, relocs, kinds, functions, at, base, args.jobs)
    meta = write(args.out, facts, receivers, base, tables=table_refs(paths["stock_object"], at), meta={
        "object_sha256": digest, "object": " ".join([os.path.basename(paths["stock_object"])] +
                                                    re.findall(r"\d{3}\.\d+(?:\.\d+)?", str(paths["stock_object"]))[:1]), "image_base": hex(base), "builder": commit, "vbios_lab": lab.name})
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build the receiver index: which NVOC class each function argument and memory access belongs to.

    python3 nv_receiver_index.py --vbios-lab DIR --out FILE.sqlite [--jobs N]

Needs capstone and a prepared vbios-lab checkout (stock object, nvdriver ELF parser, HAL runs). Run it once per
stock object, outside the MCP bridge; nv_analysis.py only reads the result. It writes FILE.sqlite and whatever
vbios-lab adds to its own HAL cache.

Method (static inference, label [I]):
 1. Seeds: argument 0 of every function the executed GPU HAL binder installs is OBJGPU; argument 0 of an RM control
    handler is an object of the class that exports it (stock control tables).
 2. The object whose +0x4120 is passed to a stock register helper is OBJGPU (the BAR0 aperture lives there).
 3. A load from OBJGPU at a known child offset gives that child's class. A control object holds its GpuResource at an
    offset learned per class (only if every use agrees), and GpuResource+0xe0 is the OBJGPU.
 4. A class passed as an argument types the callee's parameter, for direct calls and for HAL slots of a receiver whose
    class is already known. A parameter or a function result passed to a typed parameter gets that class.
 5. A parameter takes part only if the callee dereferences it, or hands it to a parameter that does: other argument
    registers hold leftovers at a call.
 6. A class is sure when every step is; a parameter with callers of unknown class, and no other evidence, stays a
    candidate. Results get a class only from the function's own return paths, except OBJGPU getters.
 7. Two different classes for one parameter or result: no class, recorded as a conflict, nothing derived from it.
"""
import argparse
import bisect
import collections
import hashlib
import json
import os
import re
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from multiprocessing import Pool
from pathlib import Path

SCHEMA = 1
GPU = "OBJGPU"
RESOURCE = "GpuResource"
CONTROL = "ctrl:"                             # prefix of the classes that export RM controls
APERTURE = 0x4120
RET = -1                                    # idx of a function result in the param table
APERTURE_HELPERS = ("_nv053907rm", "_nv053912rm", "_nv053913rm")    # tools_callsites._REGISTER_ARGUMENTS
ROOT_PARAM = re.compile(r"^\[*(p\d)")
NVGPU_CHIPS = ("gm20b", "gp106", "gv100")   # the nvgpu headers of the stock object's generations
_JOB = {}


def split_load(base):
    """'[p0+20c8]' -> ('p0', 0x20c8, indexed)."""
    inner = base[1:-1]
    indexed = inner.endswith("*8")
    if indexed:
        inner = inner[:-2]
    cut = max(inner.rfind("+"), inner.rfind("-"))
    return inner[:cut], int(inner[cut:], 16), indexed


def _scan_chunk(chunk):
    from nv_receiver_scan import Scanner
    scanner, text, relocs, keys = Scanner(), _JOB["text"], _JOB["relocs"], _JOB["keys"]
    out = []
    for start, size, name in chunk:
        lo, hi = bisect.bisect_left(keys, start), bisect.bisect_left(keys, start + size)
        out.append((name, start, scanner.scan(text[start:start + size], start, {k: relocs[k] for k in keys[lo:hi]})))
    return out


def scan_object(path, jobs):
    from _pf_hal_channel_elf import parse_elf64_rm_object
    elf = parse_elf64_rm_object(Path(path), verify_digest=False)
    index, _ = elf["sections"][".text"]
    functions = {}
    for s in elf["symbols"]:
        if s["name"] and s["st_type"] == 2 and s["st_shndx"] == index and s["st_size"]:
            key = (s["st_value"], s["st_size"])
            if key not in functions or s["name"].startswith("_nv"):
                functions[key] = s["name"]
    at = {start: name for (start, _size), name in functions.items()}
    relocs = {}
    for off, sym, kind, addend in elf["iter_relocations"](".rela.text"):
        s = elf["symbols"][sym]
        if kind in (2, 4):                                  # R_X86_64_PC32, R_X86_64_PLT32
            name = s["name"] or (at.get(s["st_value"] + addend + 4) if s["st_shndx"] == index else None)
            if name:
                relocs[off] = name
    _JOB.update(text=elf["section_bytes"](".text"), relocs=relocs, keys=sorted(relocs))
    todo = [(start, size, name) for (start, size), name in sorted(functions.items())]
    with Pool(jobs) as pool:
        parts = pool.imap(_scan_chunk, [todo[i:i + 400] for i in range(0, len(todo), 400)])
        return {name: (start, facts) for part in parts for name, start, facts in part}


def used_params(scan):
    """Parameters a function dereferences, or hands to a parameter that is dereferenced."""
    used, passes = set(), collections.defaultdict(set)
    for name, (_start, facts) in scan.items():
        for row in facts["mem"]:
            m = ROOT_PARAM.match(row[1])
            if m:
                used.add((name, m.group(1)))
        for call in facts["calls"]:
            for k, value in enumerate(call[3]):
                if value and call[1]:
                    m = ROOT_PARAM.match(value[0])
                    if m and call[1] in scan:
                        passes[(call[1], "p%d" % k)].add((name, m.group(1)))
    work = list(used)
    while work:
        for caller in passes.get(work.pop(), ()):
            if caller not in used:
                used.add(caller)
                work.append(caller)
    return used


class Types:
    """Fixed point of the propagation rules, restarted without the keys found in conflict.

    Keys are (function, "p0".."p5") and (function, "ret").
    """

    def __init__(self, scan, children, slots, seeds):
        self.scan, self.slots, self.seeds = scan, slots, seeds
        self.members = {GPU: dict(children), RESOURCE: {0xe0: GPU}}
        self.used = used_params(scan)
        self.calls = {name: rows for name, (_start, facts) in scan.items() if (rows := self._usable(facts["calls"]))}
        self.conflicts, self.blocked = {}, set()
        self._run()
        learned = self._learn_resources()
        if learned:
            self.members.update(learned)
            self._run()

    def _run(self):
        while True:
            self.type = {k: cls for k, (cls, _rule) in self.seeds.items() if k not in self.conflicts}
            self.why = {k: (self.seeds[k][1], None, None, None) for k in self.type}
            self.sites = {}
            if self._solve():
                continue
            self._weigh()
            blocked = {k for k in self.type if k not in self.seeds and self._too_open(k)}
            if not blocked:
                return
            self.blocked |= blocked

    def _weigh(self):
        """Fill self.open (sites that pass or use something without a known class) and self.sure.

        A key is sure if it is a seed, holds the register aperture, reaches a sure parameter, or gets a sure class at
        every one of its call sites. Callers of unknown class leave it a candidate: the function may be generic.
        """
        self.open, sources = collections.Counter(), collections.defaultdict(set)
        self.sure = set(self.seeds) & set(self.type)
        for name, calls in self.scan.items():
            for _addr, symbol, _value, args in calls[1]["calls"]:
                for k, value in enumerate(args):
                    target = (symbol, "p%d" % k)
                    if symbol is None or value and value[0] == "0":
                        continue
                    cls = self.of(name, value[0]) if value and value[1] == 0 and value[0][0] in "p[R" else None
                    if target in self.type and cls is None:
                        self.open[target] += 1
                    if value and value[1] == 0 and value[0][:2] == "R:" and target in self.used:
                        own = self.key(name, value[0])
                        self.open[own] += own in self.type and target not in self.type
        for name, calls in self.calls.items():
            for call in calls:
                _addr, symbol, _value, usable, aperture = call
                own = self.key(name, aperture) if aperture else None
                if own in self.type:
                    self.sure.add(own)
                for target in self.call_targets(name, call):
                    for k, base in usable:
                        key, own = (target, "p%d" % k), self.key(name, base)
                        if key not in self.type or not self.of(name, base):
                            continue
                        if own and own[1] != "ret":
                            sources[own].add(key)                    # it reaches a typed parameter
                        if not self.open[key]:
                            sources[key].add(self.root(name, base))
        for name, (_start, facts) in self.scan.items():
            if (name, "ret") in self.type:
                sources[(name, "ret")] |= {self.root(name, r[0]) for r in facts["rets"] if r and r[0][0] in "p[R"}
        grown = True
        while grown:
            grown = {k for k, found in sources.items() if k in self.type and k not in self.sure and found & self.sure}
            self.sure |= grown

    def _too_open(self, key):
        """Generic functions: an allocator's result or a list helper's argument has no class of its own."""
        cls, rule = self.type[key], self.why[key][0]
        if key[1] == "ret" and rule != "returns":
            return cls != GPU or self.open[key] > self.sites[key]
        return cls.startswith(CONTROL) and self.open[key] > 0

    @staticmethod
    def root(name, base):
        """The parameter or function result a value was loaded from."""
        m = re.match(r"\[*(?:(p\d)|R:([^+\]]+))", base)
        return ((name, m.group(1)) if m.group(1) else (m.group(2), "ret")) if m else None

    def _learn_resources(self):
        """control class -> {offset of its GpuResource pointer: RESOURCE}, where every typed use of
        [[arg0+X]+e0] in the handlers of that class is an OBJGPU, with at least 3 uses and one X."""
        votes = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
        for name, calls in self.calls.items():
            owner = self.type.get((name, "p0"), "")
            if not owner.startswith(CONTROL):
                continue
            for _addr, symbol, _value, usable, _aperture in calls:
                for k, base in usable:
                    m = re.fullmatch(r"\[\[p0\+([0-9a-f]+)\]\+e0\]", base)
                    cls = self.type.get((symbol, "p%d" % k)) if symbol and m else None
                    if cls:
                        votes[owner][int(m.group(1), 16)][cls] += 1
        return {owner: {next(iter(by)): RESOURCE} for owner, by in votes.items()
                if len(by) == 1 and set(next(iter(by.values()))) == {GPU} and next(iter(by.values()))[GPU] >= 3}

    def _usable(self, calls):
        """(address, symbol, value, ((k, base), ...), aperture base): only arguments that can carry a class."""
        out = []
        for addr, symbol, value, args in calls:
            usable = tuple((k, v[0]) for k, v in enumerate(args) if v and v[1] == 0 and v[0][0] in "p[R"
                           and (symbol is None or (symbol, "p%d" % k) in self.used))
            first = args[0]
            aperture = first[0] if symbol in APERTURE_HELPERS and first and first[1] == APERTURE else None
            if aperture or (usable and (symbol or value)):
                out.append((addr, symbol, value, usable, aperture))
        return out

    @staticmethod
    def key(name, base):
        """The parameter or function result a value is, or None for a load."""
        if base[0] == "p" and len(base) == 2:
            return name, base
        return (base[2:], "ret") if base[:2] == "R:" else None

    def of(self, name, base):
        if base[0] == "[":
            inner, off, _indexed = split_load(base)
            return self.members.get(self.of(name, inner), {}).get(off)
        key = self.key(name, base)
        return self.type.get(key) if key else None

    def call_targets(self, name, call):
        if call[1]:
            return (call[1],)
        slot = self.slot_of(name, call)
        return self.slots.get(slot[0], {}).get(slot[1], ()) if slot else ()

    def slot_of(self, name, call):
        value = call[2]
        if value and value[1] == 0 and value[0][0] == "[":
            inner, off, indexed = split_load(value[0])
            cls = self.of(name, inner)
            if cls and not indexed:
                return cls, off
        return None

    def _solve(self):
        """True when new conflicts were found."""
        while True:
            votes, example = collections.defaultdict(collections.Counter), {}

            def vote(key, cls, rule, addr, other, value):
                """value: what `other` passes ("caller" rules) or the parameter it receives ("passed to")."""
                votes[key][cls] += 1
                example.setdefault((key, cls), (rule, addr, other, value))

            for name, calls in self.calls.items():
                for call in calls:
                    addr, symbol, _value, usable, aperture = call
                    if aperture and self.key(name, aperture):
                        vote(self.key(name, aperture), GPU, "register aperture", addr, symbol, aperture)
                    for target in self.call_targets(name, call):
                        for k, base in usable:
                            key = (target, "p%d" % k)
                            if symbol is None and key not in self.used:
                                continue
                            cls, own = self.of(name, base), self.key(name, base)
                            if cls:
                                vote(key, cls, "caller" if symbol else "hal caller", addr, name, base)
                            if own and key in self.type:
                                vote(own, self.type[key], "passed to", addr, target, key[1])
            for name, (_start, facts) in self.scan.items():
                kinds = {self.of(name, r[0]) if r and not r[1] else None for r in facts["rets"] if not r or r[0] != "0"}
                if len(kinds) == 1 and None not in kinds:
                    vote((name, "ret"), kinds.pop(), "returns", None, name, None)
            bad = {k: dict(v) for k, v in votes.items() if k not in self.conflicts
                   and (len(v) > 1 or self.type.get(k, next(iter(v))) not in v)}
            if bad:
                for k, v in bad.items():
                    if k in self.type and self.type[k] not in v:
                        v[self.type[k]] = 0                 # the seed's class
                self.conflicts.update(bad)
                return True
            changed = False
            for key, v in votes.items():
                if key in self.conflicts or key in self.blocked:
                    continue
                cls = next(iter(v))
                if key not in self.type:
                    self.type[key], self.why[key], changed = cls, example[(key, cls)], True
                self.sites[key] = sum(v.values())
            if not changed:
                return False


def child_loads(scan, children):
    """param -> distinct 8-byte loads at OBJGPU child offsets: independent of the propagation, used to check it."""
    out = collections.defaultdict(set)
    for name, (_start, facts) in scan.items():
        for _addr, base, off, size, access in facts["mem"]:
            if len(base) == 2 and base[0] == "p" and size == 8 and access == "r" and off in children:
                out[(name, base)].add(off)
    return out


def hal_slots(lab):
    """class -> slot -> function names over all chips, and each class's call-form status."""
    import mcp_server
    import stockhal
    import nvoc
    names = {r["name"] for r in nvoc._CLASS_ROWS if r.get("hal_binders") and r.get("name")}
    names |= {n for n in stockhal.SEEDS if not n.startswith("_nv")}
    slots, forms = {}, {}
    for name in sorted(names):
        try:
            row = mcp_server.t_stock_hal(object=name)
        except (RuntimeError, ValueError) as exc:
            forms[name] = "not run: " + str(exc)[:200]
            continue
        cls = GPU if name == "GPU" else name
        forms[cls] = row.get("form_status")
        table = slots[cls] = collections.defaultdict(dict)
        for tag, rec in row["tags"].items():
            for slot, fn in rec.get("slots", {}).items():
                if fn:
                    table[int(slot, 0)][tag] = fn
    return slots, forms


def known_names(ogkm, jobs):
    """Names vbios-lab and the public headers give to constants, one row list per table of the index."""
    import nvgpu_hw
    import registers
    import stockhal
    import tools_callsites
    import tools_nvoc
    chips = collections.defaultdict(list)
    page = tools_nvoc.stock_gpu_children(limit=1000)
    if page["next_offset"] is not None:
        raise SystemExit("stock_gpu_children returned more than one page")
    for row in page["rows"]:
        for i in range(int(row["instances"]) if row.get("name") else 0):       # an array of pointers per instance
            chips[(int(row["gpu_offset"], 0) + 8 * i, row["name"])].append(row["tag"])
    refs = [r for r in tools_callsites._index()["register_refs"] if r["status"] == "constant"]
    addresses = sorted({r["address"] for r in refs})

    def register_name(job):                                 # one envytools process each
        tag, address = job
        name = registers.name(tag, address)
        if isinstance(name, dict):
            raise SystemExit("register names: " + name["error"])
        return (address, tag, name) if name and not registers.range_placeholder(tag, address, name) else None

    with ThreadPoolExecutor(jobs) as pool:
        named = [r for r in pool.map(register_name, [(t, a) for t in stockhal.ALL_TAGS for a in addresses]) if r]
    for address in addresses:                               # NVIDIA's own names; envytools has wrong ones (0x254c)
        found = {m["name"].removesuffix("_r") for m in nvgpu_hw.lookup(address=hex(address), limit=100)["matches"]
                 if m["kind"] == "register" and m["macro"] == "r" and m["chip"] in NVGPU_CHIPS}
        if found:
            named.append((address, "nvgpu", " or ".join(sorted(found))))
    defines, statuses, classes = {}, [], {}
    source = Path(ogkm).expanduser() / "src" if ogkm else None
    if source and not source.is_dir():
        raise SystemExit(f"no src directory in {ogkm}")
    for header in sorted((source / "nvidia/generated").glob("*.h")) if source else ():
        for name, value in re.findall(r"#define\s+__nvoc_class_id_(\w+)\s+(0x[0-9a-f]+)", header.read_text(errors="replace")):
            classes[int(value, 16)] = name
    for header in sorted((source / "common/sdk/nvidia/inc").rglob("*.h")) if source else ():
        text = header.read_text(errors="replace")
        for name, value in re.findall(r"^#define\s+(NV\w+_CTRL_CMD_\w+)\s+\(?(0x[0-9a-fA-F]+)U?\)?", text, re.M):
            defines.setdefault(int(value, 16), name)
        if header.name == "nvstatuscodes.h":
            statuses = [(int(v, 16), n) for n, v in re.findall(r"NV_STATUS_CODE\((\w+),\s*(0x[0-9a-fA-F]+)", text)]
    stockhal.stock_controls("0x0")                          # fills vbios-lab's decoded table
    methods = [m for entry in stockhal._CONTROL_CACHE.values() for m in entry["table"].get("methods", [])]
    controls = [(int(m["id"]), m.get("handler"), defines.get(int(m["id"])), CONTROL + classes.get(int(m["class"]), "class_%x" % int(m["class"]))) for m in methods]
    return {"child": [(off, name, ",".join(tags)) for (off, name), tags in sorted(chips.items())],
            "regref": [(r["caller"], r["instruction"], r["address"], r["access"], r["helper"]) for r in refs],
            "regname": named, "control": controls, "status": statuses}


def write(path, scan, types, slots, forms, names, image_base, meta):
    tmp = Path(str(path) + ".tmp")
    tmp.unlink(missing_ok=True)
    db = sqlite3.connect(tmp)
    db.executescript("""
        CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE param(func TEXT, idx INT, class TEXT, rule TEXT, sites INT, at INT, other TEXT, value TEXT, open INT,
                           sure INT);
        CREATE TABLE conflict(func TEXT, idx INT, classes TEXT);
        CREATE TABLE access(func TEXT, at INT, class TEXT, off INT, width INT, rw TEXT, base TEXT,
                            sure INT);
        CREATE TABLE icall(func TEXT, at INT, class TEXT, slot INT, base TEXT, sure INT);
        CREATE TABLE hal(class TEXT, slot INT, chip TEXT, func TEXT);
        CREATE TABLE form(class TEXT, status TEXT);
        CREATE TABLE child(off INT, class TEXT, chips TEXT);
        CREATE TABLE regref(func TEXT, at INT, addr INT, rw TEXT, helper TEXT);
        CREATE TABLE regname(addr INT, chip TEXT, name TEXT);
        CREATE TABLE control(id INT, handler TEXT, name TEXT, owner TEXT);
        CREATE TABLE status(code INT, name TEXT);
    """)
    many = db.executemany
    many("INSERT INTO meta VALUES(?,?)", [(k, json.dumps(v)) for k, v in meta.items()])
    many("INSERT INTO param VALUES(?,?,?,?,?,?,?,?,?,?)",
         [(f, RET if p == "ret" else int(p[1]), cls, why[0], types.sites.get((f, p), 0),
           None if why[1] is None else why[1] + image_base, why[2], why[3], types.open[(f, p)],
           (f, p) in types.sure)
          for (f, p), cls in types.type.items() for why in [types.why[(f, p)]]])
    many("INSERT INTO conflict VALUES(?,?,?)",
         [(f, RET if p == "ret" else int(p[1]), json.dumps(v, sort_keys=True)) for (f, p), v in types.conflicts.items()])
    many("INSERT INTO access VALUES(?,?,?,?,?,?,?,?)",
         [(name, at + image_base, types.of(name, base), off, width, rw, base, types.root(name, base) in types.sure)
          for name, (_s, facts) in scan.items() for at, base, off, width, rw in facts["mem"]])
    rows = []
    for name, (_s, facts) in scan.items():
        for call in facts["calls"]:
            if call[1] is None:
                slot = types.slot_of(name, call)
                base = off = None
                if call[2] and not call[2][1] and call[2][0][0] == "[":
                    base, off, _indexed = split_load(call[2][0])
                rows.append((name, call[0] + image_base, slot[0] if slot else None, off, base,
                             base is not None and types.root(name, base) in types.sure))
    many("INSERT INTO icall VALUES(?,?,?,?,?,?)", rows)
    many("INSERT INTO hal VALUES(?,?,?,?)", [(c, s, t, f) for c, table in slots.items() for s, tags in table.items()
                                            for t, f in tags.items()])
    many("INSERT INTO form VALUES(?,?)", list(forms.items()))
    for table, rows in names.items():
        if rows:
            many("INSERT INTO %s VALUES(%s)" % (table, ",".join("?" * len(rows[0]))), rows)
    db.executescript("""
        CREATE INDEX param_func ON param(func); CREATE INDEX conflict_func ON conflict(func);
        CREATE INDEX access_func ON access(func); CREATE INDEX access_field ON access(class, off);
        CREATE INDEX icall_func ON icall(func); CREATE INDEX icall_slot ON icall(class, slot);
        CREATE INDEX access_at ON access(at); CREATE INDEX icall_at ON icall(at); CREATE INDEX regref_at ON regref(at);
        CREATE INDEX regref_func ON regref(func); CREATE INDEX regname_addr ON regname(addr);
        CREATE INDEX hal_slot ON hal(class, slot); CREATE INDEX hal_func ON hal(func);
    """)
    db.commit()
    db.close()
    os.replace(tmp, path)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vbios-lab", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--ogkm", help="open-gpu-kernel-modules source tree (control, status and NVOC class names)")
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
    digest = hashlib.sha256(Path(paths["stock_object"]).read_bytes()).hexdigest()
    slots, forms = hal_slots(lab)
    scan = scan_object(paths["stock_object"], args.jobs)
    names = known_names(args.ogkm, args.jobs)
    owners = collections.defaultdict(set)
    for _ident, handler, _name, owner in names["control"]:
        owners[handler].add(owner)
    seeds = {(h, "p0"): (o.pop() if len(o) == 1 else "", "control handler") for h, o in owners.items() if h in scan}
    seeds = {k: v for k, v in seeds.items() if v[0]}
    seeds.update({(fn, "p0"): (GPU, "GPU HAL binding") for tags in slots[GPU].values() for fn in tags.values()})
    children = {off: name for off, name, _chips in names["child"]}
    if len(children) != len(names["child"]):
        raise SystemExit("two GPU child classes share an offset")
    types = Types(scan, children, {c: {s: set(t.values()) for s, t in table.items()} for c, table in slots.items()}, seeds)
    check = collections.Counter()
    for key, offs in child_loads(scan, children).items():
        if len(offs) >= 2 and key in types.type:
            check[("agree" if types.type[key] == GPU else "disagree") + (" sure" if key in types.sure else " candidate")] += 1
    meta = {"schema": SCHEMA, "object_sha256": digest, "vbios_lab": lab.name, "functions": len(scan),
            "typed": len(types.type), "resource_offsets": {o: hex(next(iter(m))) for o, m in types.members.items()
                                                                          if o.startswith(CONTROL)},
            "conflicts": len(types.conflicts), "sure": len(types.sure),
            "children_check": {**check, "what": "typed params that load 2 or more distinct OBJGPU child offsets: "
                                                "agree = the propagation says OBJGPU"}}
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    write(args.out, scan, types, slots, forms, names, int(smap["image_base"]), meta)
    print(json.dumps(meta, indent=1))


if __name__ == "__main__":
    main()

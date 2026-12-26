"""NVIDIA names for stock-driver decompiles and disassembly.

Two sources: the receiver index built by nv_receiver_index.py (classes of arguments and accesses, HAL slots, register,
control and status names) and the field registry of the configured vbios-lab checkout, read at run time.

Every annotation is a comment that starts with "/*@", so strip(annotated) is the raw decompile and no original
offset or constant is ever replaced. "?" after a name means inferred: check it before citing it.
"""
import collections
import importlib
import json
import re
import sqlite3
import sys
import threading
import time
from pathlib import Path

GPU = "OBJGPU"
MAX_CHARS = 40000
NOTE = re.compile(r" ?/\*@[^*]*\*/")
FRAME = re.compile(r"^(unaff_|in_|register0x|auStack|local_|Stack)")
SIZES = {"char": 1, "byte": 1, "uchar": 1, "undefined1": 1, "undefined": 1, "bool": 1, "void": 1, "short": 2, "ushort": 2,
         "undefined2": 2, "int": 4, "uint": 4, "undefined4": 4, "long": 8, "ulong": 8, "undefined8": 8, "code": 8}
PLUS = re.compile(r"\s\+\s*(0x[0-9a-fA-F]+|\d+)\)")
CAST = re.compile(r"(\*+)\((\w+) (\*+)\)$")
SUBSCRIPT = re.compile(r"\b(\w+)\[(0x[0-9a-fA-F]+|\d+)\]")
DAT_OFFSET = re.compile(r"\(&DAT_0000([0-9a-fA-F]{4}) \+ (\w+)\)")
DECLARATION = re.compile(r"^\s+(\w+) (\**)(\w+);", re.M)
PARAMETER = re.compile(r"(\w+) (\**)(\w+)(?=[,)])")
MEMBER = re.compile(r"\b(\w+)->(?=(\w+))")                     # member of a struct typed in the database
UNNAMED = re.compile(r"(field|hal)_0x([0-9a-fA-F]+)$")
CONSTANT = re.compile(r"(?<!\w)0x([0-9a-fA-F]+)(?!\w)")
LOG_HELPERS = {"_nv047867rm", "_nv047868rm", "_nv047869rm"}

# Roles of helpers that most functions call, read in the decompile of the 580.178.04 object ("?" = from its callers'
# string arguments only). The log helper's second argument is source line << 16: the assert helper that follows it takes
# the same line as a plain number.
ROLES = {
    "_nv049786rm": "registry DWORD read? (gpu, key, &out)",
    "_nv049785rm": "registry data read? (gpu, key, buffer, &size)",
    "_nv047867rm": "log? (source id, line << 16, ...)",
    "_nv047868rm": "log? (source id, line << 16, ...)",
    "_nv047869rm": "log (source id, line << 16, ...)",
    "_nv053907rm": "register read (gpu+0x4120, , , address)",
    "_nv053912rm": "register write (gpu+0x4120, , , address, value)",
}

PLATE_START = "<!-- nvdriver-analysis:start -->"
PLATE_END = "<!-- nvdriver-analysis:end -->"


def merge_plate_comment(previous, generated, replace_existing=False):
    """Preserve existing plate text and replace only this tool's marked section."""
    if replace_existing:
        return generated
    section = f"{PLATE_START}\n{generated}\n{PLATE_END}"
    previous = previous or ""
    if PLATE_START in previous and PLATE_END in previous:
        prefix, tail = previous.split(PLATE_START, 1)
        _, suffix = tail.split(PLATE_END, 1)
        return prefix + section + suffix
    return previous.rstrip() + ("\n\n" if previous.strip() else "") + section


def wait_job(jobs, job_id, timeout=600):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        status = jobs.status(job_id)
        if status.get("status") in ("completed", "failed"):
            return status.get("result") or {}
        time.sleep(0.1)
    return {"error": "timed out waiting for decompile job", "job_id": job_id}


def strip(annotated):
    """The raw decompile of an annotated text (without its footer)."""
    return NOTE.sub("", annotated)


GUESS = "; rests on an INFERRED class, not proven"


class Knowledge:
    """Read access to the receiver index and the live field registry. Raises RuntimeError with the reason."""

    def __init__(self, lab_dir="", index_path=""):
        if not lab_dir:
            raise RuntimeError("NVIDIA names are disabled: GHIDRA_MCP_VBIOS_LAB_DIR is not set")
        root = Path(lab_dir).expanduser().resolve()
        if not (root / "vbioslab" / "stock_fields.py").is_file():
            raise RuntimeError(f"NVIDIA names are not available: {root} is not a vbios-lab checkout with stock_fields")
        path = Path(index_path).expanduser()
        if not path.is_file():
            raise RuntimeError(f"NVIDIA names are not available: no receiver index at {path}; build it with "
                               "nv_receiver_index.py")
        # One connection for all threads: a statement that two threads step at once gives rows of the wrong query.
        self._lock = threading.RLock()
        self.db = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, check_same_thread=False)
        self.meta = {k: json.loads(v) for k, v in self.db.execute("SELECT key, value FROM meta")}
        if self.meta.get("schema") != 1:
            raise RuntimeError(f"NVIDIA names are not available: {path} has index schema {self.meta.get('schema')}, not 1")
        self.lab = root.name
        if str(root / "vbioslab") not in sys.path:
            sys.path.append(str(root / "vbioslab"))
        keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True      # never write into the checkout
        try:
            self._fields = importlib.import_module("stock_fields")
        finally:
            sys.dont_write_bytecode = keep
        self.children = {off: (cls, chips.split(",")) for off, cls, chips in self.rows("SELECT off, class, chips FROM child")}
        self.chips = [t for (t,) in self.rows("SELECT chip FROM hal WHERE class=? GROUP BY chip ORDER BY MIN(rowid)", GPU)]
        self.classes = {cls for cls, _chips in self.children.values()} | {GPU, "Subdevice"}
        self.member_class = {"p" + c.removeprefix("OBJ"): c for c in self.classes} | {"pGpu": GPU}
        self.forms = dict(self.rows("SELECT class, status FROM form"))
        self.statuses = dict(self.rows("SELECT code, name FROM status"))
        self.controls = collections.defaultdict(list)
        for ident, handler, name in self.rows("SELECT id, handler, name FROM control"):
            self.controls[ident].append((handler, name))
        known = {t for t, in self.rows("SELECT name FROM sqlite_master")}      # an older index has no inferred classes
        self.guesses = set(self.rows("SELECT func, idx FROM guess")) if "guess" in known else set()
        self.handlers = {handler: (ident, name) for ident, rows in self.controls.items() for handler, name in rows}

    def check_program(self, program):
        """Offsets and slots are only true for the driver file that the index was built from."""
        built = str(self.meta.get("object_sha256") or "")
        if len(program) < 16 or not built.startswith(program):
            raise RuntimeError(f"NVIDIA names are not used: the index is for driver file sha256 {built[:16]}, "
                               f"this reply is from {program or 'a program without a recorded sha256'}")

    def rows(self, sql, *args):
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    def fields(self, cls, off=None):
        with self._lock:                        # vbios-lab's module fills its caches on first use
            return self._fields.lookup(object=cls, **({} if off is None else {"offset": hex(off)}))

    def member_offset(self, cls, member):
        """Offset of a member the Ghidra database already names (child pointer, HAL slot, registry field), or None."""
        name = member.removesuffix("_i")
        found = {off for off, (child, _c) in self.children.items() if cls == GPU and self.member_class.get(member) == child}
        found = found or {s for s, in self.rows("SELECT DISTINCT slot FROM hal WHERE class=? AND func=?", cls, member)}
        found = found or {int(r["offset"], 16) for r in self.fields(cls) if r["name"] == name}
        return found.pop() if len(found) == 1 else None

    def targets(self, cls, slot):
        """chip -> function of a HAL slot, in chip order."""
        found = dict(self.rows("SELECT chip, func FROM hal WHERE class=? AND slot=?", cls, slot))
        return {chip: found[chip] for chip in self.chips if chip in found}

    def register(self, address):
        return dict(self.rows("SELECT chip, name FROM regname WHERE addr=?", address))

    def register_text(self, address):
        """Both sources by name: nvgpu headers (NVIDIA) and envytools; they are not checked against each other."""
        names = self.register(address)
        nvidia = names.pop("nvgpu", None)
        return ", ".join(([f"nvgpu {nvidia}"] if nvidia else []) +
                         (["envytools " + show_chips(names, self.chips, limit=2)] if names else []))

    def param(self, func, idx):
        """(class, rule, sites, at, other function, value, sites of unknown class, sure) or None."""
        found = self.rows("SELECT class, rule, sites, at, other, value, open, sure FROM param WHERE func=? AND idx=?", func, idx)
        return found[0] if found else None


def group_chips(by_chip, order):
    """[(first-last chip, value)] over runs of neighbouring chips; a chip without a value gives value None."""
    runs = []
    for chip in order:
        value = by_chip.get(chip)
        if runs and runs[-1][2] == value:
            runs[-1][1] = chip
        else:
            runs.append([chip, chip, value])
    return [(a if a == b else f"{a}-{b}", value) for a, b, value in runs]


def show_chips(by_chip, order, limit=3, mark=""):
    values = set(by_chip.values())
    if len(values) == 1 and len(by_chip) == len(order):
        return values.pop() + mark
    runs = [(chips, v) for chips, v in group_chips(by_chip, order) if v]
    if limit and len(runs) > limit:
        return f"{len(values)} targets by chip{mark}"
    return ", ".join(f"{chips} {v}{mark}" for chips, v in runs)


class Site:
    """One object access or indirect call in the decompile text."""
    __slots__ = ("pos", "off", "literal", "var", "call", "cls", "sure", "why", "name", "mark", "shown")

    def __init__(self, pos, off, literal, var, call):
        self.pos, self.off, self.literal, self.var, self.call = pos, off, literal, var, call
        self.cls = self.why = self.name = None
        self.sure, self.mark, self.shown = True, "", False    # shown: the decompile itself prints the name


def _open_paren(text, close):
    depth = 0
    for i in range(close, -1, -1):
        depth += (text[i] == ")") - (text[i] == "(")
        if not depth:
            return i
    return -1


def _scale(kind, stars):
    """Bytes per unit of pointer arithmetic on a value of this type; None when the type is not known."""
    return 1 if not stars and kind in SIZES else 8 if stars > 1 else SIZES.get(kind)


class Function:
    """One decompiled function with the class of each access, as far as it is established."""

    def __init__(self, text, name, knowledge):
        self.text, self.name, self.k = text, name, knowledge
        brace = re.search(r"^\{", text, re.M)
        self.body = brace.start() if brace else 0
        self.types = {v: (t, len(s)) for t, s, v in DECLARATION.findall(text)}
        head = text[:self.body]
        start = head.rfind("(")
        self.signature = [(m.group(3), m.end(3)) for m in PARAMETER.finditer(head, start)]
        self.types.update({m.group(3): (m.group(1), len(m.group(2))) for m in PARAMETER.finditer(head, start)})
        self.writes = collections.Counter(re.findall(r"(?<![\w*.>])(\w+) (?:[-+*/%|&^]|<<|>>)?= ", text[self.body:]))
        self.conflicts, self.receivers = [], {}
        self.by_offset = collections.defaultdict(list)
        for at, cls, off, width, rw, base in knowledge.rows(
                "SELECT at, class || CASE sure WHEN 1 THEN '' ELSE '?' END, off, width, rw, base FROM access WHERE func=?", name):
            self.by_offset[off].append((at, cls, width, rw, base))
        self._receivers()
        self.sites = [s for s in self._sites() if s.pos > self.body]
        self._classes()
        for site in self.sites:
            self._name(site)

    def _receivers(self):
        clash = {i: json.loads(c) for i, c in self.k.rows("SELECT idx, classes FROM conflict WHERE func=?", self.name)}
        for idx, (var, _end) in enumerate(self.signature):
            kind, stars = self.types[var]
            if stars == 1 and kind in self.k.classes:
                self.receivers[var] = (kind, True, "typed in the Ghidra database")
                continue
            row = self.k.param(self.name, idx) if idx < 6 else None
            if row:
                self.receivers[var] = (row[0], bool(row[7]), row[1] + (f", {row[2]} sites" if row[2] else "") + (
                    f", {row[6]} call sites of unknown class" if row[6] else "") + (
                    GUESS if (self.name, idx) in self.k.guesses else ""))
            elif idx in clash:
                self.conflicts.append(f"{var}: callers pass different classes {clash[idx]}")
            else:
                loads = {off for off, rows in self.by_offset.items() if off in self.k.children
                         for r in rows if r[4] == f"p{idx}" and r[2] == 8 and r[3] == "r"}
                if len(loads) >= 3:
                    self.receivers[var] = (GPU, False, f"reads {len(loads)} OBJGPU child offsets")

    def _sites(self):
        text = self.text
        for m in PLUS.finditer(text):
            value, end = int(m.group(1), 0), m.start()
            if text[end - 1] == ")":
                start = _open_paren(text, end - 1)
                cast = CAST.search(text, 0, start) if start > 0 else None
                if not cast or cast.end() != start:
                    continue
                unit, var, begin = _scale(cast.group(2), len(cast.group(3)) - len(cast.group(1))), None, cast.start()
            else:
                token = re.search(r"(\(long\))?(\w+)$", text[max(0, end - 60):end])
                if not token:
                    continue
                var, begin = token.group(2), end - len(token.group())
                unit = 1 if token.group(1) else _scale(*self.types.get(var, (None, 0)))
            if var and FRAME.match(var) or text[begin - 1] != "(":
                continue
            cast = CAST.search(text, max(0, begin - 40), begin - 1)
            if not cast or cast.end() != begin - 1 or not unit:
                continue                                     # an address calculation, or an unknown element size
            call = cast.group(2) == "code" and len(cast.group(1)) == 2
            yield Site(m.end(1), value * unit, m.group(1), var, call)
        for m in SUBSCRIPT.finditer(text):
            kind, stars = self.types.get(m.group(1), (None, 0))
            if stars and _scale(kind, stars):
                call = text[max(0, m.start() - 10):m.start()].endswith("(*(code *)")
                yield Site(m.end(2), int(m.group(2), 0) * _scale(kind, stars), m.group(2), m.group(1), call)
        for m in DAT_OFFSET.finditer(text):
            if _scale(*self.types.get(m.group(2), (None, 0))) == 1:
                yield Site(m.end(1), int(m.group(1), 16), "DAT", m.group(2), False)

        for m in MEMBER.finditer(text):
            kind, stars = self.types.get(m.group(1), (None, 0))
            cls = kind if stars == 1 and kind in self.k.classes else self.k.member_class.get(m.group(1))
            unnamed = UNNAMED.match(m.group(2))
            if not cls:
                continue
            site = Site(m.end(2), int(unnamed.group(2), 16) if unnamed else m.group(2),
                        "0x" + unnamed.group(2) if unnamed else "", m.group(1), bool(unnamed) and unnamed.group(1) == "hal")
            site.cls, site.why = cls, f"{m.group(1)} is typed {cls} in the Ghidra database"
            if not unnamed:
                off = self.k.member_offset(cls, m.group(2))
                site.name, site.shown, site.mark = m.group(2), True, "?" if m.group(2).endswith("_i") else ""
                site.call = m.group(2).startswith("_nv")
                if off is not None:
                    site.off, site.literal = off, "member"
            yield site

    def _classes(self):
        for site in self.sites:
            if site.cls:
                continue
            known = {r[1] for r in self.by_offset.get(site.off, ())}
            by_code, firm = known.pop() if len(known) == 1 else None, True
            if by_code and by_code.endswith("?"):
                by_code, firm = by_code[:-1], False
            stable = site.var in self.receivers and not self.writes[site.var]
            cls, sure, why = self.receivers[site.var] if stable else (None, True, None)
            if cls and by_code and cls != by_code:
                self.conflicts.append(f"{site.var}+{site.off:#x}: {cls} by parameter, {by_code} by the instructions")
            elif cls:
                site.cls, site.sure, site.why = cls, sure, f"{site.var} is {cls} ({why})"
            elif by_code:
                site.cls, site.sure = by_code, firm
                site.why = f"every instruction at +{site.off:#x} in this function uses {by_code}"
        # A local whose every definition loads the same child.
        loads = {s.pos: self.k.children[s.off][0] for s in self.sites if s.cls == GPU and s.sure and s.off in self.k.children}
        found = collections.defaultdict(list)
        for m in re.finditer(r"(?<![\w*.>])(\w+) = \*\(\w+ \*+\)\(\w+ \+ (?:0x[0-9a-fA-F]+|\d+)(?=\);)", self.text):
            found[m.group(1)].append(loads.get(m.end()))
        for site in self.sites:
            defs = found.get(site.var, ())
            if not site.cls and defs and len(defs) == self.writes[site.var] and len(set(defs)) == 1 and defs[0]:
                site.cls, site.why = defs[0], f"{site.var} is only ever loaded from the {defs[0]} child pointer"

    def _name(self, site):
        if not site.cls or site.name:
            return
        if site.call:
            targets = self.k.targets(site.cls, site.off)
            if targets:
                site.mark = "" if self.k.forms.get(site.cls) == "verified" and site.sure else "?"
                site.name = f"{site.cls}: " + show_chips(targets, self.k.chips, mark=site.mark)
            return
        if site.cls == GPU and site.off in self.k.children:
            site.name = self.k.children[site.off][0]
        else:
            rows = self.k.fields(site.cls, site.off)
            names = sorted({r["name"] for r in rows})
            if len(names) > 1:
                self.conflicts.append(f"{site.cls}+{site.off:#x}: sources name it {' and '.join(names)}")
                site.name, site.mark = " or ".join(names), "?"
            elif names:
                site.name = names[0]
                site.mark = "?" if any(r["evidence_tag"] == "I" for r in rows) else ""
        if site.name and not site.sure:
            site.mark = "?"

    def _constants(self):
        """(position, note) for register addresses, control IDs, status codes and helper roles."""
        out, text = [], self.text
        refs = {addr for (addr,) in self.k.rows("SELECT DISTINCT addr FROM regref WHERE func=?", self.name)}
        taken = {s.pos for s in self.sites}
        for m in re.finditer(r"\b(_nv\d+rm)\(", text):
            if m.start() < self.body:
                continue
            if m.group(1) in ROLES and m.group(1) not in {n for _p, n, _x in out}:
                out.append((m.end(1), m.group(1), ROLES[m.group(1)]))
        for m in CONSTANT.finditer(text, self.body):
            value = int(m.group(1), 16)
            if m.end() in taken:
                continue
            statement = text[text.rfind(";", 0, m.start()) + 1:m.start()]
            if value in refs and re.search(r"_nv05(3907|3912|3913)rm\(", statement):
                names = {c: n for c, n in self.k.register(value).items() if c != "nvgpu"}
                if len(set(names.values())) > 1:
                    self.conflicts.append(f"register {value:#x}: " + show_chips(names, self.k.chips, limit=0))
                if self.k.register_text(value):
                    out.append((m.end(), "register", self.k.register_text(value)))
            elif value > 0xffff and value in self.k.controls and not any(h + "(" in statement for h in LOG_HELPERS) \
                    and not re.search(r"[-+&|^] ?$", statement):       # NV0000 IDs look like any small constant
                handler, name = self.k.controls[value][0]
                out.append((m.end(), "control", f"{name or 'control'}, handler {handler}"))
            elif statement.strip().endswith("return") and value > 1 and value in self.k.statuses:
                out.append((m.end(), "status", self.k.statuses[value] + "?"))
        return out

    def annotated(self):
        notes = [(end, self.receivers[v][0] + ("" if self.receivers[v][1] else "?")) for v, end in self.signature
                 if v in self.receivers and self.types[v][0] != self.receivers[v][0]]
        for s in self.sites:
            if s.name and not s.shown:
                real = "" if s.literal != "DAT" and int(s.literal, 0) == s.off else f"+{s.off:#x} "
                tail = s.mark if s.mark and not s.name.endswith(s.mark) else ""
                notes.append((s.pos, real + s.name + tail))
            elif s.shown and s.literal:                        # the typed text hides the offset: give it back
                targets = self.k.targets(s.cls, s.off) if s.call else {}
                mark = "" if self.k.forms.get(s.cls) == "verified" else "?"
                notes.append((s.pos, f"+{s.off:#x} {show_chips(targets, self.k.chips, mark=mark) if targets else ''}".rstrip()))
        notes += [(pos, note) for pos, _kind, note in self._constants()]
        out, last = [], 0
        for pos, note in sorted(notes):
            out += [self.text[last:pos], " /*@", note.replace("*", ""), "*/"]
            last = pos
        return "".join(out) + self.text[last:]

    def counts(self):
        state = {}
        for s in self.sites:
            key = (s.cls or s.var or "nested", s.off, s.call)
            state[key] = "candidate" if s.name and s.mark else "named" if s.name else "unnamed" if s.cls else "unknown"
        out = {"offsets": collections.Counter(), "calls": collections.Counter()}
        for (_o, _off, call), value in state.items():
            out["calls" if call else "offsets"][value] += 1
        return out, state

    def footer(self, shown=""):
        count, state = self.counts()

        def listing(kind, call, limit=10):
            by = collections.defaultdict(list)
            for (owner, off, is_call), value in sorted(state.items(), key=str):
                if value == kind and is_call == call:
                    by[owner].append(f"+{off:#x}")
            total = sum(map(len, by.values()))
            left, parts = limit, []
            for owner, offs in by.items():
                if left > 0:
                    parts.append(f"{owner} {' '.join(offs[:left])}")
                    left -= len(offs)
            return ("; ".join(parts) + (f" and {total - limit} more" if total > limit else "")) if total else ""

        lines = ["/*@ nv notes. Every comment that starts with @ was added; ? = inferred, check before citing."]
        if self.name in self.k.handlers:
            ident, name = self.k.handlers[self.name]
            lines.append(f"handler of RM control {ident:#x} {name or ''}".rstrip())
        for var, (cls, sure, why) in self.receivers.items():
            lines.append(f"{var}: {cls}{'' if sure else '?'} ({why})")
        scaled = sorted({s.var for s in self.sites if s.var and s.literal not in ("", "DAT", "member") and int(s.literal, 0) != s.off})
        for var in scaled[:4]:
            kind, stars = self.types[var]
            lines.append(f"{var} is {kind} {'*' * stars}: the code counts {_scale(kind, stars)}-byte units, these notes count bytes")
        c = count["offsets"]
        if c:
            lines.append(f"offsets: {c['named']} named, {c['candidate']} inferred, {c['unnamed']} without a field name, "
                         f"{c['unknown']} on an object of unknown class")
            for label, kind in (("no field name", "unnamed"), ("unknown class", "unknown")):
                if c[kind]:
                    lines.append(f"  {label}: {listing(kind, False)}")
        c = count["calls"]
        if c:
            lines.append(f"indirect call slots: {c['named']} resolved, {c['candidate']} inferred, "
                         f"{c['unnamed'] + c['unknown']} not resolved")
            for kind in ("unnamed", "unknown"):
                if c[kind]:
                    lines.append(f"  {'no recorded binding' if kind == 'unnamed' else 'unknown class'}: {listing(kind, True)}")
        lines += [f"CONFLICT {x}" for x in dict.fromkeys(self.conflicts)]
        if self.k.meta.get("vbios_lab") != self.k.lab:
            lines.append(f"index built from {self.k.meta.get('vbios_lab')}, fields read from {self.k.lab}")
        if shown:
            lines.append(shown)
        lines.append('evidence: detail="0x2e7" | "param_1" | "all"; code excerpt: lines="0x2e7" | "120-180"; raw=true')
        return "\n".join(lines) + " */"

    # Evidence on request -------------------------------------------------------------------------------------------

    def chain(self, func, idx, depth=6):
        """How a parameter got its class, back to a seed."""
        out = []
        while depth and (row := self.k.param(func, idx)):
            cls, rule, sites, at, other, value, unknown, _sure = row
            who = f"{func} result" if idx < 0 else f"{func} arg{idx + 1}"
            text = {"caller": f"{other} passes {value} at {at or 0:#x}",
                    "hal caller": f"{other} passes {value} at {at or 0:#x} in a HAL call",
                    "passed to": f"goes to {other} as {value} at {at or 0:#x}",
                    "register aperture": f"its +0x4120 is the aperture given to {other} at {at or 0:#x}",
                    "returns": "every return path gives this class", "GPU HAL binding": "bound in an OBJGPU HAL slot",
                    "control handler": "exported by that control class", "executed": "seen in an offline start of the driver",
                    "executed in a sweep": "seen when the function ran alone, offline",
                    "class cast": "the cast at this call names the class",
                    "executed: parent of the live objects": "the objects that it created offline have this parent"}.get(rule, rule)
            text += GUESS if (func, idx) in self.k.guesses else ""
            out.append(f"{who} = {cls}: {text}" + (f"; {sites} sites, none disagree" if sites else "") +
                       (f", {unknown} call sites pass an unknown class" if unknown else ""))
            root = re.match(r"\[*(?:p(\d)|R:([\w#]+))", value or "")
            if not root or rule == "register aperture":
                break
            func, idx, depth = (root.group(2), -1, depth - 1) if root.group(2) else (other, int(root.group(1)), depth - 1)
        return out

    def detail(self, query):
        query = str(query).strip()
        names = [v for v, _end in self.signature]
        if query == "all":
            _count, state = self.counts()
            keys = sorted({(o, off) for (o, off, _c) in state if isinstance(off, int)})
            head = [line for v in names for line in self.detail(v).split("\n")]
            return "\n".join(head + [self._short(o, off) for o, off in keys])
        if query in names:
            idx = names.index(query)
            if self.types[query][0] in self.k.classes:
                return f"{query}: typed {self.types[query][0]} in the Ghidra database; the plate comment has the proof"
            clash = self.k.rows("SELECT classes FROM conflict WHERE func=? AND idx=?", self.name, idx)
            if clash:
                return f"{query}: no class, conflicting votes {clash[0][0]}"
            return "\n".join(self.chain(self.name, idx)) or f"{query}: no class is established" + (
                f"; candidate {self.receivers[query][0]}: {self.receivers[query][2]}" if query in self.receivers else "")
        try:
            off = int(query.lstrip("+"), 0)
        except ValueError:
            return 'detail takes an offset ("0x2e7"), a parameter of this function or "all"'
        return "\n".join(self._offset(off)) or f"no access at +{off:#x} in {self.name}"

    def _short(self, owner, off):
        site = next(s for s in self.sites if s.off == off and owner in (s.cls, s.var, "nested"))
        where = " ".join(f"{r[0]:#x}{'(w)' if 'w' in r[3] else ''}" for r in self.by_offset.get(off, ())[:6])
        return f"{owner}+{off:#x} {(site.name or '-') + ('' if (site.name or '').endswith('?') else site.mark)} | " \
               f"{site.why or 'class unknown'} | {where}"

    def _offset(self, off):
        out, seen = [], set()
        for at, cls, width, rw, base in self.by_offset.get(off, ()):
            out.append(f"{at:#x} {'write' if 'w' in rw else 'read'} {width} bytes, object {base} = {cls or 'unknown class'}")
        for site in self.sites:
            if site.off != off or not site.cls or (site.cls, site.call) in seen:
                continue
            seen.add((site.cls, site.call))
            out.append(f"{site.cls}+{off:#x}: {site.why}")
            if site.call:
                targets = self.k.targets(site.cls, off)
                out.append(f"  slot, call form {self.k.forms.get(site.cls)}: " +
                           (show_chips(targets, self.k.chips, limit=0) or "no recorded binding"))
                continue
            if site.cls == GPU and off in self.k.children:
                cls, chips = self.k.children[off]
                absent = [c for c in self.k.chips if c not in chips]
                out.append(f"  child {cls} (stock_gpu_children)" + (f"; not on {', '.join(absent)}" if absent else ""))
            for r in self.k.fields(site.cls, off):
                out.append(f"  {r['name']} [{r['evidence_tag']}] {r['meaning']} {r['citation']}")
            users = self.k.rows("SELECT func, MAX(instr(rw,'w')>0) FROM access WHERE class=? AND off=? GROUP BY func", site.cls, off)
            for label, flag in (("written", 1), ("only read", 0)):
                names = [f for f, w in users if w == flag]
                out.append(f"  {label} in {len(names)} functions on an established {site.cls}: " + ", ".join(names[:12]) +
                           (f" and {len(names) - 12} more" if len(names) > 12 else ""))
        return out


def select_lines(text, query):
    """'120-180' or a token: the numbered lines, with 3 lines of context for a token."""
    lines = text.split("\n")
    m = re.fullmatch(r"\s*(\d+)\s*-\s*(\d+)\s*", query)
    if m:
        keep = set(range(max(1, int(m.group(1))), min(len(lines), int(m.group(2))) + 1))
    else:
        token = re.compile(r"(?<!\w)" + re.escape(query.strip()) + r"(?!\w)", re.I)
        keep = {k for n, line in enumerate(lines, 1) if token.search(line)
                for k in range(max(1, n - 3), min(len(lines), n + 3) + 1)}
    out, last = [], 0
    for n in sorted(keep):
        if n > last + 1:
            out.append("  ...")
        out.append(f"{n:5} {lines[n - 1]}")
        last = n
    return "\n".join(out), f"shown: {len(keep)} of {len(lines)} lines (lines={query!r})"


def render(raw, name, knowledge, lines="", detail=""):
    """The nv_decompile reply for a raw decompile."""
    f = Function(raw, name, knowledge)
    if detail:
        return f"{name}\n{f.detail(detail)}"
    text, shown = f.annotated(), ""
    if lines:
        text, shown = select_lines(text, lines)
    elif len(text) > MAX_CHARS:
        cut = text.rfind("\n", 0, MAX_CHARS)
        n, total = text.count("\n", 0, cut) + 1, text.count("\n") + 1
        text, shown = text[:cut], f'TRUNCATED: lines 1-{n} of {total}; next: lines="{n + 1}-{min(total, 2 * n)}"'
    return text.rstrip() + "\n" + f.footer(shown)


def plate(raw, name, knowledge):
    """Comment lines for nv_apply: receivers and names, one per line, no code."""
    f = Function(raw, name, knowledge)
    out = [f"{v}: {c}{'' if sure else '?'}" for v, (c, sure, _w) in f.receivers.items()]
    out += sorted({f"{s.cls}+{s.off:#x}: {s.name}{'' if s.name.endswith('?') else s.mark}" for s in f.sites if s.name and not s.shown})
    return out


def render_instructions(rows, knowledge=None):
    """Compact disassembly: one line per instruction, call targets and established names after ';'."""
    out = []
    for r in rows:
        at, notes = int(r["address"], 16), []
        if r.get("via"):
            notes.append(f"{r['target']} <- {r['via']}")
        elif r.get("target"):
            notes.append(r["target"])
        if knowledge:
            notes += _instruction_names(at, knowledge)
        code = f"{r['address']} {r['mnemonic']} {r['operands']}".replace("qword ptr ", "").rstrip()
        out.append(("> " if r.get("match") else "  " if any("match" in x for x in rows) else "") + code +
                   (" ; " + "; ".join(notes) if notes else ""))
    return "\n".join(out)


def _instruction_names(at, k):
    out = []
    for cls, off in k.rows("SELECT class, off FROM access WHERE at=? AND class IS NOT NULL", at):
        if cls == GPU and off in k.children:
            out.append(f"OBJGPU.{k.children[off][0]}")
            continue
        rows = k.fields(cls, off)
        names = sorted({r["name"] + ("?" if r["evidence_tag"] == "I" else "") for r in rows})
        out.append(f"{cls}+{off:#x}" + (" " + " or ".join(names) if names else ""))
    for cls, slot in k.rows("SELECT class, slot FROM icall WHERE at=? AND class IS NOT NULL", at):
        mark = "" if k.forms.get(cls) == "verified" else "?"
        out.append(f"{cls} slot {slot:#x}: " + (show_chips(k.targets(cls, slot), k.chips, mark=mark) or "no recorded binding"))
    for addr, in k.rows("SELECT addr FROM regref WHERE at=?", at):
        out.append(f"register {addr:#x} {k.register_text(addr)}".rstrip())
    return out

"""Search the whole stock driver: instructions by constant, range or operand text, and every path to an object field.

Reads only the index that nv_insn_index.py built. It never asks the Ghidra backend, so it neither waits for a decompile
nor depends on which program is open: each reply names the driver file that it is about.
"""
import collections
import difflib
import heapq
import json
import re
import sqlite3
import time
from pathlib import Path
try:
    from re import _parser as re_parser
except ImportError:                             # Python before 3.11
    import sre_parse as re_parser

SCHEMA = 3
MAX_LIMIT = 200
MAX_CHARS = 24000
SECONDS = 10
KINDS = {"read": ("r", "rw"), "write": ("w", "rw"), "lea": ("lea",), "imm": ("imm",), "call": ("call",), "jmp": ("jmp",)}
ARGUMENTS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
ACCESS = {"r": "read", "w": "write", "wr": "read+write", "a": "address taken"}
NUMBER = r"-?0x[0-9a-fA-F]+|-?\d+"
FIELD = re.compile(rf"(?:([A-Za-z][\w:]*)\s*\+\s*)({NUMBER})$")
MAX_FAN = 40                                    # a function with more callers is a common helper: the path stops there
MAX_NODES = 3000
NEAR = 64                                       # widest access that can start before a field and cover it


class SearchError(ValueError):
    pass


def number(text):
    value = int(text, 0)
    if not -(1 << 63) <= value < 1 << 64:
        raise SearchError(f"{text} does not fit in 64 bits")
    return value - (1 << 64) if value >> 63 > 0 else value


def safe_pattern(pattern):
    """Compile a client's expression; one that can take exponential time (a repeat in a repeat) is refused."""
    if len(pattern) > 200:
        raise SearchError("pattern is longer than 200 characters")
    try:
        tree = re_parser.parse(pattern)
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise SearchError(f"pattern is not a regular expression: {exc}. Escape [ ] + * for literal text") from None

    def repeats(node, inside):
        for op, arg in node:
            name = str(op)
            loop = name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") and arg[1] > 1
            if name == "GROUPREF":
                raise SearchError("pattern uses a back reference; that is not supported")
            if loop and inside:
                raise SearchError("pattern has a repeat inside a repeat; simplify it")
            for part in arg if isinstance(arg, (tuple, list)) else (arg,):
                for sub in part if isinstance(part, list) else (part,):
                    if isinstance(sub, re_parser.SubPattern):
                        repeats(sub, inside or loop)
    repeats(tree, False)
    return compiled


class Index:
    """One instance per bridge; one connection per request, so requests can run in parallel threads."""

    def __init__(self, path):
        self.path = Path(path).expanduser()
        if not self.path.is_file():
            raise SearchError(f"driver-wide search is not available: no index at {self.path}; build it with nv_insn_index.py")
        with self.open() as request:
            self.meta = {k: json.loads(v) for k, v in request.rows("SELECT key, value FROM meta")}
            if self.meta.get("schema") != SCHEMA:
                raise SearchError(f"{self.path} has schema {self.meta.get('schema')}, not {SCHEMA}; rebuild it")
            self.classes = {c for c, in request.rows("SELECT DISTINCT class FROM mem WHERE class IS NOT NULL")}
            self.chips = [c for c, in request.rows("SELECT chip FROM hal GROUP BY chip ORDER BY MIN(rowid)")]
            self.forms = dict(request.rows("SELECT class, status FROM form"))

    def open(self):
        return Request(self)

    def about(self, other_program=""):
        """The driver file, and a warning when Ghidra last answered for another one."""
        sha = str(self.meta.get("object_sha256", ""))
        text = f"driver file {self.meta.get('object')} sha256 {sha[:16]}; static analysis"
        if other_program and not sha.startswith(other_program):
            text += (f"\nWARNING: Ghidra last answered for another file (sha256 {other_program}). These results are "
                     "not about that file.")
        return text


class Request:
    def __init__(self, index):
        self.index = index
        self.db = sqlite3.connect(f"file:{index.path}?mode=ro&immutable=1", uri=True)
        end = time.monotonic() + SECONDS
        self.db.set_progress_handler(lambda: time.monotonic() > end, 20000)

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.db.close()

    def rows(self, sql, *args):
        try:
            return self.db.execute(sql, args).fetchall()
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc):
                raise SearchError(f"search stopped after {SECONDS} s; make it narrower") from None
            raise

    # Helpers for both kinds of reply

    def cls(self, name):
        found = [c for c in self.index.classes if name in (c, c.removeprefix("OBJ")) or name.lower() == c.lower()]
        if len(found) == 1:
            return found[0]
        near = difflib.get_close_matches(name, self.index.classes, 5, 0.5)
        raise SearchError(f"no object class {name!r}" + (f"; similar: {', '.join(near)}" if near else ""))

    def function(self, name):
        """(id, name, start) of a function given by name or by any address in it."""
        if re.fullmatch(r"0x[0-9a-fA-F]+", name):
            at = number(name)
            row = self.rows("SELECT func.id, name, start FROM insn JOIN func ON func.id=insn.func WHERE at<=? "
                            "ORDER BY at DESC LIMIT 1", at)
            row = [r for r in row if self.rows("SELECT 1 FROM func WHERE id=? AND ?<start+size", r[0], at)]
        else:
            row = self.rows("SELECT id, name, start FROM func WHERE name=?", name)
        if not row:
            raise SearchError(f"no function {name!r} in this driver file")
        return row[0]

    def binding(self, name):
        """' [ClockManager HAL +0x228: GM107-GM200]' of a function a HAL table installs."""
        slots = collections.defaultdict(list)
        for cls, slot, chip in self.rows("SELECT class, slot, chip FROM hal WHERE func=?", name):
            slots[(cls, slot)].append(chip)
        if not slots:
            return ""
        (cls, slot), chips = next(iter(slots.items()))
        more = f", {len(slots) - 1} more slots" if len(slots) > 1 else ""
        return f" [{cls} HAL {slot:+#x}: {self.chips(chips)}{more}]"

    def chips(self, chips):
        """'GM107-GM200,GP102': runs in the order of the HAL tables."""
        runs, name = [], self.index.chips
        for i, chip in enumerate(name):
            if chip in chips:
                if runs and runs[-1][1] == i - 1:
                    runs[-1][1] = i
                else:
                    runs.append([i, i])
        return ",".join(name[a] if a == b else f"{name[a]}-{name[b]}" for a, b in runs)

    def slot_callers(self, name):
        """Calls through the HAL slots that hold this function, on an object that has the class of the slot."""
        out = []
        for cls, slot in self.rows("SELECT DISTINCT class, slot FROM hal WHERE func=? ORDER BY class, slot", name)[:4]:
            calls = self.rows("SELECT func, at, sure FROM icall WHERE class=? AND slot=? ORDER BY at", cls, slot)
            out.append(f"Through {cls} HAL slot {slot:#x}, {len(calls)} known call{'' if len(calls) == 1 else 's'} (on chips where the slot holds {name}):")
            out += [f"  {func} {at:#x}{'' if sure else ' ?'}" for func, at, sure in calls[:20]]
            out += [f"  ... {len(calls) - 20} more"] if len(calls) > 20 else []
            unknown, = self.rows("SELECT COUNT(*) FROM icall WHERE class IS NULL AND slot=?", slot)[0]
            out.append(f"  {unknown} more calls use slot {slot:#x} of an object whose class is not known (stock_callsites lists them).")
        return out

    def held(self, name):
        """Where data tables hold this function: 'RM control 0x20809004' or 'table SYMBOL+0x40'."""
        return [f"RM control {control:#x}" if control else f"table {holder}+{off:#x}" for holder, off, control in
                self.rows("SELECT holder, off, control FROM tableref WHERE func=? ORDER BY control IS NULL, holder, off", name)]

    # Paths up

    def edges(self, name):
        """([(caller, call address, candidate?, chips or None, text)], calls of the same slots on unknown objects, chips).

        Direct calls, then calls through HAL slots. The last item is the set of chips whose HAL tables hold the function.
        """
        start = self.function(name)[2]
        out = [(func, at, False, None, "") for func, at in self.rows(
            "SELECT func.name, insn.at FROM val JOIN insn ON insn.at=val.at JOIN func ON func.id=insn.func "
            "WHERE value=? AND kind='call' ORDER BY insn.at", start) if func and func != name]
        slots = collections.defaultdict(set)
        for cls, slot, chip in self.rows("SELECT class, slot, chip FROM hal WHERE func=?", name):
            slots[(cls, slot)].add(chip)
        unknown = 0
        for (cls, slot), chips in slots.items():
            for func, at, sure in self.rows("SELECT func, at, sure FROM icall WHERE class=? AND slot=? ORDER BY at", cls, slot):
                candidate = not (sure and self.index.forms.get(cls) == "verified")
                out.append((func, at, candidate, frozenset(chips), f"{cls} HAL {slot:+#x}"))
            unknown += self.rows("SELECT COUNT(*) FROM icall WHERE class IS NULL AND slot=?", slot)[0][0]
        return out, unknown, frozenset().union(*slots.values())

    def callers(self, name, depth, offset, limit):
        """Every entry point that reaches a function, one path each: the one with the fewest candidate steps, then the shortest."""
        name = self.function(name)[1]
        every = frozenset(self.index.chips)
        queue, serial = [(0, 0, 0, name, every, None)], 0
        seen, entries, hubs, deep, loose, absent = collections.defaultdict(set), {}, {}, set(), {}, set()
        done = 0
        while queue and done < MAX_NODES:
            guesses, steps, _n, func, chips, path = heapq.heappop(queue)
            first = func not in seen
            if not first and chips <= seen[func]:
                continue
            seen[func] |= chips
            done += 1
            edges, unknown, installed = self.edges(func)
            if unknown and first:
                loose[func] = unknown
            reasons = self.held(func)
            controls = [r for r in reasons if r.startswith("RM")]
            why = ", ".join((controls or reasons)[:3]) + (f" and {len(controls or reasons) - 3} more" if len(controls or reasons) > 3 else "")
            if not re.fullmatch(r"_nv\d+rm", func):
                why = "named symbol" + (", " + why if why else "")
            up = [e for e in edges if e[3] is None or e[3] & chips]
            # chips on which nothing known calls it: on those it is an end of the path, whatever other chips do
            blind = frozenset() if any(e[3] is None for e in edges) else \
                (chips & installed if installed else chips).difference(*(e[3] for e in up))
            if installed and not up and not blind:
                absent.add(func)
            end = chips
            if blind and not why:
                end = blind
                taken = [] if installed else self.rows(
                    "SELECT DISTINCT func.name FROM val JOIN insn ON insn.at=val.at JOIN func ON func.id=insn.func "
                    "WHERE value=? AND kind!='call' LIMIT 3", self.function(func)[2])
                why = f"{self.binding(func).strip(' []')}, no call on a known object" if installed else \
                    f"address taken by {', '.join(t for t, in taken)}" if taken else "no caller found"
            if why and func not in entries:
                entries[func] = (guesses, steps, why, end, path)
            if len({e[0] for e in up}) > MAX_FAN and func != name:
                hubs[func] = len({e[0] for e in up})
                continue
            if steps >= depth:
                deep |= {func} if up else set()
                continue
            for caller, at, candidate, on, text in up:
                serial += 1
                both = chips & on if on else chips
                if not both <= seen.get(caller, set()):
                    heapq.heappush(queue, (guesses + candidate, steps + 1, serial, caller, both, (caller, at, candidate, text, path)))
        named = lambda why: 0 if why.startswith(("RM", "named")) else 1 if why.startswith("table") else 2
        ranked = sorted(entries.items(), key=lambda e: (e[1][0], named(e[1][2]), e[1][1], e[0]))
        sound = sum(1 for _f, e in ranked if not e[0])
        lines, printed = [], set()
        for func, (guesses, _steps, why, chips, path) in ranked[offset:offset + limit]:
            text = []
            while path:
                if id(path) in printed and path[4]:
                    text.append(f"{path[0]} ...")          # an earlier line has the rest of this path
                    break
                printed.add(id(path))
                caller, at, candidate, how, path = path
                text.append(f"{caller} {at:#x}" + (f" ({how}{'?' if candidate else ''})" if how else ""))
            line = f"{'candidate' if guesses else 'static'}  [{why}] " + " -> ".join(text if path else text + [name])
            lines.append(line + ("" if chips == every else f"  (only {self.chips(chips)})"))
            if sum(map(len, lines)) > MAX_CHARS:
                lines.pop()
                break
        out = [f"Up from {name}{self.binding(name)}: {len(ranked)} entry points, {sound} by static calls only, {len(ranked) - sound} with a "
               f"candidate step (?); {self.index.about(self.other)}"] + lines
        if offset + len(lines) < len(ranked):
            out.append(f"{len(ranked) - offset - len(lines)} more: offset={offset + len(lines)}")
        out.append("static = each call is in the code and its target is known. candidate = the class of an object was inferred. "
                   "Neither shows that a call runs, or when. One path per entry point; others can exist. '...' = as in an earlier line.")
        if loose:
            near = ", ".join(f"{f} {n}" for f, n in list(loose.items())[:6])
            out.append(f"NOT followed: calls through the same slot number on an object of unknown class ({near}{' ...' if len(loose) > 6 else ''}).")
        if absent:
            out.append(f"Left out, {len(absent)}: functions that call on, but are in HAL tables of other chips only.")
        if hubs:
            out.append("Common helpers, path stops: " + ", ".join(f"{f} ({n} callers)" for f, n in list(hubs.items())[:8]) + (" ..." if len(hubs) > 8 else ""))
        if deep:
            out.append(f"{len(deep)} functions at depth {depth} have more callers; ask again from one of them: {', '.join(sorted(deep)[:4])}")
        if done >= MAX_NODES:
            out.append(f"Stopped after {MAX_NODES} functions: the list is not complete.")
        return "\n".join(out)

    def insn(self, at):
        mnem, ops = self.rows("SELECT mnem, ops FROM insn JOIN text ON text.id=insn.text WHERE at=?", at)[0]
        return f"{at:#x}  {mnem} {ops}".rstrip()

    # Instructions

    def instructions(self, value, kind, mnemonic, pattern, cls, function, offset, limit):
        where, args, low = [], [], None
        joins = "insn JOIN text ON text.id=insn.text"
        if value:
            if re.fullmatch(NUMBER, value):
                low = high = number(value)
            elif m := re.fullmatch(rf"({NUMBER})\s*(?:\.\.|:)\s*({NUMBER})", value):
                low, high = number(m[1]), number(m[2])
                if low > high:
                    raise SearchError(f"empty range {value}")
            else:
                low = high = self.function(value)[2]
            joins = "val JOIN insn ON insn.at=val.at JOIN text ON text.id=insn.text"
            where.append("value BETWEEN ? AND ?")
            args += [low, high]
        if kind:
            if kind not in KINDS:
                raise SearchError(f"kind must be one of {', '.join(KINDS)} or callers")
            if not value:
                raise SearchError("kind needs a value: it says how the instruction uses that constant")
            where.append("val.kind IN (%s)" % ",".join("?" * len(KINDS[kind])))
            args += KINDS[kind]
        if mnemonic:
            where.append("mnem LIKE ?")
            args.append(mnemonic.lower().replace("%", "") + "%")
        if pattern:
            compiled = safe_pattern(pattern)
            self.db.create_function("matches", 1, lambda ops: compiled.search(ops) is not None, deterministic=True)
        if cls:
            cls = self.cls(cls)
            where.append("EXISTS(SELECT 1 FROM mem WHERE mem.at=insn.at AND class=?" +
                         (" AND off BETWEEN ? AND ?)" if value else ")"))
            args += [cls, low, high] if value else [cls]
        if function:
            where.append("insn.func=?")
            args.append(self.function(function)[0])
        if not (value or pattern or mnemonic or function):
            raise SearchError("give a value, a pattern, a mnemonic or a function")
        if pattern:
            if value or function:
                where.append("matches(ops)")
            else:                               # each distinct operand text once, then its instructions
                texts = " AND ".join(["matches(ops)"] + (["mnem LIKE ?"] if mnemonic else []))
                where.append(f"insn.text IN (SELECT id FROM text WHERE {texts})")
                args += [mnemonic.lower().replace("%", "") + "%"] if mnemonic else []
        found = self.rows(f"SELECT DISTINCT insn.at, insn.func FROM {joins} WHERE {' AND '.join(where)} ORDER BY insn.at", *args)
        out = [f"{len(found)} instructions in {len({f for _a, f in found})} functions; {self.index.about(self.other)}"]
        if value and not re.match(r"[0-9]", value):
            out += self.slot_callers(value)
            held = self.held(value)
            out += [f"In data tables, {len(held)}: " + "; ".join(held[:12]) + (" ..." if len(held) > 12 else "")] if held else []
        last, size = None, 0
        shown = 0
        for at, func in found[offset:offset + limit]:
            lines = []
            if func != last:
                name, = self.rows("SELECT name FROM func WHERE id=?", func)[0]
                lines.append(f"{name or '(no function)'}{self.binding(name)}")
            marks = {f"{c}{'' if sure else '?'}{o:+#x}" + (" on some path" if not only else "") for c, o, sure, only in
                     self.rows("SELECT class, off, sure, only FROM mem WHERE at=? AND class IS NOT NULL", at)}
            lines.append("  " + self.insn(at) + (f"   ; {' or '.join(sorted(marks))}" if marks else ""))
            size += sum(map(len, lines)) + len(lines)
            if size > MAX_CHARS:
                break
            out += lines
            last, shown = func, shown + 1
        end = offset + shown
        if end < len(found):
            out.append(f"{len(found) - end} more: offset={end}")
        elif offset and not shown:
            out.append(f"offset {offset} is past the end")
        if low is not None and low <= 0 <= high:
            out.append("An access without a displacement, such as [rax], is not listed for 0.")
        return "\n".join(out)

    # Fields

    def field(self, name, off, kind, depth, offset, limit):
        cls = self.cls(name)
        if kind not in ("", "read", "write"):
            raise SearchError("with CLASS+OFFSET, kind is read or write")
        wanted = {"read": "r", "write": "w"}.get(kind, "")

        def accesses(where, *args):
            """Every access that covers the field; `where` limits the object, off is relative to it."""
            low = args[-1]
            return self.rows(f"SELECT name, at, off, width, rw, sure, only FROM mem JOIN func ON func.id=mem.func WHERE {where} "
                             "AND off BETWEEN ? AND ? AND off+width>? AND rw!='a' AND instr(rw,?) ORDER BY at",
                             *args[:-1], low - NEAR, low, low, wanted)

        direct = accesses("class=?", cls, off)
        nodes, loose, dropped = self.follow(cls, off, depth)
        lines = []
        by_func = collections.defaultdict(list)
        for row in direct:
            by_func[row[0]].append(row)
        for func, rows in by_func.items():
            lines.append(f"{func}{self.binding(func)}")
            lines += ["  " + self.show(r, off, cls) for r in rows]
        through, silent, reached, seen = [], 0, set(), {row[1] for row in direct}
        for (func, base, rest), node in nodes.items():
            rows = accesses("name=? AND base=?", func, base, rest)
            rows = [r for r in rows if r[1] not in seen]
            if not rows:
                silent += 1
                continue
            reached.add(func)
            through.append((node, func, base, rest, rows))
        body = []
        for node, func, base, rest, rows in through:
            what = f"argument {int(base[1]) + 1} ({ARGUMENTS[int(base[1])]})" if base[0] == "p" else f"the result of {base[2:]}"
            body.append(f"{func}{self.binding(func)}: when called as below, {what} points to {cls}+{off - rest:#x}, inside the "
                        f"object; +{rest:#x} from there is the field")
            body += ["  " + self.show(r, rest, None) for r in rows]
            body.append("  by " + self.chain(nodes, node))
            if len(node["from"]) > 1:
                body.append(f"  and {len(node['from']) - 1} more calls: " + ", ".join(
                    f"{f} {a:#x}" for f, a, *_rest in node["from"][1:5]) + (" ..." if len(node["from"]) > 5 else ""))
        seen |= {row[1] for t in through for row in t[4]}
        unknown = {(at, func) for at, func in self.rows("SELECT at, func FROM mem WHERE class IS NULL AND off=? AND rw!='a' "
                                                        "AND instr(rw,?)", off, wanted) if at not in seen}
        total = sum(len(t[4]) for t in through)
        head = [f"{cls}+{off:#x}{' ' + kind if kind else ''}: {len(direct)} direct accesses in {len(by_func)} functions, {total} through a "
                f"pointer in {len(reached)} functions; {self.index.about(self.other)}"]
        tail = [f"Not followed, {len(loose)}: " + ("nearest first" if loose else "none")]
        tail += ["  " + text for _near, text in loose[:12]] + ([f"  ... {len(loose) - 12} more"] if len(loose) > 12 else [])
        tail.append(f"{silent} other functions get a pointer and do not touch the field with it."
                    + (f" {dropped} calls lie beyond depth {depth} and were not followed." if dropped else ""))
        tail.append(f"Object not known: {len(unknown)} more accesses at +{off:#x} in {len({f for _a, f in unknown})} functions; most use "
                    f"other objects. List them with value=\"{off:#x}\".")
        tail.append("Not covered at all: pointers passed on the stack, and copies through memcpy-like helpers. No hit is not proof.")
        tail.append('Other callers can pass other objects. "?" = class or call target inferred; "on some path" = the register can also hold another value.')
        everything = (["Direct"] + lines if lines else []) + (["Through a pointer"] + body if body else [])
        page, size = [], 0
        for line in everything[offset:offset + limit]:
            size += len(line) + 1
            if size > MAX_CHARS:
                break
            page.append(line)
        if offset + len(page) < len(everything):
            page.append(f"{len(everything) - offset - len(page)} more lines: offset={offset + len(page)}")
        return "\n".join(head + page + tail)

    def show(self, row, off, cls):
        _func, at, start, width, rw, sure, only = row
        note = ACCESS[rw] + ("" if start == off else f", {width} bytes from {off - start:#x} before the field")
        note += "" if cls is None or sure else f", {cls}?"
        return f"{self.insn(at)}   ; {note}" + ("" if only else ", on some path")

    ARGS = ("SELECT name, off, at, k, target, slotclass, slot, sure, only FROM arg JOIN func ON func.id=arg.func WHERE %s "
            "AND off BETWEEN 0 AND ? AND NOT (off=0 AND typed)")
    ESCAPES = "SELECT name, off, at, how, only FROM esc JOIN func ON func.id=esc.func WHERE %s AND off BETWEEN 1 AND ?"

    def follow(self, cls, off, depth):
        """(function, what holds the pointer, remaining offset) -> how it got there, plus what could not be followed.

        A pointer to the object itself is followed only where the callee's argument has no class: else it is "direct".
        """
        nodes, loose, dropped = {}, [], 0
        work = [(row, None, off) for row in self.rows(self.ARGS % "class=?", cls, off)]
        out = [(row, None, off) for row in self.rows(self.ESCAPES % "class=?", cls, off)]
        level = 0
        while work or out:
            level, found, following, leaving = level + 1, [], [], []
            for (func, start, at, k, target, slotclass, slot, sure, only), parent, rest in work:
                left, how = rest - start, ""
                if target and self.rows("SELECT 1 FROM func WHERE name=?", target):
                    targets = [target]
                elif slotclass:
                    targets = sorted({f for f, in self.rows("SELECT func FROM hal WHERE class=? AND slot=?", slotclass, slot)})
                    how = f"{slotclass} HAL {slot:+#x}" + ("" if self.index.forms.get(slotclass) == "verified" and sure else "?")
                else:
                    loose.append((left, f"{func} {self.insn(at)}: argument {k + 1} points {left:#x} before the field, " +
                                  (f"external function {target}" if target else
                                   "call target not known; the register can be a leftover")))
                    continue
                found += [((name, f"p{k}", left), (func, at, parent, how, only)) for name in targets]
            for (func, start, at, how, only), parent, rest in out:
                left = rest - start
                callers = self.rows("SELECT DISTINCT caller.name FROM func JOIN val ON value=func.start AND kind='call' JOIN insn "
                                    "ON insn.at=val.at JOIN func caller ON caller.id=insn.func WHERE func.name=?", func) \
                    if how == "returned" else []
                if not callers:
                    loose.append((left, f"{func} {self.insn(at)}: a pointer {left:#x} before the field is {how}"))
                found += [((caller, "R:" + func, left), (func, at, parent, "returned", only)) for caller, in callers]
            for key, step in found:
                if key in nodes:
                    nodes[key]["from"].append(step)
                    continue
                if level > depth:
                    dropped += 1
                    continue
                nodes[key] = {"from": [step]}
                ident = self.rows("SELECT id FROM func WHERE name=?", key[0])
                if not ident:
                    loose.append((key[2], f"{step[0]} {self.insn(step[1])}: HAL target {key[0]} is not in the index"))
                    continue
                where = ident[0][0], key[1], key[2]
                following += [(row, key, key[2]) for row in self.rows(self.ARGS % "func=? AND base=?", *where)]
                leaving += [(row, key, key[2]) for row in self.rows(self.ESCAPES % "func=? AND base=?", *where)]
            work, out = following, leaving
        return nodes, sorted(set(loose)), dropped

    def chain(self, nodes, node):
        """The first path, from the call that is nearest to the access back to the object."""
        steps = []
        while node:
            func, at, parent, how, only = node["from"][0]
            steps.append(f"{func} {at:#x}" + (f" ({how})" if how else "") + ("" if only else " on some path"))
            node = nodes[parent] if parent else None
        return " <- ".join(steps)


def search(index, value="", kind="", mnemonic="", pattern="", cls="", function="", offset=0, limit=60, depth=6, program=""):
    """The text reply. program: the stamp of Ghidra's last reply, only for the warning."""
    if offset < 0 or limit < 1:
        raise SearchError("offset must be 0 or more and limit 1 or more")
    limit = min(limit, MAX_LIMIT)
    with index.open() as request:
        request.other = program
        field = FIELD.match(value.strip())
        if field:
            if mnemonic or pattern or cls or function:
                raise SearchError("CLASS+OFFSET works with kind, offset and limit only")
            return request.field(field[1], number(field[2]), kind, depth, offset, limit)
        if kind == "callers":
            if mnemonic or pattern or cls or function or not value:
                raise SearchError("kind=callers needs value=FUNCTION, and works with offset and limit only")
            return request.callers(value.strip(), 12, offset, limit)
        return request.instructions(value.strip(), kind, mnemonic, pattern, cls, function, offset, limit)

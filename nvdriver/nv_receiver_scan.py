"""Symbolic scan of one stock function: which value each memory access, call and return uses.

Stage 1 of the receiver index (nv_receiver_index.py). Needs capstone, so it runs outside the bridge.

A value is (base, offset). Bases: "p0".."p5" (System V integer arguments), "[b+off]" (8-byte load),
"[b+off*8]" (indexed 8-byte load), "R:name" (result of a direct call), "S" (RBP frame), "T" (RSP frame),
"0" (zero). Two paths that disagree make a value unknown; zero joins with anything (NULL is never a receiver).
"""
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

ARGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
CALLER_SAVED = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
ZERO = ("0", 0)
MAX_BASE = 90      # characters; longer load chains are dropped
MAX_VISITS = 40    # per block; a block that does not converge is not reported
PLAIN = frozenset("mov lea cmp test add sub and or xor push pop shl shr sar movzx movsx movsxd movabs nop endbr64 "
                  "not neg inc dec bt".split())
_WIDE = {}
for _r in "ax bx cx dx si di bp sp".split():
    for _n in ["r" + _r, "e" + _r, _r] + ([_r[0] + "l", _r[0] + "h"] if _r[1] == "x" else [_r + "l"]):
        _WIDE[_n] = "r" + _r
for _i in range(8, 16):
    for _s in ("", "d", "w", "b"):
        _WIDE["r%d%s" % (_i, _s)] = "r%d" % _i


def _join(a, b):
    if a == b or b == ZERO:
        return a
    return b if a == ZERO else None


def _load(base, off, indexed=False):
    text = "[%s%+x%s]" % (base, off, "*8" if indexed else "")
    return (text, 0) if len(text) <= MAX_BASE else None


def _set(state, reg, value):
    if value is None:
        state.pop(reg, None)
    elif reg is not None:
        state[reg] = value


def _store(state, slot, value, size=8):
    for delta in range(-7, max(size, 1)):
        state.pop((slot[0], slot[1] + delta), None)
    if value is not None:
        state[slot] = value


class Scanner:
    def __init__(self):
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True

    def scan(self, code, start, relocs):
        """code: bytes of one function at section offset start; relocs: {field offset: symbol} of branches."""
        self.relocs = relocs
        ins = list(self.md.disasm(code, start))
        blocks, succ, order = self._blocks(ins, start)
        entry = {reg: ("p%d" % i, 0) for i, reg in enumerate(ARGS)}
        entry.update(rbp=("S", 0), rsp=("T", 0))
        states, work, visits = {start: entry}, [start], {}
        while work:
            addr = work.pop()
            visits[addr] = visits.get(addr, 0) + 1
            if visits[addr] > MAX_VISITS:
                continue
            state = dict(states[addr])
            for i in blocks[addr]:
                self._step(i, state, None)
            for s in succ[addr]:
                old = states.get(s)
                if old is None:
                    states[s] = dict(state)
                    work.append(s)
                    continue
                new = {k: j for k, v in old.items() if k in state and (j := _join(v, state[k])) is not None}
                if new != old:
                    states[s] = new
                    work.append(s)
        out = {"mem": [], "calls": [], "rets": []}
        for addr in order:
            if addr in states and visits.get(addr, 0) <= MAX_VISITS:
                state = dict(states[addr])
                for i in blocks[addr]:
                    self._step(i, state, out)
        return out

    def _blocks(self, ins, start):
        leaders = {start}
        for n, i in enumerate(ins):
            if i.mnemonic[0] == "j" or i.mnemonic in ("ret", "notrack jmp"):
                if n + 1 < len(ins):
                    leaders.add(ins[n + 1].address)
                if self._local(i) is not None:
                    leaders.add(self._local(i))
        blocks, cur = {}, None
        for i in ins:
            if i.address in leaders:
                cur = blocks[i.address] = []
            cur.append(i)
        order, succ = sorted(blocks), {}
        for n, addr in enumerate(order):
            last = blocks[addr][-1]
            out = [self._local(last)] if self._local(last) in blocks else []
            if last.mnemonic not in ("jmp", "notrack jmp", "ret", "ud2", "int3") and n + 1 < len(order):
                out.append(order[n + 1])
            succ[addr] = out
        return blocks, succ, order

    def _symbol(self, i):
        return self.relocs.get(i.address + i.size - 4)   # rel32 is the last field of a branch

    def _local(self, i):
        if i.mnemonic[0] == "j" and i.operands and i.operands[0].type == X86_OP_IMM and self._symbol(i) is None:
            return i.operands[0].imm
        return None

    @staticmethod
    def _ref(i, mem, state):
        """(base, displacement, indexed by 8) of a memory operand whose base value is known."""
        value = state.get(i.reg_name(mem.base)) if mem.base else None
        if value is None or value == ZERO or (mem.index and mem.scale != 8):
            return None
        return value[0], value[1] + mem.disp, bool(mem.index)

    def _step(self, i, state, out):
        m, ops = i.mnemonic, i.operands
        if m.startswith("notrack "):
            m = m[8:]
        if out is not None and m not in ("lea", "nop"):
            for op in ops:
                if op.type == X86_OP_MEM:
                    ref = self._ref(i, op.mem, state)
                    if ref is None and op.mem.base and i.reg_name(op.mem.base) != "rip" and op.mem.disp:
                        ref = "?", op.mem.disp     # an access whose object is not known
                    if ref and ref[0] not in ("S", "T"):
                        out["mem"].append((i.address, ref[0], ref[1], op.size,
                                           ("w" if op.access & 2 else "") + ("r" if op.access & 1 else "")))
        if m in ("call", "jmp") and ops:
            return self._branch(i, m, ops[0], state, out)
        if m == "ret":
            if out is not None:
                out["rets"].append(state.get("rax"))
            return
        if m[0] == "j":
            return
        reg = _WIDE.get(i.reg_name(ops[0].reg)) if ops and ops[0].type == X86_OP_REG else None
        if m in ("push", "pop"):
            sp = state.get("rsp")
            if m == "push":
                if sp:
                    state["rsp"] = sp = (sp[0], sp[1] - 8)
                    _store(state, sp, state.get(reg))
            else:
                _set(state, reg, state.get(sp) if sp else None)
                if sp:
                    state["rsp"] = (sp[0], sp[1] + 8)
            return
        if len(ops) == 2 and reg:
            src, size = ops[1], ops[0].size
            zero = (m == "xor" and src.type == X86_OP_REG and src.reg == ops[0].reg) or \
                   (m in ("mov", "movabs") and src.type == X86_OP_IMM and src.imm == 0)
            if zero and size >= 4:
                return _set(state, reg, ZERO)
            if size == 8 and m == "mov":
                value = None
                if src.type == X86_OP_REG:
                    value = state.get(i.reg_name(src.reg))
                elif src.type == X86_OP_MEM:
                    ref = self._ref(i, src.mem, state)
                    if ref and ref[0] in ("S", "T"):
                        value = None if ref[2] else state.get(ref[:2])
                    elif ref:
                        value = _load(*ref)
                return _set(state, reg, value)
            if size == 8 and m == "lea":
                ref = self._ref(i, src.mem, state)
                return _set(state, reg, ref[:2] if ref and not ref[2] else None)
            if size == 8 and m in ("add", "sub") and src.type == X86_OP_IMM:
                old = state.get(reg)
                return _set(state, reg, (old[0], old[1] + (src.imm if m == "add" else -src.imm))
                            if old and old != ZERO else None)
        if ops and ops[0].type == X86_OP_MEM and ops[0].access & 2:
            ref = self._ref(i, ops[0].mem, state)
            if ref and ref[0] in ("S", "T") and not ref[2]:
                value = None
                if m == "mov" and ops[0].size == 8:
                    value = state.get(i.reg_name(ops[1].reg)) if ops[1].type == X86_OP_REG else \
                        ZERO if ops[1].type == X86_OP_IMM and ops[1].imm == 0 else None
                _store(state, ref[:2], value, ops[0].size)
        if m in PLAIN or m.startswith(("set", "cmov")):
            if reg and ops[0].access & 2:
                state.pop(reg, None)
            return
        for r in i.regs_access()[1]:
            state.pop(_WIDE.get(i.reg_name(r)), None)

    def _branch(self, i, m, op, state, out):
        symbol, value, known = self._symbol(i) if op.type == X86_OP_IMM else None, None, True
        if op.type == X86_OP_REG:
            value = state.get(i.reg_name(op.reg))
        elif op.type == X86_OP_MEM:
            ref = self._ref(i, op.mem, state)
            value = _load(*ref) if ref else None
        elif symbol and symbol.startswith("__x86_indirect_thunk_"):
            value, symbol = state.get(symbol.rsplit("_", 1)[-1]), None
        elif symbol is None:
            if m == "jmp":
                return           # a branch inside the function
            known = False
        if out is not None and known:
            out["calls"].append((i.address, symbol, value, [state.get(r) for r in ARGS]))
            if m == "jmp":
                out["rets"].append(("R:" + symbol, 0) if symbol else None)
        if m == "jmp":
            return
        escaped = [state[r][1] for r in ARGS if r in state and state[r][0] == "S"]
        if escaped:              # the callee may write the frame slots it was given
            for key in [k for k in state if isinstance(k, tuple) and k[0] == "S" and k[1] >= min(escaped)]:
                del state[key]
        for r in CALLER_SAVED:
            state.pop(r, None)
        if symbol:
            state["rax"] = ("R:" + symbol, 0)

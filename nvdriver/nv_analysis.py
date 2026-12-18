"""Opt-in NVIDIA annotations backed by a configured vbios-lab checkout."""
import importlib
import json
import re
import sys
import time
from pathlib import Path

CHILD_DEREF = re.compile(r"\*\s*\(\s*(?:u?long|u?int|u?short|u?char|byte|undefined\d+|void\s*\*)\s*\*?\s*\)\s*\(\s*(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
INDIRECT_CALL = re.compile(r"\(\*\*?\s*\(\s*code\s*\*\*\s*\)\s*\(\s*(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*\)\s*\(")
HEX = re.compile(r"(?<![\w])0x[0-9a-fA-F]{3,}(?![\w])")

class VbiosKnowledge:
    def __init__(self, root=""):
        if not root:
            raise RuntimeError("NVIDIA analysis is disabled; set GHIDRA_MCP_VBIOS_LAB_DIR")
        self.root = Path(root).expanduser().resolve()
        if not (self.root / "vbioslab").is_dir():
            raise RuntimeError(f"not a vbios-lab checkout: {self.root}")
        path = str(self.root / "vbioslab")
        if path not in sys.path:
            sys.path.insert(0, path)
        self.server = importlib.import_module("mcp_server")
        self.nvoc = importlib.import_module("tools_nvoc")
        self.calls = importlib.import_module("tools_callsites")
        self._children = None
        self._register_cache = {}

    def gpu_children(self):
        if self._children is None:
            self._children = self.nvoc.stock_gpu_children(tags=None)
        return self._children

    def callsites(self, caller):
        return self.calls.t_stock_callsites(caller=caller)

    def hal_slot(self, object_name, slot):
        return self.server.t_stock_hal(object=object_name, slot=slot, compact=True)

    def registers(self, addresses):
        missing = [str(a) for a in addresses if str(a) not in self._register_cache]
        if missing:
            children = _data(self.gpu_children())
            for tag in children.get("tags", {}):
                result = _data(self.server.t_register(addresses=missing, chip=tag,
                                                       sources=["name", "nvdriver"], format="json"))
                for row in result.get("registers", []):
                    self._register_cache.setdefault(str(row.get("address")), {})[tag] = {
                        "name": row.get("name"), "block": row.get("block"),
                        "nvidia_names": row.get("nvidia_names", []),
                        "stock_static": {"readers": row.get("stock_static", {}).get("readers", []),
                                         "writers": row.get("stock_static", {}).get("writers", [])}}
        return {str(a): self._register_cache.get(str(a), {}) for a in addresses}

    def register_refs(self, caller):
        # vbios-lab's stock_register_refs index is the authoritative helper set;
        # filter its constant-argument records to this exact caller.
        return [row for row in self.calls._index().get("register_refs", [])
                if row.get("caller", "").casefold() == caller.casefold()
                and row.get("address") is not None and row.get("status") == "constant"]

    def objvbios(self, offset):
        return self.server.t_objvbios(query=offset)

    def control(self, value):
        return self.server.t_stock_control(query=value)

def _data(result):
    if isinstance(result, dict):
        return result
    if isinstance(result, str):
        try:
            parsed = json.loads(result)
            return parsed if isinstance(parsed, dict) else {"value": parsed}
        except (ValueError, TypeError):
            return {"value": result}
    return {"value": result}

def _resolved(result, collection=None):
    if not isinstance(result, dict) or result.get("error"):
        return False
    if collection is not None:
        return bool(result.get(collection))
    return bool(result.get("name") or result.get("nvidia_names") or result.get("nvdriver_semantic") or result.get("stock_static", {}).get("references"))

def facts_for(text, function, knowledge):
    facts, annotations = [], []
    gpu_matches = [m for m in CHILD_DEREF.finditer(text) if m.group(1) == "param_1"]
    offsets = sorted({int(m.group(2), 0) for m in gpu_matches})
    children_by_offset = {}
    if offsets:
        try:
            children = _data(knowledge.gpu_children())
            tags = children.get("tags", {})
            by_offset = {}
            for tag, data in tags.items():
                for child in data.get("children", []):
                    by_offset.setdefault(int(child.get("gpu_offset", "0"), 0), {})[tag] = child.get("name")
            children_by_offset = by_offset
            annotations.append({"kind": "gpu_children", "offsets": [hex(o) for o in offsets],
                                "matches": {hex(o): by_offset.get(o, {}) for o in offsets},
                                "tags": sorted(tags), "provenance": "stock_gpu_children"})
            facts.extend({"kind": "objgpu_child", "offset": hex(offset),
                          "classes_by_chip": by_offset.get(offset, {}),
                          "resolved": bool(by_offset.get(offset)),
                          "chip_disagreement": len(set(by_offset.get(offset, {}).values())) > 1,
                          "receiver_basis": "param_1 treated as OBJGPU by first-argument heuristic [I]",
                          "provenance": "stock_gpu_children [D]"} for offset in offsets)
        except Exception as exc:
            annotations.append({"kind": "gpu_children", "error": str(exc), "provenance": "stock_gpu_children"})
            facts.extend({"kind": "objgpu_child", "offset": hex(offset), "resolved": False,
                          "reason": str(exc), "provenance": "stock_gpu_children"} for offset in offsets)
    # Follow direct local aliases of a child pointer. This is intentionally
    # shallow and records the first-parameter assumption in each field fact.
    aliases, vbios_field_set = {}, set()
    assignment = re.compile(r"\b(\w+)\s*=\s*\*\s*\(\s*(?:u?long|u?int|void\s*\*)\s*\*?\s*\)\s*\(\s*(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
    for line in text.splitlines():
        match = assignment.search(line)
        if match:
            dest, base, displacement = match.groups()
            if base == "param_1":
                names = set(children_by_offset.get(int(displacement, 0), {}).values())
                aliases[dest] = next(iter(names)) if len(names) == 1 else None
            else:
                aliases.pop(dest, None)
        vbios_field_set.update(int(m.group(2), 0) for m in CHILD_DEREF.finditer(line)
                               if aliases.get(m.group(1)) == "OBJVBIOS")
    vbios_fields = sorted(vbios_field_set)
    for offset in vbios_fields:
        try:
            result = _data(knowledge.objvbios(hex(offset)))
            rows = result.get("rows", [])
            facts.append({"kind": "objvbios_field", "offset": hex(offset), "fields": rows,
                          "resolved": bool(rows), "receiver_class": "OBJVBIOS",
                          "receiver_basis": "local alias from first parameter plus stock_gpu_children offset [I/D]",
                          "provenance": "vbios_objvbios"})
            annotations.append({"kind": "objvbios_field", "offset": hex(offset), "fields": rows,
                                "provenance": "vbios_objvbios"})
        except Exception as exc:
            facts.append({"kind": "objvbios_field", "offset": hex(offset), "resolved": False,
                          "error": str(exc), "provenance": "vbios_objvbios"})
    slots = sorted({int(m.group(2), 0) for m in INDIRECT_CALL.finditer(text)})
    if slots:
        try:
            sites = _data(knowledge.callsites(function))
            annotations.append({"kind": "callsites", "slots": [hex(s) for s in slots], "knowledge": sites, "provenance": "stock_callsites/stock_hal"})
            rows = sites.get("callsites", sites.get("sites", [])) if isinstance(sites, dict) else []
            for slot in slots:
                matches = [r for r in rows if int(str(r.get("displacement", "0")), 0) == slot]
                bindings = []
                for row in matches:
                    bindings.extend(row.get("bindings", []) if isinstance(row.get("bindings"), list) else [])
                    slot_bindings = row.get("slot_bindings", {})
                    if isinstance(slot_bindings, dict):
                        bindings.extend({"chip": chip, "function": fn} for chip, fn in slot_bindings.items())
                    receiver = row.get("receiver", {})
                    receiver_class = receiver.get("class") if isinstance(receiver, dict) else None
                    if receiver_class:
                        try:
                            hal = _data(knowledge.hal_slot(receiver_class, hex(slot)))
                            bindings.extend({"chip": chip, "function": fn} for chip, fn in hal.get("tags", {}).items()
                                            if fn)
                        except Exception as exc:
                            annotations.append({"kind": "hal_slot", "class": receiver_class,
                                                "slot": hex(slot), "error": str(exc),
                                                "provenance": "stock_hal"})
                targets = {str(binding.get("function")) for binding in bindings if binding.get("function")}
                facts.append({"kind": "indirect_call", "slot": hex(slot), "matches": matches,
                              "bindings": bindings, "resolved": bool(targets),
                              "chip_disagreement": len(targets) > 1,
                              "provenance": "stock_callsites/stock_hal"})
        except Exception as exc:
            annotations.append({"kind": "callsites", "error": str(exc), "provenance": "stock_callsites/stock_hal"})
            facts.extend({"kind": "indirect_call", "slot": hex(s), "matches": [], "resolved": False, "provenance": "stock_callsites/stock_hal"} for s in slots)
    try:
        refs = knowledge.register_refs(function)
    except Exception as exc:
        refs = []
        annotations.append({"kind": "register_refs", "error": str(exc), "provenance": "stock_register_refs"})
    refs_by_address = {}
    for ref in refs:
        refs_by_address.setdefault(int(ref["address"]), []).append(ref)
    try:
        register_data = knowledge.registers([hex(address) for address in sorted(refs_by_address)]) if refs_by_address else {}
    except Exception as exc:
        register_data = {}
        annotations.append({"kind": "register", "error": str(exc), "provenance": "nv_register"})
    for address, rows in sorted(refs_by_address.items()):
        literal = hex(address)
        per_chip = register_data.get(literal, {})
        helpers = sorted({r.get("helper") for r in rows if r.get("helper")})
        names = {chip: data.get("name") for chip, data in per_chip.items() if data.get("name")}
        resolved_names = set(names.values())
        name = next(iter(resolved_names)) if len(resolved_names) == 1 else ("chip-dependent" if resolved_names else None)
        annotations.append({"kind": "register", "address": literal, "names_by_chip": names,
                            "helpers": helpers, "provenance": "stock_register_refs/nv_register"})
        facts.append({"kind": "register", "address": literal, "name": name, "names_by_chip": names,
                      "helpers": helpers, "resolved": bool(names),
                      "chip_disagreement": len(resolved_names) > 1,
                      "provenance": "stock_register_refs/nv_register"})
    controls = sorted({int(m.group(), 16) for m in HEX.finditer(text)
                       if int(m.group(), 16) & 0xffff0000 in (0x20800000, 0x00800000)})
    for control in controls:
        try:
            result = _data(knowledge.control(hex(control)))
            annotations.append({"kind": "rm_control", "id": hex(control), "knowledge": result,
                                "provenance": "stock_control"})
            controls_found = result.get("controls", [])
            facts.append({"kind": "rm_control", "id": hex(control), "handlers": [x.get("handler") for x in controls_found], "resolved": _resolved(result, "controls"),
                          "provenance": "stock_control"})
        except Exception as exc:
            facts.append({"kind": "rm_control", "id": hex(control), "resolved": False,
                          "error": str(exc), "provenance": "stock_control"})
    try:
        handler_result = _data(knowledge.control(function))
        for row in handler_result.get("controls", []):
            facts.append({"kind": "rm_control", "id": hex(int(row["id"])), "handler": row.get("handler"),
                          "owner_class": row.get("owner_class"), "resolved": True,
                          "provenance": "stock_control"})
            annotations.append({"kind": "rm_control", "id": hex(int(row["id"])), "handler": row.get("handler"),
                                "owner_class": row.get("owner_class"), "provenance": "stock_control"})
    except Exception as exc:
        annotations.append({"kind": "rm_control_handler", "error": str(exc), "provenance": "stock_control"})
    return facts, annotations

def opacity(text, facts):
    all_derefs = list(CHILD_DEREF.finditer(text))
    resolved_offsets = {f["offset"] for f in facts if f["kind"] == "objgpu_child" and f.get("resolved")}
    unresolved_derefs = sum(1 for m in all_derefs if hex(int(m.group(2), 0)) not in resolved_offsets)
    call_candidates = len({int(m.group(2), 0) for m in INDIRECT_CALL.finditer(text)})
    resolved_calls = len({f["slot"] for f in facts if f["kind"] == "indirect_call" and f.get("resolved")})
    unresolved_calls = max(0, call_candidates - resolved_calls)
    register_candidates = sum(1 for f in facts if f["kind"] == "register")
    resolved_registers = len({f["address"] for f in facts if f["kind"] == "register" and f.get("resolved")})
    unnamed_registers = max(0, register_candidates - resolved_registers)
    untyped_receivers = len(set(re.findall(r"\bparam_\d+\b", text)))
    return {"unresolved_raw_offset_dereferences": unresolved_derefs, "unresolved_indirect_calls": unresolved_calls, "unnamed_register_constants": unnamed_registers, "untyped_receivers": untyped_receivers, "total": unresolved_derefs + unresolved_calls + unnamed_registers + untyped_receivers}

def annotate(text, function, knowledge):
    facts, knowledge_rows = facts_for(text, function, knowledge)
    comments = []
    for row in facts:
        if row["kind"] == "objgpu_child" and row.get("resolved"):
            classes = row.get("classes_by_chip", {})
            names = sorted(set(classes.values()))
            chip_list = ", ".join(f"{chip}:{name}" for chip, name in sorted(classes.items()))
            label = names[0] if len(names) == 1 else "chip-dependent child"
            comments.append(f"/* GPU+{row['offset']}: {label} ({chip_list}) [D stock_gpu_children; I param_1 receiver] */")
        if row["kind"] == "indirect_call" and row.get("resolved"):
            names = sorted({f"{x.get('chip', 'chip')}:{x.get('function')}" for x in row["bindings"] if x.get("function")})
            if names:
                comments.append(f"/* NVIDIA slot {row['slot']}: {', '.join(names)} [stock_callsites/stock_hal] */")
        if row["kind"] in ("objvbios_field", "register", "rm_control") and row.get("resolved"):
            key = {"objvbios_field": "offset", "register": "address", "rm_control": "id"}[row["kind"]]
            source = row["provenance"]
            detail = row.get("name") or row.get("handler") or ", ".join(row.get("handlers", [])) or "resolved"
            comments.append(f"/* NVIDIA {row['kind']} {row[key]}: {detail} [{source}] */")
    before_facts = [{**fact, "resolved": False} for fact in facts]
    return {"function": function, "decompile": text + ("\n" + "\n".join(comments) if comments else ""), "facts": facts, "knowledge": knowledge_rows, "opacity_before": opacity(text, before_facts), "opacity": opacity(text, facts)}

def wait_job(jobs, job_id, timeout=600):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        status = jobs.status(job_id)
        if status.get("status") in ("completed", "failed"):
            return status.get("result") or {}
        time.sleep(0.1)
    return {"error": "timed out waiting for decompile job", "job_id": job_id}

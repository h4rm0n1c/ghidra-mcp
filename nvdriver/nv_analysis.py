"""Opt-in NVIDIA annotations backed by a configured vbios-lab checkout."""
import importlib
import json
import re
import sys
import time
from pathlib import Path

CHILD_DEREF = re.compile(r"\*\s*\(\s*(?:u?long|u?int|u?short|u?char|byte|undefined\d+|void\s*\*)\s*\*?\s*\)\s*\(\s*(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
FIELD_DEREF = CHILD_DEREF
INDIRECT_CALL = re.compile(r"\(\*\*?\s*\(\s*code\s*\*\*\s*\)\s*\(\s*(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)\s*\)\s*\(")
HEX = re.compile(r"(?<![\w])0x[0-9a-fA-F]{3,}(?![\w])")

# Caller-to-helper receiver propagation verified in stock disassembly and
# decompilation. The caller passes the result of _nv030608rm as arg2;
# that helper returns gpu+0x22d0, the stock KernelFifo child.
FUNCTION_RECEIVERS = {
    "_nv040294rm": {"param_2": "KernelFifo"},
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

class VbiosKnowledge:
    def __init__(self, root=""):
        if not root:
            raise RuntimeError("NVIDIA analysis is disabled; set GHIDRA_MCP_VBIOS_LAB_DIR")
        self.root = Path(root).expanduser().resolve()
        if not (self.root / "vbioslab").is_dir():
            raise RuntimeError(f"not a vbios-lab checkout: {self.root}")
        path = str(self.root / "vbioslab")
        if path not in sys.path:
            sys.path.append(path)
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

    def stock_fields(self, object_name, offset):
        return self.server.t_stock_fields(object=object_name, offset=offset)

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
    children_by_offset, skipped = {}, []
    if offsets:
        try:
            children = _data(knowledge.gpu_children())
            tags = children.get("tags", {})
            by_offset = {}
            for tag, data in tags.items():
                for child in (data.get("children", []) if isinstance(data, dict) else []):
                    if not isinstance(child, dict):
                        skipped.append({"source": "stock_gpu_children", "chip": tag,
                                        "reason": "malformed child record", "record": child})
                        continue
                    name = child.get("name")
                    offset = child.get("gpu_offset")
                    try:
                        if not name or offset is None:
                            skipped.append({"source": "stock_gpu_children", "chip": tag,
                                            "reason": "missing child name or GPU offset", "record": child})
                            continue
                        parsed_offset = int(offset, 0) if isinstance(offset, str) else int(offset)
                        by_offset.setdefault(parsed_offset, {})[tag] = name
                    except (TypeError, ValueError):
                        skipped.append({"source": "stock_gpu_children", "chip": tag,
                                        "reason": "invalid GPU offset", "record": child})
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
    aliases, vbios_field_set, field_accesses = dict(FUNCTION_RECEIVERS.get(function, {})), set(), {}
    unknown_accesses = {}
    verified_receiver_bases = set(aliases)
    assignment = re.compile(r"\b(\w+)\s*=\s*\*\s*\(\s*(?:u?long|u?int|void\s*\*)\s*\*?\s*\)\s*\(\s*(\w+)\s*\+\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
    writes = {}
    write_re = re.compile(r"(?<![=!<>])\b(\w+)\s*(?:\+=|-=|\*=|/=|%=|\|=|&=|\^=|=(?!=)|\+\+|--)" )
    for line in text.splitlines():
        for match in write_re.finditer(line):
            writes[match.group(1)] = writes.get(match.group(1), 0) + 1
    # A textual decompile does not retain SSA use-def links. Only accept a
    # local alias when it has one definition in the entire function and that
    # definition is a direct child load; all other writes invalidate it.
    for line_index, line in enumerate(text.splitlines()):
        direct = assignment.search(line)
        for match in write_re.finditer(line):
            dest = match.group(1)
            aliases.pop(dest, None)
            if direct and direct.group(1) == dest and writes.get(dest) == 1:
                _, base, displacement = direct.groups()
                if base == "param_1":
                    names = {n for n in children_by_offset.get(int(displacement, 0), {}).values() if n}
                    aliases[dest] = next(iter(names)) if len(names) == 1 else None
        for access in FIELD_DEREF.finditer(line):
            base, displacement = access.groups()
            object_name = "OBJGPU" if base == "param_1" else aliases.get(base)
            if object_name:
                key = (object_name, int(displacement, 0))
                field_accesses.setdefault(key, set()).add((line_index, base))
                if object_name == "OBJVBIOS":
                    vbios_field_set.add(key[1])
            elif base != "param_1":
                unknown_accesses.setdefault(base, {}).setdefault(int(displacement, 0), set()).add((line_index, base))
    # Infer an otherwise untyped argument only when multiple recorded offsets
    # intersect on exactly one NVOC class. The receiver conclusion remains [I].
    inferred_receivers = set()
    for base, by_offset in unknown_accesses.items():
        # A written local can be a transformed, branch-merged, or reused value;
        # offset uniqueness alone cannot recover its current receiver.
        if base in writes:
            continue
        candidates = None
        for offset in sorted(by_offset):
            try:
                result = _data(knowledge.stock_fields(None, hex(offset)))
                classes = {row.get("object") for row in result.get("fields", []) if isinstance(row, dict)
                           if row.get("object") and row.get("source") != "objvbios_map"}
            except Exception:
                classes = set()
            if not classes:
                continue
            candidates = classes if candidates is None else candidates & classes
        if candidates and len(candidates) == 1:
            object_name = next(iter(candidates))
            inferred_receivers.add(base)
            for offset, sites in by_offset.items():
                field_accesses.setdefault((object_name, offset), set()).update(sites)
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
    # Resolve object-relative fields only when the decompile's receiver is an
    # OBJGPU parameter (the existing tagged heuristic) or a direct GPU-child
    # alias whose class came from stock_gpu_children.
    for (object_name, offset), sites in sorted(field_accesses.items()):
        bases = {base for _, base in sites}
        try:
            result = _data(knowledge.stock_fields(object_name, hex(offset)))
            rows = result.get("fields", [])
            rows = rows if isinstance(rows, list) else []
            for row in rows:
                if not isinstance(row, dict) or not row.get("name"):
                    skipped.append({"source": "stock_fields", "object": object_name, "offset": hex(offset),
                                    "reason": "malformed or unnamed field record", "record": row})
            rows = [row for row in rows if isinstance(row, dict) and row.get("name")]
            fact = {"kind": "object_field", "object": object_name, "offset": hex(offset),
                    "fields": rows, "resolved": bool(rows),
                    "receiver_bases": sorted(bases),
                    "receiver_basis": ("param_1 treated as OBJGPU [I]" if "param_1" in bases
                                       else "stock caller _nv013941rm passes _nv030608rm(gpu), which returns gpu+0x22d0 [D]" if bases & verified_receiver_bases
                                       else "unique class intersection across registry offsets [I]" if bases & inferred_receivers
                                       else "direct alias from stock_gpu_children [D]"),
                    "access_sites": [{"line": line_index, "base": base} for line_index, base in sorted(sites)],
                    "provenance": "stock_fields"}
            facts.append(fact)
            annotations.append({"kind": "object_field", "object": object_name, "offset": hex(offset),
                                "fields": rows, "receiver_bases": sorted(bases),
                                "provenance": "stock_fields"})
        except Exception as exc:
            facts.append({"kind": "object_field", "object": object_name, "offset": hex(offset),
                          "resolved": False, "error": str(exc), "provenance": "stock_fields"})
    # Typed pointer fields in existing Ghidra types are also receiver-resolved.
    typed_classes = {}
    for line in text.splitlines():
        for match in re.finditer(r"\b(OBJGPU|OBJVBIOS|OBJDCB|KernelFifo|KernelGmmu|OBJINFOROM)\s*\*\s*(\w+)\b", line):
            typed_classes[match.group(2)] = match.group(1)
    existing_fields = {(fact.get("object"), fact.get("offset")) for fact in facts if fact.get("kind") == "object_field"}
    for line in text.splitlines():
        for match in re.finditer(r"\b(\w+)\s*->\s*(\w+)\b", line):
            base, field_name = match.groups()
            object_name = typed_classes.get(base)
            if not object_name:
                continue
            try:
                result = _data(knowledge.stock_fields(object_name, None))
                type_rows = result.get("fields", [])
                for row in type_rows if isinstance(type_rows, list) else []:
                    if not isinstance(row, dict) or not row.get("name") or row.get("offset") is None:
                        skipped.append({"source": "stock_fields", "object": object_name,
                                        "reason": "malformed typed field record", "record": row})
                        continue
                    if row.get("name") == field_name:
                        key = (object_name, row["offset"])
                        if key not in existing_fields:
                            facts.append({"kind": "object_field", "object": object_name, "offset": row["offset"],
                                          "fields": [row], "resolved": True,
                                          "receiver_basis": "typed Ghidra receiver [D]", "access_sites": [],
                                          "provenance": "stock_fields"})
                            existing_fields.add(key)
            except Exception:
                continue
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
        names = {chip: data.get("name") for chip, data in per_chip.items() if isinstance(data, dict) and data.get("name")}
        resolved_names = set(names.values())
        name = next(iter(resolved_names)) if len(resolved_names) == 1 else ("chip-dependent" if resolved_names else None)
        annotations.append({"kind": "register", "address": literal, "names_by_chip": names,
                            "helpers": helpers, "provenance": "stock_register_refs/nv_register"})
        facts.append({"kind": "register", "address": literal, "name": name, "names_by_chip": names,
                      "helpers": helpers, "resolved": bool(names),
                      "chip_disagreement": len(resolved_names) > 1,
                      "provenance": "stock_register_refs/nv_register"})
    controls = sorted({int(m.group(), 16) for m in re.finditer(r"(?<![\w])0x(?:0080|2080)[0-9a-fA-F]{4}(?![\w])", text)})
    for control in controls:
        try:
            result = _data(knowledge.control(hex(control)))
            annotations.append({"kind": "rm_control", "id": hex(control), "knowledge": result,
                                "provenance": "stock_control"})
            controls_found = result.get("controls", [])
            if controls_found:
                facts.append({"kind": "rm_control", "id": hex(control), "handlers": [x.get("handler") for x in controls_found if isinstance(x, dict) and x.get("handler")], "resolved": True,
                              "match_rule": "exact stock control-id form and stock index membership", "provenance": "stock_control"})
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
    if skipped:
        annotations.append({"kind": "skipped_records", "records": skipped})
    return facts, annotations

def opacity(text, facts):
    resolved_offsets = {f["offset"] for f in facts if f["kind"] == "objgpu_child" and f.get("resolved")}
    resolved_field_sites = {(site["line"], site["base"], f["offset"])
                            for f in facts if f.get("kind") == "object_field" and f.get("resolved")
                      for site in f.get("access_sites", [])}
    unresolved_derefs = sum(1 for line_index, line in enumerate(text.splitlines()) for m in CHILD_DEREF.finditer(line)
                            if not (m.group(1) == "param_1" and hex(int(m.group(2), 0)) in resolved_offsets)
                            and (line_index, m.group(1), hex(int(m.group(2), 0))) not in resolved_field_sites)
    field_candidates = {(f.get("object"), f.get("offset")) for f in facts if f.get("kind") == "object_field"}
    resolved_fields = {(f.get("object"), f.get("offset")) for f in facts
                       if f.get("kind") == "object_field" and f.get("resolved")}
    unresolved_fields = len(field_candidates - resolved_fields)
    call_candidates = len({int(m.group(2), 0) for m in INDIRECT_CALL.finditer(text)})
    resolved_calls = len({f["slot"] for f in facts if f["kind"] == "indirect_call" and f.get("resolved")})
    unresolved_calls = max(0, call_candidates - resolved_calls)
    register_candidates = sum(1 for f in facts if f["kind"] == "register")
    resolved_registers = len({f["address"] for f in facts if f["kind"] == "register" and f.get("resolved")})
    unnamed_registers = max(0, register_candidates - resolved_registers)
    untyped_receivers = len(set(re.findall(r"\bparam_\d+\b", text)))
    return {"unresolved_raw_offset_dereferences": unresolved_derefs, "unresolved_object_fields": unresolved_fields,
            "resolved_object_fields": len(resolved_fields), "unresolved_indirect_calls": unresolved_calls,
            "unnamed_register_constants": unnamed_registers, "untyped_receivers": untyped_receivers,
            "total": unresolved_derefs + unresolved_calls + unnamed_registers + untyped_receivers}

def annotate(text, function, knowledge):
    facts, knowledge_rows = facts_for(text, function, knowledge)
    comments = []
    for row in facts:
        if row["kind"] == "objgpu_child" and row.get("resolved"):
            classes = row.get("classes_by_chip", {})
            names = sorted({name for name in classes.values() if name})
            chip_list = ", ".join(f"{chip}:{name}" for chip, name in sorted(classes.items()))
            label = names[0] if len(names) == 1 else "chip-dependent child"
            comments.append(f"/* GPU+{row['offset']}: {label} ({chip_list}) [D stock_gpu_children; I param_1 receiver] */")
        if row["kind"] == "indirect_call" and row.get("resolved"):
            names = sorted({f"{x.get('chip', 'chip')}:{x.get('function')}" for x in row["bindings"] if x.get("function")})
            if names:
                comments.append(f"/* NVIDIA slot {row['slot']}: {', '.join(names)} [stock_callsites/stock_hal] */")
        if row["kind"] == "object_field" and row.get("resolved"):
            names = sorted({f"{field['name']} [{field.get('evidence_tag', '?')}]" for field in row.get("fields", [])
                            if isinstance(field, dict) and field.get("name")})
            if names:
                comments.append(f"/* {row['object']}+{row['offset']}: {', '.join(names)} [stock_fields] */")
        if row["kind"] in ("objvbios_field", "register", "rm_control") and row.get("resolved"):
            key = {"objvbios_field": "offset", "register": "address", "rm_control": "id"}[row["kind"]]
            source = row["provenance"]
            per_chip = row.get("names_by_chip", {}) if row["kind"] == "register" else {}
            detail = (", ".join(f"{chip}:{name}" for chip, name in sorted(per_chip.items())) if per_chip else
                      row.get("name") or row.get("handler") or ", ".join(row.get("handlers", [])) or "resolved")
            comments.append(f"/* NVIDIA {row['kind']} {row[key]}: {detail} [{source}] */")
    before_facts = [{**fact, "resolved": False} for fact in facts]
    decompile = text
    for row in facts:
        if row.get("kind") != "object_field" or not row.get("resolved"):
            continue
        names = {(field.get("name"), field.get("evidence_tag")) for field in row.get("fields", [])}
        if len(names) != 1:
            continue
        name, tag = next(iter(names))
        for site in row.get("access_sites", []):
            base = site["base"]
            pattern = re.compile(r"\*\s*\(\s*(?:u?long|u?int|u?short|u?char|byte|undefined\d+|void\s*\*)\s*\*?\s*\)\s*\(\s*" + re.escape(base) + r"\s*\+\s*(?:" + re.escape(row["offset"]) + r"|" + str(int(row["offset"], 0)) + r")\s*\)")
            rendered = decompile.splitlines()
            if 0 <= site["line"] < len(rendered):
                rendered[site["line"]] = pattern.sub(f"{base}->{name} /* {name} [{tag}] */", rendered[site["line"]])
                decompile = "\n".join(rendered)
    skipped = [record for row in knowledge_rows if row.get("kind") == "skipped_records"
               for record in row.get("records", [])]
    return {"function": function, "decompile": decompile + ("\n" + "\n".join(comments) if comments else ""), "comments": comments, "skipped": skipped, "facts": facts, "knowledge": knowledge_rows, "opacity_before": opacity(text, before_facts), "opacity": opacity(text, facts)}

def wait_job(jobs, job_id, timeout=600):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        status = jobs.status(job_id)
        if status.get("status") in ("completed", "failed"):
            return status.get("result") or {}
        time.sleep(0.1)
    return {"error": "timed out waiting for decompile job", "job_id": job_id}

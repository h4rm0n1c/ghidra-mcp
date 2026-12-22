"""What the read-only server and bridge offer: exact names only, so anything added later is refused until it is listed.

Layers, outermost first:
 1. serve_mcp.py --read-only registers READ_ONLY_TOOLS and nothing else.
 2. ghidra_headless_server.py --read-only answers GET_ENDPOINTS and POST_ENDPOINTS, and 403 for the rest. Its port is
    therefore as harmless as the bridge's.
 3. In that mode every transaction, rolled back or not, and every save is refused. Ghidra itself refuses a change to a
    program outside a transaction, so a "read" operation with a hidden write fails instead of writing.
 4. The program is opened as an immutable copy from a project opened without write access and without its lock.
 5. ghidra-mcp-nvdriver-ro.ctl runs the backend where the kernel gives it no writable path except its own state.

Left out on purpose although the name sounds harmless: resolve_vtable (creates functions, writes a comment),
switch_program and switch_project (change what other clients read), run_script (runs any code), list_projects and
list_scripts (administration), nv_apply (writes comments and a ledger file), save.
"""

GET_ENDPOINTS = frozenset("""
    methods guidance functions list_functions decompile_function decompile strings searchFunctions
    get_function_by_address get_current_address get_current_function list_programs xrefs_to xrefs_from
    find_next_symbol function_xrefs classes list_class_methods segments imports exports namespaces data
    search_function_disassembly disassemble_range disassemble_function list_callees function_callers
    function_call_graph get_struct_layout class_structure_diagnostic get_function_hash analyze_dataflow
    get_instruction_facts get_function_exact_facts get_address_exact_facts get_type_exact_facts get_exact_neighborhood
    get_basic_blocks get_function_body_bytes search_bytes get_stack_variables stack_depth abi_summary
    propose_struct_fields get_referenced_strings scan_unnamed_labels find_class_ownership_strings
    classify_function_inventory get_allocation_site_info resolve_call_site_context get_seh_frame_info
    map_function_by_debug_strings find_thunk_candidates find_vtable_candidates trace_vtable_assignments
    classify_pointer_provenance hook_point get_bytes read_float read_double read_float_array read_double_array
    read_pointer_array read_int_array read_float_matrix resolve_switch_dispatch read_int trace_fpu_stack
""".split()) | {""}

POST_ENDPOINTS = frozenset("""
    decompile decompile_function searchFunctions get_comments list_committed_variables batch_decompile
    class_structure_diagnostic
""".split())

READ_ONLY_TOOLS = frozenset("""
    list_methods list_classes list_class_methods propose_struct_fields class_structure_diagnostic decompile_function
    list_segments list_imports list_exports list_namespaces list_data_items search_functions_by_name
    list_committed_variables get_function_by_address get_current_address get_current_function list_functions
    decompile_function_by_address get_decompile_job nv_decompile nv_opacity nv_search disassemble_function
    search_function_disassembly disassemble_range get_xrefs_to get_xrefs_from find_next_symbol find_address_references
    get_function_xrefs list_callees get_function_callers get_function_call_graph get_struct_layout
    get_instruction_facts get_function_exact_facts get_address_exact_facts get_type_exact_facts get_exact_neighborhood
    get_function_hash analyze_dataflow batch_decompile get_basic_blocks get_function_body_bytes search_bytes
    get_stack_variables get_stack_depth get_abi_summary get_referenced_strings scan_unnamed_labels
    find_class_ownership_strings classify_function_inventory get_allocation_site_info resolve_call_site_context
    get_seh_frame_info map_function_by_debug_strings find_thunk_candidates classify_pointer_provenance find_hook_point
    list_strings list_programs find_vtable_candidates trace_vtable_assignments get_comments get_bytes read_float
    read_double read_int read_pointer_array read_float_matrix resolve_switch_dispatch read_int_array read_float_array
    read_double_array trace_fpu_stack get_guidance
""".split())

INSTRUCTIONS = ("Read-only view of the shared Ghidra database. Tools that change anything (names, comments, types, "
                "functions, scripts, program switches) are not offered; report proposed changes in your answer instead. "
                "Saved changes by the administrator appear on the next call.")


class ReadOnlyError(PermissionError):
    pass


def restrict(mcp):
    """Keep only READ_ONLY_TOOLS on a FastMCP server, and run each call in a thread, so that a slow one does not hold
    up the other clients (the program cannot change under it)."""
    import functools

    import anyio.to_thread
    tools = mcp._tool_manager._tools
    missing = READ_ONLY_TOOLS - set(tools)
    if missing:
        raise SystemExit("read-only list names unknown tools: " + ", ".join(sorted(missing)))
    for name in set(tools) - READ_ONLY_TOOLS:
        del tools[name]

    def threaded(fn):
        @functools.wraps(fn)
        async def call(**arguments):
            return await anyio.to_thread.run_sync(functools.partial(fn, **arguments))
        return call

    for tool in tools.values():
        if not tool.is_async:
            tool.fn, tool.is_async = threaded(tool.fn), True
    mcp._mcp_server.instructions = INSTRUCTIONS

---
name: call-graph-analysis
description: Check caller and callee relationships
backends: [rea, combined]
requires_any: [rea_procedure_callers, rea_find_xrefs_to_name]
---
# Function relationships
After checking readiness and opening the binary, resolve the requested function using observed names or addresses. Choose procedure_callers for incoming calls and procedure_callees for outgoing calls. For a relationship spanning routines, check get_call_graph or trace_call_path in rea_list_tools.
Use only a declared shortcut. For example, after verifying the schema for procedure_callees, the rea_call_tool input is {"name":"procedure_callees","arguments":{"procedure":"<observed entry>"}}. Replace the placeholder with a verified value. Never wrap that object in another arguments field.
Separate direct calls, import stubs and unresolved edges. A graph edge describes a relationship. Check the actual instruction at each site before naming a mnemonic. A caller's CALL and a stub's JMP are distinct steps. Do not label a call a jump. Static relationships do not establish runtime execution.

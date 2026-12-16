---
name: function-analysis
description: Inspect function boundaries and behavior
backends: [rea, combined]
requires_any: [rea_analyze_function, rea_procedure_pseudo_code]
---
# Function behavior
Check readiness and open the selected binary before native function queries. Use search_procedures or list_procedures to resolve a requested routine. Check exact names and distinguish startup routines from application logic.
Use procedure_info for boundaries, analyze_function for a summary or procedure_pseudo_code for reconstructed behavior. For an instruction question verify with procedure_assembly or read_function_instructions. A reference address may differ from a call site. Preserve decompiler warnings.

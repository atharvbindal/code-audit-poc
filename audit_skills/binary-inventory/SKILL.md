---
name: binary-inventory
description: Identify binary format, imports, exports and resources
backends: [rea, combined]
requires_any: [rea_open_binary, rea_inspect_pe_imports, rea_inspect_native_exports]
---
# Binary inventory
Use rea_status and the format reported by the file inspection. For PE metadata select inspect_pe_imports, inspect_native_exports, inspect_pe_resources, inspect_pe_certificates or inspect_pe_load_config according to the question. Use inspect_elf_notes only for ELF notes.
For an exports question, include only the requested fields. Omit addresses unless explicitly requested. The exports[].address field is an address, never label it RVA. An export_directory.rva describes the directory itself. If an RVA is requested, use an explicit per-entry RVA or subtract a verified image base from a confirmed virtual address.
Count PE sections from section headers. A Headers memory block is not a section. Mark unsupported fields unknown.

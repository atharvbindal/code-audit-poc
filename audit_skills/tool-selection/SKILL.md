---
name: tool-selection
description: Choose tools for the current question
backends: [static, rea, combined]
---
# Tool selection
For a focused question, choose the smallest inspection that answers it. For a broad review, consider complementary checks across relevant file types. Check the bound tool schema, target and language. Skip unrelated scanners. In REA check rea_status and look up uncertain operation names with rea_list_tools.
For a catalog operation use rea_call_tool with two top-level fields, name and arguments. Use the exact unprefixed operation name. Never create a shortcut by adding a prefix. Stop once the question is answered.

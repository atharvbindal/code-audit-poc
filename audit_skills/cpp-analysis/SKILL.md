---
name: cpp-analysis
description: Review C and C++ diagnostics
backends: [static, combined]
requires_any: [run_cppcheck]
---
# C and C++
Use run_cppcheck for supported source and headers. Preserve diagnostic IDs, file locations and any missing include or configuration warnings. Report incomplete coverage explicitly.
For a broad review, pair run_cppcheck with run_semgrep when its pattern checks add coverage within scope. Consider run_lizard for useful structural context. Keep complexity measurements separate from diagnostics.

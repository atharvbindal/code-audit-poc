---
name: semgrep-analysis
description: Select and interpret Semgrep scans
backends: [static, combined]
requires_any: [run_semgrep]
---
# Semgrep
Use run_semgrep for source patterns. Use the default for a general scan, or the exact preset value offered by the schema for a narrower request. Respect locally selected rules.
For a broad review, consider complementary language checks such as run_ruff or run_cppcheck when available. File counts describe Semgrep's scope alone.
Check execution status, rule IDs, locations and truncation. A match supports a scanner observation. Avoid inferring runtime behavior or expanding the scan beyond the request.

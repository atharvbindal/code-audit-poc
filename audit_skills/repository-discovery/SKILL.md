---
name: repository-discovery
description: Select files within a project
backends: [static, combined]
requires_any: [list_repo_files]
---
# Repository scope
Use the project summary first. When scope is unclear, call list_repo_files with a relevant pattern or text filter. Check limits before claiming a complete inventory.
Pass repository-relative paths to the relevant scanner only when narrowing the requested scope. For a whole-project request leave paths empty. Distinguish skipped files from files with no findings.

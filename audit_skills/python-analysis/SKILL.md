---
name: python-analysis
description: Review Python scanner results
backends: [static, combined]
requires_any: [run_ruff]
---
# Python
For a broad Python security review, prefer both run_ruff for Python diagnostics and run_semgrep for complementary source patterns when offered and in scope. For a focused request, choose checks that answer it. Respect named tools and exclusions. Omit paths on a single file.
For all Python files in a folder, one run_ruff call without paths covers eligible files. For a subset, use list_repo_files to resolve relative paths and pass the requested paths together. Check reported coverage, failures and truncation before claiming completion.
Keep each rule ID, file and reported line. Different line numbers are separate observations unless source context establishes a link. Consider run_lizard for useful structural context in a broad review or for requested metrics. Complexity alone is not a security finding.

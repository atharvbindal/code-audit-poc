---
name: full-analysis
description: Plan a broad review and check the evidence before reporting
backends: [static, rea, combined]
---
# Full analysis
Honor the user's scope, exclusions and approvals. Consider which available checks provide distinct evidence across the requested files. A file inventory establishes scope only. One scanner covering every file can still miss checks another scanner provides.

For a broad source review, prefer complementary security checks when applicable. Pair Semgrep with Ruff for Python or Cppcheck for C/C++. Include relevant languages even if they are a minority in the project. Lizard can add structural context when useful. Report its metrics separately from security findings.

Before answering, check whether another available inspection would materially improve the answer. Skip redundant checks. Never repeat a call to satisfy a quota. If scope is already addressed, answer directly.

Review suspected false positives against the returned context. Merge duplicates only with evidence of the same issue. Preserve each tool's location, rule and severity. Report the checks that actually ran and the scope each result supports. Avoid blanket completion claims.

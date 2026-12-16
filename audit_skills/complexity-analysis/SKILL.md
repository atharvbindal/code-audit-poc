---
name: complexity-analysis
description: Measure function complexity
backends: [static, combined]
requires_any: [run_lizard]
---
# Function complexity
Use run_lizard for function metrics. Report the recorded function name, file, line, cyclomatic complexity and size when present. Rank only comparable returned metrics.
Check whether the result was capped before claiming a project-wide maximum. Complexity alone does not establish a defect or a runtime performance measurement.

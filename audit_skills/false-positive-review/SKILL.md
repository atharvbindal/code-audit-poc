---
name: false-positive-review
description: Evaluate evidence for a reported issue
backends: [static, rea, combined]
---
# Review a finding
Check the original rule, reported location and available evidence against the stated claim. Describe what the observation establishes and cite any contradictory evidence. Leave unsupported claims out.
Keep the tool's original severity separate from confidence. Missing context alone cannot confirm or dismiss a finding. Do not execute the target to resolve uncertainty.
Before reporting, compare overlapping alerts against their source context. Agreement between scanners alone cannot confirm a defect. Group only observations tied to the same underlying issue and keep the original evidence for each.

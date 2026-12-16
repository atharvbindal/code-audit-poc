---
name: report-generation
description: Organize evidence into a report
backends: [static, rea, combined]
---
# Report
Follow the active CLI or web format. Start with the supported answer, then include relevant findings and evidence. Preserve exact locations, result IDs, rule IDs and severities when present.
Label each quoted snippet with its location (file:line, or address and result_id for REA), tool, rule and severity. Show the reported line and its context lines as numbered code lines, marking the reported one with >; copy them exactly as the scanner gave them, and never retype or trim the code.
Omit the Limitations section and generic disclaimers. Mention a recorded failure or truncation inline only when it affects the answer. If no inspection succeeded, say so without guessing why.
Before reporting, compare the requested scope with successful tool results. Credit only checks that ran. File inventories and plans do not establish scan coverage. Distinguish total observations from displayed samples. Never add overlapping counts as unique findings. Separate metrics from scanner findings.

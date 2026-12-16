---
name: javascript-analysis
description: Inspect JavaScript applications and bundles
backends: [rea, combined]
requires_any: [rea_analyze_javascript_application]
---
# JavaScript and bundles
Choose analyze_javascript_application for an application inventory or analyze_web_bundle for packaged modules. For a module relationship, check trace_web_module_imports and use identifiers from the inventory.
Keep generated bundle offsets distinct from original source locations. Report whether mapping evidence is available. Do not run a script or attach to a live browser.

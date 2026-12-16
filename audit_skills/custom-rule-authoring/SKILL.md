---
name: custom-rule-authoring
description: Prepare a custom Semgrep check for approval
backends: [static, combined]
requires_any: [run_semgrep]
---
# Custom Semgrep checks
For an explicitly requested custom source check, confirm the target language and pattern scope. Supply a YAML mapping with a rules list through run_semgrep's custom_rule_yaml. Each entry needs a unique id, languages, severity, message and matching pattern.
Leave validation and approval to the scanner client. A proposed rule is not a finding. On rejection or cancellation stop the custom check. Never substitute another rule to bypass a decision.

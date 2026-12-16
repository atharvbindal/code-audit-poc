---
name: version-comparison
description: Compare compatible artifacts or evidence
backends: [rea, combined]
requires_any: [compare_artifacts, compare_functions, compare_managed_members, compare_bundles, compare_application_versions]
---
# Version comparisons
Check whether the selected scope and available evidence include both versions. If either is missing, state the missing input. Never introduce other local paths.
Consult compare_artifacts, compare_functions, compare_managed_members or compare_bundles for compatible inputs. Use only the live schema. Distinguish confirmed differences from unmatched or missing entries.

---
name: managed-code-analysis
description: Inspect managed assemblies and members
backends: [rea, combined]
requires_any: [rea_inspect_managed_artifact]
---
# Managed assemblies
Use inspect_managed_artifact to confirm managed metadata and assembly identity. Narrow to inspect_managed_members only for requested types and members. Use inspect_managed_native_boundaries when relevant and supported.
Preserve namespaces, overloads and unresolved references. Declarations alone do not demonstrate that a member ran.

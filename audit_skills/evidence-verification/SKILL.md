---
name: evidence-verification
description: Check REA claims against recorded results
backends: [rea, combined]
requires_any: [rea_status]
---
# Verify REA evidence
Connect each claim to a successful result_id and evidence_id where available. Check units, offsets, exact boundaries and counts. Recompute simple totals before reporting. Follow pagination with rea_read_result for omitted fields.
Qualify the specific claim if its evidence conflicts or is incomplete. A catalog entry, a readiness check or a skill is never an observation about the target.

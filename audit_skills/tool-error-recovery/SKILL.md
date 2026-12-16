---
name: tool-error-recovery
description: Recover from failed or rejected calls
backends: [static, rea, combined]
---
# Recover from tool errors
Distinguish an empty successful result from a rejected request. For invalid input check the schema, omit empty optional fields and correct the request once. If the response says Do not retry, stop that operation.
For REA use rea_list_tools to verify an uncertain name. In rea_call_tool keep name outside arguments. Do not repeat an unavailable provider through another wrapper. If an unresolved error affects the answer, cite the returned error briefly inline.

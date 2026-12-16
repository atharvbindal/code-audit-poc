---
name: build-metadata
description: Read compiler and package metadata
backends: [rea, combined]
requires_any: [rea_inspect_go_binary, rea_inspect_rust_binary]
---
# Build metadata
Choose inspect_go_binary for Go build information or inspect_rust_binary for supported embedded dependency records. Check the returned format and coverage.
Quote recorded compiler version, architecture, package path and explicit build flags. Missing dependency records cannot establish a build mode, compiler version or absence of dependencies.

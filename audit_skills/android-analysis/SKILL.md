---
name: android-analysis
description: Inspect APKs and Android classes
backends: [rea, combined]
requires_any: [rea_inspect_android_package]
---
# Android packages
Use inspect_android_package for manifest declarations, SDK and permissions. For a class question, use search_android_classes then inspect_android_class or inspect_android_method with observed identifiers. Check inspect_apk_signature availability separately for signing questions.
Distinguish requested permissions from permissions actually granted. Do not connect to a device or launch the application. Report missing package support.

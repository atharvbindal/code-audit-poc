---
name: data-analysis
description: Verify text, bytes and stored data
backends: [rea, combined]
requires_any: [rea_read_bytes, rea_list_strings]
---
# Stored data
For an open native target, use list_strings or search_strings for text and read_bytes only when exact storage matters. Consult list_segments and address_to_file_offset for a mapping question. Use inspect_native_data_type for recovered types where supported.
For a terminated string, stop at the first terminator aligned to the encoding. Include that terminator once when requested. Count the reported hex pairs and exclude trailing padding or adjacent data. Report partial reads.

# Troubleshooting

Each code is stable. None has an unsafe bypass.

| Code | Meaning | Remedy |
|---|---|---|
| INVALID_INPUT | Empty, malformed, or ambiguous request or policy | Fix the argument or policy value named in the message |
| PATH_OUTSIDE_ROOT | Path is not inside an approved root | Move the file or ask the owner to extend the root list |
| SYMLINK_REJECTED | A link or junction is in the path, or the destination is not a regular file | Use the real file path |
| INPUT_TOO_LARGE | Byte, member, expansion, work-unit, or time limit exceeded | Split the source or ask for a higher limit within the hard ceiling |
| UNSUPPORTED_FORMAT | Binary, archive, image, or corrupt content | Convert to a supported text-bearing format |
| ENCRYPTED_INPUT | Password protected | Remove protection with the owner's approval and retry |
| SIGNED_INPUT_REQUIRES_REVIEW | Digital signature present | Have a human review; converting breaks the signature |
| NETWORK_DISABLED | Network is off, or no transport exists in this build | Save the page as HTML locally and convert the file |
| URL_NOT_ALLOWED | URL syntax, scheme, port, or domain refused | Use an approved HTTPS URL |
| SSRF_BLOCKED | Destination address class is blocked | Use a public, allowlisted host |
| REDIRECT_BLOCKED | Redirect refused or downgraded | Supply the final approved URL |
| REMOTE_TOO_LARGE | Response over the byte cap | Use a smaller page |
| DYNAMIC_PAGE_UNSUPPORTED | Page needs JavaScript | Save a rendered copy as HTML locally |
| DEPENDENCY_UNAVAILABLE | Optional adapter not installed (PPTX, XLSX, ODT, EPUB, RTF) | Install an approved, hash-locked adapter or pre-convert |
| OCR_UNAVAILABLE | PDF has no text layer (scanned or image-only) and no local OCR is provisioned | Provision local OCR; there is no cloud fallback |
| LEGACY_ADAPTER_UNAVAILABLE | DOC, XLS, PPT | Re-save as DOCX, XLSX, or PPTX |
| CONVERSION_LOW_CONFIDENCE | Quality gate failed | Inspect the named rule; try another adapter |
| AI_NOT_APPROVED | Repair needed, AI not authorized | Approve in policy or accept the warnings |
| AI_BUDGET_EXCEEDED | Token or request budget hit | Raise within defaults only or repair by hand |
| AI_OUTPUT_REJECTED | Model result failed validation | Deterministic block kept; repair by hand |
| OUTPUT_EXISTS | Destination exists | Choose a new path or approve overwrite explicitly |
| OUTPUT_VALIDATION_FAILED | Final lint failed | Review the listed problem codes |
| INTERNAL_ERROR | Unexpected failure | Re-run with a smaller input and report it |

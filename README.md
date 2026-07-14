# File Upload Validator

A fast, dependency-free (by default) file-upload validation tool. Detects disguised
executables, path traversal, zip bombs, embedded macros, and script/HTML injection
hidden inside "safe" file types — before an uploaded file ever touches storage.

No system-level dependencies (no libmagic, no compiled libraries) — pure Python 3.8+
standard library. ClamAV integration is optional and only activates if you install
`clamd` and have a ClamAV daemon running.

## Why layered checks

A single check is trivially bypassed. This validates in layers:

1. **Filename sanitization** — path traversal (`../`), null bytes, double extensions
   (`invoice.pdf.exe`), unsafe characters.
2. **Extension allow/block list** — reject known-dangerous extensions outright
   (`.exe`, `.js`, `.ps1`, ...); optionally restrict to a business allowlist.
3. **Magic-byte content sniffing** — reads the actual file bytes and compares the
   *real* file type against the claimed extension. Catches a renamed `.exe` claiming
   to be a `.jpg`.
4. **Executable signature detection** — MZ (Windows PE), ELF (Linux), Mach-O (macOS)
   signatures anywhere they shouldn't be.
5. **Shebang / script detection** — `#!/bin/bash` etc. hidden inside a "text" upload.
6. **Active-content scan** — `<script>`, `javascript:`, event handlers hidden inside
   SVG/HTML files uploaded disguised as images (classic stored-XSS vector).
7. **Archive inspection** (zip, and docx/xlsx/pptx which are zip containers) —
   zip-slip path traversal inside archive entries, per-entry compression-ratio
   check to catch zip bombs, total uncompressed size ceiling, and Office macro
   (`vbaProject.bin`) detection.
8. **Optional ClamAV** — if you have ClamAV available, plug it in for signature-based
   malware detection as an additional layer (not a replacement for the above — ClamAV
   won't catch a zip bomb or a path traversal filename).

Each check contributes to a **risk score (0–100)**. Verdict:

- `risk >= 80` → **reject**
- `30 <= risk < 80` → **quarantine** (held for manual review, not deleted)
- `risk < 30` → **allow**

## Quick start

```bash
# Scan a single file
python3 cli.py suspicious_upload.jpg

# Scan a whole directory, output JSON (for piping into another system)
python3 cli.py --dir /var/uploads/incoming --json

# Scan and automatically move anything risky into a quarantine folder
python3 cli.py --dir /var/uploads/incoming --quarantine /var/uploads/quarantine

# Enable ClamAV signature scanning too (requires: pip install clamd, clamd running)
python3 cli.py suspicious_upload.jpg --enable-clamav
```

Exit code is `2` if anything was flagged (quarantine or reject), `0` if everything
scanned clean — convenient for shell/CI pipelines.

## As a library (recommended for integration into an upload API)

```python
from validator import FileValidator, ValidationConfig

config = ValidationConfig(
    allowed_extensions={".pdf", ".png", ".jpg", ".docx"},
    max_file_size_bytes=10 * 1024 * 1024,   # 10 MB
    quarantine_dir="/var/uploads/quarantine",
)
validator = FileValidator(config)

result = validator.validate(tmp_saved_path, original_filename=user_supplied_filename)

if result.status == "allow":
    move_to_permanent_storage(tmp_saved_path)
elif result.status == "quarantine":
    hold_for_review(tmp_saved_path, result.reasons)
else:
    reject_upload(reason="File failed security validation")  # don't leak internal reasons to the client
```

**Important:** always validate the file *after* it's been saved to a temp location
server-side, using the actual bytes on disk — never trust a client-supplied
`Content-Type` header or extension alone.

## Config reference (`ValidationConfig`)

| Field | Default | Purpose |
|---|---|---|
| `allowed_extensions` | pdf/png/jpg/gif/docx/xlsx/pptx/csv/txt | Business allowlist |
| `blocked_extensions` | exe/dll/bat/sh/js/... | Always-reject list |
| `max_file_size_bytes` | 25 MB | Upper size bound |
| `min_file_size_bytes` | 1 byte | Rejects empty files |
| `max_archive_uncompressed_bytes` | 200 MB | Zip-bomb ceiling |
| `max_archive_compression_ratio` | 100x | Per-entry zip-bomb ratio check |
| `reject_office_macros` | True | Flags `.docx/.xlsx/.pptx` containing VBA macros |
| `enable_clamav` / `clamd_socket` | off | Optional AV engine integration |
| `quarantine_dir` | None | Where flagged files get moved |
| `log_file` | `upload_validator.log` | Audit trail (filename, verdict, reasons, timestamp) |

## Porting to other environments

The validation *logic* here (signature table, risk scoring, archive checks) is the
part worth carrying over regardless of stack — the Python code is a reference
implementation you can port once you know your environment:

- **Node.js/Express backend**: reimplement `signatures.py`'s magic-byte table and
  `validator.py`'s checks in JS (e.g. using Node's built-in `zlib`/`buffer` — no
  npm package required for the core checks), call it in upload middleware before
  `multer`/`busboy` writes to permanent storage.
- **Java (Spring)**: same logic as a `MultipartFile` interceptor; use
  `java.util.zip.ZipInputStream` for the archive checks.
- **Go**: use `net/http`'s multipart reader + `archive/zip` from the standard
  library; the byte-signature table translates directly.
- **As a sidecar/microservice**: keep this Python tool as-is, wrap `FileValidator`
  in a small FastAPI/Flask endpoint, and have any upload service (regardless of its
  own language) call it synchronously before accepting a file. This is often the
  fastest path to rolling it out org-wide without rewriting it per-language.

## Testing it yourself

```bash
cd file_upload_validator
python3 cli.py --dir test_samples
```

`test_samples/` includes a renamed executable, a script with a fake `.txt`
extension, an SVG with embedded JavaScript, a zip-slip/zip-bomb archive, and clean
files — useful as a regression set when you port the logic to another language.

## Limitations (be aware)

- This is pattern/heuristic-based, not a full antivirus engine — pair with ClamAV
  or a commercial AV/EDR for known-malware signature coverage in production.
- Reads the whole file into memory for scanning; fine for typical upload size caps
  (tens of MB), but for very large files switch the read to streaming/chunked I/O.
- Magic-byte table covers the most common formats; extend `signatures.py` for any
  file types specific to your organization.

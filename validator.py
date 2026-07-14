"""
validator.py
Core file-upload validation engine.

Usage as a library:

    from validator import FileValidator, ValidationConfig

    validator = FileValidator(ValidationConfig())
    result = validator.validate("/path/to/uploaded_file.pdf", original_filename="invoice.pdf")

    if result.status == "allow":
        ...move file to permanent storage...
    elif result.status == "quarantine":
        ...store in quarantine dir, notify security team...
    else:
        ...reject upload, return result.reasons to the client (sanitized)...
"""

from __future__ import annotations

import io
import json
import logging
import os
import re
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from signatures import (
    sniff_type,
    has_shebang,
    find_active_content,
    allowed_extensions_for,
    DANGEROUS_TYPES,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass
class ValidationConfig:
    # Extensions the organisation actually wants to accept. Empty set = rely on
    # per-call allowlist. Keep this tight - only what the business needs.
    allowed_extensions: set = field(default_factory=lambda: {
        ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".docx", ".xlsx", ".pptx", ".csv", ".txt"
    })

    # Extensions that are always rejected outright, regardless of content.
    blocked_extensions: set = field(default_factory=lambda: {
        ".exe", ".dll", ".bat", ".cmd", ".sh", ".ps1", ".msi", ".scr", ".js",
        ".vbs", ".jar", ".apk", ".com", ".pif", ".gadget", ".hta"
    })

    max_file_size_bytes: int = 25 * 1024 * 1024      # 25 MB default cap
    min_file_size_bytes: int = 1                      # reject empty files
    max_filename_length: int = 255

    # Archive / zip-bomb protection (also applies to docx/xlsx/pptx, which are zips)
    max_archive_uncompressed_bytes: int = 200 * 1024 * 1024   # 200 MB decompressed ceiling
    max_archive_compression_ratio: float = 100.0               # uncompressed/compressed
    max_archive_entries: int = 10_000
    max_archive_nesting_check: bool = True

    # Office macro detection (docx/xlsx/pptx are zip containers)
    reject_office_macros: bool = True

    enable_clamav: bool = False        # flip on if clamd is installed & running
    clamd_socket: Optional[str] = None  # e.g. "/var/run/clamav/clamd.ctl"

    quarantine_dir: Optional[str] = None   # if set, quarantined files get moved here
    log_file: Optional[str] = "upload_validator.log"


@dataclass
class ValidationResult:
    status: str                 # "allow" | "quarantine" | "reject"
    risk_score: int             # 0 (clean) - 100 (certain malicious)
    reasons: list = field(default_factory=list)
    detected_type: Optional[str] = None
    declared_extension: Optional[str] = None
    sha256: Optional[str] = None
    elapsed_ms: float = 0.0

    def to_json(self) -> str:
        return json.dumps(self.__dict__, indent=2)


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------

_FILENAME_SAFE_RE = re.compile(r"^[A-Za-z0-9._\-\(\) ]+$")


class FileValidator:
    def __init__(self, config: Optional[ValidationConfig] = None):
        self.config = config or ValidationConfig()
        self._logger = self._setup_logger()

    def _setup_logger(self) -> logging.Logger:
        logger = logging.getLogger("upload_validator")
        logger.setLevel(logging.INFO)
        if not logger.handlers:
            if self.config.log_file:
                handler = logging.FileHandler(self.config.log_file)
            else:
                handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter(
                "%(asctime)s | %(levelname)s | %(message)s"))
            logger.addHandler(handler)
        return logger

    # -- public API ----------------------------------------------------

    def validate(self, filepath: str, original_filename: Optional[str] = None) -> ValidationResult:
        start = time.time()
        reasons: list[str] = []
        risk = 0

        original_filename = original_filename or os.path.basename(filepath)
        path = Path(filepath)

        if not path.is_file():
            return self._finish("reject", 100, ["file_not_found"], None, None, None, start)

        size = path.stat().st_size
        data = path.read_bytes()  # for the CLI's target file sizes this is fine and keeps checks simple

        # 1. Filename sanitization -------------------------------------------------
        fn_issues, fn_risk = self._check_filename(original_filename)
        reasons += fn_issues
        risk = max(risk, fn_risk)

        declared_ext = Path(original_filename).suffix.lower()

        # 2. Extension allow/block list ---------------------------------------------
        if declared_ext in self.config.blocked_extensions:
            reasons.append(f"extension_blocked:{declared_ext}")
            risk = 100
        elif self.config.allowed_extensions and declared_ext not in self.config.allowed_extensions:
            reasons.append(f"extension_not_allowed:{declared_ext}")
            risk = max(risk, 90)

        # 3. Size checks --------------------------------------------------------
        if size < self.config.min_file_size_bytes:
            reasons.append("file_empty")
            risk = max(risk, 60)
        if size > self.config.max_file_size_bytes:
            reasons.append(f"file_too_large:{size}")
            risk = max(risk, 80)

        # 4. Magic-byte detection & extension/content mismatch ------------------
        detected_type = sniff_type(data)
        if detected_type in DANGEROUS_TYPES:
            reasons.append(f"embedded_executable_signature:{detected_type}")
            risk = 100
        elif detected_type is not None:
            valid_exts = allowed_extensions_for(detected_type)
            if valid_exts and declared_ext not in valid_exts:
                reasons.append(
                    f"extension_content_mismatch: declared={declared_ext or '(none)'} actual={detected_type}"
                )
                risk = max(risk, 85)
        else:
            # Unrecognized binary signature - fine for .txt/.csv, suspicious otherwise
            if declared_ext not in {".txt", ".csv", ".json", ".xml"}:
                reasons.append("unrecognized_file_signature")
                risk = max(risk, 30)

        # 5. Shebang / script markers hidden in the file -------------------------
        if has_shebang(data):
            reasons.append("shell_script_shebang_detected")
            risk = 100

        # 6. Active-content / polyglot scan (SVG/HTML-in-image attacks) ----------
        active_hits = find_active_content(data[:65536])  # scan first 64KB, cheap & sufficient
        if active_hits:
            reasons.append(f"active_content_detected:{','.join(active_hits)}")
            risk = max(risk, 90)

        # 7. Archive-specific checks (zip, docx, xlsx, pptx, jar, etc.) -----------
        if detected_type == "ZIP" or declared_ext in {".zip", ".docx", ".xlsx", ".pptx", ".jar"}:
            zip_issues, zip_risk = self._check_archive(data)
            reasons += zip_issues
            risk = max(risk, zip_risk)

        # 8. Optional ClamAV scan --------------------------------------------------
        if self.config.enable_clamav:
            av_issues, av_risk = self._check_clamav(filepath)
            reasons += av_issues
            risk = max(risk, av_risk)

        sha256 = self._sha256(data)

        # -- decide verdict --------------------------------------------------------
        if risk >= 80:
            status = "reject"
        elif risk >= 30:
            status = "quarantine"
        else:
            status = "allow"

        result = self._finish(status, risk, reasons, detected_type, declared_ext, sha256, start)

        if status != "allow" and self.config.quarantine_dir and status == "quarantine":
            self._move_to_quarantine(filepath, original_filename)

        self._logger.info(
            "file=%s status=%s risk=%d reasons=%s",
            original_filename, status, risk, reasons
        )
        return result

    # -- individual checks -----------------------------------------------------

    def _check_filename(self, filename: str) -> tuple[list[str], int]:
        reasons = []
        risk = 0
        if len(filename) > self.config.max_filename_length:
            reasons.append("filename_too_long")
            risk = max(risk, 40)
        if "\x00" in filename:
            reasons.append("filename_null_byte")
            risk = 100
        if ".." in filename or "/" in filename or "\\" in filename:
            reasons.append("path_traversal_attempt")
            risk = 100
        # double extension e.g. invoice.pdf.exe
        parts = filename.split(".")
        if len(parts) > 2:
            suspicious_middle_ext = f".{parts[-2].lower()}"
            if suspicious_middle_ext in self.config.blocked_extensions:
                reasons.append("double_extension_trick")
                risk = 100
        if not _FILENAME_SAFE_RE.match(Path(filename).stem):
            reasons.append("filename_unusual_characters")
            risk = max(risk, 20)
        return reasons, risk

    def _check_archive(self, data: bytes) -> tuple[list[str], int]:
        reasons = []
        risk = 0
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                if len(infos) > self.config.max_archive_entries:
                    reasons.append("archive_too_many_entries")
                    risk = max(risk, 90)

                total_uncompressed = 0
                for info in infos:
                    total_uncompressed += info.file_size
                    # zip-slip check: entry names escaping the target directory
                    if info.filename.startswith("/") or ".." in info.filename:
                        reasons.append(f"zip_slip_entry:{info.filename}")
                        risk = 100
                    # ratio check per-entry to catch a single crafted bomb entry
                    if info.compress_size > 0:
                        ratio = info.file_size / max(info.compress_size, 1)
                        if ratio > self.config.max_archive_compression_ratio:
                            reasons.append(f"zip_bomb_suspected:{info.filename}:ratio={ratio:.0f}")
                            risk = max(risk, 95)

                if total_uncompressed > self.config.max_archive_uncompressed_bytes:
                    reasons.append("archive_uncompressed_size_exceeded")
                    risk = max(risk, 90)

                if self.config.reject_office_macros:
                    macro_markers = {"vbaProject.bin", "macrosheets/", "xl/vbaProject.bin"}
                    names = {i.filename for i in infos}
                    if any(any(m in n for m in macro_markers) for n in names):
                        reasons.append("office_macro_detected")
                        risk = max(risk, 70)

        except zipfile.BadZipFile:
            reasons.append("corrupt_or_disguised_archive")
            risk = max(risk, 60)
        return reasons, risk

    def _check_clamav(self, filepath: str) -> tuple[list[str], int]:
        reasons = []
        risk = 0
        try:
            import clamd  # pip install clamd ; requires a running clamd daemon
            if self.config.clamd_socket:
                cd = clamd.ClamdUnixSocket(path=self.config.clamd_socket)
            else:
                cd = clamd.ClamdUnixSocket()
            scan_result = cd.scan(filepath)
            verdict = scan_result.get(filepath) if scan_result else None
            if verdict and verdict[0] == "FOUND":
                reasons.append(f"clamav_signature_match:{verdict[1]}")
                risk = 100
        except ImportError:
            reasons.append("clamav_unavailable_skipped")
        except Exception as exc:  # daemon not running, socket missing, etc.
            reasons.append(f"clamav_error:{type(exc).__name__}")
        return reasons, risk

    @staticmethod
    def _sha256(data: bytes) -> str:
        import hashlib
        return hashlib.sha256(data).hexdigest()

    def _move_to_quarantine(self, filepath: str, original_filename: str) -> None:
        qdir = Path(self.config.quarantine_dir)
        qdir.mkdir(parents=True, exist_ok=True)
        dest = qdir / f"{int(time.time())}_{Path(original_filename).name}"
        try:
            os.replace(filepath, dest)
        except OSError as exc:
            self._logger.error("failed to quarantine %s: %s", filepath, exc)

    @staticmethod
    def _finish(status, risk, reasons, detected_type, declared_ext, sha256, start) -> ValidationResult:
        return ValidationResult(
            status=status,
            risk_score=risk,
            reasons=reasons,
            detected_type=detected_type,
            declared_extension=declared_ext,
            sha256=sha256,
            elapsed_ms=round((time.time() - start) * 1000, 2),
        )

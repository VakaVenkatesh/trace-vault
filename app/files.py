"""Helpers for uploaded files."""
import re
from urllib.parse import quote

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB, as decided
# multipart framing adds a little to the request body beyond the file itself
MAX_REQUEST_BYTES = MAX_UPLOAD_BYTES + 64 * 1024

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def clean_filename(raw: str | None) -> str:
    """Make an uploaded filename safe to store and display.

    Browsers sometimes send a full path (especially Windows ones). We keep
    only the last part, drop control characters, and cap the length.
    The name is only ever a label: it is never used as a path on disk.
    """
    name = (raw or "").replace("\\", "/").split("/")[-1]
    name = _CONTROL_CHARS.sub("", name).strip().strip(".")
    name = name[:255]
    return name or "unnamed"


def clean_content_type(raw: str | None) -> str:
    value = _CONTROL_CHARS.sub("", (raw or "").strip())[:255]
    return value or "application/octet-stream"


def human_size(num_bytes: int) -> str:
    size = float(num_bytes)
    for unit in ("B", "KB", "MB"):
        if size < 1024 or unit == "MB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} MB"


_SAMPLE = 8192


def sniff_inline_type(data: bytes) -> str | None:
    """Decide from the file's REAL first bytes whether it is safe to show inline.

    The browser-declared type is ignored: an attacker controls it. Only PDF,
    PNG, JPEG and plain text qualify. Text is always served as text/plain, so
    even a file containing HTML is displayed as source, never executed.
    Returns the content type to serve, or None for "no preview".
    """
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    sample = data[:_SAMPLE]
    if b"\x00" in sample:
        return None
    # If we only looked at the start of a bigger file, the cut may fall in the
    # middle of a multi-byte character, so allow up to 3 trailing bytes to be ignored.
    cuts = range(4) if len(data) > _SAMPLE else range(1)
    for cut in cuts:
        try:
            sample[: len(sample) - cut].decode("utf-8")
            return "text/plain; charset=utf-8"
        except UnicodeDecodeError:
            continue
    return None


def content_disposition(kind: str, filename: str) -> str:
    """kind is "inline" or "attachment". Safe for any filename."""
    ascii_name = re.sub(r"[^A-Za-z0-9._ -]", "_", filename) or "download"
    return f"{kind}; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename, safe='')}"
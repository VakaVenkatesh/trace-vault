"""Helpers for uploaded files."""
import re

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

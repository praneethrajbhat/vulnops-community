"""Safe download headers (P0 S18).

Content-Disposition values used to be built from user-controlled names
(upload filenames, intel titles) without escaping, allowing quote/CRLF
header injection. This builds an RFC 6266 value: an ASCII-only fallback
plus a percent-encoded UTF-8 filename*.
"""
import re
from urllib.parse import quote

_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def content_disposition(filename: str, disposition: str = "attachment") -> str:
    name = (filename or "download").replace("\r", "").replace("\n", "")[:200]
    fallback = _UNSAFE.sub("_", name).strip("._") or "download"
    return f"{disposition}; filename=\"{fallback}\"; filename*=UTF-8''{quote(name, safe='')}"

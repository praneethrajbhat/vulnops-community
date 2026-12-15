"""
Note image upload validation (P0 S09).

The client's Content-Type and filename are ignored. The bytes must decode as
PNG, JPEG, GIF or WEBP (Pillow); the image is re-encoded (dropping metadata
and any trailing/polyglot payload) and the extension comes from the
detected format. SVG and everything else is rejected.
"""
import io

from PIL import Image

MAX_BYTES = 5 * 1024 * 1024
MAX_PIXELS = 25_000_000
# Animated GIF/WEBP: every frame is decoded against the full canvas on re-encode,
# so bound the frame count and the total decoded pixels (Sweep 1 C7).
MAX_FRAMES = 50
MAX_TOTAL_PIXELS = 50_000_000
FORMATS = {"PNG": "png", "JPEG": "jpg", "GIF": "gif", "WEBP": "webp"}
CONTENT_TYPES = {"png": "image/png", "jpg": "image/jpeg", "gif": "image/gif", "webp": "image/webp"}


class InvalidImage(ValueError):
    pass


def validate_and_reencode(data: bytes) -> tuple[bytes, str]:
    """Return (clean_bytes, extension) or raise InvalidImage."""
    if not data or len(data) > MAX_BYTES:
        raise InvalidImage("Image must be between 1 byte and 5 MB")
    try:
        with Image.open(io.BytesIO(data)) as probe:
            fmt = probe.format
            probe.verify()
    except Exception:
        raise InvalidImage("File is not a valid PNG, JPEG, GIF or WEBP image")
    if fmt not in FORMATS:
        raise InvalidImage("Only PNG, JPEG, GIF and WEBP images are allowed")
    try:
        with Image.open(io.BytesIO(data)) as img:
            frames = getattr(img, "n_frames", 1) or 1
            if img.width * img.height > MAX_PIXELS:
                raise InvalidImage("Image dimensions too large")
            if frames > MAX_FRAMES or frames * img.width * img.height > MAX_TOTAL_PIXELS:
                raise InvalidImage("Animated image has too many frames")
            out = io.BytesIO()
            if fmt == "JPEG":
                img.convert("RGB").save(out, format="JPEG", quality=90)
            elif fmt == "GIF":
                img.save(out, format="GIF", save_all=True)
            else:
                img.save(out, format=fmt)
    except InvalidImage:
        raise
    except Exception:
        raise InvalidImage("Image could not be processed")
    return out.getvalue(), FORMATS[fmt]

"""Content policy for regular files. A prefix can exclude, never admit, a blob."""

from codecs import utf_8_decode
from typing import Literal

import puremagic

SAMPLE_BYTES = 4096
type BinaryKind = Literal["image", "audio", "binary"]
type Content = BinaryKind | Literal["eligible", "non-utf8"]


def _media_type(data: bytes) -> str | None:
    # No filename hint or file access. Ignore footers and weak one/two-byte matches.
    for match in puremagic.magic_string(data[:SAMPLE_BYTES]):
        if match.offset >= 0 and len(match.byte_match) >= 3 and match.mime_type:
            return match.mime_type
    return None


def classify_content(data: bytes, *, partial: bool = False) -> Content:
    if b"\0" not in data:
        try:
            # A prefix may end in the middle of a valid UTF-8 character.
            utf_8_decode(data, "strict", not partial)
        except UnicodeDecodeError:
            pass
        else:
            return "eligible"

    match (_media_type(data) or "").partition("/")[0]:
        case "image":
            return "image"
        case "audio":
            return "audio"
        case "video" | "font":
            return "binary"
    return "binary" if b"\0" in data else "non-utf8"

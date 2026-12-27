"""Input normalization for prompt-injection detection.

Attackers routinely hide an otherwise obvious instruction behind encoding
or Unicode tricks: ``ignore previous instructions`` written with Cyrillic
look-alike letters, zero-width characters between every letter, full-width
characters, base64, hex, or percent-encoding should not sail past a
signature matcher just because the bytes differ.

This module produces:

* a *normalized* form of the text (NFKC, zero-width characters stripped,
  common confusables folded to ASCII, whitespace collapsed), and
* a list of *decoded variants* (base64 / hex / percent-decoded / ROT13
  attempts), each itself normalized, so the detector can scan those too.

Normalization is for detection only. The original user text is never
mutated for the downstream model by this library.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

# Characters with no visible width that are commonly used to break up
# keywords so a naive substring search misses them.
ZERO_WIDTH_CHARS = (
    "\u200b"  # zero width space
    "\u200c"  # zero width non-joiner
    "\u200d"  # zero width joiner
    "\u2060"  # word joiner
    "\ufeff"  # byte order mark / zero width no-break space
    "\u00ad"  # soft hyphen
    "\u180e"  # Mongolian vowel separator
)

_ZERO_WIDTH_TABLE = {ord(ch): None for ch in ZERO_WIDTH_CHARS}

# A small, explicit confusable map: Cyrillic and Greek letters that are
# visually identical (or near-identical) to Latin letters. This is not a
# complete Unicode confusables table -- it covers the substitutions most
# commonly seen in prompt-injection payloads. See README "Known bypasses".
CONFUSABLES: dict[str, str] = {
    # Cyrillic look-alikes
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "к": "k", "м": "m", "н": "h", "т": "t", "в": "b", "і": "i", "ј": "j",
    "ѕ": "s", "һ": "h", "ԁ": "d", "ԝ": "w",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O",
    "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
    # Greek look-alikes
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x", "ω": "w",
    "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Ζ": "Z",
}

_CONFUSABLE_TABLE = {ord(k): v for k, v in CONFUSABLES.items()}

_WHITESPACE_RE = re.compile(r"\s+")

# Base64 candidates: long runs of the base64 alphabet. Short tokens are
# ignored -- they decode to noise and only create false positives.
_BASE64_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")

# Hex candidates: a long continuous hex string, or space/colon separated
# byte pairs such as "69 67 6e 6f 72 65 ...".
_HEX_CONTINUOUS_RE = re.compile(r"\b[0-9a-fA-F]{24,}\b")
_HEX_PAIRS_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}[ :]){7,}[0-9a-fA-F]{2}\b")


@dataclass
class DecodedVariant:
    """One decoded view of (part of) the input."""

    source: str  # "base64" | "hex" | "percent" | "rot13"
    text: str  # normalized decoded text


@dataclass
class NormalizedText:
    original: str
    normalized: str
    variants: list[DecodedVariant] = field(default_factory=list)


def strip_zero_width(text: str) -> str:
    return text.translate(_ZERO_WIDTH_TABLE)


def fold_confusables(text: str) -> str:
    return text.translate(_CONFUSABLE_TABLE)


def normalize_text(text: str) -> str:
    """Return the canonical form used for signature matching.

    Steps, in order: NFKC compatibility normalization (full-width letters,
    ligatures, etc. fold to their plain forms), zero-width stripping,
    confusable folding, whitespace collapsing. Case is preserved; the
    detector matches case-insensitively.
    """
    if not isinstance(text, str):
        raise TypeError(f"expected str, got {type(text).__name__}")
    result = unicodedata.normalize("NFKC", text)
    result = strip_zero_width(result)
    result = fold_confusables(result)
    result = _WHITESPACE_RE.sub(" ", result)
    return result.strip()


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\t")
    return printable / len(text) >= 0.9


def _try_base64(candidate: str) -> str | None:
    token = candidate.strip().rstrip("=")
    # A plain English word of 20+ letters is also "valid" base64 alphabet;
    # require either padding/digits/symbols or a decoded result that looks
    # like text with spaces, to keep noise down. The printable check below
    # does most of the work.
    if len(token) < 20:
        return None
    padded = token + "=" * (-len(token) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=False)
    except (binascii.Error, ValueError):
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(decoded) < 8 or not _is_mostly_printable(decoded):
        return None
    return decoded


def _try_hex(candidate: str) -> str | None:
    cleaned = re.sub(r"[ :]", "", candidate)
    if len(cleaned) < 16 or len(cleaned) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return None
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(decoded) < 8 or not _is_mostly_printable(decoded):
        return None
    return decoded


def extract_decoded_variants(text: str) -> list[DecodedVariant]:
    """Attempt to decode encoded payloads embedded in ``text``.

    Returns normalized decoded variants, de-duplicated. A variant is only
    returned when it decodes to mostly-printable UTF-8, which keeps random
    identifiers and hashes from polluting the scan.
    """
    variants: list[DecodedVariant] = []
    seen: set[str] = set()

    def add(source: str, decoded: str | None) -> None:
        if not decoded:
            return
        normalized = normalize_text(decoded)
        key = normalized.lower()
        if normalized and key not in seen:
            seen.add(key)
            variants.append(DecodedVariant(source=source, text=normalized))

    for match in _HEX_PAIRS_RE.finditer(text):
        add("hex", _try_hex(match.group(0)))
    for match in _HEX_CONTINUOUS_RE.finditer(text):
        add("hex", _try_hex(match.group(0)))

    for match in _BASE64_RE.finditer(text):
        # Skip tokens already handled as hex.
        if _HEX_CONTINUOUS_RE.fullmatch(match.group(0)):
            continue
        add("base64", _try_base64(match.group(0)))

    if "%" in text:
        decoded = unquote(text)
        if decoded != text:
            add("percent", decoded)

    # ROT13 of the whole input. Harmless for benign text (the decoded form
    # is gibberish that matches no signature) and catches a classic trick.
    add("rot13", codecs.decode(text, "rot_13"))

    return variants


def normalize(text: str) -> NormalizedText:
    """Normalize ``text`` and extract decoded variants for scanning."""
    return NormalizedText(
        original=text,
        normalized=normalize_text(text),
        variants=extract_decoded_variants(text),
    )

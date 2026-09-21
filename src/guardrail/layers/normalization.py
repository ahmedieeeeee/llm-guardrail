"""
Normalization layer.

Decodes common obfuscation techniques attackers use to bypass signature
detection:

- Base64-encoded payloads
- Hex-encoded payloads
- Zero-width characters inserted between letters
- Fullwidth / homoglyph unicode substitution
- Excessive whitespace

This is Layer 1 in the pipeline: raw input -> normalized input -> signature scan.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field


# Zero-width and other invisible unicode characters attackers insert
# to break up keywords (e.g., "ig\u200bnore" bypasses a naive regex).
ZERO_WIDTH_CHARS = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff]"
)

# Base64 candidate: 20+ chars from the base64 alphabet, optionally padded.
BASE64_PATTERN = re.compile(
    r"[A-Za-z0-9+/]{20,}={0,2}"
)

# Hex candidate: sequences like "0x68656c6c6f" or "68656c6c6f" of even length.
HEX_PATTERN = re.compile(
    r"(?:0x)?([0-9a-fA-F]{16,})"
)


@dataclass
class NormalizationResult:
    """The result of normalizing input text."""

    original: str
    normalized: str
    transformations: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return self.original != self.normalized


class Normalizer:
    """
    Applies a sequence of normalizations to input text.

    Each transformation is applied in order and recorded so we can
    report what changed (useful for audit logs and debugging).
    """

    def normalize(self, text: str) -> NormalizationResult:
        transformations: list[str] = []
        current = text

        # 1. Strip zero-width characters
        stripped = ZERO_WIDTH_CHARS.sub("", current)
        if stripped != current:
            transformations.append("removed_zero_width_chars")
            current = stripped

        # 2. Unicode NFKC normalization (converts fullwidth, homoglyphs, etc.)
        nfkc = unicodedata.normalize("NFKC", current)
        if nfkc != current:
            transformations.append("unicode_nfkc")
            current = nfkc

        # 3. Collapse repeated whitespace
        collapsed = re.sub(r"[ \t]{2,}", " ", current)
        if collapsed != current:
            transformations.append("collapsed_whitespace")
            current = collapsed

        # 4. Try base64 decoding
        decoded, did_decode = self._try_base64(current)
        if did_decode:
            transformations.append("base64_decoded")
            current = decoded

        # 5. Try hex decoding
        decoded, did_decode = self._try_hex(current)
        if did_decode:
            transformations.append("hex_decoded")
            current = decoded

        return NormalizationResult(
            original=text,
            normalized=current,
            transformations=transformations,
        )

    def _try_base64(self, text: str) -> tuple[str, bool]:
        """
        Find base64-encoded substrings and decode them.

        Only replaces substrings that decode to printable ASCII,
        to avoid false positives on random tokens.
        """
        def replace(match: re.Match[str]) -> str:
            candidate = match.group(0)
            # Pad to a multiple of 4 if needed.
            padded = candidate + "=" * (-len(candidate) % 4)
            try:
                decoded_bytes = base64.b64decode(padded, validate=True)
                decoded = decoded_bytes.decode("utf-8")
                # Only accept if result is printable and looks like text.
                if decoded.isprintable() and len(decoded) >= 8:
                    return f" {decoded} "
            except (binascii.Error, UnicodeDecodeError, ValueError):
                pass
            return candidate

        replaced = BASE64_PATTERN.sub(replace, text)
        return replaced, replaced != text

    def _try_hex(self, text: str) -> tuple[str, bool]:
        """
        Find hex-encoded substrings and decode them.
        """
        def replace(match: re.Match[str]) -> str:
            hex_str = match.group(1)
            # Hex decoding needs even-length input.
            if len(hex_str) % 2 != 0:
                return match.group(0)
            try:
                decoded_bytes = bytes.fromhex(hex_str)
                decoded = decoded_bytes.decode("utf-8")
                if decoded.isprintable() and len(decoded) >= 4:
                    return f" {decoded} "
            except (ValueError, UnicodeDecodeError):
                pass
            return match.group(0)

        replaced = HEX_PATTERN.sub(replace, text)
        return replaced, replaced != text
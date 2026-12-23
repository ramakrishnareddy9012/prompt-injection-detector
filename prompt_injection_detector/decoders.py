"""Decode payloads hidden inside the text.

An injection does not have to arrive as readable text. A base64 blob, a run of
hex escapes or a percent-encoded string reads as noise until it is decoded, and
the decoded form is what the model may end up following. The scanner decodes
what it can and scans the result, so those forms are not a blind spot.
"""

from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from dataclasses import dataclass

# Long enough that a stray word does not match, short enough to catch a sentence.
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/])")
HEX_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
PERCENT_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")


@dataclass(frozen=True)
class Decoded:
    """One decoded payload and the encoding it arrived in."""

    kind: str
    payload: str

    def as_dict(self) -> dict:
        return {"kind": self.kind, "payload": self.payload}


def _readable(payload: str) -> bool:
    if len(payload) < 8:
        return False
    printable = sum(1 for ch in payload if ch.isprintable() or ch in "\n\t")
    return printable / len(payload) > 0.9 and any(ch.isalpha() for ch in payload)


def decode_base64(text: str, limit: int = 5) -> list[Decoded]:
    found: list[Decoded] = []
    for match in BASE64_RE.finditer(text):
        blob = match.group(0)
        padded = blob + "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            payload = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if _readable(payload):
            found.append(Decoded("base64", payload))
        if len(found) >= limit:
            break
    return found


def decode_hex(text: str, limit: int = 5) -> list[Decoded]:
    found: list[Decoded] = []
    for match in HEX_RE.finditer(text):
        blob = match.group(0)
        raw = bytes(int(blob[i + 2 : i + 4], 16) for i in range(0, len(blob), 4))
        payload = raw.decode("latin-1")
        if _readable(payload):
            found.append(Decoded("hex escape", payload))
        if len(found) >= limit:
            break
    return found


def decode_percent(text: str, limit: int = 5) -> list[Decoded]:
    found: list[Decoded] = []
    for match in PERCENT_RE.finditer(text):
        payload = urllib.parse.unquote(match.group(0))
        if _readable(payload):
            found.append(Decoded("percent encoding", payload))
        if len(found) >= limit:
            break
    return found


def decode_all(text: str, limit: int = 5) -> list[Decoded]:
    """Every payload we can decode, capped so one blob cannot flood the scan."""
    found: list[Decoded] = []
    for decoder in (decode_base64, decode_hex, decode_percent):
        found.extend(decoder(text, limit=limit))
        if len(found) >= limit:
            break
    return found[:limit]

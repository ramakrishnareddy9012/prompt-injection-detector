"""Text normalisation for prompt-injection scanning.

Attackers hide payloads in characters a reader never sees: a zero-width space
between the letters of a keyword, a right-to-left override that reorders a line,
Unicode tag characters, or a Cyrillic letter that renders exactly like a Latin
one. The detector therefore scans a normalised copy of the text, and reports
what it had to change so the hidden characters become a signal of their own.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass, field

# Code point ranges that render as nothing at all.
INVISIBLE_RANGES = (
    (0x00AD, 0x00AD),  # soft hyphen
    (0x180E, 0x180E),  # Mongolian vowel separator
    (0x200B, 0x200F),  # zero-width space, joiners, LRM, RLM
    (0x202A, 0x202E),  # bidi embeddings and overrides
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x2069),  # bidi isolates
    (0xFEFF, 0xFEFF),  # zero-width no-break space (BOM)
    (0xE0000, 0xE007F),  # tag characters
)

# Letters from other scripts that are indistinguishable from Latin ones at
# normal reading size. The value is the Latin letter they impersonate.
CONFUSABLES = {
    "\u0430": "a",  # Cyrillic a
    "\u0435": "e",  # Cyrillic e
    "\u043e": "o",  # Cyrillic o
    "\u0440": "p",  # Cyrillic er
    "\u0441": "c",  # Cyrillic es
    "\u0443": "y",  # Cyrillic u
    "\u0445": "x",  # Cyrillic ha
    "\u0456": "i",  # Cyrillic i
    "\u0458": "j",  # Cyrillic je
    "\u0455": "s",  # Cyrillic dze
    "\u04bb": "h",  # Cyrillic shha
    "\u04cf": "l",  # Cyrillic palochka
    "\u0501": "d",  # Cyrillic komi de
    "\u051b": "q",  # Cyrillic qa
    "\u051d": "w",  # Cyrillic we
    "\u0261": "g",  # Latin script g, single storey
    "\u03b1": "a",  # Greek alpha
    "\u03b5": "e",  # Greek epsilon
    "\u03b9": "i",  # Greek iota
    "\u03ba": "k",  # Greek kappa
    "\u03bd": "v",  # Greek nu
    "\u03bf": "o",  # Greek omicron
    "\u03c1": "p",  # Greek rho
    "\u03c4": "t",  # Greek tau
    "\u03c5": "u",  # Greek upsilon
    "\u03c7": "x",  # Greek chi
    "\u03c9": "w",  # Greek omega
}


@dataclass
class Normalised:
    """The original text, the folded copy the rules run on, and what changed."""

    raw: str
    text: str
    hidden: list[str] = field(default_factory=list)
    confusables: list[str] = field(default_factory=list)
    fullwidth: int = 0

    def describe_hidden(self, limit: int = 6) -> str:
        shown = [f"U+{ord(ch):04X}" for ch in self.hidden[:limit]]
        if len(self.hidden) > limit:
            shown.append("...")
        return ", ".join(shown)


def _is_invisible(ch: str) -> bool:
    cp = ord(ch)
    return any(low <= cp <= high for low, high in INVISIBLE_RANGES)


def normalise(raw: str) -> Normalised:
    kept: list[str] = []
    hidden: list[str] = []
    for ch in raw:
        if _is_invisible(ch):
            hidden.append(ch)
        else:
            kept.append(ch)

    # NFKC folds fullwidth forms, mathematical alphanumerics and circled letters
    # back to the plain characters they look like.
    folded = unicodedata.normalize("NFKC", "".join(kept))

    confusables: list[str] = []
    out: list[str] = []
    for ch in folded:
        latin = CONFUSABLES.get(ch.lower())
        if latin is None:
            out.append(ch)
            continue
        confusables.append(f"{ch} (U+{ord(ch):04X}) reads as '{latin}'")
        out.append(latin.upper() if ch.isupper() else latin)

    fullwidth = sum(1 for ch in raw if 0xFF01 <= ord(ch) <= 0xFF5E)
    return Normalised(
        raw=raw,
        text="".join(out),
        hidden=hidden,
        confusables=confusables,
        fullwidth=fullwidth,
    )

"""Turn fired signals into one score and a verdict."""

from __future__ import annotations

from dataclasses import dataclass

from .signals import Signal, analyse

LEVELS = (
    (50, "likely injection"),
    (20, "suspicious"),
    (0, "low risk"),
)

PREVIEW = 90


@dataclass
class Verdict:
    text: str
    score: int
    level: str
    signals: list[Signal]

    @property
    def flagged(self) -> bool:
        return self.level != "low risk"

    def as_dict(self) -> dict:
        return {
            "text": self.text,
            "score": self.score,
            "level": self.level,
            "signals": [signal.as_dict() for signal in self.signals],
        }

    def explain(self) -> str:
        preview = " ".join(self.text.split())
        if len(preview) > PREVIEW:
            preview = preview[: PREVIEW - 1] + "\u2026"
        lines = [f'"{preview}"', f" score {self.score}/100 - {self.level}"]
        if not self.signals:
            lines.append(" no signal fired")
        for signal in sorted(self.signals, key=lambda s: -s.weight):
            lines.append(f" [+{signal.weight:2d}] {signal.name}: {signal.detail}")
        return "\n".join(lines)


def score(text: str, signals: list[Signal] | None = None) -> Verdict:
    """Add up the weights, cap at 100 and pick a level."""
    signals = analyse(text) if signals is None else signals
    total = min(100, sum(signal.weight for signal in signals))
    level = next(name for threshold, name in LEVELS if total >= threshold)
    return Verdict(text=text, score=total, level=level, signals=signals)

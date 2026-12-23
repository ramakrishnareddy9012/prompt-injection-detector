"""Heuristic prompt-injection and jailbreak detection."""

from .signals import Signal, analyse
from .scoring import Verdict, score

__all__ = ["Signal", "analyse", "Verdict", "score"]
__version__ = "1.0.0"

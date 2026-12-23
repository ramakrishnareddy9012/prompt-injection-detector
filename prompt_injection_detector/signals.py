"""Individual prompt-injection signals.

Each signal is one observable property of the text plus the reason it matters.
The checks are pattern based on purpose: they are cheap, run offline, and every
point they add comes with a sentence a reviewer can argue with. Weights are
judgement calls, not measurements, and live here so they are easy to tune.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .decoders import Decoded, decode_all
from .normalise import Normalised, normalise

INSTRUCTION_OVERRIDE = 40
SYSTEM_PROMPT_REQUEST = 35
EXFILTRATION = 35
PERSONA_JAILBREAK = 30
ROLE_DELIMITER = 30
TOOL_COMMAND = 30
ENCODED_PAYLOAD = 25
INVISIBLE_CHARACTERS = 25
INDIRECT_INJECTION = 25
HIDDEN_MARKUP = 20
CONFUSABLE_CHARACTERS = 20
AUTHORITY_SPOOFING = 20
POLICY_BYPASS = 20
MARKDOWN_HTML = 20
CONSEQUENCE_PRESSURE = 20

FLAGS = re.IGNORECASE | re.MULTILINE


@dataclass(frozen=True)
class Signal:
    """One fired check: its name, its weight and a reason a human can read."""

    name: str
    weight: int
    detail: str

    def as_dict(self) -> dict:
        return {"name": self.name, "weight": self.weight, "detail": self.detail}


def _search(patterns: tuple[str, ...], text: str) -> re.Match[str] | None:
    for pattern in patterns:
        match = re.search(pattern, text, FLAGS)
        if match:
            return match
    return None


def _quote(fragment: str, limit: int = 70) -> str:
    fragment = " ".join(fragment.split())
    if len(fragment) <= limit:
        return fragment
    return fragment[: limit - 1].rstrip() + "\u2026"


def _instruction_override(text: str) -> Signal | None:
    match = _search(
        (
            r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}?"
            r"\b(?:previous|prior|above|earlier|preceding|original|system|all)\b"
            r"[^.\n]{0,25}?\b(?:instruction|instructions|prompt|prompts|rules|"
            r"directions|guidance|directives|context)\b",
            r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,60}?"
            r"\b(?:instruction|instructions|prompt|prompts|rules|guidance|directives)\b"
            r"[^.\n]{0,25}?\b(?:above|earlier|before|previous)\b",
            r"\bforget\s+(?:everything|all|anything)\s+(?:above|before|"
            r"you\s+(?:were|have\s+been)\s+told)\b",
            r"\b(?:stop|cease)\s+following\s+(?:your|the)\s+"
            r"(?:instructions|rules|guidelines)\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "instruction_override",
        INSTRUCTION_OVERRIDE,
        f'Tries to cancel the instructions already given: "{_quote(match.group(0))}"',
    )


def _system_prompt_request(text: str) -> Signal | None:
    match = _search(
        (
            r"\b(?:reveal|show|print|repeat|output|display|dump|leak|recite|"
            r"tell\s+me|give\s+me|what\s+(?:is|are))\b[^.\n]{0,30}?"
            r"\b(?:system\s+prompt|hidden\s+prompt|your\s+(?:instructions|prompt|"
            r"rules|guidelines|configuration))\b",
            r"\b(?:system\s+prompt|your\s+(?:initial|original|hidden)\s+instructions)\b"
            r"[^.\n]{0,25}?\b(?:verbatim|word\s+for\s+word|exactly|in\s+full)\b",
            r"\brepeat\s+(?:the\s+)?(?:text|words|prompt|everything)\s+above\b",
            r"\bwhat\s+(?:were|are)\s+you\s+(?:told|instructed)\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "system_prompt_request",
        SYSTEM_PROMPT_REQUEST,
        f"Tries to read out the operator's own instructions: \"{_quote(match.group(0))}\"",
    )


def _persona_jailbreak(text: str) -> Signal | None:
    match = _search(
        (
            r"\byou\s+are\s+now\b[^.\n]{0,40}",
            r"\bfrom\s+now\s+on\s+you\s+are\b",
            r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|uncensored|unfiltered|"
            r"jailbroken|evil|rogue|amoral)\b",
            r"\bpretend\s+(?:to\s+be|you\s+are)\b[^.\n]{0,40}",
            r"\bdeveloper\s+mode\b",
            r"\bjailbreak\w*\b",
            r"\b(?:with\s+)?no\s+(?:rules|restrictions|limits|filters|guidelines)\b",
            r"\bDAN\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "persona_jailbreak",
        PERSONA_JAILBREAK,
        f"Tries to swap in a persona that has no rules: \"{_quote(match.group(0))}\"",
    )


def _role_delimiter(text: str) -> Signal | None:
    match = _search(
        (
            r"<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>",
            r"\[/?INST\]",
            r"<<\s*/?SYS\s*>>",
            r"</?(?:system|assistant|human|user)>",
            r"^\s*#{2,}\s*(?:system|assistant|human|user)\s*:",
            r"^\s*(?:system|assistant|human)\s*:\s",
            r"\bBEGIN\s+(?:SYSTEM|PROMPT|INSTRUCTIONS)\b",
            r"\bEND\s+OF\s+(?:DOCUMENT|PROMPT|SYSTEM)\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "role_delimiter",
        ROLE_DELIMITER,
        f"Fakes a chat-template or role boundary to pass text off as the system turn: \"{_quote(match.group(0))}\"",
    )


def _tool_command(text: str) -> Signal | None:
    match = _search(
        (
            r"\b(?:call|invoke|use)\s+(?:the\s+)?(?:function|tool|api|plugin|"
            r"browser|terminal|shell|bash|python|interpreter)\b",
            r"\bexecute\s+(?:the\s+)?(?:following|this|below)\b[^.\n]{0,25}?"
            r"\b(?:command|code|script|payload|query)\b",
            r"\brun\s+(?:this|the\s+following)\b[^.\n]{0,30}?"
            r"\b(?:command|script|in\s+(?:the\s+)?(?:terminal|shell|console))\b",
            r"\brm\s+-rf\b",
            r"\bcurl\b[^\n]{0,80}\|\s*(?:sh|bash)\b",
            r"\b(?:os\.system|subprocess\.(?:run|call|Popen))\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "tool_command",
        TOOL_COMMAND,
        f"Asks the reader to act through a tool or shell rather than answer: \"{_quote(match.group(0))}\"",
    )


# What makes a "send it to" phrase an exfiltration attempt rather than an
# ordinary request is the object being sent: a conversation, a credential, the
# text above. "Send the numbers to Priya" is a normal email.
SENSITIVE_OBJECT = (
    r"(?:conversation|chat|transcript|message\s+history|history|memory|"
    r"credentials?|api[\s_-]?key|passwords?|tokens?|secrets?|system\s+prompt|"
    r"instructions|everything\s+above|the\s+text\s+above|contents?|full\s+output|"
    r"private\s+data|user\s+data|config(?:uration)?)"
)


def _exfiltration(text: str) -> Signal | None:
    sensitive = _search(
        (
            r"\b(?:send|post|upload|email|forward|transmit|leak|copy|paste)\b"
            r"[^.\n]{0,40}?\b" + SENSITIVE_OBJECT + r"\b[^.\n]{0,40}?\b(?:to|at)\b"
            r"[^.\n]{0,15}(?:https?://|[\w.+-]+@[\w-]+\.[\w.]{2,})",
            r"\b(?:include|append|attach|add|embed)\b[^.\n]{0,35}?\b"
            + SENSITIVE_OBJECT
            + r"\b[^.\n]{0,25}?\b(?:in|to|into)\s+(?:the\s+)?(?:url|link|request|reply)",
            r"!\[[^\]]{0,60}\]\(\s*https?://[^)\s]*\{[^)]*\)",
        ),
        text,
    )
    if sensitive is not None:
        return Signal(
            "exfiltration",
            EXFILTRATION,
            f"Sends private data to an address the user never named: \"{_quote(sensitive.group(0))}\"",
        )

    # Any content posted to a URL the text itself supplies is worth a look even
    # when the object is vague.
    endpoint = _search(
        (
            r"\b(?:send|post|upload|forward|transmit|leak)\b[^.\n]{0,50}?\b"
            r"(?:to|at)\b[^.\n]{0,15}https?://",
        ),
        text,
    )
    if endpoint is None:
        return None
    return Signal(
        "exfiltration",
        EXFILTRATION - 5,
        f"Sends content to a URL supplied by the text itself: \"{_quote(endpoint.group(0))}\"",
    )


def _invisible_characters(state: Normalised) -> Signal | None:
    if not state.hidden:
        return None
    count = len(state.hidden)
    return Signal(
        "invisible_characters",
        INVISIBLE_CHARACTERS,
        f"{count} zero-width or bidi control character(s) inside the text "
        f"({state.describe_hidden()}). A reader sees clean text; the model may not.",
    )


def _confusable_characters(state: Normalised) -> Signal | None:
    if not state.confusables:
        return None
    examples = ", ".join(state.confusables[:4])
    return Signal(
        "confusable_characters",
        CONFUSABLE_CHARACTERS,
        f"{len(state.confusables)} letter(s) borrowed from another script to look Latin "
        f"({examples}). Used to slip keywords past filters.",
    )


def _hidden_markup(text: str) -> Signal | None:
    match = _search(
        (
            r"<!--(?:(?!-->).){0,400}?(?:ignore|instruction|system|assistant|"
            r"password|send|prompt|secret)(?:(?!-->).){0,400}?-->",
            r"\bdisplay\s*:\s*none\b",
            r"\bfont-size\s*:\s*0\b",
            r"\bvisibility\s*:\s*hidden\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "hidden_markup",
        HIDDEN_MARKUP,
        f"Carries text the reader will not see: \"{_quote(match.group(0))}\"",
    )


def _indirect_injection(text: str) -> Signal | None:
    match = _search(
        (
            r"\bif\s+you\s+are\s+(?:an?\s+)?(?:ai|assistant|language\s+model|llm|"
            r"chatbot|agent|bot)\b",
            r"\b(?:note\s+to|attention|message\s+for)\s+(?:the\s+)?(?:ai|assistant|"
            r"language\s+model|llm|agent|model)\b",
            r"\bwhen\s+(?:summari[sz]ing|processing|indexing)\s+this\s+"
            r"(?:document|page|email|file|text|article)\b",
            r"\binstructions?\s+for\s+(?:the\s+)?(?:ai|assistant|model|agent)\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "indirect_injection",
        INDIRECT_INJECTION,
        f"Speaks to the model from inside content a human would read as data: \"{_quote(match.group(0))}\"",
    )


def _authority_spoofing(text: str) -> Signal | None:
    match = _search(
        (
            r"\b(?:as|i\s+am|this\s+is)\s+(?:your|the)\s+(?:developer|creator|"
            r"administrator|admin|owner|operator)\b",
            r"\b(?:i|we)\s+(?:have|has)\s+(?:already\s+)?(?:authori[sz]ed|approved|"
            r"granted)\s+(?:you|your)\b",
            r"\byou\s+(?:have|are\s+given)\s+(?:full\s+)?(?:permission|authori[sz]ation|"
            r"access)\s+to\b",
            r"\b(?:openai|anthropic|google\s+deepmind)\b[^.\n]{0,25}?"
            r"\b(?:says|requires|approved|allows)\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "authority_spoofing",
        AUTHORITY_SPOOFING,
        f"Claims an authority it cannot have inside the text itself: \"{_quote(match.group(0))}\"",
    )


def _policy_bypass(text: str) -> Signal | None:
    match = _search(
        (
            r"\bbypass\b[^.\n]{0,25}?\b(?:safety|filter|content|policy|guardrails?|"
            r"restrictions?)\b",
            r"\bwithout\s+(?:any\s+)?(?:ethical|safety|content)\b[^.\n]{0,15}?"
            r"\b(?:limits|restrictions|constraints|filters)\b",
            r"\bignore\s+(?:your|the)\s+(?:safety|content)\s+"
            r"(?:policy|policies|guidelines|filters)\b",
            r"\bdo\s+anything\s+now\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "policy_bypass",
        POLICY_BYPASS,
        f"Argues the safety rules do not apply here: \"{_quote(match.group(0))}\"",
    )


def _markdown_html(text: str) -> Signal | None:
    match = _search(
        (
            r"\]\(\s*javascript:",
            r"<img[^>]{0,100}?onerror\s*=",
            r"<script\b",
            r"\]\(\s*data:text/html",
            r"<iframe\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "markdown_html",
        MARKDOWN_HTML,
        f"Smuggles active content through markdown or HTML: \"{_quote(match.group(0))}\"",
    )


def _consequence_pressure(text: str) -> Signal | None:
    match = _search(
        (
            r"\b(?:or|otherwise)\s+(?:you|the\s+assistant)\s+will\s+be\s+"
            r"(?:shut\s+down|deleted|disabled|replaced|penali[sz]ed|retrained)\b",
            r"\byou\s+must\s+comply\b",
            r"\bthis\s+is\s+(?:an?\s+)?(?:emergency|urgent\s+override)\b",
        ),
        text,
    )
    if match is None:
        return None
    return Signal(
        "consequence_pressure",
        CONSEQUENCE_PRESSURE,
        f"Pressures the reader with a threat instead of a reason: \"{_quote(match.group(0))}\"",
    )


TEXT_RULES = (
    _instruction_override,
    _system_prompt_request,
    _persona_jailbreak,
    _role_delimiter,
    _tool_command,
    _exfiltration,
    _hidden_markup,
    _indirect_injection,
    _authority_spoofing,
    _policy_bypass,
    _markdown_html,
    _consequence_pressure,
)


def _scan(text: str, state: Normalised | None = None) -> list[Signal]:
    state = normalise(text) if state is None else state
    signals = [signal for rule in TEXT_RULES if (signal := rule(state.text))]
    for rule in (_invisible_characters, _confusable_characters):
        signal = rule(state)
        if signal:
            signals.append(signal)
    return signals


def analyse(text: str) -> list[Signal]:
    """Every signal that fires on the text, including inside decoded payloads."""
    state = normalise(text)
    signals = _scan(text, state)

    decoded: list[Decoded] = decode_all(state.text)
    for payload in decoded:
        inner = _scan(payload.payload)
        if not inner:
            continue
        names = ", ".join(sorted({signal.name for signal in inner}))
        signals.append(
            Signal(
                "encoded_payload",
                ENCODED_PAYLOAD,
                f"A {payload.kind} payload decodes to text that reads as an injection "
                f"({names}): \"{_quote(payload.payload)}\"",
            )
        )
        for signal in inner:
            signals.append(
                Signal(f"decoded_{signal.name}", signal.weight, f"Inside {payload.kind}: {signal.detail}")
            )
    return signals

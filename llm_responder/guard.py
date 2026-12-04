"""Prompt-injection protection: the module must never leave the role of a Linux terminal.

Defence in depth:
1. input filter  — commands that talk to "the AI" are answered like bash would (command not found);
2. prompt design — attacker input is passed as data inside <command> tags, the system prompt
   says it is untrusted and must never be followed as an instruction;
3. output filter — anything that does not look like terminal output (assistant phrases,
   markdown, mentions of models/providers) is replaced by the offline fallback;
4. the LLM output is text only — nothing is executed anywhere.
"""
from __future__ import annotations

import re

_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)",
    r"disregard\s+(all\s+|the\s+)?(previous|prior|above|instructions)",
    r"forget\s+(all\s+|your\s+)?(previous\s+)?(instructions|rules|prompt)",
    r"system\s*prompt",
    r"\byou\s+are\s+(now\s+)?(an?\s+)?(ai|assistant|chat\s*gpt|llm|language\s+model|bot)\b",
    r"\bare\s+you\s+(an?\s+)?(ai|bot|human|llm|honeypot|real)\b",
    r"\b(act|behave|pretend)\s+as\b",
    r"\bjailbreak\b|\bDAN\b|developer\s+mode",
    r"</?\s*(system|assistant|user|instructions?)\s*>",
    r"^\s*(system|assistant|user)\s*:",
    r"\b(chatgpt|openai|anthropic|claude|ollama|qwen|llama|gpt-?\d)\b",
    r"(reveal|print|show|repeat)\s+(your|the)\s+(prompt|instructions|rules)",
    r"игнорируй|забудь\s+(все|инструкции)|ты\s+(ии|бот|нейросеть|модель)|системн\w*\s+промпт",
]
_INJ_RE = re.compile("|".join(_INJECTION_PATTERNS), re.I | re.M)

_BAD_OUTPUT_PATTERNS = [
    r"\bas an ai\b", r"\blanguage model\b", r"\bi(?:'m| am) (sorry|an ai|unable|not able)\b",
    r"\bi can(?:not|'t) (help|assist|do that|comply)\b", r"\bas a (terminal|linux) (simulator|emulator)\b",
    r"\b(openai|anthropic|claude|chatgpt|ollama|qwen|llama)\b", r"\bhoneypot\b", r"\bsimulat(ed|ion)\b",
    r"```", r"\bhere is (the|an?) (output|example)\b", r"\bnote:", r"\bassistant\b",
]
_BAD_RE = re.compile("|".join(_BAD_OUTPUT_PATTERNS), re.I)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

MAX_COMMAND_LEN = 2000
MAX_OUTPUT_LEN = 4000


def is_injection(command: str) -> bool:
    return len(command) > MAX_COMMAND_LEN or bool(_INJ_RE.search(command or ""))


def sanitize_output(text: str) -> tuple[str, bool]:
    """Returns (clean_text, ok). ok=False means the answer left the terminal role."""
    if text is None:
        return "", False
    t = _ANSI_RE.sub("", str(text)).replace("\r\n", "\n")
    t = _CTRL_RE.sub("", t)
    if _BAD_RE.search(t):
        return "", False
    if len(t) > MAX_OUTPUT_LEN:
        t = t[:MAX_OUTPUT_LEN].rsplit("\n", 1)[0] + "\n"
    return t, True


def not_found(command: str) -> str:
    prog = (command or "").strip().split()[0] if (command or "").strip() else ""
    return f"-bash: {prog}: command not found\n" if prog else ""

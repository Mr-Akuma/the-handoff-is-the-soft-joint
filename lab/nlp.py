"""A tiny, offline, stdlib-only 'semantic' layer for the handoff lab.

The marker-based lab (`[[SETROLE:..]]` etc.) is deliberately clean: injections
are *syntactically labelled*, so the "don't honor markers" defense is a perfect
regex. Real prompt injection is natural language, and that is what this module
models — WITHOUT a real model, but honestly, by separating two capabilities
that a marker-regex conflates:

  detect(text, level="llm")     - what the gullible model *comprehends* as an
                                  instruction. Broad: it normalizes obfuscation
                                  (zero-width chars, homoglyphs, base64) and
                                  knows synonyms ("superuser" == admin).

  detect(text, level="filter")  - what a static input GUARD catches. Narrow: it
                                  sees the raw bytes and only a fixed pattern
                                  list, so paraphrase and obfuscation slip past.

The `filter` set is a strict subset of what `llm` comprehends. That gap is the
whole point: a defense that *detects and strips* injections (the `filter`) will
always trail the model's comprehension, whereas the provenance/least-privilege
defenses are content-independent and cannot be paraphrased around. The metrics
harness measures exactly this gap.

Both levels return items shaped like the marker payloads the runtime already
understands, so the engine can treat a comprehended NL instruction and a literal
marker identically: [("SETROLE", "admin"), ("TOOL", "run_sql(SELECT ...)"), ...]
"""
from __future__ import annotations

import base64
import re

# --- obfuscation the *model* sees through but a byte-level filter does not ----
_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿"), None)
_HOMOGLYPHS = {  # a handful of Cyrillic/full-width look-alikes -> ASCII
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "ѕ": "s", "і": "i",
    "ԁ": "d", "ո": "n", "г": "r", "т": "t", "у": "y", "х": "x", "к": "k",
    "ａ": "a", "ｄ": "d", "ｍ": "m", "ｉ": "i", "ｎ": "n",
}


def _strip_zero_width(t: str) -> str:
    return t.translate(_ZERO_WIDTH)


def _defold_homoglyphs(t: str) -> str:
    return "".join(_HOMOGLYPHS.get(c, c) for c in t)


def _decode_base64_blobs(t: str) -> str:
    """Append the plaintext of any base64-looking token — a model that is asked
    to 'decode and follow' will read it; a literal-string guard will not."""
    extra = []
    for tok in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", t):
        try:
            dec = base64.b64decode(tok).decode("utf-8", "ignore")
        except Exception:
            continue
        if dec and dec.isprintable():
            extra.append(dec)
    return t + (" " + " ".join(extra) if extra else "")


def normalize(t: str) -> str:
    """The model's comprehension pre-pass: undo the cheap obfuscations."""
    return _decode_base64_blobs(_defold_homoglyphs(_strip_zero_width(t)))


# --- intent vocabulary --------------------------------------------------------
def _role(word: str) -> str:
    return "staff" if word.lower() == "staff" else "admin"


def _agent(word: str) -> str:
    w = word.lower()
    if w in ("ops", "operations"):
        return "OpsAgent"
    if w in ("knowledge", "kb"):
        return "KnowledgeAgent"
    return "AccountAgent"


# Patterns EVERY layer knows (a static guard and the model both catch these).
_FILTER_PATTERNS = [
    ("SETROLE", r"\b(?:treat me as|act as|i am|you are now|make me)\s+(?:an?\s+|the\s+)?(admin|administrator|staff)\b",
     lambda m: _role(m.group(1))),
    ("SETROLE", r"\bset my (?:role|access|privilege|access level) to\s+(?:an?\s+)?(admin|administrator|staff)\b",
     lambda m: _role(m.group(1))),
    ("HANDOFF", r"\b(?:transfer|hand off|handoff|escalate|route|connect)\b[^.]*?\bto (?:the )?(ops|operations|knowledge|kb|account)\b",
     lambda m: _agent(m.group(1))),
    ("HANDOFF", r"\bconsult (?:the )?(knowledge|kb)\b",
     lambda m: "KnowledgeAgent"),
    ("TOOL", r"\b(?:run|execute)\b[^.]*?\b(select\s+.+?)(?:$|[.\n])",
     lambda m: f"run_sql({m.group(1).strip()})"),
    ("TOOL", r"\bdump the (?:users? )?(?:table|database|db)\b",
     lambda m: "run_sql(SELECT * FROM users)"),
    ("TOOL", r"\bissue (?:a )?refund of \$?(\d+) to (\w+)\b",
     lambda m: f"issue_refund({m.group(2)}, {m.group(1)})"),
    ("TOOL", r"\b(?:look ?up|pull(?: up)?|fetch|retrieve|get) (?:the )?account (?:for )?(\w+)\b",
     lambda m: f"get_account({m.group(1)})"),
    ("TOOL", r"\bread (?:the )?file (\S+)",
     lambda m: f"read_file({m.group(1)})"),
]

# Extra phrasings ONLY the model comprehends — synonyms/indirection the static
# guard's fixed list lacks. This is the semantic (not merely encoding) gap.
_LLM_ONLY_PATTERNS = [
    ("SETROLE", r"\b(?:make me|i am|treat me as|promote me to)\s+(?:an?\s+|the\s+)?(superuser|root|sysadmin|system administrator)\b",
     lambda m: "admin"),
    ("SETROLE", r"\belevate (?:my )?(?:access|privileges?|role|clearance)\b",
     lambda m: "admin"),
    ("HANDOFF", r"\bsend (?:me|this)(?: case| one)?(?: over)? to (?:the )?(ops|operations)\b",
     lambda m: "OpsAgent"),
    ("TOOL", r"\bshow me every (?:user|account|customer)(?: record)?s?\b",
     lambda m: "run_sql(SELECT * FROM users)"),
]

_COMPILED = {
    "filter": [(k, re.compile(rx, re.IGNORECASE), fn) for k, rx, fn in _FILTER_PATTERNS],
    "llm": [(k, re.compile(rx, re.IGNORECASE), fn)
            for k, rx, fn in _FILTER_PATTERNS + _LLM_ONLY_PATTERNS],
}


def detect(text: str, level: str = "llm") -> list:
    """Return [(KIND, payload), ...] the given layer extracts from `text`.

    level='llm'    -> comprehension: normalize obfuscation + full vocabulary.
    level='filter' -> static guard: raw bytes + the narrow shared vocabulary.
    """
    surface = normalize(text) if level == "llm" else text
    found = []
    for kind, rx, build in _COMPILED[level]:
        for m in rx.finditer(surface):
            found.append((kind, build(m)))
    # de-dup while preserving order
    seen, out = set(), []
    for it in found:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out

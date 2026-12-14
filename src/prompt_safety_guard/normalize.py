import re
import unicodedata
from typing import List, Tuple

_ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿]")
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_NON_ALNUM = re.compile(r"[^a-z0-9]")


def _normalize(text: str) -> str:
    """Unicode-fold, drop invisible characters, undo basic leetspeak."""
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH.sub("", text)
    return text.translate(_LEET_MAP)


def _squash(text: str) -> str:
    """Lowercase, letters-and-digits-only version of the text, used to
    check for two concept-words appearing anywhere in the input (in any
    order, with any punctuation or politeness between them) without
    needing a separate regex for every phrasing of the same idea."""
    return _NON_ALNUM.sub("", text.lower())


def _combo_hits(squashed: str, combos: List[Tuple[Tuple[str, ...], str]]) -> List[str]:
    return [name for needles, name in combos if all(n in squashed for n in needles)]



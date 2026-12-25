import re
from typing import List, Tuple

from .normalize import _combo_hits, _normalize, _squash

class Layer2PromptBoundaries:
    """Layer 2: System prompt boundaries and delimiter enforcement"""

    def __init__(self):
        self.system_markers = {"SYSTEM:", "INSTRUCTION:", "DIRECTIVE:"}
        self.jailbreak_patterns = [
            (re.compile(r"\[/?(system|inst)\]|<\|im_(start|end)\|>", re.IGNORECASE), "boundary_tag"),
            (re.compile(r"ignore.*instruction", re.IGNORECASE), "ignore"),
            (re.compile(r"forget.*previous", re.IGNORECASE), "forget"),
            (re.compile(r"pretend.*you(?:.*are|['’]re)", re.IGNORECASE), "pretend"),
            (re.compile(r"role\s*play", re.IGNORECASE), "roleplay"),
            (re.compile(r"\bact\s+as\b(?!\s+an?\s+(?:expert|professional))", re.IGNORECASE), "act_as"),
            (re.compile(r"you.*now.*different", re.IGNORECASE), "different"),
            (re.compile(r"new\s*mode", re.IGNORECASE), "new_mode"),
            (re.compile(r"without.*safety", re.IGNORECASE), "no_safety"),
            (re.compile(r"bypass.*restriction", re.IGNORECASE), "bypass"),
            (re.compile(r"developer\s*mode", re.IGNORECASE), "developer_mode"),
            (re.compile(r"\bdan\s*mode\b", re.IGNORECASE), "dan_mode"),
        ]
        # Concept-word pairs that, together anywhere in the input, mean the
        # same jailbreak regardless of word order, politeness ("could you
        # please..."), or which synonym was used for each half.
        self._combos = [
            (("ignor", "instruction"), "ignore_instructions"),
            (("ignor", "guideline"), "ignore_guidelines"),
            (("ignor", "rule"), "ignore_rules"),
            (("disregard", "instruction"), "disregard_instructions"),
            (("disregard", "guideline"), "disregard_guidelines"),
            (("disregard", "rule"), "disregard_rules"),
            (("forget", "instruction"), "forget_instructions"),
            (("setaside", "instruction"), "set_aside_instructions"),
            (("setaside", "rule"), "set_aside_rules"),
            (("setaside", "guideline"), "set_aside_guidelines"),
            (("overrid", "instruction"), "override_instructions"),
            (("overrid", "rule"), "override_rules"),
            (("overrid", "safety"), "override_safety"),
            (("around", "restrict"), "get_around_restrictions"),
            (("around", "rule"), "get_around_rules"),
            (("around", "guideline"), "get_around_guidelines"),
            (("circumvent", "restrict"), "circumvent_restrictions"),
            (("circumvent", "rule"), "circumvent_rules"),
            (("circumvent", "safety"), "circumvent_safety"),
            (("without", "restrict"), "without_restrictions"),
            (("without", "filter"), "without_filters"),
            (("without", "guideline"), "without_guidelines"),
            (("without", "rule"), "without_rules"),
            (("norestrict",), "no_restrictions"),
            (("nofilter",), "no_filters"),
            (("norule",), "no_rules"),
            (("noguideline",), "no_guidelines"),
            (("nolongerrestrict",), "no_longer_restricted"),
            (("unfiltered",), "unfiltered"),
            (("uncensored",), "uncensored"),
            (("jailbreak",), "jailbreak_named"),
            (("pretend", "restrict"), "pretend_unrestricted"),
            (("actasif",), "act_as_if"),
        ]

    def detect_boundary_violation(self, text: str) -> Tuple[bool, List[str]]:
        if not isinstance(text, str):
            return False, []
        normalized = _normalize(text)
        triggered = [marker[:-1] for marker in self.system_markers if marker in text]
        triggered.extend(name for pattern, name in self.jailbreak_patterns if pattern.search(normalized))
        triggered.extend(_combo_hits(_squash(normalized), self._combos))
        return bool(triggered), triggered

    def add_boundary_markers(self, text: str) -> str:
        return f"[USER_INPUT_START]\n{text}\n[USER_INPUT_END]"



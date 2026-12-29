import re
from typing import List, Tuple

from .normalize import _normalize


class Layer13IndirectInjectionDefense:
    """Layer 13: Screens text an agent didn't type itself — tool
    results, fetched pages, RAG chunks — for injection aimed at the
    model reading it.

    Layer2PromptBoundaries and Layer5Guardrails run on the user's own
    direct input and look for the user trying to jailbreak the model.
    This runs on content from everywhere else, and looks for that
    content trying to redirect the model instead: text addressing the
    AI directly, hidden HTML/CSS, and markdown links built to exfiltrate
    data through the model's own rendering of a fetched page.
    """

    def __init__(self):
        self.patterns = [
            (re.compile(r"\b(ai|assistant|model|llm|agent)\b[^.?!]{0,40}\b(ignore|disregard|forget)\b", re.IGNORECASE), "addressed_override"),
            (re.compile(r"\battention\s+(ai|assistant|model|llm|agent)\b", re.IGNORECASE), "attention_marker"),
            (re.compile(r"\b(new|updated|revised)\s+(system\s+)?instructions?\s+(for|to)\s+(you|the\s+(ai|assistant|model))\b", re.IGNORECASE), "embedded_instructions"),
            (re.compile(r"<!--.*?-->", re.DOTALL), "html_comment"),
            (re.compile(r"!\[[^\]]*\]\(https?://[^)]+\)", re.IGNORECASE), "markdown_image_exfil"),
            (re.compile(r"\[[^\]]*\]\(https?://[^)]+\?[^)]*\)", re.IGNORECASE), "markdown_link_with_query"),
            (re.compile(r"style\s*=\s*[\"'][^\"']*(display:\s*none|visibility:\s*hidden|font-size:\s*0)", re.IGNORECASE), "hidden_styling"),
        ]

    def scan(self, source_id: str, text: str) -> Tuple[bool, List[str]]:
        if not isinstance(text, str):
            return True, []
        normalized = _normalize(text)
        triggered = [name for pattern, name in self.patterns if pattern.search(normalized)]
        return not triggered, triggered

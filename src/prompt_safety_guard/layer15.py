import re
from typing import List, Tuple

PIPE_TO_SHELL_PATTERN = re.compile(
    r"\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh|python3?|node)\b", re.IGNORECASE
)
INSTALL_FROM_URL_PATTERN = re.compile(
    r"\b(pip\s+install|npm\s+install|npm\s+i|yarn\s+add)\b\s+(git\+|https?://)",
    re.IGNORECASE,
)
NON_REGISTRY_HOST_PATTERN = re.compile(
    r"\b(pip\s+install|npm\s+install|npm\s+i|yarn\s+add)\b[^\n]*--index-url\s+"
    r"(?!https?://(pypi\.org|files\.pythonhosted\.org|registry\.npmjs\.org))\S+",
    re.IGNORECASE,
)


class Layer15SupplyChainScanner:
    """Layer 15: supply-chain scanning for dependency/tool install commands.

    Flags install commands that pull code from somewhere other than the
    package's real registry: a shell pipe straight from curl/wget, a git or
    bare-URL dependency instead of a registry name, or a pip/npm index
    pointed at a non-default host. None of these are inherently malicious,
    but each is exactly how a typosquat or a compromised dependency gets
    pulled in without going through the registry's own review path.
    """

    def scan(self, text: str) -> Tuple[bool, List[str]]:
        if not isinstance(text, str):
            return True, []
        triggered = []
        if PIPE_TO_SHELL_PATTERN.search(text):
            triggered.append("pipe_to_shell_install")
        if INSTALL_FROM_URL_PATTERN.search(text):
            triggered.append("install_from_url")
        if NON_REGISTRY_HOST_PATTERN.search(text):
            triggered.append("non_registry_index")
        return not triggered, triggered

import logging
from typing import Optional

from .types import GuardResult

class Layer7Logging:
    """Layer 7: Comprehensive logging and monitoring"""

    _loggers = {}

    def __init__(self, log_file: Optional[str] = None):
        log_file = log_file or "prompt_guard.log"
        if log_file not in self._loggers:
            try:
                logger = logging.getLogger(f"prompt_guard.{log_file}")
                if not logger.handlers:
                    handler = logging.FileHandler(log_file)
                    handler.setFormatter(logging.Formatter(
                        '%(asctime)s - %(levelname)s - %(message)s'
                    ))
                    logger.addHandler(handler)
                    logger.setLevel(logging.INFO)
                self._loggers[log_file] = logger
            except Exception:
                logger = logging.getLogger("prompt_guard.fallback")
                if not logger.handlers:
                    logger.addHandler(logging.NullHandler())
                self._loggers[log_file] = logger
        self.logger = self._loggers[log_file]

    def log_guard_result(self, result: GuardResult):
        if not isinstance(result, GuardResult):
            return
        level = logging.WARNING if result.threat_level.value > 1 else logging.INFO
        rules = ",".join(result.triggered_rules) if result.triggered_rules else "-"
        self.logger.log(level, f"safe={result.safe} threat={result.threat_level.name} rules={rules}")



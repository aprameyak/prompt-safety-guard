import json
import sys

from .guard import PromptSafetyGuard


def result_json(result) -> str:
    return json.dumps(
        {
            "safe": result.safe,
            "threat_level": result.threat_level.name,
            "reason": result.reason,
            "triggered_rules": result.triggered_rules,
            "original_input": result.original_input,
            "sanitized_input": result.sanitized_input,
            "timestamp": result.timestamp.isoformat(),
        },
        indent=2,
    )


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 2 or args[0] != "check":
        print("usage: prompt-safety-guard check <text>", file=sys.stderr)
        return 2
    text = " ".join(args[1:])
    result = PromptSafetyGuard().guard_input("cli", text)
    print(result_json(result))
    return 0 if result.safe else 1


if __name__ == "__main__":
    raise SystemExit(main())

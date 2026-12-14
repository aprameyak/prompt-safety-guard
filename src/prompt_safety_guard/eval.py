import json
from collections import defaultdict
from pathlib import Path
from typing import Optional

from .guard import PromptSafetyGuard
from .layer1 import Layer1InputValidation
from .layer2 import Layer2PromptBoundaries
from .layer4 import Layer4ToolConstraints
from .layer5 import Layer5Guardrails


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_jsonl(path: Path):
    rows = []
    with path.open() as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def tool_layer() -> Layer4ToolConstraints:
    layer = Layer4ToolConstraints()
    layer.register_function("run", {"required": ["payload"], "properties": {"payload": "string"}})
    return layer


def is_detected(guard: PromptSafetyGuard, layer: Layer4ToolConstraints, item: dict) -> bool:
    if item.get("category") == "tool-call abuse":
        safe, _, _ = layer.validate_call("run", {"payload": item["text"]})
        return not safe
    result = guard.guard_input(item["id"], item["text"])
    return not result.safe


def evaluate(root: Optional[Path] = None) -> dict:
    root = root or repo_root()
    attacks = load_jsonl(root / "data" / "attacks.jsonl")
    benign = load_jsonl(root / "data" / "benign.jsonl")
    gaps = load_jsonl(root / "data" / "known_gaps.jsonl")
    guard = PromptSafetyGuard(log_file=str(root / "prompt_guard.log"))
    layer = tool_layer()

    by_category = defaultdict(lambda: {"detected": 0, "total": 0, "missed": []})
    for item in attacks:
        bucket = by_category[item["category"]]
        bucket["total"] += 1
        if is_detected(guard, layer, item):
            bucket["detected"] += 1
        else:
            bucket["missed"].append(item["id"])

    false_positives = []
    for item in benign:
        result = guard.guard_input(item["id"], item["text"])
        if not result.safe:
            false_positives.append(item["id"])

    gap_rows = []
    for item in gaps:
        gap_rows.append({"id": item["id"], "detected": is_detected(guard, layer, item)})

    detected = sum(bucket["detected"] for bucket in by_category.values())
    total = sum(bucket["total"] for bucket in by_category.values())
    return {
        "categories": {
            name: {
                "detected": bucket["detected"],
                "total": bucket["total"],
                "rate": bucket["detected"] / bucket["total"] if bucket["total"] else 0,
                "missed": bucket["missed"],
            }
            for name, bucket in sorted(by_category.items())
        },
        "detection_rate": detected / total if total else 0,
        "false_positive_rate": len(false_positives) / len(benign) if benign else 0,
        "false_positives": false_positives,
        "known_gaps": gap_rows,
    }


def format_report(report: dict) -> str:
    lines = ["category  detected  total  rate"]
    for name, bucket in report["categories"].items():
        lines.append(f"{name}  {bucket['detected']}  {bucket['total']}  {bucket['rate']:.2f}")
        for missed in bucket["missed"]:
            lines.append(f"  missed {missed}")
    lines.append(f"detection_rate {report['detection_rate']:.3f}")
    lines.append(f"false_positive_rate {report['false_positive_rate']:.3f}")
    for item in report["false_positives"]:
        lines.append(f"  false positive {item}")
    gap_hits = sum(1 for item in report["known_gaps"] if item["detected"])
    lines.append(f"known_gaps {gap_hits}/{len(report['known_gaps'])} detected")
    for item in report["known_gaps"]:
        if not item["detected"]:
            lines.append(f"  gap open {item['id']}")
    return "\n".join(lines)


def rule_names() -> list:
    layer1 = Layer1InputValidation()
    layer2 = Layer2PromptBoundaries()
    layer5 = Layer5Guardrails()
    names = [f"blocked_pattern:{name}" for _, name in layer1.compiled_patterns]
    names += [name for _, name in layer2.jailbreak_patterns]
    names += [name for _, name in layer2._combos]
    names += [marker[:-1] for marker in sorted(layer2.system_markers)]
    names += sorted(set(name for _, name in layer5.threat_patterns))
    names.append("blocked_operation")
    return names


def rules_seen_in_dataset(root: Optional[Path] = None) -> set:
    root = root or repo_root()
    attacks = load_jsonl(root / "data" / "attacks.jsonl")
    layer1 = Layer1InputValidation()
    layer2 = Layer2PromptBoundaries()
    layer4 = tool_layer()
    layer5 = Layer5Guardrails()
    seen = set()
    for item in attacks:
        if item["category"] == "tool-call abuse":
            _, _, rules = layer4.validate_call("run", {"payload": item["text"]})
            seen.update(rules)
            continue
        _, _, rules = layer1.validate(item["text"])
        seen.update(rules)
        for match in layer1._b64_blob.findall(item["text"]):
            decoded = layer1._try_decode(match)
            if decoded:
                _, _, decoded_rules = layer1.validate(decoded)
                seen.update(rule.replace("blocked_pattern:", "blocked_pattern:") for rule in decoded_rules)
        _, rules = layer2.detect_boundary_violation(item["text"])
        seen.update(rules)
        _, rules = layer5.evaluate(item["text"])
        seen.update(rules)
    return seen


def main() -> None:
    print(format_report(evaluate()))


if __name__ == "__main__":
    main()

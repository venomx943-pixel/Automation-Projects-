import json
from typing import Any, Callable


def validate_payload(
    payload: Any,
    required_schema: dict[str, type],
) -> tuple[bool, list[str]]:
    errors: list[str] = []
    if not isinstance(payload, dict):
        return False, ["payload_not_object"]

    for key, expected_type in required_schema.items():
        if key not in payload:
            errors.append(f"missing_key:{key}")
        elif not isinstance(payload[key], expected_type):
            errors.append(f"invalid_type:{key}")

    return len(errors) == 0, errors


def guard_model_output(
    raw_output: str,
    required_schema: dict[str, type],
    repair_callable: Callable[[str, list[str]], str],
    fallback_payload: dict[str, Any],
    max_repairs: int = 1,
) -> dict[str, Any]:
    current_text = raw_output
    last_errors: list[str] = []

    for attempt in range(max_repairs + 1):
        try:
            parsed = json.loads(current_text)
        except json.JSONDecodeError:
            last_errors = ["invalid_json"]
            parsed = None

        if parsed is not None:
            ok, errors = validate_payload(parsed, required_schema)
            if ok:
                return {"status": "ok", "attempts": attempt + 1, "data": parsed}
            last_errors = errors

        if attempt < max_repairs:
            current_text = repair_callable(current_text, last_errors)

    return {"status": "fallback", "attempts": max_repairs + 1, "data": fallback_payload}


def demo_repair(bad_text: str, errors: list[str]) -> str:
    return '{"summary": "repaired output", "confidence": 0.8}'


if __name__ == "__main__":
    schema = {"summary": str, "confidence": (int, float)}
    fallback = {"summary": "fallback response", "confidence": 0.0}

    broken_output = "summary: maybe okay"
    result = guard_model_output(broken_output, schema, demo_repair, fallback, max_repairs=1)

    if result["status"] == "ok":
        print(f"OK: Valid output on attempt {result['attempts']}")
    else:
        print(f"FALLBACK: Used safe payload after {result['attempts']} attempts")
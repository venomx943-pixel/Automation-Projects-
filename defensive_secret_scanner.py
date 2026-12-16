import math
import re
from pathlib import Path
from typing import Any


SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"),
    "generic_bearer": re.compile(r"(?i)\bbearer\s+[a-z0-9\-_\.]{20,}\b"),
    "private_key_header": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}

IGNORED_DIRS: set[str] = {".git", "node_modules", "__pycache__", ".venv", "venv"}
ALLOWED_EXTENSIONS: set[str] = {".py", ".js", ".ts", ".json", ".yaml", ".yml", ".env", ".txt", ".md"}
MAX_FILE_SIZE_BYTES: int = 1_000_000


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequencies: dict[str, int] = {}
    for ch in value:
        frequencies[ch] = frequencies.get(ch, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in frequencies.values())


def mask_secret(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}...{secret[-4:]}"


def scan_file(file_path: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    try:
        if file_path.stat().st_size > MAX_FILE_SIZE_BYTES:
            return findings
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings

    for line_number, line in enumerate(lines, start=1):
        for rule_name, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(line):
                matched_value = match.group(0)
                entropy = round(shannon_entropy(matched_value), 2)
                if entropy >= 3.5 or rule_name == "private_key_header":
                    findings.append({
                        "file": str(file_path),
                        "line": line_number,
                        "rule": rule_name,
                        "entropy": entropy,
                        "masked_value": mask_secret(matched_value),
                    })

    return findings


def scan_directory(root_dir: Path) -> list[dict[str, Any]]:
    if not root_dir.exists() or not root_dir.is_dir():
        raise NotADirectoryError(f"المسار غير صالح: {root_dir}")

    all_findings: list[dict[str, Any]] = []

    for path in root_dir.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() in ALLOWED_EXTENSIONS:
            all_findings.extend(scan_file(path))

    return all_findings


if __name__ == "__main__":
    target_directory = Path(".")
    results = scan_directory(target_directory)
    print(f"عدد النتائج المحتملة: {len(results)}")
    for item in results:
        print(
            f"[{item['rule']}] {item['file']}:{item['line']} "
            f"| entropy={item['entropy']} | {item['masked_value']}"
        )
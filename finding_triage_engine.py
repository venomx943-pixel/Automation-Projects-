import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any


SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 100,
    "high": 75,
    "medium": 45,
    "low": 20,
    "info": 5,
}


@dataclass
class Finding:
    title: str
    category: str
    endpoint: str
    parameter: str = ""
    severity: str = "info"
    verified: bool = False
    reporters: list[str] = field(default_factory=list)
    count: int = 1
    priority_score: int = 0

    @property
    def dedup_key(self) -> str:
        clean_endpoint = re.sub(r"/\d+(?=/|$)", "/{id}", self.endpoint.strip().lower())
        payload = f"{self.category.strip().lower()}|{clean_endpoint}|{self.parameter.strip().lower()}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def normalize_severity(raw: str) -> str:
    value = (raw or "info").strip().lower()
    return value if value in SEVERITY_WEIGHTS else "info"


def compute_priority(finding: Finding) -> int:
    base = SEVERITY_WEIGHTS[normalize_severity(finding.severity)]
    verified_bonus = 25 if finding.verified else 0
    duplicate_bonus = min((finding.count - 1) * 10, 40)
    return base + verified_bonus + duplicate_bonus


def triage_findings(raw_findings: list[dict[str, Any]]) -> list[Finding]:
    merged: dict[str, Finding] = {}

    for item in raw_findings:
        candidate = Finding(
            title=str(item.get("title", "Untitled")).strip(),
            category=str(item.get("category", "general")).strip(),
            endpoint=str(item.get("endpoint", "/")).strip(),
            parameter=str(item.get("parameter", "")).strip(),
            severity=normalize_severity(str(item.get("severity", "info"))),
            verified=bool(item.get("verified", False)),
            reporters=[str(item["reporter"]).strip()] if item.get("reporter") else [],
        )

        key = candidate.dedup_key
        if key not in merged:
            merged[key] = candidate
        else:
            existing = merged[key]
            existing.count += 1
            existing.verified = existing.verified or candidate.verified
            if SEVERITY_WEIGHTS[candidate.severity] > SEVERITY_WEIGHTS[existing.severity]:
                existing.severity = candidate.severity
            for reporter in candidate.reporters:
                if reporter not in existing.reporters:
                    existing.reporters.append(reporter)

    results = list(merged.values())
    for finding in results:
        finding.priority_score = compute_priority(finding)

    results.sort(key=lambda f: (-f.priority_score, -f.count, f.title))
    return results


if __name__ == "__main__":
    sample_reports = [
        {"title": "IDOR on user 101", "category": "idor", "endpoint": "/api/users/101/profile", "parameter": "id", "severity": "high", "reporter": "A"},
        {"title": "IDOR on user 842", "category": "idor", "endpoint": "/api/users/842/profile", "parameter": "id", "severity": "medium", "reporter": "B"},
        {"title": "Missing header", "category": "headers", "endpoint": "/", "parameter": "", "severity": "low", "reporter": "C"},
        {"title": "SSRF webhook", "category": "ssrf", "endpoint": "/api/webhooks/test", "parameter": "url", "severity": "critical", "verified": True, "reporter": "D"},
    ]

    triaged = triage_findings(sample_reports)
    output = [
        {
            "key": f.dedup_key,
            "title": f.title,
            "severity": f.severity,
            "verified": f.verified,
            "count": f.count,
            "score": f.priority_score,
            "reporters": f.reporters,
        }
        for f in triaged
    ]
    print(json.dumps(output, indent=2, ensure_ascii=False))
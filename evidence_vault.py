import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class EvidenceItem:
    evidence_id: str
    finding_title: str
    severity: str
    endpoint: str
    request_summary: str
    response_summary: str
    notes: str = ""
    sha256: str = ""
    recorded_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def compute_hash(self) -> str:
        payload = json.dumps(
            {
                "finding_title": self.finding_title,
                "severity": self.severity,
                "endpoint": self.endpoint,
                "request_summary": self.request_summary,
                "response_summary": self.response_summary,
                "notes": self.notes,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        self.sha256 = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        return self.sha256


class EvidenceVault:
    def __init__(self, vault_path: Path) -> None:
        self.vault_path = vault_path
        self.items: list[EvidenceItem] = self._load()

    def _load(self) -> list[EvidenceItem]:
        if not self.vault_path.exists():
            return []
        raw = json.loads(self.vault_path.read_text(encoding="utf-8"))
        return [EvidenceItem(**entry) for entry in raw]

    def add_evidence(self, item: EvidenceItem) -> EvidenceItem:
        if not item.sha256:
            item.compute_hash()
        self.items.append(item)
        self._save()
        return item

    def verify_integrity(self) -> list[str]:
        tampered: list[str] = []
        for item in self.items:
            current_hash = hashlib.sha256(
                json.dumps(
                    {
                        "finding_title": item.finding_title,
                        "severity": item.severity,
                        "endpoint": item.endpoint,
                        "request_summary": item.request_summary,
                        "response_summary": item.response_summary,
                        "notes": item.notes,
                    },
                    sort_keys=True,
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            if item.sha256 != current_hash:
                tampered.append(item.evidence_id)
        return tampered

    def _save(self) -> None:
        serialized = [asdict(item) for item in self.items]
        self.vault_path.write_text(json.dumps(serialized, indent=2, ensure_ascii=False), encoding="utf-8")

    def export_markdown_draft(self, output_md: Path) -> None:
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        ordered = sorted(
            self.items,
            key=lambda x: (severity_order.get(x.severity.lower(), 99), x.evidence_id),
        )
        lines: list[str] = ["# مسودة تقرير التدقيق الأمني\n"]
        for item in ordered:
            lines.append(f"## [{item.severity.upper()}] {item.finding_title} (`{item.evidence_id}`)")
            lines.append(f"- **المسار:** `{item.endpoint}`")
            lines.append(f"- **البصمة (`SHA-256`):** `{item.sha256[:16]}...`")
            lines.append(f"- **ملخص الطلب:** `{item.request_summary}`")
            lines.append(f"- **ملخص الاستجابة:** `{item.response_summary}`")
            if item.notes:
                lines.append(f"- **ملاحظات:** {item.notes}")
            lines.append("")
        output_md.write_text("\n".join(lines), encoding="utf-8")


def build_sample_data() -> list[dict[str, Any]]:
    return [
        {
            "evidence_id": "EV-001",
            "finding_title": "Broken Object Level Authorization on Profile Endpoint",
            "severity": "high",
            "endpoint": "GET /api/v1/users/42/profile",
            "request_summary": "Authorization: Bearer <user_10_token>",
            "response_summary": "200 OK with user_42 email and role",
            "notes": "تم التحقق بجلسة ثانية دون تداخل مع بيانات حساسة إضافية.",
        },
        {
            "evidence_id": "EV-002",
            "finding_title": "Verbose Error Stack in Webhook Handler",
            "severity": "medium",
            "endpoint": "POST /api/v1/webhooks/dispatch",
            "request_summary": '{"url": "invalid-target"}',
            "response_summary": "500 Internal Server Error with framework trace",
        },
    ]


if __name__ == "__main__":
    vault = EvidenceVault(Path("evidence_vault.json"))
    if not vault.items:
        for entry in build_sample_data():
            vault.add_evidence(EvidenceItem(**entry))

    tampered_ids = vault.verify_integrity()
    print("أدلة متغيرة أو تالفة:", tampered_ids)

    draft_path = Path("audit_draft_report.md")
    vault.export_markdown_draft(draft_path)
    print(f"تم توليد المسودة في: {draft_path}")
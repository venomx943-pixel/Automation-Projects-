import hashlib
import json
from pathlib import Path
from typing import Any


def normalize_spec(spec_items: list[dict[str, Any]]) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for item in spec_items:
        method = str(item.get("method", "GET")).upper().strip()
        path = str(item.get("path", "/")).strip()
        auth_required = bool(item.get("auth_required", True))
        fields = sorted(str(f) for f in item.get("fields", []))
        key = f"{method} {path}"
        fingerprint_payload = json.dumps({"auth": auth_required, "fields": fields}, sort_keys=True)
        normalized[key] = hashlib.sha256(fingerprint_payload.encode("utf-8")).hexdigest()[:12]
    return normalized


def diff_snapshots(previous: dict[str, str], current: dict[str, str]) -> dict[str, list[str]]:
    prev_keys = set(previous.keys())
    curr_keys = set(current.keys())

    added = sorted(curr_keys - prev_keys)
    removed = sorted(prev_keys - curr_keys)
    changed = sorted(k for k in (prev_keys & curr_keys) if previous[k] != current[k])

    return {"added": added, "removed": removed, "changed": changed}


def load_snapshot(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def save_snapshot(path: Path, snapshot: dict[str, str]) -> None:
    path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    sample_v1 = [
        {"method": "GET", "path": "/v1/users", "auth_required": True, "fields": ["id", "email"]},
        {"method": "POST", "path": "/v1/login", "auth_required": False, "fields": ["email", "password"]},
    ]
    sample_v2 = [
        {"method": "GET", "path": "/v1/users", "auth_required": False, "fields": ["id", "email", "role"]},
        {"method": "POST", "path": "/v1/login", "auth_required": False, "fields": ["email", "password"]},
        {"method": "DELETE", "path": "/v1/sessions", "auth_required": True, "fields": ["session_id"]},
    ]

    snap_path = Path("api_snapshot.json")
    prev_snap = load_snapshot(snap_path)
    curr_snap = normalize_spec(sample_v2 if prev_snap else sample_v1)

    if prev_snap:
        changes = diff_snapshots(prev_snap, curr_snap)
        print("التغييرات المكتشفة:", changes)
    else:
        print("تم إنشاء خط الأساس الأول (Baseline).")

    save_snapshot(snap_path, curr_snap)
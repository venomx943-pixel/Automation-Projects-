import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SurfaceAsset:
    host: str
    port: int
    protocol: str
    service: str
    cert_fingerprint: str

    @property
    def asset_key(self) -> str:
        return f"{self.host.strip().lower()}:{self.port}/{self.protocol.strip().lower()}"


def build_index(assets: list[SurfaceAsset]) -> dict[str, SurfaceAsset]:
    return {asset.asset_key: asset for asset in assets}


def detect_drift(
    baseline: list[SurfaceAsset],
    current: list[SurfaceAsset],
) -> dict[str, list[dict[str, Any]]]:
    base_map = build_index(baseline)
    curr_map = build_index(current)

    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    drifted: list[dict[str, Any]] = []

    for key in sorted(curr_map.keys() - base_map.keys()):
        asset = curr_map[key]
        added.append({"asset": asdict(asset), "severity": "high" if asset.port not in (80, 443) else "medium"})

    for key in sorted(base_map.keys() - curr_map.keys()):
        removed.append({"asset": asdict(base_map[key]), "severity": "low"})

    for key in sorted(base_map.keys() & curr_map.keys()):
        old = base_map[key]
        new = curr_map[key]
        changes: list[str] = []
        if old.service != new.service:
            changes.append(f"service: {old.service} -> {new.service}")
        if old.cert_fingerprint != new.cert_fingerprint:
            changes.append("cert_fingerprint_changed")
        if changes:
            drifted.append({"asset_key": key, "changes": changes, "severity": "medium"})

    return {"added": added, "removed": removed, "drifted": drifted}


def load_assets(path: Path) -> list[SurfaceAsset]:
    if not path.exists():
        return []
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [SurfaceAsset(**item) for item in raw]


def save_assets(path: Path, assets: list[SurfaceAsset]) -> None:
    payload = [asdict(asset) for asset in assets]
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    baseline_path = Path("baseline_surface.json")

    scan_1 = [
        SurfaceAsset("app.example.com", 443, "tcp", "nginx-1.24", "cert_aaa"),
        SurfaceAsset("api.example.com", 443, "tcp", "envoy", "cert_bbb"),
    ]
    scan_2 = [
        SurfaceAsset("app.example.com", 443, "tcp", "nginx-1.24", "cert_aaa"),
        SurfaceAsset("api.example.com", 443, "tcp", "envoy", "cert_ccc"),
        SurfaceAsset("staging-db.example.com", 5432, "tcp", "postgres-16", "none"),
    ]

    prev_assets = load_assets(baseline_path)
    if not prev_assets:
        save_assets(baseline_path, scan_1)
        print("تم حفظ خط الأساس الأول لسطح الهجوم.")
    else:
        drift_report = detect_drift(prev_assets, scan_2)
        print(json.dumps(drift_report, indent=2, ensure_ascii=False))
        save_assets(baseline_path, scan_2)
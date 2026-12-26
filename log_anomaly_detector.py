from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable


@dataclass
class LogEvent:
    source_ip: str
    status_code: int
    endpoint: str


def parse_log_line(line: str) -> LogEvent | None:
    parts = line.strip().split()
    if len(parts) < 3:
        return None
    ip, status_raw, endpoint = parts[0], parts[1], parts[2]
    if not status_raw.isdigit():
        return None
    return LogEvent(source_ip=ip, status_code=int(status_raw), endpoint=endpoint)


def detect_burst_sources(
    lines: Iterable[str],
    failure_threshold: int = 3,
) -> dict[str, int]:
    failure_counts: dict[str, int] = defaultdict(int)
    alerts: dict[str, int] = {}

    for line in lines:
        event = parse_log_line(line)
        if event is None:
            continue
        if event.status_code in (401, 403, 429):
            failure_counts[event.source_ip] += 1
            if failure_counts[event.source_ip] >= failure_threshold:
                alerts[event.source_ip] = failure_counts[event.source_ip]

    return alerts


if __name__ == "__main__":
    sample_logs = [
        "10.0.0.5 401 /api/login",
        "10.0.0.5 401 /api/login",
        "10.0.0.5 403 /api/admin",
        "10.0.0.9 200 /api/health",
        "10.0.0.9 401 /api/login",
    ]

    detected = detect_burst_sources(sample_logs, failure_threshold=3)
    for ip, count in detected.items():
        print(f"ALERT: High failure count {count} from {ip}")
    if not detected:
        print("OK: No anomalous burst detected")
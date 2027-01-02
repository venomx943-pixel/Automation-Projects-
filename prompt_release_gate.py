from dataclasses import dataclass


@dataclass(frozen=True)
class EvalSnapshot:
    version: str
    accuracy: float
    avg_latency_ms: float


def evaluate_release_gate(
    baseline: EvalSnapshot,
    candidate: EvalSnapshot,
    max_accuracy_drop: float = 0.02,
    max_latency_growth: float = 1.25,
) -> dict[str, object]:
    accuracy_delta = candidate.accuracy - baseline.accuracy
    latency_ratio = (
        candidate.avg_latency_ms / baseline.avg_latency_ms
        if baseline.avg_latency_ms > 0
        else 1.0
    )

    accuracy_ok = accuracy_delta >= -max_accuracy_drop
    latency_ok = latency_ratio <= max_latency_growth
    approved = accuracy_ok and latency_ok

    return {
        "baseline": baseline.version,
        "candidate": candidate.version,
        "approved": approved,
        "accuracy_delta": round(accuracy_delta, 4),
        "latency_ratio": round(latency_ratio, 3),
    }


if __name__ == "__main__":
    base = EvalSnapshot("v1.0", accuracy=0.92, avg_latency_ms=420.0)
    candidates = [
        EvalSnapshot("v1.1", accuracy=0.94, avg_latency_ms=460.0),
        EvalSnapshot("v1.2", accuracy=0.85, avg_latency_ms=700.0),
    ]

    for cand in candidates:
        decision = evaluate_release_gate(base, cand)
        if decision["approved"]:
            print(f"APPROVED: Promote {cand.version} over {base.version}")
        else:
            print(f"BLOCKED: Reject {cand.version} vs {base.version}")
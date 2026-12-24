from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class AccessCase:
    role: str
    endpoint: str
    status_code: int
    body_fingerprint: str


def check_access_consistency(
    baseline: AccessCase,
    candidate: AccessCase,
    is_authorized_role: Callable[[str, str], bool],
) -> dict[str, object]:
    expected_access = is_authorized_role(candidate.role, candidate.endpoint)
    allowed_response = 200 <= candidate.status_code < 300
    same_payload = baseline.body_fingerprint == candidate.body_fingerprint

    mismatch = (not expected_access and allowed_response) or (
        not expected_access and same_payload
    )

    return {
        "role": candidate.role,
        "endpoint": candidate.endpoint,
        "expected_access": expected_access,
        "allowed_response": allowed_response,
        "mismatch": mismatch,
    }


def allow_policy(role: str, endpoint: str) -> bool:
    policies = {
        "admin": {"/api/v1/users/profile", "/api/v1/audit/logs"},
        "user": {"/api/v1/users/profile"},
    }
    return endpoint in policies.get(role, set())


if __name__ == "__main__":
    admin_ref = AccessCase("admin", "/api/v1/audit/logs", 200, "fp_logs_v1")
    tests = [
        AccessCase("user", "/api/v1/audit/logs", 200, "fp_logs_v1"),
        AccessCase("user", "/api/v1/audit/logs", 403, "fp_denied"),
        AccessCase("admin", "/api/v1/audit/logs", 200, "fp_logs_v1"),
    ]

    for item in tests:
        result = check_access_consistency(admin_ref, item, allow_policy)
        if result["mismatch"]:
            print(f"ALERT: Access mismatch for {item.role} on {item.endpoint}")
        else:
            print(f"OK: Access check passed for {item.role} on {item.endpoint}")
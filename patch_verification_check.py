from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class VerificationTarget:
    endpoint: str
    status_code: int
    security_headers: dict[str, str]


def verify_patch_state(
    target: VerificationTarget,
    required_headers: tuple[str, ...],
    is_blocked_status: Callable[[int], bool],
) -> dict[str, object]:
    normalized_headers = {k.lower(): v for k, v in target.security_headers.items()}
    missing = [h.lower() for h in required_headers if h.lower() not in normalized_headers]
    status_ok = is_blocked_status(target.status_code)
    verified = (not missing) and status_ok

    return {
        "endpoint": target.endpoint,
        "verified": verified,
        "missing_headers": missing,
        "status_ok": status_ok,
    }


def expected_remediated_status(code: int) -> bool:
    return code in (200, 204, 401, 403, 404)


if __name__ == "__main__":
    required = ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy")
    checks = [
        VerificationTarget(
            "/api/v1/export",
            403,
            {
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": "default-src 'self'",
            },
        ),
        VerificationTarget(
            "/api/v1/upload",
            200,
            {"X-Content-Type-Options": "nosniff"},
        ),
    ]

    for item in checks:
        outcome = verify_patch_state(item, required, expected_remediated_status)
        if outcome["verified"]:
            print(f"VERIFIED: Patch confirmed for {item.endpoint}")
        else:
            print(f"PENDING: Verification failed for {item.endpoint}")
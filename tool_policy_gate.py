from dataclasses import dataclass


@dataclass(frozen=True)
class ToolRequest:
    agent_role: str
    tool_name: str
    target_path: str
    estimated_rows: int = 1


def authorize_tool_call(
    request: ToolRequest,
    role_allowlist: dict[str, set[str]],
    allowed_prefixes: tuple[str, ...],
    max_rows: int = 500,
) -> tuple[bool, str]:
    permitted_tools = role_allowlist.get(request.agent_role, set())
    if request.tool_name not in permitted_tools:
        return False, "tool_not_allowed"

    normalized_path = request.target_path.strip().replace("\\", "/")
    if ".." in normalized_path.split("/"):
        return False, "path_traversal_detected"

    if not any(normalized_path.startswith(prefix) for prefix in allowed_prefixes):
        return False, "scope_violation"

    if request.estimated_rows > max_rows:
        return False, "row_limit_exceeded"

    return True, "authorized"


if __name__ == "__main__":
    allowlist = {
        "auditor": {"read_report", "export_summary"},
        "triage": {"read_report"},
    }
    prefixes = ("/vault/reports/", "/vault/exports/")

    requests = [
        ToolRequest("triage", "read_report", "/vault/reports/q4.json", 120),
        ToolRequest("triage", "export_summary", "/vault/exports/q4.md", 50),
        ToolRequest("auditor", "export_summary", "/vault/exports/../secrets.key", 10),
        ToolRequest("auditor", "export_summary", "/vault/exports/q4.md", 1200),
    ]

    for req in requests:
        allowed, reason = authorize_tool_call(req, allowlist, prefixes)
        if allowed:
            print(f"ALLOW: {req.agent_role} -> {req.tool_name} ({reason})")
        else:
            print(f"DENY: {req.agent_role} -> {req.tool_name} ({reason})")
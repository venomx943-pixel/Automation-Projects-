import asyncio
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx


INTERESTING_KEYWORDS: dict[str, int] = {
    "admin": 35,
    "dashboard": 30,
    "portal": 25,
    "login": 25,
    "auth": 25,
    "sso": 25,
    "api": 20,
    "graphql": 30,
    "swagger": 35,
    "openapi": 35,
    "docs": 15,
    "dev": 25,
    "staging": 25,
    "beta": 20,
    "internal": 35,
    "vpn": 30,
    "upload": 25,
    "jenkins": 40,
    "grafana": 35,
    "kibana": 35,
}


def load_subdomains(file_path: Path) -> list[str]:
    if not file_path.exists():
        raise FileNotFoundError(f"لم يتم العثور على ملف الأهداف: {file_path}")

    seen: set[str] = set()
    cleaned: list[str] = []

    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        target = raw_line.strip().lower()
        if not target or target.startswith("#"):
            continue
        target = re.sub(r"^https?://", "", target).split("/")[0]
        if target and target not in seen:
            seen.add(target)
            cleaned.append(target)

    return cleaned


def extract_title(html_text: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html_text, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:120]


def calculate_priority(
    host: str,
    url: str,
    status_code: int,
    title: str,
    content_length: int,
    is_new_or_changed: bool,
) -> tuple[int, list[str]]:
    score = 0
    reasons: list[str] = []
    combined_text = f"{host} {url} {title}".lower()

    if 200 <= status_code < 300:
        score += 20
        reasons.append("status_2xx")
    elif 300 <= status_code < 400:
        score += 10
        reasons.append("status_3xx")
    elif status_code in (401, 403):
        score += 25
        reasons.append(f"restricted_{status_code}")
    elif status_code >= 500:
        score += 20
        reasons.append(f"server_error_{status_code}")

    for keyword, weight in INTERESTING_KEYWORDS.items():
        if re.search(rf"\b{re.escape(keyword)}\b", combined_text) or keyword in host:
            score += weight
            reasons.append(f"kw:{keyword}(+{weight})")

    if content_length > 0 and content_length < 400:
        score += 5
        reasons.append("small_response")

    if is_new_or_changed:
        score += 30
        reasons.append("new_or_changed(+30)")

    return score, reasons


async def probe_host(
    client: httpx.AsyncClient,
    semaphore: asyncio.Semaphore,
    host: str,
) -> dict[str, Any] | None:
    schemes = ("https://", "http://")
    async with semaphore:
        for scheme in schemes:
            url = f"{scheme}{host}"
            try:
                response = await client.get(url)
                body_bytes = response.content
                body_hash = hashlib.sha256(body_bytes).hexdigest()[:16]
                title = extract_title(response.text) if "text/html" in response.headers.get("content-type", "").lower() else ""
                server_header = response.headers.get("server", "")

                return {
                    "host": host,
                    "url": str(response.url),
                    "status_code": response.status_code,
                    "title": title,
                    "content_length": len(body_bytes),
                    "server": server_header,
                    "body_hash": body_hash,
                }
            except httpx.RequestError:
                continue

    return None


def load_previous_results(history_path: Path) -> dict[str, dict[str, Any]]:
    if not history_path.exists():
        return {}
    try:
        data = json.loads(history_path.read_text(encoding="utf-8"))
        entries = data.get("results", [])
        return {item["host"]: item for item in entries if "host" in item}
    except (json.JSONDecodeError, KeyError, TypeError):
        return {}


async def run_triage(
    input_file: Path,
    output_file: Path,
    concurrency: int = 25,
    timeout_seconds: float = 8.0,
) -> dict[str, Any]:
    hosts = load_subdomains(input_file)
    previous_map = load_previous_results(output_file)
    semaphore = asyncio.Semaphore(concurrency)

    limits = httpx.Limits(max_connections=concurrency * 2, max_keepalive_connections=concurrency)
    headers = {"User-Agent": "ReconTriageBot/1.0 (+Authorized Security Research)"}

    findings: list[dict[str, Any]] = []

    async with httpx.AsyncClient(
        timeout=timeout_seconds,
        follow_redirects=True,
        verify=False,
        limits=limits,
        headers=headers,
    ) as client:
        tasks = [probe_host(client, semaphore, host) for host in hosts]
        raw_results = await asyncio.gather(*tasks)

    for item in raw_results:
        if item is None:
            continue

        prev = previous_map.get(item["host"])
        is_new_or_changed = (
            prev is None
            or prev.get("status_code") != item["status_code"]
            or prev.get("body_hash") != item["body_hash"]
        )

        score, reasons = calculate_priority(
            host=item["host"],
            url=item["url"],
            status_code=item["status_code"],
            title=item["title"],
            content_length=item["content_length"],
            is_new_or_changed=is_new_or_changed,
        )

        item["state"] = "NEW" if prev is None else ("CHANGED" if is_new_or_changed else "UNCHANGED")
        item["priority_score"] = score
        item["reasons"] = reasons
        findings.append(item)

    findings.sort(key=lambda x: (-x["priority_score"], x["host"]))

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_hosts_input": len(hosts),
        "total_live_hosts": len(findings),
        "results": findings,
    }

    output_file.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


if __name__ == "__main__":
    input_path = Path("subdomains.txt")
    output_path = Path("recon_triage_report.json")
    summary = asyncio.run(run_triage(input_path, output_path, concurrency=25, timeout_seconds=8.0))
    print(f"تم الفحص: {summary['total_live_hosts']} هدف حي من أصل {summary['total_hosts_input']}.")
    for top_item in summary["results"][:10]:
        print(
            f"[{top_item['priority_score']}] {top_item['host']} "
            f"({top_item['status_code']}) - {top_item['state']} | {', '.join(top_item['reasons'])}"
        )
"""Turn a list of findings into a summary and an alert message."""

from __future__ import annotations

from collections import Counter

from guardian.checks import Finding

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}


def summarize(findings: list[Finding]) -> dict:
    by_severity = Counter(f.severity for f in findings)
    by_category = Counter(f.category for f in findings)
    return {
        "total": len(findings),
        "high": by_severity.get("HIGH", 0),
        "medium": by_severity.get("MEDIUM", 0),
        "low": by_severity.get("LOW", 0),
        "by_category": dict(by_category),
        "estimated_monthly_waste_usd": round(sum(f.monthly_waste_usd for f in findings), 2),
    }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.monthly_waste_usd, f.resource_id))


def format_alert(region: str, findings: list[Finding], limit: int = 15) -> str:
    summary = summarize(findings)
    lines = [
        f"AWS Guardian scan for {region}",
        f"{summary['total']} findings: {summary['high']} high, {summary['medium']} medium, {summary['low']} low",
        f"Estimated avoidable spend: ${summary['estimated_monthly_waste_usd']:.2f}/month",
        "",
    ]
    for f in sort_findings(findings)[:limit]:
        cost = f" (~${f.monthly_waste_usd:.2f}/mo)" if f.monthly_waste_usd else ""
        lines.append(f"[{f.severity}] {f.resource_id}: {f.message}{cost}")
    if len(findings) > limit:
        lines.append(f"... and {len(findings) - limit} more. Call GET /findings for the full list.")
    return "\n".join(lines)

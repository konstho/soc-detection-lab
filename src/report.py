from typing import List
from .detection_rules import Alert

def render_markdown(alerts: List[Alert]) -> str:
    lines = []
    lines.append("# SOC Detection Lab – Findings\n")
    lines.append(f"Total alerts: **{len(alerts)}**\n")

    by_sev = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for a in alerts:
        by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
    lines.append(f"- HIGH: **{by_sev.get('HIGH',0)}**\n- MEDIUM: **{by_sev.get('MEDIUM',0)}**\n- LOW: **{by_sev.get('LOW',0)}**\n")

    for i, a in enumerate(alerts, start=1):
        lines.append(f"---\n## Alert {i}: {a.title}\n")
        lines.append(f"- **Severity:** {a.severity}\n")
        lines.append(f"- **Rule:** `{a.rule_id}`\n")
        lines.append(f"- **Time:** {a.ts}\n")
        lines.append(f"- **Details:** {a.details}\n")
        lines.append("\n**Evidence:**\n")
        for ev in a.evidence:
            lines.append(f"- `{ev}`\n")

        # tiny analyst note scaffold
        lines.append("\n**Analyst Notes (fill in):**\n")
        lines.append("- Impact: \n- False positive? \n- Recommended action: \n")

    return "".join(lines)

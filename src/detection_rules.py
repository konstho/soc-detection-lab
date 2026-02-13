from dataclasses import dataclass
from datetime import timedelta
from typing import List, Dict, Optional
from .parser import LogEvent

@dataclass(frozen=True)
class Alert:
    severity: str          # LOW / MEDIUM / HIGH
    rule_id: str
    title: str
    ts: str
    details: str
    evidence: List[str]

def rule_bruteforce_failed_logins(events: List[LogEvent], window_minutes: int = 5, threshold: int = 5) -> List[Alert]:
    alerts: List[Alert] = []
    failed = [e for e in events if e.event_type == "FAILED_LOGIN" and e.src_ip is not None]
    failed.sort(key=lambda x: x.ts)

    # Sliding window per source IP
    per_ip: Dict[str, List[LogEvent]] = {}
    for e in failed:
        ip = e.src_ip
        per_ip.setdefault(ip, []).append(e)

    for ip, evs in per_ip.items():
        start = 0
        for end in range(len(evs)):
            while evs[end].ts - evs[start].ts > timedelta(minutes=window_minutes):
                start += 1
            count = end - start + 1
            if count >= threshold:
                evidence = [x.raw for x in evs[start:end+1]]
                alerts.append(Alert(
                    severity="HIGH",
                    rule_id="R001",
                    title="Possible SSH brute force from single IP",
                    ts=evs[end].ts.isoformat(sep=" "),
                    details=f"{count} failed logins from {ip} within {window_minutes} minutes.",
                    evidence=evidence
                ))
                break
    return alerts

def rule_success_after_failures(events: List[LogEvent], window_minutes: int = 10, min_failures: int = 2) -> List[Alert]:
    alerts: List[Alert] = []
    events_sorted = sorted(events, key=lambda x: x.ts)

    # Track recent failures by (user, ip)
    recent_fail: Dict[tuple, List[LogEvent]] = {}
    for e in events_sorted:
        if e.event_type == "FAILED_LOGIN" and e.username and e.src_ip:
            key = (e.username, e.src_ip)
            recent_fail.setdefault(key, []).append(e)

        if e.event_type == "SUCCESS_LOGIN" and e.username and e.src_ip:
            key = (e.username, e.src_ip)
            fails = recent_fail.get(key, [])
            # keep only within window
            fails = [f for f in fails if (e.ts - f.ts) <= timedelta(minutes=window_minutes)]
            if len(fails) >= min_failures:
                alerts.append(Alert(
                    severity="MEDIUM",
                    rule_id="R002",
                    title="Successful login after multiple failures",
                    ts=e.ts.isoformat(sep=" "),
                    details=f"User {e.username} succeeded from {e.src_ip} after {len(fails)} failures in {window_minutes} minutes.",
                    evidence=[f.raw for f in fails] + [e.raw]
                ))
    return alerts

def rule_off_hours_root_login(events: List[LogEvent], start_hour: int = 0, end_hour: int = 6) -> List[Alert]:
    alerts: List[Alert] = []
    for e in events:
        if e.event_type == "SUCCESS_LOGIN" and e.username == "root":
            if start_hour <= e.ts.hour < end_hour:
                alerts.append(Alert(
                    severity="HIGH",
                    rule_id="R003",
                    title="Root login during off-hours",
                    ts=e.ts.isoformat(sep=" "),
                    details=f"Root login detected at {e.ts.hour:02d}:{e.ts.minute:02d}. Investigate legitimacy.",
                    evidence=[e.raw]
                ))
    return alerts

SUSPICIOUS_CMDS = ("/etc/shadow", "nmap", "nc ", "netcat", "curl ", "wget ")

def rule_suspicious_sudo_commands(events: List[LogEvent]) -> List[Alert]:
    alerts: List[Alert] = []
    for e in events:
        if e.event_type == "SUDO_CMD" and e.command:
            cmd_lower = e.command.lower()
            if any(token in cmd_lower for token in SUSPICIOUS_CMDS):
                alerts.append(Alert(
                    severity="MEDIUM",
                    rule_id="R004",
                    title="Suspicious sudo command observed",
                    ts=e.ts.isoformat(sep=" "),
                    details=f"Sudo command by {e.username}: {e.command}",
                    evidence=[e.raw]
                ))
    return alerts

def rule_account_changes(events: List[LogEvent]) -> List[Alert]:
    alerts: List[Alert] = []
    for e in events:
        if e.event_type == "USER_CREATED":
            alerts.append(Alert(
                severity="MEDIUM",
                rule_id="R005",
                title="New local user created",
                ts=e.ts.isoformat(sep=" "),
                details=f"New user created: {e.username}",
                evidence=[e.raw]
            ))
        if e.event_type == "PASSWORD_CHANGED":
            alerts.append(Alert(
                severity="LOW",
                rule_id="R006",
                title="Password changed",
                ts=e.ts.isoformat(sep=" "),
                details=f"Password changed for: {e.username}",
                evidence=[e.raw]
            ))
    return alerts

def run_all_rules(events: List[LogEvent]) -> List[Alert]:
    alerts: List[Alert] = []
    alerts.extend(rule_bruteforce_failed_logins(events))
    alerts.extend(rule_success_after_failures(events))
    alerts.extend(rule_off_hours_root_login(events))
    alerts.extend(rule_suspicious_sudo_commands(events))
    alerts.extend(rule_account_changes(events))
    # sort alerts by timestamp string (ISO) – good enough here
    alerts.sort(key=lambda a: a.ts)
    return alerts

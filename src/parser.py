import re
from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Iterable, List

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12
}

@dataclass(frozen=True)
class LogEvent:
    ts: datetime
    raw: str
    event_type: str
    username: Optional[str] = None
    src_ip: Optional[str] = None
    command: Optional[str] = None

# Regexes for common auth.log patterns
RE_FAILED = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d).+sshd\[\d+\]: Failed password for (invalid user )?(?P<user>[\w-]+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
RE_ACCEPTED = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d).+sshd\[\d+\]: Accepted (password|publickey) for (?P<user>[\w-]+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
RE_SUDO = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d).+sudo:\s+(?P<user>[\w-]+).+COMMAND=(?P<cmd>.+)$")
RE_USERADD = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d).+useradd\[\d+\]: new user: name=(?P<user>[\w-]+)")
RE_PASSWD = re.compile(r"^(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d).+passwd\[\d+\]: password changed for (?P<user>[\w-]+)")

def _parse_ts(month: str, day: str, hh: str, mm: str, ss: str, year: Optional[int]) -> datetime:
    y = year if year is not None else datetime.now().year
    return datetime(y, MONTHS[month], int(day), int(hh), int(mm), int(ss))

def parse_auth_log(lines: Iterable[str], year: Optional[int] = None) -> List[LogEvent]:
    events: List[LogEvent] = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue

        m = RE_FAILED.match(line)
        if m:
            ts = _parse_ts(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), year)
            events.append(LogEvent(ts=ts, raw=line, event_type="FAILED_LOGIN", username=m.group("user"), src_ip=m.group("ip")))
            continue

        m = RE_ACCEPTED.match(line)
        if m:
            ts = _parse_ts(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), year)
            events.append(LogEvent(ts=ts, raw=line, event_type="SUCCESS_LOGIN", username=m.group("user"), src_ip=m.group("ip")))
            continue

        m = RE_SUDO.match(line)
        if m:
            ts = _parse_ts(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), year)
            events.append(LogEvent(ts=ts, raw=line, event_type="SUDO_CMD", username=m.group("user"), command=m.group("cmd")))
            continue

        m = RE_USERADD.match(line)
        if m:
            ts = _parse_ts(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), year)
            events.append(LogEvent(ts=ts, raw=line, event_type="USER_CREATED", username=m.group("user")))
            continue

        m = RE_PASSWD.match(line)
        if m:
            ts = _parse_ts(m.group(1), m.group(2), m.group(3), m.group(4), m.group(5), year)
            events.append(LogEvent(ts=ts, raw=line, event_type="PASSWORD_CHANGED", username=m.group("user")))
            continue

        # Unknown line type – keep it if you want later
        # events.append(LogEvent(ts=datetime.now(), raw=line, event_type="UNKNOWN"))
    return events

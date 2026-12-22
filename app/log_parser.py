"""Parsers for OpenSSH authentication logs.

Two timestamp layouts show up in real ``auth.log`` files:

* rsyslog ``RSYSLOG_FileFormat``::

      2026-01-07T08:40:49.123456+05:30 host sshd[419]: Failed password for root from 10.0.0.9 port 22 ssh2

* traditional BSD syslog, which carries no year::

      Jan  7 08:40:49 host sshd[419]: Failed password for root from 10.0.0.9 port 22 ssh2

Both are accepted and every timestamp is normalised to ISO-8601 so the later
stages only have to deal with one format. The hostname is optional because
container logs and ``journalctl`` exports often drop it, and the PID is
optional because not every service writes one.
"""

import re
import sys
from datetime import datetime

ISO_TIMESTAMP = (
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
SYSLOG_TIMESTAMP = r"[A-Z][a-z]{2}\s{1,2}\d{1,2}\s\d{2}:\d{2}:\d{2}"

LOG_PATTERN = re.compile(
    rf"^(?P<timestamp>{ISO_TIMESTAMP}|{SYSLOG_TIMESTAMP})\s+"
    r"(?:(?P<host>\S+)\s+)?"
    r"(?P<service>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<message>.*)$"
)

SYSLOG_TIMESTAMP_FORMAT = "%Y %b %d %H:%M:%S"


def _normalise_timestamp(raw, default_year=None):
    """Return ``raw`` as an ISO-8601 timestamp, or None if it cannot be read.

    Syslog timestamps have no year, so the current year is assumed unless
    ``default_year`` is given (tests pass it to stay deterministic).
    """
    if raw[:1].isdigit():
        return raw  # already ISO-8601

    year = datetime.now().year if default_year is None else default_year
    # "Jan  7 08:40:49" -> "Jan 7 08:40:49" so %d does not have to cope with padding
    collapsed = " ".join(raw.split())
    try:
        parsed = datetime.strptime(f"{year} {collapsed}", SYSLOG_TIMESTAMP_FORMAT)
    except ValueError:
        return None
    return parsed.isoformat()


def parse_log_line(line, default_year=None):
    """Parse a single auth log line into a dict, or return None.

    The returned ``timestamp`` is always ISO-8601; ``host`` and ``pid`` are
    None when the line does not carry them.
    """
    match = LOG_PATTERN.match(line)
    if not match:
        return None

    data = match.groupdict()
    timestamp = _normalise_timestamp(data["timestamp"], default_year)
    if timestamp is None:
        return None

    return {
        "timestamp": timestamp,
        "host": data["host"],
        "service": data["service"],
        "pid": int(data["pid"]) if data["pid"] else None,
        "message": data["message"],
    }


def parse_log_file(filepath, default_year=None):
    """Parse every readable line of ``filepath``, skipping the rest."""
    events = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parsed = parse_log_line(line.strip(), default_year)
            if parsed:
                events.append(parsed)
    return events


if __name__ == "__main__":
    from app.feature_engineering import extract_auth_features
    from app.risk_engine import calculate_risk
    from app.defense_engine import generate_defense_actions

    log_path = sys.argv[1] if len(sys.argv) > 1 else "/var/log/auth.log"
    logs = parse_log_file(log_path)
    print(f"Parsed {len(logs)} log entries from {log_path}.")

    features = extract_auth_features(logs)

    risk_report = calculate_risk(features)
    defense_plan = generate_defense_actions(risk_report)

    for ip, data in risk_report.items():
        print(f"\nIP: {ip}")
        print(f"  Risk Score: {data['risk_score']}")
        print(f"  Risk Level: {data['risk_level']}")
        print(f"  Failed Attempts: {data['failed_attempts']}")
        print(f"  Successful Logins: {data['successful_logins']}")
        print(f"  Unique Users Targeted: {data['unique_users_targeted']}")

        print("  Recommended Actions:")
        for action in defense_plan[ip]:
            print(f"    - {action}")

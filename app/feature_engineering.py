"""Turn parsed auth-log events into per-IP behavioural features.

Each IP gets the six dimensions the risk engine, the anomaly detector and the
evaluation suite consume::

    failed_attempts          number of "Failed password" lines
    successful_logins        number of accepted logins
    unique_users_targeted    distinct usernames the IP touched
    invalid_user_attempts    failures for usernames that do not exist
    attack_span_seconds      seconds between the first and last attempt
    username_diversity_ratio distinct usernames per failed attempt
"""

import re
from collections import defaultdict
from datetime import datetime

# The order every consumer of these features must use. Model input is a plain
# matrix, so the column layout has to be explicit rather than "whatever order
# the dict happens to be in".
FEATURE_ORDER = (
    "failed_attempts",
    "successful_logins",
    "unique_users_targeted",
    "invalid_user_attempts",
    "attack_span_seconds",
    "username_diversity_ratio",
)

# sshd logs the bare address, which may be IPv4 or IPv6.
IPV4_ADDRESS = r"(?:\d{1,3}\.){3}\d{1,3}"
IPV6_ADDRESS = r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}"
ADDRESS = rf"(?P<ip>{IPV4_ADDRESS}|{IPV6_ADDRESS})"

FAILED_LOGIN_PATTERN = re.compile(
    rf"Failed password for (invalid user )?(?P<user>\S+) from {ADDRESS}"
)

# "Accepted password", "Accepted publickey" and keyboard-interactive are all
# successful logins; publickey is the common case on modern servers.
SUCCESS_LOGIN_PATTERN = re.compile(
    rf"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from {ADDRESS}"
)


def _parse_timestamp(timestamp_str):
    """Best-effort ISO-8601 parse; None when the value is unusable."""
    try:
        clean_ts = timestamp_str.replace("Z", "").split(".")[0]
        return datetime.fromisoformat(clean_ts)
    except Exception:
        return None


def extract_auth_features(events):
    ip_activity = defaultdict(lambda: {
        "failed_attempts": 0,
        "successful_logins": 0,
        "users_targeted": set(),
        "invalid_user_attempts": 0,
        "timestamps": []
    })

    for event in events:
        message = event["message"]
        timestamp_str = event["timestamp"]

        dt = _parse_timestamp(timestamp_str)

        failed_match = FAILED_LOGIN_PATTERN.search(message)
        success_match = SUCCESS_LOGIN_PATTERN.search(message)

        if failed_match:
            ip = failed_match.group("ip")
            user = failed_match.group("user")
            is_invalid = failed_match.group(1) is not None

            ip_activity[ip]["failed_attempts"] += 1
            ip_activity[ip]["users_targeted"].add(user)
            if is_invalid:
                ip_activity[ip]["invalid_user_attempts"] += 1
            if dt:
                ip_activity[ip]["timestamps"].append(dt)

        elif success_match:
            ip = success_match.group("ip")
            user = success_match.group("user")

            ip_activity[ip]["successful_logins"] += 1
            ip_activity[ip]["users_targeted"].add(user)
            if dt:
                ip_activity[ip]["timestamps"].append(dt)

    # Convert sets and raw tracking into robust academic feature metrics
    processed_activity = {}

    for ip, data in ip_activity.items():
        failed = data["failed_attempts"]
        success = data["successful_logins"]
        unique_users = len(data["users_targeted"])
        invalid = data["invalid_user_attempts"]

        # Calculate attack span (seconds between first and last attempt)
        if len(data["timestamps"]) >= 2:
            sorted_ts = sorted(data["timestamps"])
            span = (sorted_ts[-1] - sorted_ts[0]).total_seconds()
        else:
            span = 0.0

        # Distinct usernames per failed attempt. An IP that never failed has
        # not targeted anyone, so the ratio is 0 rather than the 1e5 spike a
        # 1e-5 guard produced for ordinary users who only log in successfully.
        diversity = unique_users / failed if failed else 0.0

        processed_activity[ip] = {
            "failed_attempts": failed,
            "successful_logins": success,
            "unique_users_targeted": unique_users,
            "invalid_user_attempts": invalid,
            "attack_span_seconds": float(span),
            "username_diversity_ratio": float(diversity)
        }

    return processed_activity

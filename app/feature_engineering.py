import re
from collections import defaultdict
from datetime import datetime

FAILED_LOGIN_PATTERN = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

SUCCESS_LOGIN_PATTERN = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)"
)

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
        
        # Parse timestamp safely
        try:
            # Handle ISO formats and common variations
            clean_ts = timestamp_str.replace("Z", "").split(".")[0]
            dt = datetime.fromisoformat(clean_ts)
        except Exception:
            dt = None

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
            
        # Calculate username diversity ratio
        diversity = unique_users / (failed + 1e-5)

        processed_activity[ip] = {
            "failed_attempts": failed,
            "successful_logins": success,
            "unique_users_targeted": unique_users,
            "invalid_user_attempts": invalid,
            "attack_span_seconds": float(span),
            "username_diversity_ratio": float(diversity)
        }

    return processed_activity

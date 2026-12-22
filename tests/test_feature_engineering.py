"""Feature extraction is the only thing standing between raw log lines and the
risk engine, so its counting has to be exactly right."""

from app.feature_engineering import extract_auth_features


def event(timestamp, message):
    return {
        "timestamp": timestamp,
        "host": "web01",
        "service": "sshd",
        "pid": 1,
        "message": message,
    }


def failed(ip, user, timestamp="2026-01-07T08:00:00", invalid=False):
    who = f"invalid user {user}" if invalid else user
    return event(timestamp, f"Failed password for {who} from {ip} port 22 ssh2")


def accepted(ip, user, timestamp="2026-01-07T08:00:00", method="password"):
    return event(timestamp, f"Accepted {method} for {user} from {ip} port 22 ssh2")


def test_counts_failures_successes_and_usernames():
    events = [
        failed("192.168.1.150", "root"),
        failed("192.168.1.150", "admin"),
        failed("192.168.1.150", "root"),
        accepted("192.168.1.150", "ubuntu"),
    ]

    features = extract_auth_features(events)["192.168.1.150"]

    assert features["failed_attempts"] == 3
    assert features["successful_logins"] == 1
    assert features["unique_users_targeted"] == 3
    assert features["invalid_user_attempts"] == 0


def test_counts_invalid_user_attempts():
    events = [
        failed("192.168.1.200", "oracle", invalid=True),
        failed("192.168.1.200", "mysql", invalid=True),
        failed("192.168.1.200", "root"),
    ]

    assert extract_auth_features(events)["192.168.1.200"]["invalid_user_attempts"] == 2


def test_attack_span_is_seconds_between_first_and_last_attempt():
    events = [
        failed("192.168.1.250", "root", "2026-01-07T08:00:00"),
        failed("192.168.1.250", "root", "2026-01-07T08:10:00"),
        failed("192.168.1.250", "root", "2026-01-07T08:02:30"),
    ]

    assert extract_auth_features(events)["192.168.1.250"]["attack_span_seconds"] == 600.0


def test_single_attempt_has_zero_span():
    features = extract_auth_features([failed("192.168.1.80", "root")])
    assert features["192.168.1.80"]["attack_span_seconds"] == 0.0


def test_ipv6_attackers_are_tracked():
    events = [
        failed("2001:db8::dead:beef", "root"),
        failed("2001:db8::dead:beef", "admin"),
    ]

    features = extract_auth_features(events)

    assert set(features) == {"2001:db8::dead:beef"}
    assert features["2001:db8::dead:beef"]["failed_attempts"] == 2


def test_publickey_logins_count_as_successful():
    features = extract_auth_features([accepted("10.0.0.5", "deploy", method="publickey")])
    assert features["10.0.0.5"]["successful_logins"] == 1


def test_keyboard_interactive_logins_count_as_successful():
    features = extract_auth_features(
        [accepted("10.0.0.5", "deploy", method="keyboard-interactive/pam")]
    )
    assert features["10.0.0.5"]["successful_logins"] == 1


def test_diversity_ratio_is_zero_when_an_ip_never_failed():
    # A normal user who only logs in successfully has targeted nobody; the
    # ratio must not blow up into a five-figure number.
    features = extract_auth_features([accepted("192.168.1.10", "ubuntu")])
    assert features["192.168.1.10"]["username_diversity_ratio"] == 0.0


def test_diversity_ratio_counts_users_per_failure():
    events = [
        failed("192.168.1.150", "root"),
        failed("192.168.1.150", "admin"),
    ]
    assert extract_auth_features(events)["192.168.1.150"]["username_diversity_ratio"] == 1.0


def test_unrelated_messages_are_ignored():
    events = [
        event("2026-01-07T08:00:00", "Connection closed by 10.0.0.9 port 5555 [preauth]"),
        event("2026-01-07T08:00:01", "Received disconnect from 10.0.0.9 port 5555:11: Bye"),
    ]
    assert extract_auth_features(events) == {}


def test_unreadable_timestamp_does_not_crash():
    broken = failed("192.168.1.80", "root", timestamp="yesterday-ish")
    features = extract_auth_features([broken, failed("192.168.1.80", "root")])
    assert features["192.168.1.80"]["failed_attempts"] == 2
    assert features["192.168.1.80"]["attack_span_seconds"] == 0.0


def test_empty_input_returns_empty_mapping():
    assert extract_auth_features([]) == {}

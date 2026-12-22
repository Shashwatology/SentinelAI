"""Risk scoring decides what gets blocked, so the thresholds are pinned here."""

import pytest

from app.risk_engine import calculate_risk


def features(failed=0, success=0, users=0):
    return {
        "failed_attempts": failed,
        "successful_logins": success,
        "unique_users_targeted": users,
        "invalid_user_attempts": 0,
        "attack_span_seconds": 0.0,
        "username_diversity_ratio": 0.0,
    }


def test_score_is_weighted_failures_and_users_minus_successes():
    report = calculate_risk({"10.0.0.9": features(failed=3, success=1, users=2)})
    # 3 * 2 + 2 * 3 - 1 * 2 = 10
    assert report["10.0.0.9"]["risk_score"] == 10


@pytest.mark.parametrize(
    "failed, users, expected_level",
    [
        (5, 0, "HIGH"),      # score 10
        (6, 0, "HIGH"),
        (4, 0, "MEDIUM"),    # score 8
        (3, 0, "MEDIUM"),    # score 6
        (2, 0, "LOW"),       # score 4
        (0, 1, "LOW"),       # score 3
    ],
)
def test_level_thresholds(failed, users, expected_level):
    report = calculate_risk({"10.0.0.9": features(failed=failed, users=users)})
    assert report["10.0.0.9"]["risk_level"] == expected_level


def test_successful_logins_lower_the_score():
    report = calculate_risk({"10.0.0.9": features(failed=1, success=1, users=1)})
    assert report["10.0.0.9"]["risk_score"] == 3
    assert report["10.0.0.9"]["risk_level"] == "LOW"


def test_score_can_go_negative_for_a_quiet_well_behaved_ip():
    report = calculate_risk({"10.0.0.5": features(failed=0, success=5, users=1)})
    assert report["10.0.0.5"]["risk_score"] == -7
    assert report["10.0.0.5"]["risk_level"] == "LOW"


def test_report_carries_the_counts_through():
    report = calculate_risk({"10.0.0.9": features(failed=7, success=2, users=4)})
    assert report["10.0.0.9"]["failed_attempts"] == 7
    assert report["10.0.0.9"]["successful_logins"] == 2
    assert report["10.0.0.9"]["unique_users_targeted"] == 4


def test_missing_unique_users_defaults_to_zero():
    report = calculate_risk(
        {"10.0.0.9": {"failed_attempts": 5, "successful_logins": 0}}
    )
    assert report["10.0.0.9"]["risk_score"] == 10


def test_empty_input_returns_empty_mapping():
    assert calculate_risk({}) == {}

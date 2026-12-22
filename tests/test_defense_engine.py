"""Recommended actions are the part an operator actually acts on."""

from app.defense_engine import generate_defense_actions


def risk(level, ip="203.0.113.7"):
    return {
        ip: {
            "risk_score": 20,
            "risk_level": level,
            "failed_attempts": 10,
            "successful_logins": 0,
            "unique_users_targeted": 1,
        }
    }


def test_high_risk_gets_a_block_command_for_that_ip():
    plan = generate_defense_actions(risk("HIGH"))
    actions = plan["203.0.113.7"]

    assert any("iptables -A INPUT -s 203.0.113.7 -j DROP" in a for a in actions)
    assert any("fail2ban" in a for a in actions)
    assert any("SOC" in a for a in actions)


def test_medium_risk_is_monitored_not_blocked():
    actions = generate_defense_actions(risk("MEDIUM"))["203.0.113.7"]

    assert any("Monitor IP 203.0.113.7" in a for a in actions)
    assert not any("iptables" in a for a in actions)


def test_low_risk_needs_no_action():
    assert generate_defense_actions(risk("LOW"))["203.0.113.7"] == [
        "No immediate action required"
    ]


def test_every_ip_gets_a_plan():
    report = {
        "10.0.0.1": {"risk_level": "LOW"},
        "10.0.0.2": {"risk_level": "HIGH"},
    }
    plan = generate_defense_actions(report)
    assert set(plan) == {"10.0.0.1", "10.0.0.2"}


def test_empty_input_returns_empty_mapping():
    assert generate_defense_actions({}) == {}

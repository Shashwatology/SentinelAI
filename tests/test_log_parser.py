"""The parser has to cope with the log formats real servers actually write."""

from datetime import datetime
from pathlib import Path

import pytest

from app.log_parser import parse_log_file, parse_log_line

REPO_ROOT = Path(__file__).resolve().parents[1]

ISO_LINE = (
    "2026-01-07T08:40:49 Shashwat sshd[419]: "
    "Failed password for root from 192.168.1.200 port 22 ssh2"
)
SYSLOG_LINE = (
    "Jan  7 08:40:49 web01 sshd[419]: "
    "Failed password for root from 203.0.113.7 port 22 ssh2"
)


def test_parses_iso_rsyslog_line():
    event = parse_log_line(ISO_LINE)
    assert event == {
        "timestamp": "2026-01-07T08:40:49",
        "host": "Shashwat",
        "service": "sshd",
        "pid": 419,
        "message": "Failed password for root from 192.168.1.200 port 22 ssh2",
    }


def test_parses_iso_line_with_fractional_seconds_and_offset():
    event = parse_log_line(
        "2026-01-07T08:40:49.123456+05:30 web01 sshd[419]: Accepted password for "
        "ubuntu from 10.0.0.5 port 22 ssh2"
    )
    assert event["timestamp"] == "2026-01-07T08:40:49.123456+05:30"
    assert event["host"] == "web01"


def test_parses_traditional_syslog_line():
    event = parse_log_line(SYSLOG_LINE, default_year=2026)
    assert event["timestamp"] == "2026-01-07T08:40:49"
    assert event["host"] == "web01"
    assert event["service"] == "sshd"
    assert event["pid"] == 419


def test_syslog_line_without_hostname():
    event = parse_log_line(
        "Jan 7 08:41:02 sshd[420]: Failed password for root from 203.0.113.7 port 22 ssh2",
        default_year=2026,
    )
    assert event["host"] is None
    assert event["service"] == "sshd"
    assert event["pid"] == 420


def test_syslog_year_defaults_to_current_year():
    event = parse_log_line(SYSLOG_LINE)
    assert event["timestamp"].startswith(f"{datetime.now().year}-01-07T08:40:49")


def test_pid_is_optional():
    event = parse_log_line("Jan  7 08:43:00 web01 kernel: audit: type=1107", default_year=2026)
    assert event["service"] == "kernel"
    assert event["pid"] is None
    assert event["message"] == "audit: type=1107"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not a log line at all",
        "sshd[419]: Failed password for root from 192.168.1.200 port 22 ssh2",
        "2026-01-07 08:40:49 host sshd[419]: Failed password for root from 1.2.3.4 port 22",
    ],
)
def test_unparseable_lines_return_none(line):
    assert parse_log_line(line) is None


def test_parse_log_file_reads_the_sample_log():
    events = parse_log_file(REPO_ROOT / "sample_auth.log")
    assert len(events) == 4
    assert events[0]["host"] == "Shashwat"
    assert events[0]["message"] == (
        "Failed password for root from 192.168.1.200 port 22 ssh2"
    )


def test_parse_log_file_mixes_both_formats_and_normalises_timestamps(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(ISO_LINE + "\n" + SYSLOG_LINE + "\n\n broken \n", encoding="utf-8")

    events = parse_log_file(log, default_year=2026)

    assert len(events) == 2
    assert all(event["timestamp"].startswith("2026-01-07T08:40:49") for event in events)

"""Public smoke tests for SIEM correlation handling."""

from __future__ import annotations

import pytest

from siem_correlation import (
    bucket,
    correlate,
    dedupe_alerts,
    evaluate_rule,
    match_rule,
    parse_event,
    parse_rule,
)


def rule(rule_id="r-001", severity="high", window="300", threshold="2",
         action="login", fields="user,host"):
    return ("id=" + rule_id + "; severity=" + severity + "; window=" + window
            + "; threshold=" + threshold + "; action=" + action
            + "; fields=" + fields)


def ev(ts, user="alice", host="web-01", action="login"):
    return ("ts=" + str(ts) + "; user=" + user + "; host=" + host
            + "; action=" + action)


def held(stage):
    return {"verdict": "none", "stage": stage, "reason": "malformed", "alerts": []}


def test_rule_requires_every_key_once() -> None:
    parsed = parse_rule(rule(severity="High"))
    assert parsed["id"] == "r-001"
    assert parsed["severity"] == "high"
    assert parsed["window"] == 300
    assert parsed["threshold"] == 2
    assert parsed["fields"] == ("user", "host")
    assert parse_rule(rule(window="3600"))["window"] == 3600
    with pytest.raises(ValueError):
        parse_rule(rule() + "; window=60")
    with pytest.raises(ValueError):
        parse_rule(rule(fields="user,user"))
    with pytest.raises(ValueError):
        parse_rule(rule(severity="urgent"))
    with pytest.raises(ValueError):
        parse_rule(rule(threshold="0"))
    with pytest.raises(ValueError):
        parse_rule(rule(action="reboot"))


def test_event_is_canonical_lower_case() -> None:
    parsed = parse_event(ev(1700000000, user="Alice", host="WEB-01", action="Login"))
    assert parsed == {"ts": 1700000000, "user": "alice", "host": "web-01",
                      "action": "login"}
    for bad in (ev("abc"), ev(-1), ev(4102444801), ev(1700000000, action="reboot"),
                ev(1700000000, user="bad user")):
        with pytest.raises(ValueError):
            parse_event(bad)
    with pytest.raises(ValueError):
        parse_event(ev(10) + "; ts=11")


def test_bucket_and_match() -> None:
    assert bucket(0, 10) == 0
    assert bucket(100, 30) == 3
    assert bucket(299, 300) == 0
    assert bucket(300, 300) == 1
    for bad in ((-1, 10), (10, 0), (True, 10), (10, True)):
        with pytest.raises(ValueError):
            bucket(*bad)
    parsed_rule = parse_rule(rule())
    event = parse_event(ev(600))
    assert match_rule(parsed_rule, event) is True
    assert match_rule(parsed_rule, parse_event(ev(600, action="logout"))) is False
    with pytest.raises(ValueError):
        match_rule(parsed_rule, {"action": "login"})


def test_correlation_deduplicates_and_orders_alerts() -> None:
    parsed_rule = parse_rule(rule())
    events = [parse_event(item) for item in
              (ev(900), ev(600), ev(910), ev(610), ev(640), ev(600))]
    assert correlate(parsed_rule, events) == [
        {"rule": "r-001", "bucket": 2, "count": 3, "severity": "high"},
        {"rule": "r-001", "bucket": 3, "count": 2, "severity": "high"},
    ]


def test_alert_dedupe_and_pipeline_failure() -> None:
    alerts = [
        {"rule": "r-001", "bucket": 9, "count": 2, "severity": "high"},
        {"rule": "r-001", "bucket": 3, "count": 1, "severity": "low"},
        {"rule": "r-001", "bucket": 9, "count": 2, "severity": "high"},
    ]
    collapsed = dedupe_alerts(alerts)
    assert collapsed == [
        {"rule": "r-001", "bucket": 3, "count": 1, "severity": "low"},
        {"rule": "r-001", "bucket": 9, "count": 2, "severity": "high"},
    ]
    assert dedupe_alerts(collapsed) == collapsed
    assert evaluate_rule(rule(), [ev(600), "ts=oops"]) == held("event")
    result = evaluate_rule(rule(), [ev(600), ev(610)])
    assert result["verdict"] == "alert"
    assert result["alerts"] == [
        {"rule": "r-001", "bucket": 2, "count": 2, "severity": "high"}
    ]
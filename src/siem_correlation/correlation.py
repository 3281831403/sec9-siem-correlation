"""SIEM correlation rule evaluation.

A rule names one action and the entity fields used to group events.  Matching
events are de-duplicated, ordered by time and counted inside fixed time
buckets; a bucket that reaches the threshold produces exactly one alert.
"""

from __future__ import annotations

RULE_KEYS = ("id", "severity", "window", "threshold", "action", "fields")
EVENT_KEYS = ("ts", "user", "host", "action")
SEVERITIES = ("low", "medium", "high", "critical")
ACTIONS = ("login", "logout", "process", "connect", "delete")
FIELDS = ("user", "host", "action")
_ID_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_USER_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789._-")
_HOST_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-")
_ERROR = "invalid siem correlation input"


def _decimal(text, low, high):
    if not isinstance(text, str) or not text or not text.isascii() or not text.isdigit():
        raise ValueError(_ERROR)
    number = int(text)
    if not low <= number <= high:
        raise ValueError(_ERROR)
    return number


def _split_pairs(text, allowed_keys):
    """Split ``key=value`` pairs; every segment must be well formed and unique."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    pairs = {}
    for raw in text.split(";"):
        part = raw.strip()
        if not part:
            raise ValueError(_ERROR)
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key not in allowed_keys or key in pairs:
            raise ValueError(_ERROR)
        pairs[key] = value
    return pairs


def parse_rule(text):
    """Parse one correlation rule; every key is required exactly once."""
    fields = _split_pairs(text, RULE_KEYS)
    for name in RULE_KEYS:
        if name not in fields:
            raise ValueError(_ERROR)
    rule_id = fields["id"].lower()
    if not 3 <= len(rule_id) <= 24 or not set(rule_id) <= _ID_CHARS:
        raise ValueError(_ERROR)
    if not rule_id[0].isalnum() or not rule_id[-1].isalnum():
        raise ValueError(_ERROR)
    severity = fields["severity"].lower()
    if severity not in SEVERITIES:
        raise ValueError(_ERROR)
    action = fields["action"].lower()
    if action not in ACTIONS:
        raise ValueError(_ERROR)
    names = [item.strip().lower() for item in fields["fields"].split(",")]
    if not 1 <= len(names) <= 3 or any(name not in FIELDS for name in names):
        raise ValueError(_ERROR)
    if len(set(names)) != len(names):
        raise ValueError(_ERROR)
    return {
        "id": rule_id,
        "severity": severity,
        "window": _decimal(fields["window"], 10, 3600),
        "threshold": _decimal(fields["threshold"], 1, 1000),
        "action": action,
        "fields": tuple(names),
    }


def parse_event(text):
    """Parse one event; identifiers are lower case and strictly shaped."""
    fields = _split_pairs(text, EVENT_KEYS)
    for name in EVENT_KEYS:
        if name not in fields:
            raise ValueError(_ERROR)
    ts = _decimal(fields["ts"], 0, 4102444800)
    user = fields["user"].lower()
    if not 1 <= len(user) <= 32 or not set(user) <= _USER_CHARS:
        raise ValueError(_ERROR)
    host = fields["host"].lower()
    if not 1 <= len(host) <= 63 or not set(host) <= _HOST_CHARS:
        raise ValueError(_ERROR)
    action = fields["action"].lower()
    if action not in ACTIONS:
        raise ValueError(_ERROR)
    return {"ts": ts, "user": user, "host": host, "action": action}


def bucket(ts, window):
    """Return the fixed window index that contains the timestamp."""
    for value in (ts, window):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(_ERROR)
    if ts < 0 or window < 1:
        raise ValueError(_ERROR)
    return ts // window


def match_rule(rule, event):
    """Return whether the event carries the rule action and grouping fields."""
    if not isinstance(rule, dict) or not isinstance(event, dict):
        raise ValueError(_ERROR)
    if rule.get("action") not in ACTIONS:
        raise ValueError(_ERROR)
    if not isinstance(rule.get("fields"), tuple) or not rule["fields"]:
        raise ValueError(_ERROR)
    if event.get("action") != rule["action"]:
        return False
    for name in rule["fields"]:
        if name not in event:
            raise ValueError(_ERROR)
        if not isinstance(event[name], str) or not event[name]:
            raise ValueError(_ERROR)
    return True


def _validate_rule(rule):
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    if not isinstance(rule.get("id"), str) or not rule["id"]:
        raise ValueError(_ERROR)
    if rule.get("severity") not in SEVERITIES:
        raise ValueError(_ERROR)
    if rule.get("action") not in ACTIONS:
        raise ValueError(_ERROR)
    fields = rule.get("fields")
    if (not isinstance(fields, tuple) or not fields
            or any(name not in FIELDS for name in fields)):
        raise ValueError(_ERROR)
    window = rule.get("window")
    if isinstance(window, bool) or not isinstance(window, int) or not 10 <= window <= 3600:
        raise ValueError(_ERROR)
    threshold = rule.get("threshold")
    if (isinstance(threshold, bool) or not isinstance(threshold, int)
            or not 1 <= threshold <= 1000):
        raise ValueError(_ERROR)


def _event_identity(event):
    """Return the canonical (ts, user, host, action) de-duplication key."""
    if not isinstance(event, dict):
        raise ValueError(_ERROR)
    try:
        ts = event["ts"]
        user = event["user"]
        host = event["host"]
        action = event["action"]
    except KeyError:
        raise ValueError(_ERROR) from None
    if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
        raise ValueError(_ERROR)
    if not isinstance(user, str) or not user:
        raise ValueError(_ERROR)
    if not isinstance(host, str) or not host:
        raise ValueError(_ERROR)
    if action not in ACTIONS:
        raise ValueError(_ERROR)
    return ts, user, host, action


def _matching_events(rule, events):
    """Match, then sort by the four-tuple and drop duplicate collections."""
    _validate_rule(rule)
    if isinstance(events, (str, bytes)) or events is None:
        raise ValueError(_ERROR)
    try:
        items = list(events)
    except TypeError:
        raise ValueError(_ERROR) from None
    matched = [event for event in items if match_rule(rule, event)]
    matched.sort(key=_event_identity)
    seen = set()
    deduped = []
    for event in matched:
        identity = _event_identity(event)
        if identity in seen:
            continue
        seen.add(identity)
        deduped.append(event)
    return deduped


def _bucket_counts(rule, events):
    counts = {}
    for event in events:
        index = bucket(event["ts"], rule["window"])
        counts[index] = counts.get(index, 0) + 1
    return counts


def _emit_alerts(rule, events):
    counts = _bucket_counts(rule, events)
    alerts = []
    for index in sorted(counts):
        if counts[index] >= rule["threshold"]:
            alerts.append({
                "rule": rule["id"],
                "bucket": index,
                "count": counts[index],
                "severity": rule["severity"],
            })
    return alerts


def correlate(rule, events):
    """Count matching distinct events per bucket and emit sorted alerts."""
    deduped = _matching_events(rule, events)
    return _emit_alerts(rule, deduped)


def dedupe_alerts(alerts):
    """Collapse alerts sharing rule and bucket; the ordering is canonical."""
    if isinstance(alerts, (str, bytes)) or alerts is None:
        raise ValueError(_ERROR)
    try:
        items = list(alerts)
    except TypeError:
        raise ValueError(_ERROR) from None
    unique = {}
    for alert in items:
        if not isinstance(alert, dict):
            raise ValueError(_ERROR)
        try:
            rule_id = alert["rule"]
            index = alert["bucket"]
            count = alert["count"]
            severity = alert["severity"]
        except KeyError:
            raise ValueError(_ERROR) from None
        if not isinstance(rule_id, str) or not rule_id:
            raise ValueError(_ERROR)
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            raise ValueError(_ERROR)
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError(_ERROR)
        if severity not in SEVERITIES:
            raise ValueError(_ERROR)
        key = (rule_id, index)
        if key not in unique or count > unique[key]["count"]:
            unique[key] = dict(alert)
    return [unique[key] for key in sorted(unique)]


def evaluate_rule(text, events):
    """Walk rule, event, match, bucket and settle in that fixed order."""
    result = {"verdict": "none", "stage": "rule", "reason": "malformed", "alerts": []}
    try:
        parsed_rule = parse_rule(text)
    except (ValueError, TypeError):
        return result
    result["stage"] = "event"
    if isinstance(events, (str, bytes)) or events is None:
        return result
    try:
        items = list(events)
    except TypeError:
        return result
    parsed_events = []
    for item in items:
        try:
            parsed_events.append(parse_event(item))
        except (ValueError, TypeError):
            # A single bad event halts the whole intake; nothing is skipped.
            return result
    result["stage"] = "match"
    try:
        deduped = _matching_events(parsed_rule, parsed_events)
    except (ValueError, TypeError):
        return result
    result["stage"] = "bucket"
    try:
        counts = _bucket_counts(parsed_rule, deduped)
    except (ValueError, TypeError):
        return result
    result["stage"] = "settle"
    try:
        alerts = []
        for index in sorted(counts):
            if counts[index] >= parsed_rule["threshold"]:
                alerts.append({
                    "rule": parsed_rule["id"],
                    "bucket": index,
                    "count": counts[index],
                    "severity": parsed_rule["severity"],
                })
    except (ValueError, TypeError):
        return result
    result["reason"] = ""
    result["alerts"] = alerts
    result["verdict"] = "alert" if alerts else "quiet"
    return result

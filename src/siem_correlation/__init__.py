"""Public interface for the sec9-siem-correlation exercise."""

from .correlation import (
    ACTIONS,
    FIELDS,
    SEVERITIES,
    bucket,
    correlate,
    dedupe_alerts,
    evaluate_rule,
    match_rule,
    parse_event,
    parse_rule,
)

__all__ = [
    "SEVERITIES",
    "ACTIONS",
    "FIELDS",
    "parse_rule",
    "parse_event",
    "bucket",
    "match_rule",
    "correlate",
    "dedupe_alerts",
    "evaluate_rule",
]
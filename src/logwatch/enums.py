"""Closed vocabularies shared by state (CHECK constraints), tools, and the verdict.

Kept free of imports from the rest of the package so that state.py, tools.py, and the verdict
module can all import it without a cycle.
"""
from __future__ import annotations

from .config import TIER1_KINDS

CAUSE_CATEGORIES = (
    "oom", "app_error", "config_error", "dependency_failure", "resource_exhaustion",
    "network", "security_probe", "auth_abuse", "external_stop", "unknown",
)
CONFIDENCES = ("low", "medium", "high")
OUTCOMES = ("complete", "budget_exhausted", "kill_switch", "fallback")
# alert kinds allowed in memory; `finding:<rule>` is allowed in addition
MEMORY_KINDS = TIER1_KINDS + ("cluster", "manual")

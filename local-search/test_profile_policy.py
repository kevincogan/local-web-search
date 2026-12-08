#!/usr/bin/env python3
"""Focused regression for disabled-provider profile readiness."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "evaluation/mcp_selection/replacement"))
from local_profile import active_general_sources, servers, BUILD  # noqa: E402


def test_disabled_provider_is_not_required():
    policy = {
        "preferred": ["duckduckgo", "mwmbl", "freeserp"],
        "sources": {
            "duckduckgo": {"min_interval_ms": 30000},
            "mwmbl": {"min_interval_ms": None},
            "freeserp": {"min_interval_ms": 5000},
        },
    }
    assert active_general_sources(policy) == {"duckduckgo", "freeserp"}


def test_enabled_provider_is_required():
    policy = {
        "preferred": ["duckduckgo", "mwmbl"],
        "sources": {
            "duckduckgo": {"min_interval_ms": 30000},
            "mwmbl": {"min_interval_ms": 1000},
        },
    }
    assert active_general_sources(policy) == {"duckduckgo", "mwmbl"}


def test_empty_policy():
    assert active_general_sources(None) == set()
    assert active_general_sources({}) == set()


def test_flags_are_emitted_as_env():
    policy = {
        "preferred": ["freeserp"],
        "sources": {"freeserp": {"min_interval_ms": 5000}},
        "specialists": {},
        "attempt_ms": 3500,
        "throttle_ms": 86400000,
        "adaptive": True,
        "query_relax": True,
        "wait_for_engine_ms": 0,
        "relax_wait_ms": 5000,
    }
    args = servers(BUILD, policy=policy)["searxng"]["args"]
    assert "OSWS_QUERY_RELAX=1" in args
    assert "OSWS_RELAX_WAIT_MS=5000" in args
    assert not any(arg.startswith("OSWS_WAIT_FOR_ENGINE_MS=") for arg in args)


if __name__ == "__main__":
    test_disabled_provider_is_not_required()
    test_enabled_provider_is_required()
    test_empty_policy()
    test_flags_are_emitted_as_env()
    print("profile policy tests passed")

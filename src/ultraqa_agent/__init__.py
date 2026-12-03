"""ultraQA — an agent for specification-driven QA.

Drives a system-under-test end-to-end like a QA engineer — navigating the UI via
an MCP-driven browser, probing the API, reading the DB — to surface defects the
unit/integration/e2e layers miss, asserting observed behavior against the SUT's
own spec (the oracle). All SUT egress is fenced behind a fail-closed guard
(dev environment only, default-deny on mutation, non-admin identity; BR-011/012/013).
"""

__version__ = "0.1.0"

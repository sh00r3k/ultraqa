"""Evidence-grounded verifier / triage — the layer between finder and human.

Research-convergent design (2025-2026): the finder must NOT be its own judge of
what reaches a human. After a sweep writes candidate findings (status=open), an
independent verifier re-examines each ONE with real evidence (SUT source + logs +
spec) and adjudicates: real | expected | flaky | needs_human, with a calibrated
confidence. Only high-confidence non-bugs are auto-closed; everything else is
surfaced. Hard safety guards (so a real bug is never silently suppressed):

  • NEVER auto-dismiss a `critical` finding, or any auth/RBAC check — at most
    route to needs_human (missing-authorization/BOLA is the #1 real bug class).
  • "no evidence, no dismiss" — if source/logs couldn't be read, → needs_human.
  • a 5xx with a stack trace in logs is REAL, never "flaky".
  • below the confidence gate → needs_human (permanent; never auto-aged).
"""

from __future__ import annotations

import json
import re
from typing import Any

from agentkit import get_logger
from agentkit.llm import LLMClient

from .evidence import read_source, search_logs
from .store import Finding, UltraQAStore

log = get_logger("ultraqa.verifier")

_SEV_RANK = {"info": 0, "warning": 1, "critical": 2}
# Checks that must never be auto-dismissed by a "looks intentional" verdict.
_NEVER_DISMISS = (
    "rbac",
    "authz",
    "authoriz",
    "bola",
    "idor",
    "privilege",
    "auth-bypass",
    "double-spend",
    "double-spent",
)

# Unambiguous 5xx phrases (safe as case-insensitive substrings — no numeric
# collisions). A bare "500"/"5xx" substring is NOT used: it would match money
# amounts ("$500"), "5000", "500ms", "max 500 chars", etc. in tool/attacker-
# controlled finding text and wrongly auto-confirm. Numeric 5xx codes are matched
# only inside an HTTP-status context (see _5XX_STATUS_RE).
_5XX_PHRASES = (
    "internal.unexpected",
    "internal server error",
)
# A 5xx status CODE (500-599) only when adjacent to a status keyword/arrow, and
# not part of a longer number (so "5000"/"$500"/"500ms" do not match).
_5XX_STATUS_RE = re.compile(
    r"(?:→|->|\bstatus(?:\s+of)?\b|\bhttp\b|\bcode\b|responded with[^\d]{0,30})"
    r"\s*:?\s*(?<![\d.])5\d\d(?![\d.])"
    r"|(?<![\d.])5\d\d(?![\d.])\s+internal\s+server\s+error",
    re.IGNORECASE,
)

# WS1b: numeric tokens. A "quote/price" number vs a "charged/debited" number that
# differ inside one finding's own text is a self-contained, proven contradiction.
_NUM = r"\d[\d,]*(?:\.\d+)?"
_QUOTE_TOKENS = r"(?:quote|quoted|price|finalprice|final price|expected|should be|list price)"
_CHARGE_TOKENS = r"(?:charged|charge|debited|debit|paid|actual|billed|got)"
_QUOTE_NEAR = re.compile(rf"{_QUOTE_TOKENS}\D{{0,24}}?({_NUM})", re.IGNORECASE)
_CHARGE_NEAR = re.compile(rf"{_CHARGE_TOKENS}\D{{0,24}}?({_NUM})", re.IGNORECASE)
_EXPECTED_GOT = re.compile(
    rf"expected\D{{0,12}}?({_NUM})\D{{0,24}}?got\D{{0,12}}?({_NUM})", re.IGNORECASE
)
_NEQ = re.compile(rf"({_NUM})\s*!=\s*({_NUM})")
_BUT_CHARGED = re.compile(
    rf"({_NUM})\D{{0,24}}?but\D{{0,24}}?{_CHARGE_TOKENS}\D{{0,12}}?({_NUM})", re.IGNORECASE
)
# Spec-citation IDs (BR-016, US-029, WS2b, CR-1, …) are numeric tokens
# that are NOT observed values. Strip them before number extraction so a finding
# citing a numbered rule near a price word can't fabricate a contradiction
# (e.g. spec_ref "BR-107" must not become a "quoted 107").
_SPEC_ID_RE = re.compile(
    r"\b(?:BR|US|ADR|WS|CR|FR|NFR|RULE|REQ|SEC|PLAN)-?\d+[a-z]?\b", re.IGNORECASE
)


def _num(s: str) -> float | None:
    try:
        return float(s.replace(",", ""))
    except ValueError:
        return None


def has_self_contradiction(f: Finding) -> bool:
    """True when the finding's OWN text proves a price/value contradiction.

    Conservative: BOTH numbers must be literally present in the finding text
    (title + signature + rationale-if-present + spec_ref-if-present). Catches an
    observed contradiction between a quoted/expected value and a charged/debited
    value that differ, or an explicit ``!=`` / ``expected X got Y`` / ``X but
    charged Y`` pattern. No source or log evidence is required — the contradiction
    is self-contained. ``spec_ref`` is scanned too because a price-quote endpoint
    response (``/vpn/price ... returns finalPrice:107``) versus the charged amount
    (``... debits 150``) frequently lives there rather than the title.
    """
    text = " ".join(
        t
        for t in (
            f.title,
            f.signature,
            str(getattr(f, "rationale", "") or ""),
            str(getattr(f, "spec_ref", "") or ""),
        )
        if t
    )
    if not text:
        return False
    # Drop spec-citation IDs (BR-107, US-029, …) so their digits can't be paired
    # as observed prices — the contradiction must be between two REAL observed
    # numbers, not one value plus a rule number.
    text = _SPEC_ID_RE.sub(" ", text)
    # Explicit "expected X got Y" / "X but charged Y" / "X != Y" with distinct numbers.
    for rx in (_EXPECTED_GOT, _BUT_CHARGED, _NEQ):
        for m in rx.finditer(text):
            a, b = _num(m.group(1)), _num(m.group(2))
            if a is not None and b is not None and a != b:
                return True
    # A quote/price number and a charge/debit number that differ.
    quotes = {n for g in _QUOTE_NEAR.findall(text) if (n := _num(g)) is not None}
    charges = {n for g in _CHARGE_NEAR.findall(text) if (n := _num(g)) is not None}
    return bool(quotes and charges and (quotes - charges or charges - quotes))


def _is_5xx(f: Finding) -> bool:
    """True when the finding's own fields mark it as a genuine server 5xx.

    Keys off (in order): the explicit ``http-5xx`` check classification; an
    unambiguous 5xx phrase; or a 5xx status code in an HTTP-status context. Does
    NOT match a bare ``500`` substring anywhere in free text (false-positive
    prone). ``http-4xx`` and other checks never match.
    """
    if f.check_name.strip().lower() == "http-5xx":
        return True
    blob = f"{f.check_name} {f.title} {f.signature}".lower()
    if any(p in blob for p in _5XX_PHRASES):
        return True
    return bool(_5XX_STATUS_RE.search(f"{f.title} {f.signature}"))


_SYSTEM = (
    "You are an INDEPENDENT QA verifier. You did NOT find this; decide, from the "
    "EVIDENCE ONLY (controller + service source, logs, spec), whether it is a real "
    "behavior bug. Adversarially try to disprove it; ground every word in the evidence. "
    "Respond with STRICT JSON only: "
    '{"verdict":"real|expected|flaky|needs_human","confidence":0.0-1.0,'
    '"rationale":"1-2 sentences citing the exact code/log"}.\n'
    "RULES:\n"
    "• A 5xx on malformed/invalid input where the source uses the parameter WITHOUT "
    "validation (e.g. parseInt(limit) then passed to a SQL LIMIT/OFFSET; no DTO/guard/"
    "ValidationPipe) is a REAL bug (missing input validation) — verdict=real, HIGH "
    "confidence, EVEN IF no stack trace is in the recent log window. The code is the proof.\n"
    "• A MISSING authorization guard on a sensitive route is NOT 'expected' — real bug.\n"
    "• DISTINGUISH a code bug from DATA/OPS state: if a small/empty/odd result is the "
    "CORRECT output of the query as written (e.g. SELECT ... WHERE is_active=true returns "
    "however many rows are active; a count of 1 just means 1 active row), that is data/ops, "
    "NOT a code defect → verdict=expected. Only call it real if the CODE is wrong.\n"
    "• A route deliberately public/guarded as the source shows → expected.\n"
    "• If the evidence is genuinely insufficient to decide → needs_human (never guess)."
)


def _parse(text: str) -> dict[str, Any]:
    t = text.strip()
    if t.startswith("```"):
        t = t.split("```", 2)[1] if t.count("```") >= 2 else t.strip("`")
        if t.lstrip().lower().startswith("json"):
            t = t.lstrip()[4:]
    a, b = t.find("{"), t.rfind("}")
    if a == -1 or b == -1:
        return {}
    try:
        obj = json.loads(t[a : b + 1])
        return obj if isinstance(obj, dict) else {}
    except json.JSONDecodeError:
        return {}


async def verify_finding(llm: LLMClient, settings: Any, f: Finding) -> dict[str, Any]:
    """Gather evidence + adjudicate one candidate finding."""
    src = await read_source(settings, f.target)
    logs = await search_logs(settings, f"{f.target} {f.check_name}")
    log_has_trace = bool(logs) and "(no error" not in logs
    have_evidence = bool(src) or log_has_trace

    user = (
        f"Candidate finding:\n"
        f"- check: {f.check_name}\n- target: {f.target}\n- severity: {f.severity}\n"
        f"- title: {f.title}\n- signature: {f.signature}\n\n"
        f"EVIDENCE — SUT source (empty if not found):\n{src or '(none)'}\n\n"
        f"EVIDENCE — recent backend logs:\n{logs or '(none)'}\n\n"
        "Adjudicate per the rules. STRICT JSON only."
    )
    try:
        text, _ = await llm.complete(
            [{"role": "system", "content": _SYSTEM}, {"role": "user", "content": user}],
            temperature=0.0,
            max_tokens=400,
        )
        parsed = _parse(text)
    except Exception as exc:
        log.warning("verifier.llm_failed", target=f.target, error=str(exc))
        parsed = {}

    verdict = str(parsed.get("verdict", "")).lower()
    if verdict not in {"real", "expected", "flaky", "needs_human"}:
        verdict = "needs_human"
    try:
        confidence = max(0.0, min(1.0, float(parsed.get("confidence", 0.0))))
    except (TypeError, ValueError):
        confidence = 0.0
    return {
        "verdict": verdict,
        "confidence": confidence,
        "rationale": str(parsed.get("rationale", ""))[:600],
        "have_evidence": have_evidence,
        "log_has_trace": log_has_trace,
        "evidence": {"source_found": bool(src), "log_trace": log_has_trace},
    }


def decide_status(f: Finding, v: dict[str, Any], settings: Any) -> str:
    """Map verdict+evidence to a status, applying the hard safety guards.

    Pure function of (Finding, verdict-dict, settings). The 5xx and self-
    contradiction signals are recomputed from the Finding's own fields — never
    relying on the LLM to flag them. Order (RULE V3):
      (1) verdict=='real'            -> confirmed
      (2) is_5xx                     -> confirmed  (V1; evidence not required)
      (3) has_self_contradiction     -> confirmed  (V2; evidence not required)
      (4) protected (critical/auth)  -> needs_human
      (5) not have_evidence          -> needs_human
      (6) expected|flaky & conf>=gate-> dismissed
      (7) else                       -> needs_human
    """
    verdict = v["verdict"]
    conf = float(v["confidence"])
    gate = float(getattr(settings, "verify_confidence", 0.85))
    name = f.check_name.lower()
    protected = f.severity == "critical" or any(k in name for k in _NEVER_DISMISS)

    # (1) LLM proved it real.
    if verdict == "real":
        return "confirmed"
    # Evidence-free auto-confirm (2,3) applies only to actionable severities — an
    # info-level finding that merely mentions a 5xx code is not promoted.
    actionable = f.severity in ("warning", "critical")
    # (2) A server 5xx is never "expected"; confirmed regardless of evidence/verdict.
    if actionable and _is_5xx(f):
        return "confirmed"
    # (3) A self-contained price/value contradiction is confirmed without source/logs.
    if actionable and has_self_contradiction(f):
        return "confirmed"
    # (4) Never auto-close critical or auth/RBAC (incl. idor/double-spend) findings.
    if protected:
        return "needs_human"
    # (5) No evidence → cannot auto-dismiss.
    if not v.get("have_evidence"):
        return "needs_human"
    if verdict in {"expected", "flaky"} and conf >= gate:
        return "dismissed"
    return "needs_human"


async def run_verification(llm: LLMClient, store: UltraQAStore, settings: Any) -> dict[str, Any]:
    """Adjudicate all unverified open findings; return counts + confirmed alerts."""
    pending = await store.unverified(limit=int(getattr(settings, "verify_max", 60)))
    counts = {"confirmed": 0, "dismissed": 0, "needs_human": 0}
    alerts: list[dict[str, str]] = []
    for f in pending:
        v = await verify_finding(llm, settings, f)
        status = decide_status(f, v, settings)
        await store.update_verdict(
            f.dedup_key,
            verdict=v["verdict"],
            confidence=v["confidence"],
            rationale=v["rationale"],
            evidence=v["evidence"],
            status=status,
        )
        counts[status] = counts.get(status, 0) + 1
        # Alert once for a newly-confirmed, human-relevant finding.
        if status == "confirmed" and _SEV_RANK.get(f.severity, 0) >= 1:
            alerts.append(
                {
                    "title": f.title,
                    "target": f.target,
                    "dedup_key": f.dedup_key,
                    "severity": f.severity,
                }
            )
    log.info("verifier.done", **counts, alerts=len(alerts))
    return {"counts": counts, "alerts": alerts}

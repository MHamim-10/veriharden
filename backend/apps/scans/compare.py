"""Compare two scans of the same hostname. Pure functions, no Django."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from typing import Any

BAD = frozenset({"fail", "warn"})
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CHANGE_ORDER = ("resolved", "regressed", "new", "persisting", "unverified", "unchanged")


def classify(before: str | None, after: str | None) -> str:
    """How one fingerprint changed between the base and the target scan."""
    if after == "error":
        return "unverified"
    if before in BAD and after == "pass":
        return "resolved"
    if before in BAD and after in BAD:
        return "persisting"
    if before == "pass" and after in BAD:
        return "regressed"
    if after in BAD:
        return "new"
    if before in BAD:  # after is missing or not applicable: cannot be verified
        return "unverified"
    return "unchanged"


def compare_results(base: Iterable[dict[str, Any]], target: Iterable[dict[str, Any]]) -> dict[str, Any]:
    base_map = {r["fingerprint"]: r for r in base}
    target_map = {r["fingerprint"]: r for r in target}
    entries = []
    for fingerprint in base_map.keys() | target_map.keys():
        b = base_map.get(fingerprint)
        t = target_map.get(fingerprint)
        ref = t or b
        change = classify(b["status"] if b else None, t["status"] if t else None)
        entries.append(
            {
                "fingerprint": fingerprint,
                "check_id": ref["check_id"],
                "title": ref["title"],
                "subject": ref.get("subject", ""),
                "category": ref.get("category", ""),
                "change": change,
                "base_status": b["status"] if b else None,
                "target_status": t["status"] if t else None,
                "base_severity": b["severity"] if b else None,
                "target_severity": t["severity"] if t else None,
                "base_summary": b.get("summary") if b else None,
                "target_summary": t.get("summary") if t else None,
            }
        )

    def worst(entry):
        ranks = [SEVERITY_RANK.get(entry[k] or "info", 4) for k in ("base_severity", "target_severity")]
        return min(ranks)

    entries.sort(key=lambda e: (CHANGE_ORDER.index(e["change"]), worst(e), e["title"], e["subject"]))
    counts = Counter(e["change"] for e in entries)
    return {"entries": entries, "summary": {change: counts.get(change, 0) for change in CHANGE_ORDER}}


def score_delta(base_score: int | None, target_score: int | None, base_complete: bool, target_complete: bool) -> int | None:
    """Only compare scores when both scans completed every scored check."""
    if base_score is None or target_score is None or not (base_complete and target_complete):
        return None
    return target_score - base_score

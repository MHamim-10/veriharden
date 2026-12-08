"""Remediation knowledge base.

One TOML file per category, keyed by check_id. Bump an entry's ``version``
whenever its advice changes; scans record the version they were shown.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

_REQUIRED = ("version", "title", "description", "risk", "fix_summary")
SNIPPET_PLATFORMS = ("nginx", "apache", "cloudflare", "dns", "generic")


@dataclass(frozen=True)
class RemediationEntry:
    check_id: str
    version: int
    title: str
    description: str
    risk: str
    fix_summary: str
    steps: tuple[str, ...]
    caution: str
    snippets: dict[str, str]
    references: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "version": self.version,
            "title": self.title,
            "description": self.description,
            "risk": self.risk,
            "fix_summary": self.fix_summary,
            "steps": list(self.steps),
            "caution": self.caution,
            "snippets": dict(self.snippets),
            "references": list(self.references),
        }


class KnowledgeBaseError(ValueError):
    pass


@lru_cache(maxsize=1)
def load_knowledge_base() -> dict[str, RemediationEntry]:
    entries: dict[str, RemediationEntry] = {}
    for item in sorted(resources.files(__package__).iterdir(), key=lambda p: p.name):
        if not item.name.endswith(".toml"):
            continue
        data = tomllib.loads(item.read_text(encoding="utf-8"))
        for check_id, raw in data.items():
            missing = [key for key in _REQUIRED if key not in raw]
            if missing:
                raise KnowledgeBaseError(f"{item.name}: {check_id} is missing {missing}")
            if check_id in entries:
                raise KnowledgeBaseError(f"{check_id} is defined twice")
            snippets = {k: v.strip("\n") for k, v in raw.get("snippets", {}).items()}
            unknown = set(snippets) - set(SNIPPET_PLATFORMS)
            if unknown:
                raise KnowledgeBaseError(f"{check_id}: unknown snippet platforms {sorted(unknown)}")
            entries[check_id] = RemediationEntry(
                check_id=check_id,
                version=int(raw["version"]),
                title=raw["title"].strip(),
                description=raw["description"].strip(),
                risk=raw["risk"].strip(),
                fix_summary=raw["fix_summary"].strip(),
                steps=tuple(s.strip() for s in raw.get("steps", [])),
                caution=raw.get("caution", "").strip(),
                snippets=snippets,
                references=tuple(raw.get("references", [])),
            )
    return entries


def get_entry(check_id: str) -> RemediationEntry | None:
    return load_knowledge_base().get(check_id)

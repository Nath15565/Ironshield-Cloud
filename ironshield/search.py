from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable

from .evidence import EvidenceItem, UserAction


@dataclass(frozen=True)
class SearchResult:
    type: str
    id: str
    title: str
    detail: str = ""
    score: int = 0

    @property
    def result_type(self) -> str:
        return self.type

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "result_type": self.type,
            "id": self.id,
            "title": self.title,
            "detail": self.detail,
            "score": self.score,
        }


def search_workspace(
    query: str,
    evidence: Iterable[EvidenceItem] = (),
    triage: Iterable[object] = (),
    cases: Iterable[object] = (),
    actions: Iterable[UserAction] = (),
    notes: Iterable[object] = (),
    limit: int = 100,
) -> list[SearchResult]:
    terms = [term for term in query.casefold().split() if term]
    if not terms:
        return []
    results: list[SearchResult] = []
    for item in evidence:
        haystack = _join_values(
            item.id,
            item.type,
            item.title,
            item.subject,
            item.reason_summary,
            item.risk_level,
            " ".join(item.reason_codes),
            " ".join(str(value) for value in item.metadata.values()),
        )
        score = _match_score(terms, haystack)
        if score:
            results.append(SearchResult("Evidence", item.id, f"{item.type}: {item.title}", item.subject, score))
    for record in triage:
        record_id = str(getattr(record, "id", ""))
        haystack = _join_values(
            record_id,
            getattr(record, "kind", ""),
            getattr(record, "title", ""),
            getattr(record, "subject", ""),
            getattr(record, "reason_summary", ""),
            getattr(record, "notes", ""),
            getattr(record, "status", ""),
            getattr(record, "sha256", ""),
        )
        score = _match_score(terms, haystack)
        if score:
            results.append(SearchResult("Triage", record_id, str(getattr(record, "title", record_id)), str(getattr(record, "subject", "")), score))
    for case in cases:
        case_id = str(getattr(case, "id", ""))
        haystack = _join_values(
            case_id,
            getattr(case, "title", ""),
            getattr(case, "status", ""),
            getattr(case, "severity", ""),
            getattr(case, "notes", ""),
            " ".join(str(item) for item in getattr(case, "triage_ids", [])),
            " ".join(str(item) for item in getattr(case, "evidence_ids", [])),
        )
        score = _match_score(terms, haystack)
        if score:
            results.append(SearchResult("Case", case_id, str(getattr(case, "title", case_id)), str(getattr(case, "status", "")), score))
    for action in actions:
        haystack = _join_values(action.id, action.action_type, action.target_type, action.target_id, action.old_value, action.new_value, action.note)
        score = _match_score(terms, haystack)
        if score:
            results.append(SearchResult("Action", action.id, action.action_type, action.note or action.target_id, score))
    for note_index, note in enumerate(notes):
        note_id = _object_value(note, "id") or _object_value(note, "target_id") or f"note:{note_index}"
        note_title = _object_value(note, "title") or _object_value(note, "action_type") or "Note"
        note_detail = _object_value(note, "note") or _object_value(note, "body") or _join_note(note)
        haystack = _join_note(note)
        score = _match_score(terms, haystack)
        if score:
            results.append(SearchResult("Note", str(note_id), str(note_title), str(note_detail), score))
    return sorted(results, key=lambda item: (-item.score, item.type, item.title.casefold()))[:limit]


def search_records(
    query: str,
    *,
    evidence: Iterable[EvidenceItem] = (),
    triage_records: Iterable[object] = (),
    cases: Iterable[object] = (),
    notes: Iterable[object] = (),
    limit: int = 100,
) -> list[SearchResult]:
    return search_workspace(query, evidence=evidence, triage=triage_records, cases=cases, notes=notes, limit=limit)


def _join_values(*values: object) -> str:
    return " ".join(str(value) for value in values if value is not None).casefold()


def _match_score(terms: list[str], haystack: str) -> int:
    score = 0
    for term in terms:
        if term not in haystack:
            return 0
        score += haystack.count(term)
    return score


def _join_note(note: object) -> str:
    if isinstance(note, UserAction):
        return _join_values(note.id, note.action_type, note.target_type, note.target_id, note.old_value, note.new_value, note.note)
    if isinstance(note, dict):
        return _join_values(*note.values())
    if hasattr(note, "__dict__"):
        return _join_values(*vars(note).values())
    return str(note).casefold()


def _object_value(record: object, key: str) -> object:
    if isinstance(record, dict):
        return record.get(key, "")
    return getattr(record, key, "")

"""Data objects shared by scanner, history, reviewer and CLI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from .attribution import Attribution
from .winfs import DirectoryObservation


@dataclass
class Alert:
    severity: str  # info | notice | warning | alert
    message: str
    path: Optional[str] = None


@dataclass
class DirectoryUpdate:
    directory_id: int
    path: str
    observation: DirectoryObservation
    event_kind: str
    candidate: bool
    alerts: List[Alert] = field(default_factory=list)
    source: Optional[Attribution] = None
    decision: Optional[str] = None
    created_new: bool = False
    previous_state: Optional[str] = None
    previous_decision: Optional[str] = None
    file_changed: bool = False
    ads: List[dict] = field(default_factory=list)

    @property
    def has_ads(self) -> bool:
        return bool(self.ads)


@dataclass
class Candidate:
    directory_id: int
    path: str
    observation: DirectoryObservation
    source: Attribution
    event_kind: str
    alerts: List[Alert] = field(default_factory=list)
    previous_state: Optional[str] = None
    previous_decision: Optional[str] = None
    file_changed: bool = False

    @property
    def has_ads(self) -> bool:
        return bool(self.observation.ads)

    @property
    def is_recreated(self) -> bool:
        return self.event_kind in {"recreated_empty", "recreated_nonempty"}


@dataclass
class ScanResult:
    scan_id: int
    roots: List[str]
    candidates: List[Candidate] = field(default_factory=list)
    alerts: List[Alert] = field(default_factory=list)
    kept: List[str] = field(default_factory=list)
    whitelisted: List[str] = field(default_factory=list)
    filtered_empty: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    scanned_children: int = 0
    updates: List[DirectoryUpdate] = field(default_factory=list)


@dataclass
class ReviewOutcome:
    deleted: List[str] = field(default_factory=list)
    kept: List[str] = field(default_factory=list)
    whitelisted: List[str] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    failed: List[str] = field(default_factory=list)
    quit: bool = False

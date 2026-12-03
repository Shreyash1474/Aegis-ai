"""Trusted infrastructure identity for queued log records."""

from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True, slots=True)
class IngestedLog:
    """A log line associated with authenticated infrastructure."""

    line: str
    data_source_id: UUID

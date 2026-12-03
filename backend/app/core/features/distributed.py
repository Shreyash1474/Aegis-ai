"""Bounded cross-source traffic aggregation for AEGIS-AI."""

from collections import OrderedDict, Counter, deque
from hashlib import sha256
from ipaddress import ip_address
from time import monotonic
from uuid import UUID


WINDOW_SECONDS = 60
MAX_TARGETS = 128
MAX_EVENTS_PER_TARGET = 2048


class DistributedAggregator:

    def __init__(self):
        self._targets = OrderedDict()

    def record(
        self,
        ip: str,
        path: str,
        status_code: int,
        data_source_id: UUID | None = None,
    ) -> dict[str, float]:

        try:
            source = ip_address(ip).compressed
        except ValueError:
            return {}

        now = monotonic()
        target = (
            data_source_id,
            sha256(path.encode()).hexdigest(),
        )

        if target not in self._targets:
            if len(self._targets) >= MAX_TARGETS:
                self._targets.popitem(last=False)

            self._targets[target] = deque(
                maxlen=MAX_EVENTS_PER_TARGET
            )

        events = self._targets[target]
        self._targets.move_to_end(target)

        while events and events[0][0] <= now - WINDOW_SECONDS:
            events.popleft()

        events.append(
            (now, source, 500 <= status_code <= 599)
        )

        sources = Counter(event[1] for event in events)
        errors = sum(event[2] for event in events)

        return {
            "target_requests_1m": float(len(events)),
            "target_unique_sources_1m": float(len(sources)),
            "target_server_error_rate_1m": errors / len(events),
        }

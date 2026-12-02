"""Cross-source aggregation regression tests."""

from app.core.features import distributed
from app.core.features.distributed import DistributedAggregator


def test_distinct_sources():
    agg = DistributedAggregator()

    agg.record("192.0.2.1", "/api", 200)
    agg.record("192.0.2.1", "/api", 503)
    result = agg.record("192.0.2.2", "/api", 503)

    assert result["target_requests_1m"] == 3
    assert result["target_unique_sources_1m"] == 2
    assert result["target_server_error_rate_1m"] == 2 / 3


def test_target_isolation():
    agg = DistributedAggregator()

    agg.record("192.0.2.1", "/first", 503)
    result = agg.record("192.0.2.2", "/second", 200)

    assert result["target_requests_1m"] == 1
    assert result["target_server_error_rate_1m"] == 0


def test_window_expiration(monkeypatch):
    agg = DistributedAggregator()

    monkeypatch.setattr(distributed, "monotonic", lambda: 100)
    agg.record("192.0.2.1", "/api", 503)

    monkeypatch.setattr(distributed, "monotonic", lambda: 161)
    result = agg.record("192.0.2.2", "/api", 200)

    assert result["target_requests_1m"] == 1
    assert result["target_unique_sources_1m"] == 1


def test_target_capacity(monkeypatch):
    monkeypatch.setattr(distributed, "MAX_TARGETS", 3)
    agg = DistributedAggregator()

    for i in range(10):
        agg.record("192.0.2.1", f"/target/{i}", 200)

    assert len(agg._targets) == 3


def test_event_capacity(monkeypatch):
    monkeypatch.setattr(
        distributed, "MAX_EVENTS_PER_TARGET", 5
    )

    agg = DistributedAggregator()

    for _ in range(10):
        result = agg.record("192.0.2.1", "/api", 200)

    assert result["target_requests_1m"] == 5


def test_invalid_ip():
    agg = DistributedAggregator()
    assert agg.record("invalid-ip", "/api", 503) == {}

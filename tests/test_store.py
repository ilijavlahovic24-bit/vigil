# tests/test_store.py
import json
import os
import tempfile
from siem.event import Event, Severity, NetworkContext
from siem.store import EventStore, load_events_from_jsonl
from siem.aggregator import EventAggregator


def make_event(ts=1000.0, src_ip="10.0.0.5", dst_ip="8.8.8.8",
               source="sig:1", category="exploit",
               severity=Severity.HIGH, event_type="signature"):
    return Event(
        timestamp=ts,
        event_type=event_type,
        severity=severity,
        source=source,
        category=category,
        network=NetworkContext(src_ip=src_ip, dst_ip=dst_ip,
                              src_port=40000, dst_port=80,
                              protocol="tcp"),
        description="test event",
    )


# --- Add ---

def test_store_add_new_event():
    store = EventStore(dedup_window_sec=5.0)
    ev = store.add(make_event(ts=1000.0))
    assert ev.count == 1
    assert store.count() == 1
    assert store.total_count() == 1
    assert ev.last_seen == 1000.0


def test_store_add_and_get_by_id():
    store = EventStore()
    ev = store.add(make_event(ts=1000.0))
    found = store.get_by_id(ev.id)
    assert found is ev


# --- Dedup ---

def test_store_dedup_merges_same_key_within_window():
    store = EventStore(dedup_window_sec=5.0)
    ev1 = store.add(make_event(ts=1000.0))
    ev2 = store.add(make_event(ts=1002.0))   # same dedup_key, 2s < 5s
    assert ev1 is ev2   # merged
    assert ev1.count == 2
    assert ev1.last_seen == 1002.0
    assert store.count() == 1
    assert store.total_count() == 2


def test_store_dedup_no_merge_outside_window():
    store = EventStore(dedup_window_sec=5.0)
    ev1 = store.add(make_event(ts=1000.0))
    ev2 = store.add(make_event(ts=1010.0))   # 10s > 5s
    assert ev1 is not ev2
    assert ev1.count == 1
    assert ev2.count == 1
    assert store.count() == 2


def test_store_dedup_different_src_ip_no_merge():
    store = EventStore()
    ev1 = store.add(make_event(ts=1000.0, src_ip="10.0.0.5"))
    ev2 = store.add(make_event(ts=1000.5, src_ip="10.0.0.6"))
    assert ev1 is not ev2
    assert store.count() == 2


def test_store_dedup_different_category_no_merge():
    store = EventStore()
    ev1 = store.add(make_event(ts=1000.0, category="recon"))
    ev2 = store.add(make_event(ts=1000.5, category="exploit"))
    assert ev1 is not ev2
    assert store.count() == 2


# --- Query ---

def test_store_query_by_src_ip():
    store = EventStore()
    store.add(make_event(ts=1000.0, src_ip="10.0.0.5"))
    store.add(make_event(ts=1001.0, src_ip="10.0.0.6"))
    store.add(make_event(ts=1002.0, src_ip="10.0.0.5", category="recon"))
    result = store.query(src_ip="10.0.0.5")
    assert len(result) == 2


def test_store_query_by_category():
    store = EventStore()
    store.add(make_event(ts=1000.0, category="recon", source="sig:1"))
    store.add(make_event(ts=1001.0, category="exploit", source="sig:2"))
    store.add(make_event(ts=1002.0, category="recon", source="sig:3"))
    result = store.query(category="recon")
    assert len(result) == 2


def test_store_query_by_min_severity():
    store = EventStore()
    store.add(make_event(ts=1000.0, severity=Severity.LOW))
    store.add(make_event(ts=1001.0, severity=Severity.HIGH, source="sig:2"))
    store.add(make_event(ts=1002.0, severity=Severity.CRITICAL, source="sig:3"))
    result = store.query(min_severity=Severity.HIGH)
    assert len(result) == 2


def test_store_query_by_time_range():
    store = EventStore()
    store.add(make_event(ts=1000.0))
    store.add(make_event(ts=1001.0, source="sig:2"))
    store.add(make_event(ts=1002.0, source="sig:3"))
    result = store.query(since=1000.5, until=1001.5)
    assert len(result) == 1


def test_store_query_limit():
    store = EventStore()
    for i in range(10):
        store.add(make_event(ts=1000.0 + i, source=f"sig:{i}"))
    result = store.query(limit=3)
    assert len(result) == 3


# --- Retention ---

def test_store_retention_prunes_old():
    store = EventStore(retention_sec=10.0, dedup_window_sec=5.0)
    store.add(make_event(ts=1000.0))
    store.add(make_event(ts=1005.0, source="sig:2"))

    store.add(make_event(ts=1020.0, source="sig:3"))

    assert store.count() == 1


def test_store_ring_size_prunes():
    store = EventStore(ring_size=5, dedup_window_sec=1.0, retention_sec=10000.0)
    for i in range(10):
        store.add(make_event(ts=1000.0 + i * 2, source=f"sig:{i}"))

    assert store.count() == 5


# --- JSONL ---

def test_store_jsonl_writes_on_finalization():
    with tempfile.TemporaryDirectory() as tmpdir:
        path = os.path.join(tmpdir, "events.jsonl")
        store = EventStore(dedup_window_sec=5.0, jsonl_path=path)
        store.add(make_event(ts=1000.0))
        assert not os.path.exists(path) or os.path.getsize(path) == 0
        store.add(make_event(ts=1010.0, source="sig:2"))
        with open(path) as f:
            lines = f.readlines()
        assert len(lines) == 1
        d = json.loads(lines[0])
        assert d["source"] == "sig:1"
        store.close()
        with open(path) as f:
            lines = f.readlines()
        assert len(lines) == 2


def test_store_jsonl_reflects_final_count():
    with tempfile.TemporaryDirectory() as tmpdir:
        path = os.path.join(tmpdir, "events.jsonl")
        store = EventStore(dedup_window_sec=5.0, jsonl_path=path)
        store.add(make_event(ts=1000.0))
        store.add(make_event(ts=1001.0))
        store.add(make_event(ts=1002.0))   # count=3
        store.close()

        events = load_events_from_jsonl(path)
        assert len(events) == 1
        assert events[0].count == 3


def test_store_round_trip_jsonl():
    with tempfile.TemporaryDirectory() as tmpdir:
        path = os.path.join(tmpdir, "events.jsonl")
        store = EventStore(jsonl_path=path)
        ev = make_event(ts=1000.0, source="sig:123", category="exploit")
        store.add(ev)
        store.close()

        loaded = load_events_from_jsonl(path)
        assert len(loaded) == 1
        assert loaded[0].source == "sig:123"
        assert loaded[0].category == "exploit"
        assert loaded[0].id == ev.id
        assert loaded[0].severity == Severity.HIGH
        assert loaded[0].network.src_ip == "10.0.0.5"


# --- Aggregator ---

def test_aggregator_count_by_src_ip():
    store = EventStore()
    store.add(make_event(ts=1000.0, src_ip="10.0.0.5"))
    store.add(make_event(ts=1001.0, src_ip="10.0.0.5", source="sig:2"))
    store.add(make_event(ts=1002.0, src_ip="10.0.0.6"))
    agg = EventAggregator(store)
    counts = agg.count_by_src_ip(window_sec=60, now=1010.0)   # <-- bilo 1100.0
    assert counts == {"10.0.0.5": 2, "10.0.0.6": 1}


def test_aggregator_top_src_ips():
    store = EventStore()
    for i in range(3):
        store.add(make_event(ts=1000.0 + i, src_ip="10.0.0.5", source=f"s{i}"))
    for i in range(1):
        store.add(make_event(ts=1000.0 + i, src_ip="10.0.0.6", source="sx"))
    agg = EventAggregator(store)
    top = agg.top_src_ips(window_sec=60, now=1010.0, n=5)   # <-- bilo 1100.0
    assert top[0] == ("10.0.0.5", 3)
    assert top[1] == ("10.0.0.6", 1)


def test_aggregator_has_recent_category():
    store = EventStore()
    store.add(make_event(ts=1000.0, src_ip="10.0.0.5", category="recon"))
    agg = EventAggregator(store)
    assert agg.has_recent_category("10.0.0.5", "recon", 60, 1050.0) is True
    assert agg.has_recent_category("10.0.0.5", "exploit", 60, 1050.0) is False
    assert agg.has_recent_category("10.0.0.5", "recon", 60, 2000.0) is False


def test_aggregator_count_by_category_includes_dedup_count():
    store = EventStore(dedup_window_sec=5.0)
    for i in range(3):
        store.add(make_event(ts=1000.0 + i, category="recon", src_ip="10.0.0.5"))
    agg = EventAggregator(store)
    counts = agg.count_by_category(window_sec=60, now=1010.0)   # <-- bilo 1100.0
    assert counts == {"recon": 3}
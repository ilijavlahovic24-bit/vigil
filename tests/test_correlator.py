from siem.event import Event, Severity, NetworkContext
from siem.incident import Incident
from siem.correlator import Correlator, Stage, CorrelationRule
from siem.correlation_rules import DEFAULT_RULES


def make_event(ts, src_ip="10.0.0.5", category="recon",
               severity=Severity.MEDIUM, source="anomaly:test",
               mitre_ids=None, event_type="anomaly"):
    return Event(
        timestamp=ts,
        event_type=event_type,
        severity=severity,
        source=source,
        category=category,
        network=NetworkContext(src_ip=src_ip, dst_ip="8.8.8.8"),
        description=f"{category} event",
        mitre_ids=mitre_ids or [],
    )


def test_rule_recon_then_exploit():

    correlator = Correlator(DEFAULT_RULES)
    e1 = make_event(1000.0, category="recon", mitre_ids=["T1046"])
    assert correlator.process(e1) == []   # samo recon — ništa

    e2 = make_event(1050.0, category="exploit", severity=Severity.HIGH,
                    mitre_ids=["T1190"])
    incidents = correlator.process(e2)

    names = [i.rule_name for i in incidents]
    assert "recon_then_exploit" in names


def test_rule_full_kill_chain():

    correlator = Correlator(DEFAULT_RULES)

    correlator.process(make_event(1000.0, category="recon"))
    correlator.process(make_event(1050.0, category="exploit",
                                  severity=Severity.HIGH))
    incidents = correlator.process(make_event(1200.0, category="exfil",
                                              severity=Severity.CRITICAL))

    names = [i.rule_name for i in incidents]

    assert "full_kill_chain" in names
    assert "exploit_then_exfil" in names


    fkc = next(i for i in incidents if i.rule_name == "full_kill_chain")
    assert fkc.mitre_chain == ["T1046", "T1190", "T1048"]
    assert fkc.severity == Severity.CRITICAL
    assert len(fkc.events) == 3
    assert fkc.src_ip == "10.0.0.5"


def test_rule_window_exceeded():

    correlator = Correlator(DEFAULT_RULES)
    correlator.process(make_event(1000.0, category="recon"))
    incidents = correlator.process(make_event(1150.0, category="exploit",
                                              severity=Severity.HIGH))

    assert not any(i.rule_name == "recon_then_exploit" for i in incidents)


def test_rule_out_of_order():

    correlator = Correlator(DEFAULT_RULES)
    correlator.process(make_event(1000.0, category="exploit",
                                  severity=Severity.HIGH))
    incidents = correlator.process(make_event(1050.0, category="recon"))

    assert not any(i.rule_name == "recon_then_exploit" for i in incidents)


def test_rule_only_recon_no_incident():

    correlator = Correlator(DEFAULT_RULES)
    correlator.process(make_event(1000.0, category="recon"))
    correlator.process(make_event(1001.0, category="recon"))
    correlator.process(make_event(1002.0, category="recon"))

    assert correlator.all_incidents() == []


def test_different_src_ips_independent():
    correlator = Correlator(DEFAULT_RULES)

    # IP1: recon → exploit → incident
    correlator.process(make_event(1000.0, src_ip="10.0.0.1", category="recon"))
    incidents_1 = correlator.process(make_event(1050.0, src_ip="10.0.0.1",
                                                category="exploit",
                                                severity=Severity.HIGH))

    # IP2: only reacon no exploits
    correlator.process(make_event(1000.0, src_ip="10.0.0.2", category="recon"))

    assert any(i.src_ip == "10.0.0.1" for i in incidents_1)
    # IP2 no incidents
    assert not any(i.src_ip == "10.0.0.2" for i in correlator.all_incidents())


def test_suppression():
    correlator = Correlator(DEFAULT_RULES)
    correlator.process(make_event(1000.0, category="recon"))
    inc1 = correlator.process(make_event(1050.0, category="exploit",
                                         severity=Severity.HIGH))
    assert any(i.rule_name == "recon_then_exploit" for i in inc1)

    correlator.process(make_event(1100.0, category="recon"))
    inc2 = correlator.process(make_event(1150.0, category="exploit",
                                         severity=Severity.HIGH))
    assert not any(i.rule_name == "recon_then_exploit" for i in inc2)

    correlator.process(make_event(1600.0, category="recon"))
    inc3 = correlator.process(make_event(1650.0, category="exploit",
                                         severity=Severity.HIGH))
    assert any(i.rule_name == "recon_then_exploit" for i in inc3)


def test_stale_state_prune():
    """State is deleted if the window expires."""
    correlator = Correlator(DEFAULT_RULES)
    correlator.process(make_event(1000.0, category="recon"))
    # Two rules have recon as stage 0: recon_then_exploit and full_kill_chain
    assert correlator.stats()["active_states"] == 2

    # New event 500s later (way over the 120s window)
    correlator.process(make_event(1500.0, category="exploit",
                                  severity=Severity.HIGH))
    # Prune removed stale state before exploit arrived
    # (no new recon → no incident)
    assert correlator.all_incidents() == []


def test_incident_to_event():
    correlator = Correlator(DEFAULT_RULES)
    correlator.process(make_event(1000.0, category="recon"))
    incidents = correlator.process(make_event(1050.0, category="exploit",
                                              severity=Severity.HIGH,
                                              mitre_ids=["T1190"]))
    inc = next(i for i in incidents if i.rule_name == "recon_then_exploit")

    ev = inc.to_event()
    assert ev.event_type == "incident"
    assert ev.severity == Severity.HIGH
    assert ev.source == "correlation:recon_then_exploit"
    assert ev.mitre_ids == ["T1046", "T1190"]
    assert "incident" in ev.tags
    assert ev.raw["incident_id"] == inc.id
    assert ev.raw["event_count"] == 2


def test_single_stage_rule():
    single = CorrelationRule(
        name="critical_c2",
        stages=[Stage(category="c2", window_sec=0)],
        incident_severity=Severity.CRITICAL,
        description="C2 detected",
    )
    correlator = Correlator([single])
    incidents = correlator.process(make_event(1000.0, category="c2"))
    assert len(incidents) == 1
    assert incidents[0].rule_name == "critical_c2"
    assert incidents[0].severity == Severity.CRITICAL


def test_stage_with_mitre_filter():
    rule = CorrelationRule(
        name="t1190_to_t1048",
        stages=[
            Stage(mitre_ids={"T1190"}, window_sec=0),
            Stage(mitre_ids={"T1048"}, window_sec=300),
        ],
        incident_severity=Severity.CRITICAL,
    )
    correlator = Correlator([rule])

    e1 = make_event(1000.0, category="exploit", mitre_ids=["T1190"])
    correlator.process(e1)

    e2 = make_event(1100.0, category="exfil", mitre_ids=["T1048"])
    incidents = correlator.process(e2)
    assert len(incidents) == 1
    assert incidents[0].rule_name == "t1190_to_t1048"


def test_stage_with_min_severity():
    rule = CorrelationRule(
        name="high_recon_then_exploit",
        stages=[
            Stage(category="recon", min_severity=Severity.HIGH, window_sec=0),
            Stage(category="exploit", window_sec=120),
        ],
        incident_severity=Severity.CRITICAL,
    )
    correlator = Correlator([rule])

    # MEDIUM recon
    correlator.process(make_event(1000.0, category="recon",
                                  severity=Severity.MEDIUM))
    incidents = correlator.process(make_event(1050.0, category="exploit",
                                              severity=Severity.HIGH))
    assert incidents == []

    # HIGH recon
    correlator.process(make_event(1100.0, category="recon",
                                  severity=Severity.HIGH))
    incidents = correlator.process(make_event(1150.0, category="exploit",
                                              severity=Severity.HIGH))
    assert len(incidents) == 1


def test_correlate_events_batch():
    correlator = Correlator(DEFAULT_RULES)
    events = [
        make_event(1050.0, category="exploit", severity=Severity.HIGH),
        make_event(1000.0, category="recon"),   # out of order
    ]
    incidents = correlator.correlate_events(events)
    assert any(i.rule_name == "recon_then_exploit" for i in incidents)


def test_incident_events_are_chronological():
    correlator = Correlator(DEFAULT_RULES)
    correlator.process(make_event(1000.0, category="recon"))
    correlator.process(make_event(1050.0, category="exploit",
                                  severity=Severity.HIGH))
    incidents = correlator.process(make_event(1200.0, category="exfil",
                                              severity=Severity.CRITICAL))
    fkc = next(i for i in incidents if i.rule_name == "full_kill_chain")
    timestamps = [e.timestamp for e in fkc.events]
    assert timestamps == sorted(timestamps)
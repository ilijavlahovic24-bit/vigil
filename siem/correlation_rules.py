#Default correlation rules.
#Defines tipical kill chain pattern-e
from siem.correlator import CorrelationRule, Stage
from siem.event import Severity


DEFAULT_RULES = [
    # ------------------------------------------------------------------
    # Recon → Exploit (early warning)
    # ------------------------------------------------------------------
    CorrelationRule(
        name="recon_then_exploit",
        stages=[
            Stage(category="recon", window_sec=0,
                  description="Reconnaissance (port scan, enumeration)"),
            Stage(category="exploit", window_sec=120.0,
                  description="Exploitation attempt (SQLi, XSS, ...)"),
        ],
        incident_severity=Severity.HIGH,
        description="Reconnaissance followed by exploitation attempt",
        mitre_chain=["T1046", "T1190"],
        suppression_sec=300.0,
    ),

    # ------------------------------------------------------------------
    # Exploit → Exfil (data breach)
    # ------------------------------------------------------------------
    CorrelationRule(
        name="exploit_then_exfil",
        stages=[
            Stage(category="exploit", window_sec=0),
            Stage(category="exfil", window_sec=300.0),
        ],
        incident_severity=Severity.CRITICAL,
        description="Exploitation followed by data exfiltration",
        mitre_chain=["T1190", "T1048"],
        suppression_sec=600.0,
    ),

    # ------------------------------------------------------------------
    # Full kill chain (recon → exploit → exfil)
    # ------------------------------------------------------------------
    CorrelationRule(
        name="full_kill_chain",
        stages=[
            Stage(category="recon", window_sec=0),
            Stage(category="exploit", window_sec=120.0),
            Stage(category="exfil", window_sec=300.0),
        ],
        incident_severity=Severity.CRITICAL,
        description="Full kill chain: recon → exploit → exfil",
        mitre_chain=["T1046", "T1190", "T1048"],
        suppression_sec=600.0,
    ),

    # ------------------------------------------------------------------
    # Exploit → C2 (malware callback after exploitation)
    # ------------------------------------------------------------------
    CorrelationRule(
        name="exploit_then_c2",
        stages=[
            Stage(category="exploit", window_sec=0),
            Stage(category="c2", window_sec=600.0),
        ],
        incident_severity=Severity.CRITICAL,
        description="Exploitation followed by C2 callback",
        mitre_chain=["T1190", "T1071"],
        suppression_sec=600.0,
    ),
]
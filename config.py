# config.py
"""
Configuration - all NIDS settings in one place.

Defaults are sensible - works without a config file.
YAML loading for production (change settings without touching code).
"""
from dataclasses import dataclass, field, fields
from typing import List, Optional


@dataclass
class Config:
    # ---- Capture ----
    # None on Windows = use scapy default interface.
    # On Linux, set to "eth0" (or your interface name).
    interface: Optional[str] = None
    promiscuous: bool = True

    # ---- Network ----
    home_net: List[str] = field(default_factory=lambda: ["192.168.0.0/16"])

    # ---- Signature engine ----
    rules_file: Optional[str] = None

    # ---- Anomaly ----
    anomaly_enabled: bool = True

    # ---- Store ----
    store_ring_size: int = 10000
    store_dedup_window: float = 5.0
    store_retention: float = 3600.0
    events_jsonl_path: Optional[str] = None

    # ---- Correlation ----
    correlation_enabled: bool = True

    # ---- Alerting ----
    alerting_enabled: bool = True
    alerting_dedup_window: float = 300.0
    alerts_jsonl_path: Optional[str] = None
    alerting_console: bool = True
    alerting_slack_mock: bool = True
    alerting_email_mock: bool = True
    alerting_syslog_mock: bool = True

    # ---- Response ----
    response_enabled: bool = True
    response_dry_run: bool = True
    response_min_severity: str = "CRITICAL"
    response_block_ttl: float = 600.0
    response_max_per_minute: int = 20
    response_max_total: int = 1000
    response_allowlist: List[str] = field(default_factory=list)

    # ---- Runtime ----
    log_level: str = "INFO"
    stats_interval_sec: float = 60.0

    # ---- Loading ----

    @classmethod
    def from_dict(cls, data: dict) -> "Config":
        valid = {f.name for f in fields(cls)}
        unknown = set(data) - valid
        if unknown:
            raise ValueError(f"Unknown config keys: {sorted(unknown)}")
        return cls(**data)

    @classmethod
    def from_yaml(cls, path: str) -> "Config":
        """Loads config from a YAML file. Requires pyyaml."""
        import yaml
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        return cls.from_dict(data)

    def to_dict(self) -> dict:
        return {f.name: getattr(self, f.name) for f in fields(self)}


def load_config(path: Optional[str] = None, **overrides) -> Config:
    """
    Loads config: YAML (if path given) + overrides (non-None).
    Overrides are usually CLI arguments.
    """
    cfg = Config.from_yaml(path) if path else Config()
    for k, v in overrides.items():
        if v is not None and hasattr(cfg, k):
            setattr(cfg, k, v)
    return cfg
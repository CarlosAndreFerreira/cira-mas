"""Typed records shared by the loader, the baselines and the metrics.

Everything a system under test may see lives in `Alert`. Everything it must
not see lives in `GoldStep` / `Incident.gold_*`. Keeping the two apart in the
types is what stops ground truth leaking into a prompt.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime

_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")


def is_technique_id(value: str) -> bool:
    return bool(_TECH.match(value))


def parent(technique: str) -> str:
    """T1059.004 -> T1059; T1059 -> T1059."""
    return technique.split(".", 1)[0]


@dataclass(frozen=True)
class Alert:
    """One IDS alert, as the system under test receives it."""

    alert_id: str
    timestamp: datetime
    host: str
    source: str  # "wazuh" | "suricata"
    rule_id: str
    description: str
    severity: int  # OCSF severity_id: 1 informational .. 5 critical
    # ATT&CK IDs attached by the detection rule itself. This is detector
    # output, not ground truth, so a system may use it.
    rule_techniques: tuple[str, ...] = ()
    raw: str = ""
    origin: str = ""  # log the detector read, e.g. /var/log/auth.log
    groups: tuple[str, ...] = ()  # detector rule groups / category
    # (kind, value) pairs: src_ip, dst_ip, src_port, dst_port, proto, url,
    # http_method, http_status, user_agent, user, process, cmd, file
    entities: tuple[tuple[str, str], ...] = ()

    def entity(self, kind: str) -> str | None:
        return next((v for k, v in self.entities if k == kind), None)


@dataclass(frozen=True)
class GoldStep:
    """One labelled attacker action. Never shown to a system under test."""

    step_id: str
    start: datetime
    techniques: frozenset[str]
    tactics: frozenset[str]
    command: str = ""


@dataclass
class Incident:
    incident_id: str  # e.g. "1_pwnkit_sshkey"
    family: str  # scenario number; variants of one family are not independent
    gold_steps: list[GoldStep]
    alerts: list[Alert] = field(default_factory=list)

    @property
    def gold_techniques(self) -> frozenset[str]:
        return frozenset(t for s in self.gold_steps for t in s.techniques)

    @property
    def gold_initial_access(self) -> frozenset[str]:
        """Techniques of the first step labelled with the initial-access tactic.

        Empty when the run starts after the foothold (some CAM-LDS scenarios
        do); such incidents are excluded from initial-access accuracy rather
        than counted as wrong.
        """
        for step in self.gold_steps:
            if "initial-access" in step.tactics:
                return step.techniques
        return frozenset()


@dataclass
class ChainLink:
    technique: str
    evidence: tuple[str, ...] = ()  # alert_ids that support this link


@dataclass
class Prediction:
    incident_id: str
    chain: list[ChainLink]
    initial_access: str | None = None
    escalated: bool = False  # system declined to answer and handed to the analyst

    def techniques(self) -> list[str]:
        return [link.technique for link in self.chain]

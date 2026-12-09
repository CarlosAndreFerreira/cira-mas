"""CAM-LDS loader (Landauer et al., 2026; Zenodo 10.5281/zenodo.18861762).

Gold labels come from `labels.json` and `attack_times.csv` of the authors'
repository. Alerts come from the per-run zip archives (Wazuh `alerts.json`,
Suricata `eve.json`), read in place without extracting.

The archives are untrusted input: nothing in them is executed, and members
are selected by name and parsed as JSON lines only.
"""
from __future__ import annotations

import csv
import json
import zipfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator

from .schema import Alert, GoldStep, Incident, is_technique_id

PRE = timedelta(seconds=60)
POST = timedelta(seconds=120)


def _family(incident_id: str) -> str:
    return incident_id.split("_", 1)[0]


def _ts(value: str) -> datetime:
    # "2026-01-21T09:52:47.749+0000" -> aware UTC
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc)


def load_gold(labels_path: Path, times_path: Path | None = None) -> dict[str, Incident]:
    labels = json.loads(Path(labels_path).read_text(encoding="utf-8"))

    times: dict[tuple[str, str], float] = {}
    if times_path and Path(times_path).exists():
        with open(times_path, encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh, delimiter=";"):
                times[(row["scenario"], row["event_id"])] = float(row["start"])

    steps: dict[str, list[GoldStep]] = defaultdict(list)
    for key, rec in labels.items():
        sv, eid = rec["scenario_variant"], str(rec["event_id"])
        meta = rec.get("metadata") or {}
        techniques = frozenset(t for t in meta if is_technique_id(t))
        if not techniques:
            continue
        if (sv, eid) in times:
            start = datetime.fromtimestamp(times[(sv, eid)], tz=timezone.utc)
        else:  # AttackMate clock is UTC, written without an offset
            start = datetime.fromisoformat(rec["attackmate"]["start-datetime"]).replace(tzinfo=timezone.utc)
        steps[sv].append(
            GoldStep(
                step_id=key,
                start=start,
                techniques=techniques,
                tactics=frozenset(t for m in meta.values() for t in m.get("tactics", [])),
                command=rec["attackmate"].get("cmd") or "",
            )
        )

    incidents = {}
    for sv, items in steps.items():
        # Order by time, not event_id: in some variants the ids do not follow
        # execution order.
        items.sort(key=lambda s: s.start)
        incidents[sv] = Incident(incident_id=sv, family=_family(sv), gold_steps=items)
    return incidents


def tactic_map(labels_path: Path) -> dict[str, frozenset[str]]:
    """technique -> tactics, as far as the dataset labels cover it.

    Only covers techniques that appear in CAM-LDS. Replace with the ATT&CK
    STIX bundle once the knowledge graph exists (phase 1).
    """
    labels = json.loads(Path(labels_path).read_text(encoding="utf-8"))
    out: dict[str, set[str]] = defaultdict(set)
    for rec in labels.values():
        for tech, meta in (rec.get("metadata") or {}).items():
            out[tech].update(meta.get("tactics", []))
    return {k: frozenset(v) for k, v in out.items()}


WAZUH_SEVERITY = ((3, 1), (6, 2), (11, 3), (14, 4))  # level <= n -> OCSF id; 15 -> 5
SURICATA_SEVERITY = {1: 4, 2: 3, 3: 2}  # priority 1 is the most severe


def _wazuh_severity(level: int) -> int:
    return next((sid for top, sid in WAZUH_SEVERITY if level <= top), 5)


def _pairs(*items: tuple[str, object]) -> tuple[tuple[str, str], ...]:
    return tuple((k, str(v)) for k, v in items if v not in (None, "", "-"))


def _suricata_alert(rec: dict, host: str) -> Alert:
    """One Suricata EVE alert. The id is built from the event itself so the
    same alert read from eve.json and from Wazuh's copy of it collapses."""
    sig, http = rec["alert"], rec.get("http") or {}
    sid = int(sig["signature_id"])
    return Alert(
        alert_id=f"suri:{rec.get('flow_id')}:{sid}:{rec['timestamp']}:{rec.get('tx_id', '')}",
        timestamp=_ts(rec["timestamp"]),
        host=host,
        source="suricata",
        rule_id=str(sid),
        description=str(sig.get("signature", "")),
        severity=SURICATA_SEVERITY.get(int(sig.get("severity", 3)), 2),
        raw=f"{rec.get('src_ip')}:{rec.get('src_port')} -> {rec.get('dest_ip')}:{rec.get('dest_port')} "
            f"{rec.get('proto')} {http.get('http_method', '')} {http.get('url', '')}".strip()[:2000],
        origin="suricata/eve.json",
        groups=(str(sig["category"]),) if sig.get("category") else (),
        entities=_pairs(
            ("src_ip", rec.get("src_ip")), ("src_port", rec.get("src_port")),
            ("dst_ip", rec.get("dest_ip")), ("dst_port", rec.get("dest_port")),
            ("proto", rec.get("proto")), ("url", http.get("url")),
            ("http_method", http.get("http_method")), ("http_status", http.get("status")),
            ("user_agent", http.get("http_user_agent")),
        ),
    )


def _wazuh_alert(rec: dict) -> Alert:
    rule, data = rec["rule"], rec.get("data") or {}
    host = rec.get("agent", {}).get("name", "?")
    if isinstance(data.get("alert"), dict) and "signature_id" in data["alert"]:
        return _suricata_alert(data, host)  # Wazuh re-reporting a Suricata alert
    audit = data.get("audit") if isinstance(data.get("audit"), dict) else {}
    web = rec.get("decoder", {}).get("name") == "web-accesslog"
    return Alert(
        alert_id=f"wazuh:{rec['id']}",
        timestamp=_ts(rec["timestamp"]),
        host=host,
        source="wazuh",
        rule_id=str(rule.get("id", "")),
        description=str(rule.get("description", "")),
        severity=_wazuh_severity(int(rule.get("level", 0))),
        rule_techniques=tuple(t for t in rule.get("mitre", {}).get("id", []) if is_technique_id(t)),
        raw=str(rec.get("full_log", ""))[:2000],
        origin=str(rec.get("location", "")),
        groups=tuple(str(g) for g in rule.get("groups", [])),
        entities=_pairs(
            ("src_ip", data.get("srcip")), ("dst_ip", data.get("dstip")),
            ("url", data.get("url")),
            ("http_method", data.get("protocol") if web else None),
            ("http_status", data.get("id") if web else None),
            ("user", data.get("dstuser") or data.get("srcuser")),
            ("process", audit.get("exe")), ("cmd", audit.get("command")),
            ("file", (rec.get("syscheck") or {}).get("path")),
        ),
    )


def _wazuh(zf: zipfile.ZipFile, member: str) -> Iterator[Alert]:
    with zf.open(member) as fh:
        for line in fh:
            try:
                yield _wazuh_alert(json.loads(line))
            except (ValueError, KeyError, TypeError):
                continue


def _suricata(zf: zipfile.ZipFile, member: str, host: str) -> Iterator[Alert]:
    with zf.open(member) as fh:
        for line in fh:
            if b'"event_type":"alert"' not in line and b'"event_type": "alert"' not in line:
                continue
            try:
                yield _suricata_alert(json.loads(line), host)
            except (ValueError, KeyError, TypeError):
                continue


def load_alerts(archive: Path, incident: Incident) -> list[Alert]:
    """Alerts inside the attack window, time-ordered.

    Alerts before the first step (boot noise) and long after the last are
    dropped. The window comes from ground truth, which a deployed system
    would not have; it stands in for the alert-correlation stage and must be
    replaced by it in phase 2.
    """
    lo = incident.gold_steps[0].start - PRE
    hi = incident.gold_steps[-1].start + POST
    alerts: list[Alert] = []
    with zipfile.ZipFile(archive) as zf:
        for name in zf.namelist():
            parts = name.split("/")
            if len(parts) < 3 or parts[1] == "attacker":
                continue
            if name.endswith("/logs/alerts/alerts.json"):
                alerts.extend(_wazuh(zf, name))
            elif name.endswith("/suricata/eve.json"):
                alerts.extend(_suricata(zf, name, parts[1]))
    unique: dict[str, Alert] = {}
    for a in alerts:
        if lo <= a.timestamp <= hi:
            unique.setdefault(a.alert_id, a)  # same event seen through two paths
    return sorted(unique.values(), key=lambda a: (a.timestamp, a.alert_id))


def load_incidents(data_dir: Path, with_alerts: bool = True) -> dict[str, Incident]:
    """Incidents with gold labels; alerts attached where the archive exists."""
    data_dir = Path(data_dir)
    incidents = load_gold(data_dir / "labels.json", data_dir / "attack_times.csv")
    if with_alerts:
        for inc in incidents.values():
            archive = data_dir / "raw" / f"scenario_{inc.incident_id}.zip"
            if archive.exists():
                inc.alerts = load_alerts(archive, inc)
    return incidents

"""Alert -> OCSF Detection Finding (class 2004).

Field names are checked in the tests against a snapshot of the published
schema (tests/fixtures/ocsf_1_10_0.json). No model is involved: this is a
fixed mapping, so the same alert always yields the same record.
"""
from __future__ import annotations

import posixpath

from .schema import Alert, parent

OCSF_VERSION = "1.10.0"
SEVERITY = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
PRODUCT = {"wazuh": ("Wazuh", "Wazuh Inc."), "suricata": ("Suricata", "OISF")}

# entity kind -> (path inside the finding, observable type_id, caption)
OBSERVABLE = {
    "src_ip": ("evidences.src_endpoint.ip", 2, "IP Address"),
    "dst_ip": ("evidences.dst_endpoint.ip", 2, "IP Address"),
    "url": ("evidences.url.url_string", 6, "URL String"),
    "user": ("evidences.user.name", 4, "User Name"),
    "process": ("evidences.process.name", 9, "Process Name"),
    "cmd": ("evidences.process.cmd_line", 13, "Command Line"),
    "file": ("evidences.file.path", 45, "File Path"),
    "user_agent": ("evidences.http_request.user_agent", 16, "HTTP User-Agent"),
}


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _attack(technique: str) -> dict:
    out = {"technique": {"uid": parent(technique)}}
    if "." in technique:
        out["sub_technique"] = {"uid": technique}
    return out


def _evidence(alert: Alert) -> dict:
    e, ev = alert.entity, {}
    for side, ip, port in (("src_endpoint", "src_ip", "src_port"), ("dst_endpoint", "dst_ip", "dst_port")):
        endpoint = {k: v for k, v in (("ip", e(ip)), ("port", _int(e(port)))) if v is not None}
        if endpoint:
            ev[side] = endpoint
    if e("proto"):
        ev["connection_info"] = {"direction_id": 0, "protocol_name": e("proto").lower()}
    if e("url"):
        ev["url"] = {"url_string": e("url")}
    request = {k: v for k, v in (("http_method", e("http_method")), ("user_agent", e("user_agent"))) if v}
    if request:
        ev["http_request"] = request
    if e("user"):
        ev["user"] = {"name": e("user")}
    process = {k: v for k, v in (("name", e("process")), ("cmd_line", e("cmd"))) if v}
    if process:
        ev["process"] = process
    if e("file"):
        ev["file"] = {"name": posixpath.basename(e("file")) or e("file"), "path": e("file"), "type_id": 0}
    return ev


def to_ocsf(alert: Alert) -> dict:
    name, vendor = PRODUCT[alert.source]
    finding = {
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "category_uid": 2,
        "category_name": "Findings",
        "activity_id": 1,
        "type_uid": 200401,
        "time": int(alert.timestamp.timestamp() * 1000),
        "severity_id": alert.severity,
        "severity": SEVERITY.get(alert.severity, "Unknown"),
        "status_id": 1,
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": name, "vendor_name": vendor},
            "uid": alert.alert_id,
            "log_name": alert.origin,
        },
        "finding_info": {
            "uid": alert.alert_id,
            "title": alert.description,
            "analytic": {"uid": alert.rule_id, "name": alert.description, "type_id": 1, "type": "Rule"},
        },
        "device": {"hostname": alert.host, "type_id": 0},
        "raw_data": alert.raw,
    }
    if alert.groups:
        finding["finding_info"]["types"] = list(alert.groups)
    if alert.rule_techniques:
        finding["finding_info"]["attacks"] = [_attack(t) for t in alert.rule_techniques]
    evidence = _evidence(alert)
    if evidence:
        finding["evidences"] = [evidence]
    observables = [
        {"name": OBSERVABLE[k][0], "type_id": OBSERVABLE[k][1], "type": OBSERVABLE[k][2], "value": v}
        for k, v in alert.entities if k in OBSERVABLE
    ]
    if observables:
        finding["observables"] = observables
    return finding


def validate(finding: dict, schema: dict) -> list[str]:
    """Errors for unknown attribute names and missing required ones, checked
    recursively against a schema snapshot. Does not check value types."""
    errors: list[str] = []

    def check(obj: dict, spec: dict, path: str) -> None:
        for key in spec["required"]:
            if key not in obj:
                errors.append(f"{path}: missing required '{key}'")
        for key, value in obj.items():
            if key not in spec["attributes"]:
                errors.append(f"{path}: unknown attribute '{key}'")
                continue
            child = schema["objects"].get(spec["objects"].get(key, ""))
            if child:
                for item in value if isinstance(value, list) else [value]:
                    if isinstance(item, dict):
                        check(item, child, f"{path}.{key}")

    check(finding, schema["detection_finding"], "finding")
    return errors

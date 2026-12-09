import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from cira_mas import camlds, ocsf
from cira_mas.ingest import build_cards, closure_reason, ingest
from cira_mas.ingest_report import step_coverage
from cira_mas.ledger import Ledger
from cira_mas.schema import Alert, GoldStep, Incident

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = json.loads((ROOT / "tests" / "fixtures" / "ocsf_1_10_0.json").read_text(encoding="utf-8"))
T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

WAZUH = {"timestamp": "2025-09-17T13:40:00.100+0000", "id": "1.2",
         "rule": {"level": 10, "description": "Multiple web server 400 error codes from same source ip.",
                  "id": "31151", "groups": ["web", "accesslog"], "mitre": {"id": ["T1595.002"]}},
         "agent": {"name": "videoserver"}, "decoder": {"name": "web-accesslog"},
         "location": "/var/www/default/log/access.log", "full_log": "GET /x 404",
         "data": {"srcip": "192.42.1.174", "url": "/x", "protocol": "GET", "id": "404"}}
EVE = {"timestamp": "2025-09-17T13:41:00.000001+0000", "flow_id": 7, "event_type": "alert",
       "src_ip": "192.42.1.174", "src_port": 4444, "dest_ip": "172.17.100.121", "dest_port": 80, "proto": "TCP",
       "alert": {"signature_id": 2009714, "signature": "ET WEB_SERVER Script tag in URI", "severity": 1,
                 "category": "Web Application Attack"},
       "http": {"url": "/?q=<script>", "http_method": "GET", "status": 200, "http_user_agent": "nikto"}}


def mk(i, rule="r", source="wazuh", host="h", origin="/var/log/auth.log", groups=(), sev=3, techs=()):
    return Alert(f"a{i}", T0 + timedelta(seconds=i), host, source, rule, "d", sev, tuple(techs), f"raw{i}",
                 origin, tuple(groups), (("src_ip", f"10.0.0.{i % 3}"),))


def test_wazuh_fields():
    a = camlds._wazuh_alert(WAZUH)
    assert (a.source, a.host, a.rule_id, a.severity) == ("wazuh", "videoserver", "31151", 3)
    assert a.rule_techniques == ("T1595.002",)
    assert a.entity("src_ip") == "192.42.1.174"
    assert a.entity("http_method") == "GET" and a.entity("http_status") == "404"


def test_suricata_seen_twice_has_one_id():
    direct = camlds._suricata_alert(EVE, "inetfw")
    wrapped = camlds._wazuh_alert({**WAZUH, "rule": {"level": 3, "description": "Suricata: Alert", "id": "86601"},
                                   "agent": {"name": "inetfw"}, "data": EVE})
    assert direct.alert_id == wrapped.alert_id
    assert wrapped.source == "suricata" and wrapped.rule_id == "2009714" and wrapped.severity == 4
    assert direct.entity("dst_port") == "80" and direct.entity("user_agent") == "nikto"


@pytest.mark.parametrize("alert", [
    camlds._wazuh_alert(WAZUH),
    camlds._suricata_alert(EVE, "inetfw"),
    mk(1),
    Alert("x", T0, "h", "wazuh", "1", "d", 2,
          entities=(("file", "/etc/passwd"), ("user", "root"), ("process", "/bin/sh"), ("cmd", "id"))),
])
def test_ocsf_is_schema_valid(alert):
    finding = ocsf.to_ocsf(alert)
    assert ocsf.validate(finding, SCHEMA) == []
    assert finding["class_uid"] == 2004 and finding["type_uid"] == 200401
    assert finding["time"] == int(alert.timestamp.timestamp() * 1000)


def test_ocsf_content():
    f = ocsf.to_ocsf(camlds._wazuh_alert(WAZUH))
    assert f["finding_info"]["attacks"] == [{"technique": {"uid": "T1595"}, "sub_technique": {"uid": "T1595.002"}}]
    assert f["evidences"][0]["src_endpoint"] == {"ip": "192.42.1.174"}
    assert {"name": "evidences.src_endpoint.ip", "type_id": 2, "type": "IP Address",
            "value": "192.42.1.174"} in f["observables"]
    g = ocsf.to_ocsf(camlds._suricata_alert(EVE, "inetfw"))
    assert g["evidences"][0]["dst_endpoint"] == {"ip": "172.17.100.121", "port": 80}
    assert g["severity"] == "High"


def test_validator_catches_errors():
    f = ocsf.to_ocsf(mk(1))
    f["bogus"] = 1
    f["finding_info"]["analytic"]["nope"] = 1
    del f["metadata"]["product"]
    errs = ocsf.validate(f, SCHEMA)
    assert len(errs) == 3
    assert any("bogus" in e for e in errs) and any("product" in e for e in errs)


def test_closure_rules():
    assert closure_reason(mk(1, origin="/var/log/suricata/fast.log")) == "ids_copy"
    assert closure_reason(mk(1, source="suricata", rule="2210059")) == "suricata_engine_event"
    assert closure_reason(mk(1, source="suricata", rule="2009714")) is None
    assert closure_reason(mk(1, origin="sca", groups=("sca",))) == "config_assessment"
    assert closure_reason(mk(1, origin="wazuh-agent")) == "monitoring_health"
    assert closure_reason(mk(1, sev=1)) is None  # low severity alone never closes


def test_cards_group_and_split_on_gap():
    alerts = [mk(i) for i in range(10)] + [mk(1000 + i) for i in range(4)] + [mk(5, rule="other", techs=["T1190"])]
    cards = build_cards(alerts)
    assert [c.count for c in cards] == [10, 1, 4]
    assert sum(c.count for c in cards) == len(alerts)
    assert cards[0].first == T0 and len(cards[0].samples) == 3
    assert dict(cards[0].entities["src_ip"])["10.0.0.0"] == 4
    assert cards[1].techniques == ("T1190",)
    assert len({c.card_id for c in cards}) == 3
    assert [c.card_id for c in build_cards(list(reversed(alerts)))] == [c.card_id for c in cards]


def test_ingest_writes_ledger(tmp_path):
    inc = Incident("i", "f", [GoldStep("s", T0, frozenset({"T1190"}), frozenset())],
                   [mk(1), mk(2), mk(3, source="suricata", rule="2210059")])
    ledger = Ledger(tmp_path / "l.jsonl")
    res = ingest(inc, ledger)
    assert res.closed == {"suricata_engine_event": 1}
    assert len(res.open_alerts) == 2 and len(res.closed_alerts) == 1
    assert [e["kind"] for e in ledger.entries()] == ["ingest.summary", "ingest.card"]
    assert ledger.verify()[0]


def test_ledger_detects_tampering(tmp_path):
    path = tmp_path / "l.jsonl"
    ledger = Ledger(path)
    for i in range(3):
        ledger.append("k", {"i": i}, T0)
    assert Ledger(path).append("k", {"i": 3}, T0)["seq"] == 3  # reopening continues the chain
    assert Ledger(path).verify() == (True, "4 entries")
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([lines[0], lines[1].replace('"i": 1', '"i": 9'), *lines[2:]]) + "\n", encoding="utf-8")
    assert Ledger(path).verify() == (False, "content changed at seq 1")
    path.write_text("\n".join([lines[0], *lines[2:]]) + "\n", encoding="utf-8")
    assert not Ledger(path).verify()[0]


def test_step_coverage():
    steps = [GoldStep(f"s{i}", T0 + timedelta(seconds=10 * i), frozenset({"T1190"}), frozenset()) for i in range(4)]
    inc = Incident("i", "f", steps)
    assert step_coverage(inc, [mk(1), mk(2), mk(35)]) == 0.5
    assert step_coverage(inc, []) == 0.0


@pytest.mark.skipif(not (ROOT / "data/camlds/raw/scenario_4.zip").exists(), reason="scenario 4 archive missing")
def test_real_run_is_valid_and_conserved():
    inc = camlds.load_gold(ROOT / "data/camlds/labels.json", ROOT / "data/camlds/attack_times.csv")["4"]
    inc.alerts = camlds.load_alerts(ROOT / "data/camlds/raw/scenario_4.zip", inc)
    res = ingest(inc)
    assert all(ocsf.validate(ocsf.to_ocsf(a), SCHEMA) == [] for a in inc.alerts)
    assert sum(c.count for c in res.cards) + res.n_closed == len(inc.alerts)

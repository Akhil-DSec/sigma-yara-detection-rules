"""Tests for the Sigma rules: structure, required fields, and SPL conversion."""

from pathlib import Path

import pytest
import yaml

from src.sigma_tools import (
    SIGMA_DIR,
    SPL_DIR,
    convert_sigma_to_spl,
    iter_sigma_docs,
    sigma_rule_files,
    validate_all_sigma,
)

EXPECTED_FILES = {
    "ssh_brute_force.yml",
    "port_scan.yml",
    "beaconing.yml",
    "dns_tunneling.yml",
    "credential_stuffing.yml",
    "suspicious_powershell.yml",
    "impossible_travel.yml",
}

EXPECTED_TITLES = {
    "ssh_brute_force.yml": "Brute-Force SSH Authentication",
    "port_scan.yml": "TCP Port Scan",
    "beaconing.yml": "Beaconing to External Host",
    "dns_tunneling.yml": "DNS Tunneling via Long Queries",
    "credential_stuffing.yml": "Credential Stuffing Against Web Login",
    "suspicious_powershell.yml": "Suspicious PowerShell Execution",
    "impossible_travel.yml": "Impossible Travel - Login from Unusual Geography",
}

EXPECTED_TECHNIQUES = {
    "ssh_brute_force.yml": "attack.t1110.001",
    "port_scan.yml": "attack.t1595.001",
    "beaconing.yml": "attack.t1071.001",
    "dns_tunneling.yml": "attack.t1071.004",
    "credential_stuffing.yml": "attack.t1110.004",
    "suspicious_powershell.yml": "attack.t1059.001",
    "impossible_travel.yml": "attack.t1078",
}


def detection_docs():
    for path in sigma_rule_files():
        for doc in iter_sigma_docs(path):
            if "detection" in doc:
                yield path.name, doc


def correlation_docs():
    for path in sigma_rule_files():
        for doc in iter_sigma_docs(path):
            if "correlation" in doc and "detection" not in doc:
                yield path.name, doc


def test_all_expected_sigma_files_present():
    present = {p.name for p in sigma_rule_files()}
    assert present == EXPECTED_FILES


def test_sigma_files_parse_as_yaml():
    for path in sigma_rule_files():
        docs = iter_sigma_docs(path)
        assert docs, f"{path.name} has no YAML documents"


def test_detection_rule_titles():
    titles = {name: doc["title"] for name, doc in detection_docs()}
    assert titles == EXPECTED_TITLES


def test_detection_rules_have_valid_uuids():
    import uuid

    for name, doc in detection_docs():
        uuid.UUID(str(doc["id"]))  # raises ValueError on a bad id


def test_detection_rules_have_mitre_technique_tags():
    for name, doc in detection_docs():
        assert EXPECTED_TECHNIQUES[name] in doc["tags"], name


def test_detection_rules_have_required_fields():
    required = (
        "title", "id", "status", "level", "tags", "logsource",
        "detection", "falsepositives", "author", "date",
    )
    for name, doc in detection_docs():
        for field in required:
            assert field in doc and doc[field] not in (None, "", []), \
                f"{name} missing {field}"
        assert doc["author"] == "Akhil Reddy"


def test_validator_reports_no_errors():
    results = validate_all_sigma()
    assert len(results) == 7
    for name, errors in results.items():
        assert errors == [], f"{name}: {errors}"


def test_five_count_rules_have_correlation_documents():
    names = {name for name, _ in correlation_docs()}
    assert names == {
        "ssh_brute_force.yml",
        "port_scan.yml",
        "beaconing.yml",
        "dns_tunneling.yml",
        "credential_stuffing.yml",
    }


def test_correlation_rules_reference_existing_detection_ids():
    detection_ids = {doc["id"] for _, doc in detection_docs()}
    for name, doc in correlation_docs():
        for ref in doc["correlation"]["rules"]:
            assert ref in detection_ids, f"{name} references unknown rule {ref}"


def test_correlation_rules_have_timespan_and_threshold():
    for name, doc in correlation_docs():
        corr = doc["correlation"]
        assert corr["timespan"]
        assert "gte" in corr["condition"]
        assert corr["condition"]["gte"] >= 5


def test_all_sigma_rules_convert_to_spl():
    conversions = convert_sigma_to_spl()
    assert len(conversions) == 7
    for name, spl in conversions.items():
        assert not spl.startswith("ERROR:"), f"{name}: {spl}"
        assert spl.strip(), f"{name} produced empty SPL"


def test_converted_spl_contains_expected_fields():
    conversions = convert_sigma_to_spl()
    assert 'event_type="auth"' in conversions["ssh_brute_force.yml"]
    assert "stats count as event_count" in conversions["ssh_brute_force.yml"]
    assert "stats dc(dst_port)" in conversions["port_scan.yml"]
    assert "stats dc(user)" in conversions["credential_stuffing.yml"]
    assert 'query_length>60' in conversions["dns_tunneling.yml"]
    assert "powershell.exe" in conversions["suspicious_powershell.yml"].lower()
    assert 'NOT src_ip="10.*"' in conversions["impossible_travel.yml"]


def test_spl_files_on_disk_match_conversion():
    conversions = convert_sigma_to_spl()
    for name, spl in conversions.items():
        out = SPL_DIR / f"{Path(name).stem}.spl"
        assert out.exists(), f"missing {out.name}"
        assert spl.strip() in out.read_text(encoding="utf-8")


def test_no_duplicate_sigma_ids():
    ids = [doc["id"] for _, doc in detection_docs()]
    ids += [doc["id"] for _, doc in correlation_docs()]
    assert len(ids) == len(set(ids)) == 12


def test_impossible_travel_documents_its_adaptation():
    for name, doc in detection_docs():
        if name == "impossible_travel.yml":
            assert "adapted" in doc["description"].lower()
            assert doc["status"] == "experimental"

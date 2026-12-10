"""Tests for the YARA rules against the synthetic fixtures."""

import yara

from src.sigma_tools import (
    EXPECTED_YARA,
    FIXTURES_DIR,
    YARA_DIR,
    run_yara_tests,
    yara_summary,
)

EXPECTED_RULE_FILES = {
    "cred_dumping.yar",
    "webshell.yar",
    "suspicious_powershell.yar",
    "dns_tunneling.yar",
}

EXPECTED_RULE_NAMES = {
    "cred_dumping.yar": "CredDumping_Tools",
    "webshell.yar": "Webshell_Common",
    "suspicious_powershell.yar": "Suspicious_PowerShell",
    "dns_tunneling.yar": "DNS_Tunneling_Indicators",
}


def test_all_expected_yara_files_present():
    present = {p.name for p in YARA_DIR.glob("*.yar")}
    assert present == EXPECTED_RULE_FILES


def test_yara_rules_compile():
    for path in sorted(YARA_DIR.glob("*.yar")):
        yara.compile(filepath=str(path))  # raises on a bad rule


def test_each_yara_rule_fires_on_its_malicious_fixture():
    matrix = run_yara_tests()
    for fixture, rule_file in EXPECTED_YARA.items():
        fired = matrix[fixture][rule_file]
        assert fired == [EXPECTED_RULE_NAMES[rule_file]], \
            f"{rule_file} on {fixture}: {fired}"


def test_no_yara_rule_fires_on_benign_fixtures():
    matrix = run_yara_tests()
    for fixture in sorted(FIXTURES_DIR.glob("benign_*")):
        for rule_file, fired in matrix[fixture.name].items():
            assert fired == [], f"{rule_file} fired on {fixture.name}: {fired}"


def test_no_cross_firing_between_malicious_fixtures():
    matrix = run_yara_tests()
    for fixture, expected_rule in EXPECTED_YARA.items():
        for rule_file, fired in matrix[fixture].items():
            if rule_file != expected_rule:
                assert fired == [], \
                    f"{rule_file} cross-fired on {fixture}: {fired}"


def test_yara_summary_counts():
    matrix = run_yara_tests()
    tp, fp, notes = yara_summary(matrix)
    assert tp == 4
    assert fp == 0
    assert notes == []


def test_yara_rules_carry_author_and_mitre_meta():
    for path in sorted(YARA_DIR.glob("*.yar")):
        text = path.read_text(encoding="utf-8")
        assert 'author = "Akhil Reddy"' in text
        assert "mitre_attack" in text

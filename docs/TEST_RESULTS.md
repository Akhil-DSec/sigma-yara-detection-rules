# Test Results — Sigma & YARA Detection Rules

Verified locally on 2026-12-09. All data is synthetic lab data.

## Environment

| Component | Version |
|---|---|
| Python | 3.12.3 |
| pySigma (`pysigma`) | 2.4.0 |
| pySigma Splunk backend (`pysigma-backend-splunk`) | 3.1.0 |
| yara-python | 4.5.4 |
| PyYAML | 6.0.4 |
| pytest | 9.2.0 |
| matplotlib | 3.11.2 |

## pytest

```
24 passed in 2.60s
```

- `tests/test_sigma_rules.py` — 15 tests: file inventory, YAML parsing,
  titles, UUID validity, MITRE technique tags, required fields, validator
  clean, correlation documents present, correlation references resolve,
  thresholds, SPL conversion, SPL content spot-checks, SPL files on disk,
  unique IDs (12 documents), impossible-travel adaptation documented.
- `tests/test_yara_rules.py` — 7 tests: file inventory, rules compile,
  each rule fires on its malicious fixture, no benign fixture fires,
  no cross-firing between malicious fixtures, summary counts, meta fields.
- `tests/test_validate.py` — 2 tests: CLI exits 0 with `RESULT: PASS`,
  `--write-spl` regenerates all 7 SPL files.

## Sigma validation + conversion (python -m src.validate)

```
== Sigma rule validation ==
  OK   beaconing.yml
  OK   credential_stuffing.yml
  OK   dns_tunneling.yml
  OK   impossible_travel.yml
  OK   port_scan.yml
  OK   ssh_brute_force.yml
  OK   suspicious_powershell.yml
  7/7 Sigma files valid

== Sigma -> Splunk SPL conversion (pySigma SplunkBackend) ==
  OK   beaconing.yml: 6 lines of SPL
  OK   credential_stuffing.yml: 6 lines of SPL
  OK   dns_tunneling.yml: 6 lines of SPL
  OK   impossible_travel.yml: 1 lines of SPL
  OK   port_scan.yml: 6 lines of SPL
  OK   ssh_brute_force.yml: 6 lines of SPL
  OK   suspicious_powershell.yml: 1 lines of SPL
  7/7 Sigma rules converted to SPL

== YARA rules vs synthetic fixtures (yara-python) ==
  benign_admin.ps1: no matches
  benign_dns.txt: no matches
  benign_notes.txt: no matches
  benign_web.php: no matches
  malicious_cred_dump.txt: {'cred_dumping.yar': ['CredDumping_Tools']}
  malicious_dns_tunnel.txt: {'dns_tunneling.yar': ['DNS_Tunneling_Indicators']}
  malicious_powershell.ps1: {'suspicious_powershell.yar': ['Suspicious_PowerShell']}
  malicious_webshell.php: {'webshell.yar': ['Webshell_Common']}
  True positives: 4/4  False positives: 0

== Summary ==
  Sigma files: 7 (7 files, 7 valid)
  SPL conversions: 7/7 succeeded
  YARA: 4/4 expected detections, 0 false positives
  RESULT: PASS
```

## Sigma -> SPL conversion detail

7 detection rules, 5 standalone correlation rules (12 Sigma documents
total in 7 files). All 7 files converted to SPL with 0 failures.

| Rule | SPL |
|---|---|
| Brute-Force SSH Authentication | `event_type="auth" action="failure" service="ssh"` + `bin _time span=5m` + `stats count as event_count by _time src_ip` + `search event_count >= 11` |
| TCP Port Scan | `event_type="network" action="deny"` + `stats dc(dst_port) as value_count by _time src_ip` + `search value_count >= 21` |
| Beaconing to External Host | `event_type="network" action="allow" bytes_out<=10240` + `stats count as event_count by _time src_ip dst_ip` + `search event_count >= 21` |
| DNS Tunneling via Long Queries | `event_type="dns" query_length>60` + `stats count as event_count by _time query_domain` + `search event_count >= 5` |
| Credential Stuffing Against Web Login | `event_type="auth" action="failure" service="web"` + `stats dc(user) as value_count by _time src_ip` + `search value_count >= 16` |
| Suspicious PowerShell Execution | `(Image="*\\powershell.exe" (CommandLine IN (...))) OR ...` (three selections ORed) |
| Impossible Travel | `event_type="auth" action="success" (geo IN ("*RU*", "*KP*", "*IR*", "*CN*", "*NG*")) NOT src_ip="10.*"` |

## YARA test matrix (yara-python 4.5.4)

| Fixture | CredDumping_Tools | Webshell_Common | Suspicious_PowerShell | DNS_Tunneling_Indicators |
|---|---|---|---|---|
| malicious_cred_dump.txt | **MATCH** | — | — | — |
| malicious_webshell.php | — | **MATCH** | — | — |
| malicious_powershell.ps1 | — | — | **MATCH** | — |
| malicious_dns_tunnel.txt | — | — | — | **MATCH** |
| benign_admin.ps1 | — | — | — | — |
| benign_web.php | — | — | — | — |
| benign_dns.txt | — | — | — | — |
| benign_notes.txt | — | — | — | — |

True positives 4/4, false positives 0/28 rule-fixture pairs, no
cross-firing between malicious fixtures.

## Issues found and fixed during validation

| Issue | Fix |
|---|---|
| pySigma 2.x dropped the legacy `count() by` pipe syntax in conditions | Count rules rewritten as Sigma correlations (`event_count` / `value_count`) |
| pySigma 2.x has no in-rule correlation; `correlation.rules` references other rules by UUID/name | Each count rule file holds two YAML documents: detection rule + standalone correlation rule referencing it by UUID |
| `value_count` correlation requires the counted field inside the condition block | Moved `field: dst_port` / `field: user` into `condition` (`gte` + `field`) |
| Correlation descriptions contained unquoted `"` and `: `, breaking YAML parsing | Descriptions quoted |
| Splunk backend renders `src_ip\|cidr` as a literal string match (`src_ip="10.0.0.0/8"`), which never matches a real IP | Filter changed to `src_ip\|startswith: '10.'`, which converts to a working `NOT src_ip="10.*"` prefix match |
| `SigmaCollection.load_from_yaml` and `pysigma.backends.splunk` do not exist in the installed versions | Correct API is `SigmaCollection.from_yaml` + `sigma.backends.splunk.SplunkBackend` |

## Not tested here

- The generated SPL has not been run against a live Splunk instance; it
  is validated for conversion success and content only.
- YARA rules were tested against 8 synthetic fixtures only, not against
  real malware samples or production file shares.
- Sigma rules were validated statically and converted, not run against
  production logs.

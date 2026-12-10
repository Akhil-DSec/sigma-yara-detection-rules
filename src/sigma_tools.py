"""Sigma & YARA Detection Rules — shared validation and conversion helpers."""

from __future__ import annotations

import uuid
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SIGMA_DIR = ROOT / "rules" / "sigma"
SPL_DIR = ROOT / "rules" / "sigma-spl"
YARA_DIR = ROOT / "rules" / "yara"
FIXTURES_DIR = ROOT / "tests" / "fixtures"

DETECTION_REQUIRED = (
    "title",
    "id",
    "status",
    "level",
    "tags",
    "logsource",
    "detection",
    "falsepositives",
    "author",
    "date",
)
CORRELATION_REQUIRED = ("title", "id", "status", "author", "date", "correlation")


def iter_sigma_docs(path: Path) -> list[dict]:
    """Parse every YAML document in a Sigma rule file."""
    with path.open(encoding="utf-8") as fh:
        return [doc for doc in yaml.safe_load_all(fh) if doc]


def sigma_rule_files() -> list[Path]:
    return sorted(SIGMA_DIR.glob("*.yml"))


def validate_sigma_doc(doc: dict) -> list[str]:
    """Return a list of validation errors for one Sigma document.

    Detection rules must carry the full field set; correlation rules
    (documents with a ``correlation`` block and no ``detection`` block)
    are validated against the lighter correlation field set.
    """
    errors: list[str] = []
    is_correlation = "correlation" in doc and "detection" not in doc
    required = CORRELATION_REQUIRED if is_correlation else DETECTION_REQUIRED
    for field in required:
        if field not in doc or doc[field] in (None, "", []):
            errors.append(f"missing required field: {field}")
    if "id" in doc:
        try:
            uuid.UUID(str(doc["id"]))
        except (ValueError, AttributeError):
            errors.append(f"invalid UUID in id: {doc['id']!r}")
    if not is_correlation:
        tags = doc.get("tags") or []
        if not any(str(t).startswith("attack.") for t in tags):
            errors.append("no MITRE ATT&CK tag (attack.*) in tags")
        if doc.get("author") != "Akhil Reddy":
            errors.append(f"unexpected author: {doc.get('author')!r}")
        if "detection" in doc and "condition" not in doc["detection"]:
            errors.append("detection block has no condition")
    else:
        corr = doc.get("correlation") or {}
        for field in ("type", "rules", "timespan", "condition"):
            if field not in corr:
                errors.append(f"correlation block missing field: {field}")
    return errors


def validate_all_sigma() -> dict[str, list[str]]:
    """Validate every Sigma file; return {filename: [errors]} (empty = clean)."""
    results: dict[str, list[str]] = {}
    for path in sigma_rule_files():
        errors: list[str] = []
        try:
            docs = iter_sigma_docs(path)
        except yaml.YAMLError as exc:
            results[path.name] = [f"YAML parse error: {exc}"]
            continue
        if not docs:
            errors.append("file contains no YAML documents")
        for doc in docs:
            errors.extend(validate_sigma_doc(doc))
        results[path.name] = errors
    return results


def convert_sigma_to_spl() -> dict[str, str]:
    """Convert every Sigma file to SPL; return {filename: spl or error}.

    Uses pySigma with the Splunk backend. A file may hold two YAML
    documents (detection rule + correlation rule); the backend returns
    one query per document, joined in file order.
    """
    from sigma.backends.splunk import SplunkBackend
    from sigma.collection import SigmaCollection

    backend = SplunkBackend()
    results: dict[str, str] = {}
    for path in sigma_rule_files():
        try:
            collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
            result = backend.convert(collection)
            if isinstance(result, list):
                spl = "\n\n".join(str(q) for q in result)
            else:
                spl = str(result)
            results[path.name] = spl
        except Exception as exc:  # noqa: BLE001 - surfaced in the report
            results[path.name] = f"ERROR: {type(exc).__name__}: {exc}"
    return results


def run_yara_tests() -> dict[str, dict[str, list[str]]]:
    """Compile every YARA rule and match it against every fixture.

    Returns {fixture_name: {rule_file: [matched rule names]}}.
    """
    import yara

    rules = yara.compile(
        filepaths={p.stem: str(p) for p in sorted(YARA_DIR.glob("*.yar"))}
    )
    matrix: dict[str, dict[str, list[str]]] = {}
    for fixture in sorted(FIXTURES_DIR.iterdir()):
        if not fixture.is_file():
            continue
        matrix[fixture.name] = {}
        for rule_file in sorted(YARA_DIR.glob("*.yar")):
            single = yara.compile(filepath=str(rule_file))
            matches = single.match(str(fixture))
            matrix[fixture.name][rule_file.name] = [m.rule for m in matches]
    return matrix


# Expected outcome per fixture: {fixture: rule file expected to fire}.
EXPECTED_YARA: dict[str, str] = {
    "malicious_cred_dump.txt": "cred_dumping.yar",
    "malicious_webshell.php": "webshell.yar",
    "malicious_powershell.ps1": "suspicious_powershell.yar",
    "malicious_dns_tunnel.txt": "dns_tunneling.yar",
}


def yara_summary(matrix: dict[str, dict[str, list[str]]]) -> tuple[int, int, list[str]]:
    """Score the YARA matrix; return (true positives, false positives, notes)."""
    tp, fp = 0, 0
    notes: list[str] = []
    for fixture, expected_rule in EXPECTED_YARA.items():
        fired = matrix.get(fixture, {}).get(expected_rule, [])
        if fired:
            tp += 1
        else:
            notes.append(f"MISS: {expected_rule} did not fire on {fixture}")
    for fixture, per_rule in matrix.items():
        for rule_file, fired in per_rule.items():
            if not fired:
                continue
            if EXPECTED_YARA.get(fixture) != rule_file:
                fp += 1
                notes.append(f"FALSE POSITIVE: {rule_file} fired on {fixture}: {fired}")
    return tp, fp, notes

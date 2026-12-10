"""Validate all Sigma rules, convert them to SPL, and run the YARA tests.

Usage:
    python -m src.validate [--write-spl]

Without --write-spl the conversion is checked in memory only; with it,
the generated SPL is written to rules/sigma-spl/ (same output as
scripts/convert_sigma.py).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.sigma_tools import (  # noqa: E402
    EXPECTED_YARA,
    SPL_DIR,
    convert_sigma_to_spl,
    run_yara_tests,
    sigma_rule_files,
    validate_all_sigma,
    yara_summary,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-spl", action="store_true",
                        help="write generated SPL to rules/sigma-spl/")
    args = parser.parse_args()

    failures = 0

    # --- Sigma YAML validation -------------------------------------------
    print("== Sigma rule validation ==")
    validation = validate_all_sigma()
    n_docs = 0
    for name in sorted(validation):
        errors = validation[name]
        n_docs += 1
        if errors:
            failures += 1
            print(f"  FAIL {name}:")
            for err in errors:
                print(f"       - {err}")
        else:
            print(f"  OK   {name}")
    print(f"  {len(validation) - failures}/{len(validation)} Sigma files valid")

    # --- Sigma -> SPL conversion ------------------------------------------
    print("\n== Sigma -> Splunk SPL conversion (pySigma SplunkBackend) ==")
    conversions = convert_sigma_to_spl()
    converted = 0
    for name in sorted(conversions):
        spl = conversions[name]
        if spl.startswith("ERROR:"):
            failures += 1
            print(f"  FAIL {name}: {spl}")
            continue
        converted += 1
        print(f"  OK   {name}: {len(spl.splitlines())} lines of SPL")
        if args.write_spl:
            out = SPL_DIR / f"{Path(name).stem}.spl"
            out.write_text(
                f"// Converted from rules/sigma/{name}\n"
                f"// Backend: pySigma SplunkBackend (pysigma-backend-splunk)\n"
                f"{spl}\n",
                encoding="utf-8",
            )
    print(f"  {converted}/{len(conversions)} Sigma rules converted to SPL")

    # --- YARA tests ---------------------------------------------------------
    print("\n== YARA rules vs synthetic fixtures (yara-python) ==")
    matrix = run_yara_tests()
    for fixture in sorted(matrix):
        fired = {r: m for r, m in matrix[fixture].items() if m}
        if fired:
            print(f"  {fixture}: {fired}")
        else:
            print(f"  {fixture}: no matches")
    tp, fp, notes = yara_summary(matrix)
    for note in notes:
        print(f"  !! {note}")
        failures += 1
    print(f"  True positives: {tp}/{len(EXPECTED_YARA)}  "
          f"False positives: {fp}")

    # --- Summary ------------------------------------------------------------
    print("\n== Summary ==")
    print(f"  Sigma files: {len(sigma_rule_files())} "
          f"({sum(1 for _ in validation)} files, "
          f"{sum(len(v) == 0 for v in validation.values())} valid)")
    print(f"  SPL conversions: {converted}/{len(conversions)} succeeded")
    print(f"  YARA: {tp}/{len(EXPECTED_YARA)} expected detections, {fp} false positives")
    if failures:
        print(f"  RESULT: FAIL ({failures} problem(s))")
        return 1
    print("  RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())

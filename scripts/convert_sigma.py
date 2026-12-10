"""Convert every Sigma rule in rules/sigma/ to Splunk SPL.

Thin wrapper around src.sigma_tools.convert_sigma_to_spl; writes one
``.spl`` file per rule into ``rules/sigma-spl/``.

Usage:
    python scripts/convert_sigma.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.sigma_tools import SIGMA_DIR, SPL_DIR, convert_sigma_to_spl  # noqa: E402


def main() -> int:
    SPL_DIR.mkdir(parents=True, exist_ok=True)
    conversions = convert_sigma_to_spl()
    ok = failed = 0
    for name in sorted(conversions):
        spl = conversions[name]
        if spl.startswith("ERROR:"):
            print(f"FAIL  {name}: {spl}")
            failed += 1
            continue
        out = SPL_DIR / f"{Path(name).stem}.spl"
        first_doc = next(yaml.safe_load_all((SIGMA_DIR / name).read_text(encoding="utf-8")))
        out.write_text(
            f"// Converted from rules/sigma/{name}\n"
            f"// Rule: {first_doc.get('title', name)}\n"
            f"// Backend: pySigma SplunkBackend (pysigma-backend-splunk)\n"
            f"{spl}\n",
            encoding="utf-8",
        )
        print(f"OK    {name} -> {out.name}")
        ok += 1
    print(f"\nConverted {ok} of {ok + failed} Sigma rules to SPL ({failed} failed).")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

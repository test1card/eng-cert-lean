#!/usr/bin/env python3
"""Regenerate KTI2 Rev 3.4 and Rev 2 extracted evidence bundles and Lean 4 certificates
directly via the unified `engcert.pipeline.audit_case` entrypoint (zero manual transcription).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engcert.pipeline import audit_case


def main() -> int:
    cache_dir = ROOT / ".eng-cert-cache"
    ev_dir = ROOT / "evidence"
    cases_dir = ROOT / "EngCert" / "Cases"
    ev_dir.mkdir(parents=True, exist_ok=True)
    cases_dir.mkdir(parents=True, exist_ok=True)

    r34 = audit_case(
        ROOT / "cases" / "kti2_rev34.json",
        out_cert=cases_dir / "Kti2Rev34.lean",
        out_evidence=ev_dir / "kti2_rev34_bundle.json",
        cache_dir=cache_dir,
    )
    r2 = audit_case(
        ROOT / "cases" / "kti2_rev2.json",
        out_evidence=ev_dir / "kti2_rev2_bundle.json",
        cache_dir=cache_dir,
    )
    print(json.dumps({"rev34": r34["verdict"], "rev2": r2["verdict"], "rev2_obligations": len(r2["open_obligations"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

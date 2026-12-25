#!/usr/bin/env python3
"""Regenerate KTI2 Rev 3.4 extracted evidence bundle and Lean 4 certificate (v4)
directly via `engcert.pipeline.audit_project` (physically separated charter + manifest).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engcert.pipeline import audit_project


def main() -> int:
    cache_dir = ROOT / ".eng-cert-cache"
    ev_dir = ROOT / "evidence"
    cases_dir = ROOT / "EngCert" / "Cases"
    ev_dir.mkdir(parents=True, exist_ok=True)
    cases_dir.mkdir(parents=True, exist_ok=True)

    r34 = audit_project(
        ROOT / "cases" / "kti2_rev34" / "charter.json",
        ROOT / "cases" / "kti2_rev34" / "manifest.json",
        out_cert=cases_dir / "Kti2Rev34.lean",
        out_evidence=ev_dir / "kti2_rev34_bundle.json",
        cache_dir=cache_dir,
    )
    print(
        json.dumps(
            {
                "rev34_verdict": r34["verdict"],
                "kernel_verified": r34["kernel_verified"],
                "lean_elapsed_s": r34["lean_elapsed_s"],
                "open_obligations": r34["open_obligations"],
            },
            indent=2,
        )
    )
    return 0 if r34["verdict"] == "GO" else 2


if __name__ == "__main__":
    raise SystemExit(main())

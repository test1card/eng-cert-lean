#!/usr/bin/env python3
"""Pure-Python apples-to-apples obligation gate matching EngCert/Spec.lean 1:1.

Used for direct head-to-head benchmarking against Lean 4 on the exact same
extracted JSON evidence bundles (`evidence/kti2_rev2.json`, `evidence/kti2_rev34.json`).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def rel_within_permille(measured: int, expected: int, tol_permille: int) -> bool:
    return abs(measured - expected) * 1000 <= tol_permille * abs(expected)


def check_package(charter: dict[str, Any], pkg: dict[str, Any]) -> list[str]:
    errs: list[str] = []

    # 1. Mode coverage
    passed_modes = {mc["mode"] for mc in pkg["modeChecks"] if mc["passed"]}
    for m in charter["requiredModes"]:
        if m not in passed_modes:
            errs.append(f"[MODE] Required operating mode missing or failed: {m}")

    # 2. CAD / Parts & fastener joints
    cad = pkg["cad"]
    cad_hash = cad["cadHash"]
    if cad["totalSolids"] <= 0:
        errs.append("[CAD] totalSolids must be > 0")
    if cad["invalidSolids"] != 0:
        errs.append(f"[CAD] invalidSolids={cad['invalidSolids']}")
    if cad["staticCollisions"] != 0:
        errs.append(f"[CAD] staticCollisions={cad['staticCollisions']}")
    if cad["detachedFragments"] != 0:
        errs.append(f"[CAD] detachedFragments={cad['detachedFragments']}")
    for j in cad["joints"]:
        if not (
            j["washerODUm"] >= j["springODUm"]
            and j["washerInnerOverlapUm"] > 0
            and j["threadMarginUm"] >= charter["minThreadMarginUm"]
        ):
            errs.append(
                f"[CAD/JOINT] {j['name']}: washerOD={j['washerODUm']}um vs "
                f"springOD={j['springODUm']}um, overlap={j['washerInnerOverlapUm']}um, "
                f"threadMargin={j['threadMarginUm']}um"
            )

    # 3. FEM runs bound to CAD hash
    fem_runs = pkg["femRuns"]
    if not fem_runs:
        errs.append("[FEM] No solver runs provided")
    for f in fem_runs:
        ok = (
            f["cadHash"] == cad_hash
            and f["runCompleted"] is True
            and f["solverErrors"] == 0
            and f["singleLayerWallPct"] == 0
            and (
                f["expectedLoadMN"] is None
                or rel_within_permille(f["measuredLoadMN"], f["expectedLoadMN"], charter["loadTolPermille"])
            )
            and (
                f["cadRefMassG"] is None
                or rel_within_permille(f["meshMassG"], f["cadRefMassG"], charter["massTolPermille"])
            )
            and (
                f["expectedHeatMW"] is None
                or rel_within_permille(f["measuredHeatMW"], f["expectedHeatMW"], charter["heatTolPermille"])
            )
        )
        if not ok:
            errs.append(
                f"[FEM] {f['caseId']} ({f['solver']}): cadHashMatch={f['cadHash'] == cad_hash}, "
                f"completed={f['runCompleted']}, errs={f['solverErrors']}, "
                f"singleLayer={f['singleLayerWallPct']}%, load={f['measuredLoadMN']}/{f['expectedLoadMN']}, "
                f"mass={f['meshMassG']}/{f['cadRefMassG']}, heat={f['measuredHeatMW']}/{f['expectedHeatMW']}"
            )

    # 4. Margins
    if pkg["minBucklingSFMilli"] < charter["reqBucklingSFMilli"]:
        errs.append(f"[MARGIN] bucklingSF={pkg['minBucklingSFMilli']}m < req {charter['reqBucklingSFMilli']}m")
    if pkg["minModalFreqMHz"] < charter["reqModalFreqMHz"]:
        errs.append(f"[MARGIN] modalFreq={pkg['minModalFreqMHz']}mHz < req {charter['reqModalFreqMHz']}mHz")

    # 5. Docs / BOM / SSOT
    d = pkg["docs"]
    if not (
        d["cadHash"] == cad_hash
        and d["bomDiscrepancies"] == 0
        and d["forbiddenTokens"] == 0
        and d["calloutCoveragePct"] == 100
        and d["sourceArtifactHashesValid"] is True
    ):
        errs.append(
            f"[DOC] cadHashMatch={d['cadHash'] == cad_hash}, bomDisc={d['bomDiscrepancies']}, "
            f"forbidden={d['forbiddenTokens']}, callouts={d['calloutCoveragePct']}%, "
            f"hashesValid={d['sourceArtifactHashesValid']}"
        )

    return errs


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("Usage: python_gate.py <charter.json> <evidence.json>", file=sys.stderr)
        return 1
    charter = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    pkg = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    errs = check_package(charter, pkg)
    if not errs:
        print(f"QUALIFIED: {pkg['revision']} (0 open obligations)")
        return 0
    print(f"WITHHELD: {pkg['revision']} ({len(errs)} open obligations)")
    for e in errs:
        print(f"  - {e}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

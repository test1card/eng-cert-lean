#!/usr/bin/env python3
"""Pure-Python reference oracle matching EngCert/Spec.lean v3 1:1.

Used by the randomized logic fuzzer to cross-check that Lean 4 kernel verdicts
and independent Python evaluation agree on 100% of generated packages & mutations.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def rel_within_permille(measured: int, target: int, tol_permille: int) -> bool:
    return abs(measured - target) * 1000 <= tol_permille * abs(target)


def step_mass_within_permille(mesh_mass_g: int, vol_mm3: int, density_kg_m3: int, tol_permille: int) -> bool:
    if vol_mm3 <= 0 or density_kg_m3 <= 0:
        return False
    expected_micro_g = vol_mm3 * density_kg_m3
    measured_micro_g = mesh_mass_g * 1_000_000
    return abs(measured_micro_g - expected_micro_g) * 1000 <= tol_permille * abs(expected_micro_g)


def _all_distinct(items: list[Any]) -> bool:
    return len(items) == len(set(items))


def _lookup_metric(ms: list[dict[str, Any]], key: str) -> int | None:
    for m in ms:
        if m["key"] == key:
            return int(m["value"])
    return None


def _lookup_by_id(items: list[dict[str, Any]], id_key: str, target_id: str) -> dict[str, Any] | None:
    for it in items:
        if it[id_key] == target_id:
            return it
    return None


def check_package(charter: dict[str, Any], pkg: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    reqs = charter.get("requirements", [])
    if not reqs:
        errs.append("[CHARTER] Empty requirements list")
    if not _all_distinct([r["reqId"] for r in reqs]):
        errs.append("[CHARTER] Duplicate requirement IDs")
    req_modes = {r["mode"] for r in reqs}
    for m in charter.get("requiredModes", []):
        if m not in req_modes:
            errs.append(f"[CHARTER/MODE] Missing requirement for mode: {m}")

    cad = pkg["cad"]
    cad_hash = cad["cadHash"]
    if not cad_hash:
        errs.append("[CAD] Missing STEP SHA-256 hash")
    if cad["totalSolids"] <= 0:
        errs.append(f"[CAD] totalSolids={cad['totalSolids']}")
    if cad["invalidSolids"] != 0:
        errs.append(f"[CAD] invalidSolids={cad['invalidSolids']}")
    if cad["collisions"] != 0:
        errs.append(f"[CAD] staticCollisions={cad['collisions']}")
    allowed_det = set(charter.get("allowedDetachedParts", []))
    for name in cad.get("detachedParts", []):
        if name not in allowed_det:
            errs.append(f"[CAD] Unauthorized detached part '{name}'")
    if not _all_distinct([m["key"] for m in cad.get("measurements", [])]):
        errs.append("[CAD] Duplicate CAD measurement keys")

    runs = pkg.get("runs", [])
    if not _all_distinct([r["runId"] for r in runs]):
        errs.append("[FEM] Duplicate runId")
    for r in runs:
        if not (
            r["cadHash"] == cad_hash
            and bool(r["artifactSha256"])
            and r["runCompleted"] is True
            and r["solverErrors"] == 0
            and _all_distinct([m["key"] for m in r.get("metrics", [])])
        ):
            errs.append(f"[FEM/INTEGRITY] {r['runId']}")

    gcis = pkg.get("gci", [])
    if not _all_distinct([g["studyId"] for g in gcis]):
        errs.append("[GCI] Duplicate studyId")
    for g in gcis:
        hs = [g["fineSha256"], g["medSha256"], g["coarseSha256"]]
        if not (g["cadHash"] == cad_hash and all(bool(h) for h in hs) and len(set(hs)) == 3):
            errs.append(f"[GCI/INTEGRITY] {g['studyId']}")

    arts = pkg.get("artifacts", [])
    if not _all_distinct([a["artifactId"] for a in arts]):
        errs.append("[ARTIFACT] Duplicate artifactId")
    for a in arts:
        if not (
            a["cadHash"] == cad_hash
            and bool(a["artifactSha256"])
            and _all_distinct([m["key"] for m in a.get("metrics", [])])
        ):
            errs.append(f"[ARTIFACT/INTEGRITY] {a['artifactId']}")

    for req in reqs:
        t = req["type"]
        rid = req["reqId"]
        mode = req["mode"]
        ok = False
        if t == "runParity":
            r = _lookup_by_id(runs, "runId", req["runId"])
            if r is not None and r["mode"] == mode:
                v = _lookup_metric(r["metrics"], req["metric"])
                ok = v is not None and rel_within_permille(v, req["target"], req["tolPermille"])
        elif t == "runLowerBound":
            r = _lookup_by_id(runs, "runId", req["runId"])
            if r is not None and r["mode"] == mode:
                v = _lookup_metric(r["metrics"], req["metric"])
                ok = v is not None and v >= req["minVal"]
        elif t == "runUpperBound":
            r = _lookup_by_id(runs, "runId", req["runId"])
            if r is not None and r["mode"] == mode:
                v = _lookup_metric(r["metrics"], req["metric"])
                ok = v is not None and v <= req["maxVal"]
        elif t == "stepMassParity":
            r = _lookup_by_id(runs, "runId", req["runId"])
            if r is not None and r["mode"] == mode:
                v = _lookup_metric(r["metrics"], "mesh_mass_g")
                ok = v is not None and step_mass_within_permille(
                    v, cad["totalVolumeMm3"], req["densityKgM3"], req["tolPermille"]
                )
        elif t == "crossSolver":
            rA = _lookup_by_id(runs, "runId", req["runA"])
            rB = _lookup_by_id(runs, "runId", req["runB"])
            if (
                req["runA"] != req["runB"]
                and rA is not None
                and rB is not None
                and rA["mode"] == mode
                and rB["mode"] == mode
                and rA["solver"] != rB["solver"]
                and rA["artifactSha256"] != rB["artifactSha256"]
            ):
                vA = _lookup_metric(rA["metrics"], req["metric"])
                vB = _lookup_metric(rB["metrics"], req["metric"])
                ok = (
                    vA is not None
                    and vB is not None
                    and rel_within_permille(vA, vB, req["tolPermille"])
                    and rel_within_permille(vB, vA, req["tolPermille"])
                )
        elif t == "gciConverged":
            g = _lookup_by_id(gcis, "studyId", req["studyId"])
            if g is not None and g["mode"] == mode:
                st = g["status"].lower()
                st_ok = (st == "pass") or (st == "marginal" and bool(req.get("allowMarginal", False)))
                ok = (
                    g["r21Milli"] >= 1300
                    and g["r32Milli"] >= 1300
                    and g["monotonic"] is True
                    and g["converging"] is True
                    and g["gciFinePermille"] <= req["maxGciPermille"]
                    and st_ok
                )
        elif t == "cadLowerBound":
            v = _lookup_metric(cad.get("measurements", []), req["metric"])
            ok = v is not None and v >= req["minVal"]
        elif t == "cadUpperBound":
            v = _lookup_metric(cad.get("measurements", []), req["metric"])
            ok = v is not None and v <= req["maxVal"]
        elif t == "artifactBound":
            a = _lookup_by_id(arts, "artifactId", req["artifactId"])
            if a is not None and a["mode"] == mode:
                v = _lookup_metric(a["metrics"], req["metric"])
                ok = v is not None and req["minVal"] <= v <= req["maxVal"]
        if not ok:
            errs.append(f"[REQ/{rid}] failed")

    return errs


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("Usage: python_gate.py <charter.json> <evidence.json>", file=sys.stderr)
        return 1
    charter = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    pkg = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    errs = check_package(charter, pkg)
    if not errs:
        print(f"GO (QUALIFIED): {pkg.get('revision', 'unknown')}")
        return 0
    print(f"NO-GO (WITHHELD): {pkg.get('revision', 'unknown')} ({len(errs)} obligations)")
    for e in errs:
        print(f"  - {e}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

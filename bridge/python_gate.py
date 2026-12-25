#!/usr/bin/env python3
"""Pure-Python reference oracle matching EngCert.Spec v4.1 + EngCert.Core 1:1.

Used by the randomized logic fuzzer to cross-check Lean 4 kernel verdicts.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def is_valid_sha256_hex(s: Any) -> bool:
    return isinstance(s, str) and bool(_HEX64_RE.match(s))


def rel_within_permille(measured: int, target: int, tol_permille: int) -> bool:
    return abs(measured - target) * 1000 <= tol_permille * abs(target)


def abs_or_rel_within(measured: int, target: int, abs_tol: int, rel_tol_permille: int) -> bool:
    return abs(measured - target) <= abs_tol or rel_within_permille(measured, target, rel_tol_permille)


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


def _is_strictly_sorted(xs: list[str]) -> bool:
    return all(xs[i] < xs[i + 1] for i in range(len(xs) - 1))


def _req_covers_mode(req: dict[str, Any], ms: dict[str, str]) -> bool:
    t = req["type"]
    name = ms["name"]
    kind = ms["kind"]
    if t in ("runParity", "runLowerBound", "runUpperBound", "submodelMassParity", "crossSolver", "gciConverged"):
        return req.get("mode") == name and kind == "physics"
    if t == "rkdPackage":
        return req.get("mode") == name and kind in ("rkd", "artifact")
    if t == "artifactBound":
        return req.get("mode") == name and kind == "artifact"
    if t == "externalCheckPassed":
        return req.get("mode") == name and kind == "artifact"
    return False


def check_rkd_package(rc: dict[str, Any], cad_hash: str, pkg: dict[str, Any]) -> bool:
    if not is_valid_sha256_hex(pkg.get("packageSha256")):
        return False
    if not is_valid_sha256_hex(pkg.get("embeddedCadStepSha")) or pkg.get("embeddedCadStepSha") != cad_hash:
        return False
    srcs = pkg.get("sourceDigests", [])
    if not srcs or any(not is_valid_sha256_hex(s["expectedSha256"]) or s["expectedSha256"] != s["actualSha256"] for s in srcs):
        return False
    boms = pkg.get("bomItems", [])
    cads = pkg.get("cadParts", [])
    calls = pkg.get("drawingCallouts", [])
    schs = pkg.get("schematicDesigs", [])
    bdes = pkg.get("bomDesigs", [])
    if not boms:
        return False
    bom_pns = [b["partNumber"] for b in boms]
    if not _is_strictly_sorted(bom_pns) or not _all_distinct([b["balloon"] for b in boms]):
        return False
    modeled = [b for b in boms if b["cadStatus"] == "modeled"]
    if len(cads) != len(modeled):
        return False
    for c, b in zip(cads, modeled):
        if (c["partNumber"], c["qty"], c["massEachMg"], c["material"]) != (b["partNumber"], b["qty"], b["massEachMg"], b["material"]):
            return False
    if len(boms) != len(calls):
        return False
    req_mat = bool(rc.get("requireMaterialOnDraws", True))
    for b, c in zip(boms, calls):
        if (b["balloon"], b["partNumber"], b["qty"]) != (c["balloon"], c["partNumber"], c["qty"]):
            return False
        if req_mat and (not b["material"] or b["material"] != c["material"]):
            return False
    if rc.get("requireE4Schematic") and not schs:
        return False
    if not _is_strictly_sorted([d["designator"] for d in schs]):
        return False
    if len(schs) != len(bdes) or any((s["designator"], s["partNumber"]) != (b["designator"], b["partNumber"]) for s, b in zip(schs, bdes)):
        return False
    bom_pn_set = set(bom_pns)
    if any(d["partNumber"] not in bom_pn_set for d in schs):
        return False
    bom_tot = sum(b["qty"] * b["massEachMg"] for b in boms)
    bom_mod = sum(b["qty"] * b["massEachMg"] for b in modeled)
    cad_tot = sum(c["qty"] * c["massEachMg"] for c in cads)
    tol = int(rc.get("massRollupTolPermille", 5))
    if not rel_within_permille(bom_tot, int(pkg["declaredTotalMassMg"]), tol):
        return False
    if not rel_within_permille(bom_mod, cad_tot, tol):
        return False
    allowed_std = rc.get("allowedStandards", [])
    cited_std = pkg.get("citedStandards", [])
    if rc.get("requireStandardsChecked"):
        if not allowed_std or not cited_std or any(st not in allowed_std for st in cited_std):
            return False
    elif allowed_std and any(st not in allowed_std for st in cited_std):
        return False
    return True


def check_package(charter: dict[str, Any], pkg: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    reqs = charter.get("requirements", [])
    if not reqs:
        errs.append("[CHARTER] Empty requirements")
    if not _all_distinct([r["reqId"] for r in reqs]):
        errs.append("[CHARTER] Duplicate reqId")
    for ms in charter.get("requiredModes", []):
        if not any(_req_covers_mode(r, ms) for r in reqs):
            errs.append(f"[CHARTER/MODE] Uncovered {ms['kind']} mode: {ms['name']}")

    gp = charter.get("geometryPolicy") or {"volTolMm3": 0.001, "contactTolMm": 0.20}
    max_vol_milli = int(round(float(gp.get("volTolMm3", 0.001)) * 1000.0))
    max_contact_um = int(round(float(gp.get("contactTolMm", 0.20)) * 1000.0))

    cad = pkg["cad"]
    cad_hash = cad["cadHash"]
    if not is_valid_sha256_hex(cad_hash):
        errs.append("[CAD] Invalid cadHash")
    if cad["volTolMilliMm3"] > max_vol_milli:
        errs.append("[CAD] volTolMilliMm3 exceeds charter")
    if cad["contactTolUm"] > max_contact_um:
        errs.append("[CAD] contactTolUm exceeds charter")
    if cad["totalSolids"] <= 0:
        errs.append("[CAD] totalSolids <= 0")
    if cad["invalidSolids"] != 0:
        errs.append("[CAD] invalidSolids != 0")
    if cad["booleanErrors"] != 0:
        errs.append("[CAD] booleanErrors != 0")
    if len(cad.get("collisions", [])) != cad["reportedCollisionCount"]:
        errs.append("[CAD] Truncated collision list")
    allowed_cols = charter.get("allowedCollisions", [])
    for col in cad.get("collisions", []):
        ok = any(
            ((a["partA"] == col["partA"] and a["partB"] == col["partB"]) or (a["partA"] == col["partB"] and a["partB"] == col["partA"]))
            and col["volumeMilliMm3"] <= a["maxVolumeMilliMm3"]
            for a in allowed_cols
        )
        if not ok:
            errs.append(f"[CAD] Unauthorized collision {col}")
    allowed_det = set(charter.get("allowedDetachedParts", []))
    for nm in cad.get("detachedParts", []):
        if nm not in allowed_det:
            errs.append(f"[CAD] Unauthorized detached '{nm}'")
    if not _all_distinct([m["key"] for m in cad.get("measurements", [])]):
        errs.append("[CAD] Duplicate measurements")

    runs = pkg.get("runs", [])
    if not _all_distinct([r["runId"] for r in runs]):
        errs.append("[FEM] Duplicate runId")
    for r in runs:
        if not (
            r["cadHash"] == cad_hash
            and is_valid_sha256_hex(r["bundleSha256"])
            and r["runCompleted"] is True
            and r["solverErrors"] == 0
            and _all_distinct([m["key"] for m in r.get("metrics", [])])
        ):
            errs.append(f"[FEM/INTEGRITY] {r['runId']}")

    gcis = pkg.get("gci", [])
    if not _all_distinct([g["studyId"] for g in gcis]):
        errs.append("[GCI] Duplicate studyId")
    for g in gcis:
        hs = [g["fineBundleSha256"], g["medBundleSha256"], g["coarseBundleSha256"]]
        if not (
            g["cadHash"] == cad_hash
            and g["medCadHash"] == cad_hash
            and g["coarseCadHash"] == cad_hash
            and g["medCompleted"] is True
            and g["medErrors"] == 0
            and g["coarseCompleted"] is True
            and g["coarseErrors"] == 0
            and all(is_valid_sha256_hex(h) for h in hs)
            and len(set(hs)) == 3
        ):
            errs.append(f"[GCI/INTEGRITY] {g['studyId']}")

    rkds = pkg.get("rkdPackages", [])
    if not _all_distinct([r["packageId"] for r in rkds]):
        errs.append("[RKD] Duplicate packageId")

    arts = pkg.get("artifacts", [])
    if not _all_distinct([a["artifactId"] for a in arts]):
        errs.append("[ARTIFACT] Duplicate artifactId")
    for a in arts:
        if not (
            a["cadHash"] == cad_hash
            and is_valid_sha256_hex(a["artifactSha256"])
            and _all_distinct([m["key"] for m in a.get("metrics", [])])
        ):
            errs.append(f"[ARTIFACT/INTEGRITY] {a['artifactId']}")

    exts = pkg.get("externalChecks", [])
    if not _all_distinct([ec["checkId"] for ec in exts]):
        errs.append("[EXTCHECK] Duplicate checkId")
    for ec in exts:
        if not (
            ec["cadHash"] == cad_hash
            and bool(ec.get("ownerTool"))
            and bool(ec.get("toolVersion"))
            and is_valid_sha256_hex(ec["inputSha256"])
            and is_valid_sha256_hex(ec["reportSha256"])
        ):
            errs.append(f"[EXTCHECK/INTEGRITY] {ec['checkId']}")

    for req in reqs:
        t = req["type"]
        rid = req["reqId"]
        ok = False
        if t == "runParity":
            r = _lookup_by_id(runs, "runId", req["runId"])
            if r and r["mode"] == req["mode"]:
                v = _lookup_metric(r["metrics"], req["metric"])
                ok = v is not None and abs_or_rel_within(v, req["target"], req.get("absTol", 0), req.get("relTolPermille", 0))
        elif t == "runLowerBound":
            r = _lookup_by_id(runs, "runId", req["runId"])
            if r and r["mode"] == req["mode"]:
                v = _lookup_metric(r["metrics"], req["metric"])
                ok = v is not None and v >= req["minVal"]
        elif t == "runUpperBound":
            r = _lookup_by_id(runs, "runId", req["runId"])
            if r and r["mode"] == req["mode"]:
                v = _lookup_metric(r["metrics"], req["metric"])
                ok = v is not None and v <= req["maxVal"]
        elif t == "runUnitSystem":
            r = _lookup_by_id(runs, "runId", req["runId"])
            ok = r is not None and r["mode"] == req["mode"] and r["unitSystem"] == req["expectedUnits"]
        elif t == "submodelMassParity":
            parts = req["parts"]
            pnames = [p["partName"] for p in parts]
            dom_ok = (
                bool(parts)
                and _all_distinct(pnames)
                and all(int(p["densityKgM3"]) > 0 for p in parts)
                and (("*" not in pnames) or len(parts) == 1)
            )
            r = _lookup_by_id(runs, "runId", req["runId"])
            if dom_ok and r and r["mode"] == req["mode"]:
                v = _lookup_metric(r["metrics"], "mesh_mass_g")
                exp_ug = 0
                vols_ok = True
                for pm in parts:
                    pname = pm["partName"]
                    if pname == "*":
                        pvol = int(cad["totalVolumeMm3"])
                    else:
                        pv = _lookup_metric(cad.get("measurements", []), f"part_vol_mm3:{pname}")
                        if pv is None or pv < 0:
                            vols_ok = False
                            break
                        pvol = pv
                    exp_ug += pvol * int(pm["densityKgM3"])
                ok = vols_ok and v is not None and exp_ug > 0 and rel_within_permille(v * 1_000_000, exp_ug, req["tolPermille"])
        elif t == "crossSolver":
            rA = _lookup_by_id(runs, "runId", req["runA"])
            rB = _lookup_by_id(runs, "runId", req["runB"])
            if req["runA"] != req["runB"] and rA and rB and rA["mode"] == req["mode"] and rB["mode"] == req["mode"] and rA["solver"] != rB["solver"] and rA["bundleSha256"] != rB["bundleSha256"]:
                vA = _lookup_metric(rA["metrics"], req["metric"])
                vB = _lookup_metric(rB["metrics"], req["metric"])
                at, rt = req.get("absTol", 0), req.get("relTolPermille", 0)
                ok = vA is not None and vB is not None and abs_or_rel_within(vA, vB, at, rt) and abs_or_rel_within(vB, vA, at, rt)
        elif t == "gciConverged":
            g = _lookup_by_id(gcis, "studyId", req["studyId"])
            tr = _lookup_by_id(runs, "runId", req["targetRunId"])
            if g and tr and g["mode"] == req["mode"] and tr["mode"] == req["mode"] and g["unitSystem"] == tr["unitSystem"] and g["fineBundleSha256"] == tr["bundleSha256"]:
                e21 = g["f2Scaled"] - g["f1Scaled"]
                e32 = g["f3Scaled"] - g["f2Scaled"]
                st = g["status"].lower()
                st_ok = st == "pass" or (st == "marginal" and bool(req.get("allowMarginal", False)))
                ok = (
                    g["qoiKey"] == req["qoiKey"]
                    and g["formalOrderMilli"] == req["formalOrderMilli"]
                    and g["h1Um"] > 0
                    and g["h2Um"] * 1000 >= 1300 * g["h1Um"]
                    and g["h3Um"] * 1000 >= 1300 * g["h2Um"]
                    and g["f1Scaled"] != 0
                    and (e21 * e32 > 0)
                    and ((g["h2Um"] * g["h2Um"] > g["h1Um"] * g["h3Um"]) or (abs(e21) < abs(e32)))
                    and g["gciFinePermille"] <= req["maxGciPermille"]
                    and st_ok
                )
        elif t == "cadLowerBound":
            v = _lookup_metric(cad.get("measurements", []), req["metric"])
            ok = v is not None and v >= req["minVal"]
        elif t == "cadUpperBound":
            v = _lookup_metric(cad.get("measurements", []), req["metric"])
            ok = v is not None and v <= req["maxVal"]
        elif t == "rkdPackage":
            rkd = _lookup_by_id(rkds, "packageId", req["packageId"])
            ok = rkd is not None and check_rkd_package(req["rkdCharter"], cad_hash, rkd)
        elif t == "artifactBound":
            a = _lookup_by_id(arts, "artifactId", req["artifactId"])
            if a and a["mode"] == req["mode"]:
                v = _lookup_metric(a["metrics"], req["metric"])
                ok = v is not None and req["minVal"] <= v <= req["maxVal"]
        elif t == "externalCheckPassed":
            ec = _lookup_by_id(exts, "checkId", req["checkId"])
            if ec and ec["ownerTool"] == req["expectedOwner"] and ec["scope"] == req["expectedScope"]:
                st = ec["status"]
                ok = st == "pass" or (st == "warn" and bool(req.get("allowWarn", False)))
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

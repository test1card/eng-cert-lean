#!/usr/bin/env python3
"""Pure-Python reference oracle matching EngCert.Spec v4.3 (Triad 1.0) + EngCert.Core 1:1.

Used by the randomized logic fuzzer to cross-check Lean 4 kernel verdicts (`PROVED`, `INDETERMINATE`, `REFUTED`).
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")

_DETERMINISTIC_UNCERTAINTY_KINDS = {"intervalBound", "gciBound", "sensitivityBound"}

_UNCERTAINTY_MAP = {
    "interval_bound": "intervalBound",
    "intervalBound": "intervalBound",
    "gci_bound": "gciBound",
    "gciBound": "gciBound",
    "sensitivity_bound": "sensitivityBound",
    "sensitivityBound": "sensitivityBound",
    "statistical_ci": "statisticalCi",
    "statisticalCi": "statisticalCi",
    "empirical_spread": "empiricalSpread",
    "empiricalSpread": "empiricalSpread",
}

_PROVENANCE_MAP = {
    "measured_cad": "measuredCad",
    "measuredCad": "measuredCad",
    "extracted_drawing": "extractedDrawing",
    "extractedDrawing": "extractedDrawing",
    "catalog_datasheet": "catalogDatasheet",
    "catalogDatasheet": "catalogDatasheet",
    "computed_solver": "computedSolver",
    "computedSolver": "computedSolver",
    "confirmed_engineer": "confirmedEngineer",
    "confirmedEngineer": "confirmedEngineer",
    "agent_assumption": "agentAssumption",
    "agentAssumption": "agentAssumption",
}

_UNIT_ALIASES = {
    "SI-m": "SI_m_kg_s",
    "mm-t-s": "MM_N_tonne_s",
    "mm-kg-ms": "MM_N_kg_ms",
}


_ANALYSIS_KIND_MAP = {
    "static": "static",
    "thermal": "thermal",
    "thermo_mechanical": "thermoMechanical",
    "thermoMechanical": "thermoMechanical",
    "modal": "modal",
    "buckling": "buckling",
    "unknown": "unknown",
}

_FAILED_EXPERIMENTAL_STATUSES = {"FAIL", "FAILED"}


def _norm_ak(k: Any) -> str:
    return _ANALYSIS_KIND_MAP[k] if isinstance(k, str) and k in _ANALYSIS_KIND_MAP else "unknown"


def metric_allowed_for_analysis_kind(metric: str, ak_raw: Any) -> bool:
    ak = _norm_ak(ak_raw)
    if ak == "unknown":
        return False
    if metric == "mesh_mass_g":
        return True
    if metric in ("max_temp_mK", "min_temp_mK") or metric.startswith(("temp_", "heat_")):
        return ak in ("thermal", "thermoMechanical")
    if metric.startswith("mode_"):
        return ak == "modal"
    if metric.startswith(("buckling_", "min_signed_buckling")) or metric == "has_negative_buckling":
        return ak == "buckling"
    if metric.startswith("reaction_"):
        return ak in ("static", "thermoMechanical")
    if metric in (
        "max_disp_um", "max_mises_kPa", "stress_elset_coverage_permille", "rf_boundary_coverage_permille"
    ) or metric.startswith("applied_pressure_kPa"):
        return ak in ("static", "thermoMechanical")
    return True


def metric_allowed_for_run(metric: str, run: dict[str, Any]) -> bool:
    ak = _norm_ak(run.get("analysisKind"))
    if metric_allowed_for_analysis_kind(metric, ak):
        return True
    return bool(metric.startswith("reaction_") and ak == "buckling" and run.get("hasPrestressedStaticStep") is True)


def _norm_part_group(raw: Any) -> list[str]:
    if not isinstance(raw, list) or not raw:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip() or item != item.strip() or "*" in item or item in seen:
            return []
        seen.add(item)
        out.append(item)
    return sorted(out)


def _group_pair_valid(ga: list[str], gb: list[str]) -> bool:
    return bool(ga) and bool(gb) and _all_distinct(ga) and _all_distinct(gb) and not (set(ga) & set(gb))


def _group_pair_matches(ga1: list[str], gb1: list[str], ga2: list[str], gb2: list[str]) -> bool:
    return (ga1 == ga2 and gb1 == gb2) or (ga1 == gb2 and gb1 == ga2)


def _has_part_volume_key(cad: dict[str, Any], part_name: str) -> bool:
    ms = cad.get("measurements", [])
    return (
        _lookup_metric_bounds(ms, f"part_vol_milli_mm3:{part_name}") is not None
        or _lookup_metric_bounds(ms, f"part_vol_mm3:{part_name}") is not None
    )


def _collect_failed_experimental_reqs(charter: dict[str, Any]) -> list[str]:
    """E4: Scan BOTH `experimental_status` and `experimentalStatus` across BOTH `triadRequirements`
    and `requirements`; FAIL/FAILED wins unconditionally and conflicting statuses on the same ID fail closed."""
    by_id: dict[str, set[str]] = {}
    failed: set[str] = set()

    def _record(entry: dict[str, Any], id_key: str) -> None:
        rid = str(entry.get(id_key) or "").strip()
        vals: set[str] = set()
        for alias in ("experimental_status", "experimentalStatus"):
            if alias in entry and entry.get(alias) is not None:
                v = str(entry.get(alias)).strip().upper()
                if v:
                    vals.add(v)
        if not vals:
            return
        key = rid or "<unnamed>"
        bucket = by_id.setdefault(key, set())
        bucket.update(vals)
        if any(v in _FAILED_EXPERIMENTAL_STATUSES for v in vals):
            failed.add(key)

    for raw in charter.get("triadRequirements", []):
        if isinstance(raw, dict):
            _record(raw, "id")
    for req in charter.get("requirements", []):
        if isinstance(req, dict):
            _record(req, "reqId")
    for rid, vals in by_id.items():
        if len(vals) > 1:
            # Conflicting experimental status values across aliases or twin records fail closed!
            failed.add(rid)
    return sorted(failed)


def _norm_unit(u: str) -> str:
    return _UNIT_ALIASES.get(u, u)


def _norm_uk(k: Any) -> str:
    return _UNCERTAINTY_MAP[k] if isinstance(k, str) and k in _UNCERTAINTY_MAP else "__INVALID__"


def _norm_prov(p: Any) -> str:
    return _PROVENANCE_MAP[p] if isinstance(p, str) and p in _PROVENANCE_MAP else "agentAssumption"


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


def _lookup_metric_bounds(ms: list[dict[str, Any]], key: str) -> tuple[int, int] | None:
    for m in ms:
        if m["key"] == key:
            lo = int(m["value"])
            hi = int(m.get("hiVal", lo))
            return (lo, hi) if lo <= hi else None
    return None


def _has_metric_key(ms: list[dict[str, Any]], key: str) -> bool:
    return any(m["key"] == key for m in ms)


def _resolve_single_vol_milli(cad: dict[str, Any], part_name: str) -> tuple[int, int] | None:
    ms = cad.get("measurements", [])
    milli_key = "total_volume_milli_mm3" if part_name == "*" else f"part_vol_milli_mm3:{part_name}"
    mm3_key = "total_volume_mm3" if part_name == "*" else f"part_vol_mm3:{part_name}"
    has_milli = _has_metric_key(ms, milli_key)
    has_mm3 = _has_metric_key(ms, mm3_key)
    milli_b = _lookup_metric_bounds(ms, milli_key)
    mm3_b = _lookup_metric_bounds(ms, mm3_key)
    if (has_milli and milli_b is None) or (has_mm3 and mm3_b is None):
        return None
    if milli_b is not None and mm3_b is not None:
        m_lo, m_hi = milli_b
        v_lo, v_hi = mm3_b
        if m_lo >= 0 and v_lo >= 0 and v_lo * 1000 <= m_lo and m_hi <= v_hi * 1000:
            return (m_lo, m_hi)
        return None
    if milli_b is not None:
        return milli_b if milli_b[0] >= 0 else None
    if mm3_b is not None:
        return (mm3_b[0] * 1000, mm3_b[1] * 1000) if mm3_b[0] >= 0 else None
    if part_name == "*":
        tv = int(cad["totalVolumeMm3"])
        return (tv * 1000, tv * 1000) if tv >= 0 else None
    return None


def _lookup_interval(ims: list[dict[str, Any]], key: str) -> dict[str, Any] | None:
    for m in ims:
        if m["metric"] == key:
            return m
    return None


def _lookup_by_id(items: list[dict[str, Any]], id_key: str, target_id: str) -> dict[str, Any] | None:
    for it in items:
        if it[id_key] == target_id:
            return it
    return None


def _is_strictly_sorted(xs: list[str]) -> bool:
    return all(xs[i] < xs[i + 1] for i in range(len(xs) - 1))


def _eval_upper(nom: int, hw: int, limit: int) -> str:
    if nom + hw <= limit:
        return "proved"
    if nom - hw > limit:
        return "refuted"
    return "indeterminate"


def _eval_lower(nom: int, hw: int, limit: int) -> str:
    if nom - hw >= limit:
        return "proved"
    if nom + hw < limit:
        return "refuted"
    return "indeterminate"


def _req_covers_mode(req: dict[str, Any], ms: dict[str, str]) -> bool:
    t = req["type"]
    name = ms["name"]
    kind = ms["kind"]
    if t in (
        "runParity", "runLowerBound", "runUpperBound", "submodelMassParity",
        "crossSolver", "gciConverged", "intervalUpperBound", "intervalLowerBound", "workingClearance",
    ):
        return req.get("mode") == name and kind == "physics"
    if t == "rkdPackage":
        return req.get("mode") == name and kind in ("rkd", "artifact")
    if t in ("artifactBound", "externalCheckPassed"):
        return req.get("mode") == name and kind == "artifact"
    return False


def _bom_row_mass_micro_g(b: dict[str, Any]) -> int:
    qk = b.get("qtyKind", "discrete")
    if qk == "discrete":
        return b["qty"] * b["massEachMg"] * 1000
    if qk == "continuousMilli":
        return b["qty"] * b["massEachMg"]
    return b["massEachMg"] * 1000


def _bom_row_qty_valid(b: dict[str, Any]) -> bool:
    st = b["cadStatus"]
    qk = b.get("qtyKind", "discrete")
    if st == "modeled":
        return qk == "discrete" and b["qty"] >= 1
    if qk == "discrete":
        return b["qty"] >= 1
    if qk == "continuousMilli":
        return b["qty"] > 0
    if qk == "asRequired":
        ar_j = b.get("arJustification", "")
        has_non_blank = isinstance(ar_j, str) and bool(ar_j.strip().strip("\ufeff").strip())
        return b["qty"] == 0 and (has_non_blank or b["massEachMg"] > 0)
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
    if not boms or not all(_bom_row_qty_valid(b) for b in boms):
        return False
    bom_pns = [b["partNumber"] for b in boms]
    if not _is_strictly_sorted(bom_pns) or not _all_distinct([b["balloon"] for b in boms]):
        return False
    modeled = [b for b in boms if b["cadStatus"] == "modeled"]
    if len(cads) != len(modeled):
        return False
    for c, b in zip(cads, modeled):
        if (
            b.get("qtyKind", "discrete") != "discrete"
            or b["qty"] < 1
            or (c["partNumber"], c["qty"], c["massEachMg"], c["material"]) != (b["partNumber"], b["qty"], b["massEachMg"], b["material"])
        ):
            return False
    if len(boms) != len(calls):
        return False
    req_mat = bool(rc.get("requireMaterialOnDraws", True))
    for b, c in zip(boms, calls):
        if (b["balloon"], b["partNumber"], b["qty"], b.get("qtyKind", "discrete")) != (
            c["balloon"], c["partNumber"], c["qty"], c.get("qtyKind", "discrete")
        ):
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
    bom_tot_ug = sum(_bom_row_mass_micro_g(b) for b in boms)
    bom_mod_ug = sum(_bom_row_mass_micro_g(b) for b in modeled)
    cad_tot_ug = sum(c["qty"] * c["massEachMg"] for c in cads) * 1000
    tol = int(rc.get("massRollupTolPermille", 5))
    if not rel_within_permille(bom_tot_ug, int(pkg["declaredTotalMassMg"]) * 1000, tol):
        return False
    if not rel_within_permille(bom_mod_ug, cad_tot_ug, tol):
        return False
    allowed_std = rc.get("allowedStandards", [])
    cited_std = pkg.get("citedStandards", [])
    if rc.get("requireStandardsChecked"):
        if not allowed_std or not cited_std or any(st not in allowed_std for st in cited_std):
            return False
    elif allowed_std and any(st not in allowed_std for st in cited_std):
        return False
    return True


def _invert_direction(d: str) -> str:
    return {"+x": "-x", "-x": "+x", "+y": "-y", "-y": "+y", "+z": "-z", "-z": "+z"}.get(d, "")


def _norm_dir_str(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    if s in ("x", "y", "z"):
        return f"+{s}"
    return s


def _clearance_orientation_matches(
    s_a: str, s_b: str, s_method: str, s_dir: str,
    exp_a: str, exp_b: str, exp_method: str, exp_dir: str,
) -> bool:
    if exp_a == "" and exp_b == "" and exp_method == "" and exp_dir == "":
        return True
    if not s_a or not s_b or not s_method or s_a == s_b:
        return False
    if s_method != exp_method:
        return False
    if exp_method == "directional":
        inv = _invert_direction(exp_dir)
        return (
            (s_a == exp_a and s_b == exp_b and s_dir == exp_dir and exp_dir != "")
            or (s_a == exp_b and s_b == exp_a and inv != "" and s_dir == inv)
        )
    return s_dir == "" and exp_dir == "" and ((s_a == exp_a and s_b == exp_b) or (s_a == exp_b and s_b == exp_a))


def _gci_qoi_matches_clearance(qoi_key: str, exp_a: str, exp_b: str, exp_method: str, exp_dir: str) -> bool:
    if exp_a == "" and exp_b == "" and exp_method == "" and exp_dir == "":
        return qoi_key.startswith("clearance_closure_")
    if exp_method == "directional":
        ax_fwd = exp_dir[1:] if exp_dir in ("+x", "+y", "+z") else exp_dir
        inv = _invert_direction(exp_dir)
        ax_inv = inv[1:] if inv in ("+x", "+y", "+z") else inv
        fwd_ok = bool(exp_dir) and qoi_key in (
            f"clearance_closure_{exp_dir}_um:{exp_a}:{exp_b}",
            f"clearance_closure_{ax_fwd}_um:{exp_a}:{exp_b}",
        )
        inv_ok = bool(inv) and qoi_key in (
            f"clearance_closure_{inv}_um:{exp_b}:{exp_a}",
            f"clearance_closure_{ax_inv}_um:{exp_b}:{exp_a}",
        )
        return fwd_ok or inv_ok
    return qoi_key in (
        f"clearance_closure_{exp_method}_um:{exp_a}:{exp_b}",
        f"clearance_closure_{exp_method}_um:{exp_b}:{exp_a}",
    )


def _wc_integrity(cad_hash: str, wc: dict[str, Any]) -> bool:
    c = wc["cad"]
    f = wc["fem"]
    c_ga = _norm_part_group(c.get("groupA"))
    c_gb = _norm_part_group(c.get("groupB"))
    f_ga = _norm_part_group(f.get("groupA"))
    f_gb = _norm_part_group(f.get("groupB"))
    f_ak = _norm_ak(f.get("analysisKind"))
    ak_ok = (f_ak == "thermoMechanical") or (f["dgThermalUm"] == 0 and f_ak == "static")
    live_dg = int(f.get("liveDgUm", 0))
    provs = [
        _norm_prov(c["provGCad"]), _norm_prov(c["provDgMfg"]), _norm_prov(c["provDgAsm"]),
        _norm_prov(f["provDgThermal"]), _norm_prov(f["provDgMech"]), _norm_prov(f["provUNum"]),
    ]
    return (
        c["clearanceId"] == wc["clearanceId"]
        and f["clearanceId"] == wc["clearanceId"]
        and is_valid_sha256_hex(cad_hash)
        and c["cadSha256"] == cad_hash
        and f["cadSha256"] == cad_hash
        and is_valid_sha256_hex(c["reportSha256"])
        and is_valid_sha256_hex(f["reportSha256"])
        and is_valid_sha256_hex(f["solverSha256"])
        and c["envelopeValid"] is True
        and f["envelopeValid"] is True
        and f["femQualified"] is True
        and (
            not str(c.get("revision") or "").strip()
            or not str(f.get("revision") or "").strip()
            or str(c.get("revision")).strip() == str(f.get("revision")).strip()
        )
        and _group_pair_valid(c_ga, c_gb)
        and _group_pair_valid(f_ga, f_gb)
        and _group_pair_matches(c_ga, c_gb, f_ga, f_gb)
        and ak_ok
        and c["dgMfgUm"] >= 0
        and c["dgAsmUm"] >= 0
        and live_dg >= 0
        and f["dgThermalUm"] >= 0
        and f["dgMechUm"] >= 0
        and (f["dgThermalUm"] + f["dgMechUm"] >= live_dg)
        and f["uNumUm"] >= 0
        and (_norm_uk(f["uncertaintyKind"]) != "gciBound" or f["uNumUm"] > 0)
        and all(p != "agentAssumption" for p in provs)
    )


def _eval_wc(wc: dict[str, Any], g_req_um: int) -> str:
    c = wc["cad"]
    f = wc["fem"]
    nom = c["gCadMinUm"] - c["dgMfgUm"] - c["dgAsmUm"] - f["dgThermalUm"] - f["dgMechUm"]
    return _eval_lower(nom, f["uNumUm"], g_req_um)


def _eval_requirement_state(charter: dict[str, Any], pkg: dict[str, Any], req: dict[str, Any]) -> str:
    """Return `'proved'`, `'indeterminate'`, or `'refuted'`."""
    cad = pkg["cad"]
    cad_hash = cad["cadHash"]
    runs = pkg.get("runs", [])
    gcis = pkg.get("gci", [])
    rkds = pkg.get("rkdPackages", [])
    arts = pkg.get("artifacts", [])
    exts = pkg.get("externalChecks", [])
    wcs = pkg.get("workingClearances", [])
    t = req["type"]

    if t == "runParity":
        r = _lookup_by_id(runs, "runId", req["runId"])
        if r and r["mode"] == req["mode"] and metric_allowed_for_run(req["metric"], r):
            b = _lookup_metric_bounds(r["metrics"], req["metric"])
            if b is not None:
                lo, hi = b
                at, rt = req.get("absTol", 0), req.get("relTolPermille", 0)
                if abs_or_rel_within(lo, req["target"], at, rt) and abs_or_rel_within(hi, req["target"], at, rt):
                    return "proved"
    elif t == "runLowerBound":
        r = _lookup_by_id(runs, "runId", req["runId"])
        if r and r["mode"] == req["mode"] and metric_allowed_for_run(req["metric"], r):
            b = _lookup_metric_bounds(r["metrics"], req["metric"])
            if b is not None and b[0] >= req["minVal"]:
                return "proved"
    elif t == "runUpperBound":
        r = _lookup_by_id(runs, "runId", req["runId"])
        if r and r["mode"] == req["mode"] and metric_allowed_for_run(req["metric"], r):
            b = _lookup_metric_bounds(r["metrics"], req["metric"])
            if b is not None and b[1] <= req["maxVal"]:
                return "proved"
    elif t == "runUnitSystem":
        r = _lookup_by_id(runs, "runId", req["runId"])
        if r is not None and r["mode"] == req["mode"] and _norm_unit(r["unitSystem"]) == _norm_unit(req["expectedUnits"]):
            return "proved"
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
        if dom_ok and r and r["mode"] == req["mode"] and metric_allowed_for_run("mesh_mass_g", r):
            b = _lookup_metric_bounds(r["metrics"], "mesh_mass_g")
            exp_lo = 0
            exp_hi = 0
            vols_ok = True
            for pm in parts:
                vb = _resolve_single_vol_milli(cad, pm["partName"])
                if vb is None or vb[0] > vb[1]:
                    vols_ok = False
                    break
                dens = int(pm["densityKgM3"])
                exp_lo += vb[0] * dens
                exp_hi += vb[1] * dens
            if (
                vols_ok
                and b is not None
                and exp_lo > 0
                and exp_lo <= exp_hi
                and all(
                    rel_within_permille(mg * 1_000_000_000, exp_ng, req["tolPermille"])
                    for mg in b
                    for exp_ng in (exp_lo, exp_hi)
                )
            ):
                return "proved"
    elif t == "crossSolver":
        rA = _lookup_by_id(runs, "runId", req["runA"])
        rB = _lookup_by_id(runs, "runId", req["runB"])
        if (
            req["runA"] != req["runB"]
            and rA and rB
            and rA["mode"] == req["mode"]
            and rB["mode"] == req["mode"]
            and rA["solver"] != rB["solver"]
            and rA["bundleSha256"] != rB["bundleSha256"]
            and metric_allowed_for_run(req["metric"], rA)
            and metric_allowed_for_run(req["metric"], rB)
        ):
            bA = _lookup_metric_bounds(rA["metrics"], req["metric"])
            bB = _lookup_metric_bounds(rB["metrics"], req["metric"])
            at, rt = req.get("absTol", 0), req.get("relTolPermille", 0)
            if bA is not None and bB is not None:
                if all(abs_or_rel_within(x, y, at, rt) and abs_or_rel_within(y, x, at, rt) for x in bA for y in bB):
                    return "proved"
    elif t == "gciConverged":
        g = _lookup_by_id(gcis, "studyId", req["studyId"])
        tr = _lookup_by_id(runs, "runId", req["targetRunId"])
        if g and tr and g["mode"] == req["mode"] and tr["mode"] == req["mode"] and _norm_unit(g["unitSystem"]) == _norm_unit(tr["unitSystem"]) and g["fineBundleSha256"] == tr["bundleSha256"]:
            e21 = g["f2Scaled"] - g["f1Scaled"]
            e32 = g["f3Scaled"] - g["f2Scaled"]
            st = g["status"].lower()
            st_ok = st == "pass" or (st == "marginal" and bool(req.get("allowMarginal", False)))
            if (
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
            ):
                return "proved"
    elif t in ("intervalUpperBound", "intervalLowerBound"):
        r = _lookup_by_id(runs, "runId", req["runId"])
        kinds = [_norm_uk(k) for k in req.get("allowedUncertaintyKinds", req.get("allowedKinds", []))]
        if r and r["mode"] == req["mode"] and metric_allowed_for_run(req["metric"], r) and kinds:
            im = _lookup_interval(r.get("intervals", []), req["metric"])
            if im and im["halfWidth"] >= 0 and _norm_prov(im["provenance"]) != "agentAssumption" and _norm_uk(im["uncertaintyKind"]) in kinds:
                return _eval_upper(im["nominal"], im["halfWidth"], req["limit"]) if t == "intervalUpperBound" else _eval_lower(im["nominal"], im["halfWidth"], req["limit"])
    elif t == "workingClearance":
        wc = _lookup_by_id(wcs, "clearanceId", req["clearanceId"])
        run = _lookup_by_id(runs, "runId", str(req.get("solverRunId") or ""))
        kinds = [_norm_uk(k) for k in req.get("allowedUncertaintyKinds", req.get("allowedKinds", []))]
        exp_a = _norm_part_group(req.get("expectedGroupA"))
        exp_b = _norm_part_group(req.get("expectedGroupB"))
        gci_sid = str(req.get("gciStudyId") or "").strip()
        exp_na = str(req.get("nsetA") or "").strip()
        exp_nb = str(req.get("nsetB") or "").strip()
        exp_cm = str(req.get("closureMode") or "").strip()
        exp_dir = _norm_dir_str(req.get("direction")) if exp_cm == "directional" else ""
        if (
            wc
            and run
            and _wc_integrity(cad_hash, wc)
            and wc["fem"]["mode"] == req["mode"]
            and run["mode"] == req["mode"]
            and wc["fem"]["solverSha256"] in (str(run.get("primaryFileSha256") or ""), str(run.get("bundleSha256") or ""))
            and _norm_ak(run.get("analysisKind")) == _norm_ak(wc["fem"].get("analysisKind"))
            and _group_pair_valid(exp_a, exp_b)
            and _group_pair_matches(_norm_part_group(wc["cad"].get("groupA")), _norm_part_group(wc["cad"].get("groupB")), exp_a, exp_b)
            and _group_pair_matches(_norm_part_group(wc["fem"].get("groupA")), _norm_part_group(wc["fem"].get("groupB")), exp_a, exp_b)
            and all(_has_part_volume_key(cad, part) for part in (exp_a + exp_b))
            and kinds
            and all(k in _DETERMINISTIC_UNCERTAINTY_KINDS for k in kinds)
            and _norm_uk(wc["fem"]["uncertaintyKind"]) in kinds
        ):
            fem_obj = wc["fem"]
            uses_solver = _norm_prov(fem_obj.get("provDgThermal")) == "computedSolver" or _norm_prov(fem_obj.get("provDgMech")) == "computedSolver"
            orient_ok = (
                (not uses_solver or (bool(exp_na) and bool(exp_nb) and bool(exp_cm)))
                and _clearance_orientation_matches(
                    str(fem_obj.get("sourceNsetA") or "").strip(),
                    str(fem_obj.get("sourceNsetB") or "").strip(),
                    str(fem_obj.get("sourceMethod") or "").strip(),
                    _norm_dir_str(fem_obj.get("sourceDirection")),
                    exp_na, exp_nb, exp_cm, exp_dir,
                )
            )
            gci_ok = True
            if _norm_uk(fem_obj["uncertaintyKind"]) == "gciBound":
                g = _lookup_by_id(gcis, "studyId", gci_sid) if gci_sid else None
                if g is None:
                    gci_ok = False
                else:
                    e21 = g["f2Scaled"] - g["f1Scaled"]
                    e32 = g["f3Scaled"] - g["f2Scaled"]
                    abs_ceil = int(g.get("gciFineAbsUmCeil", 0))
                    gci_ok = (
                        g["mode"] == req["mode"]
                        and _norm_unit(g["unitSystem"]) == _norm_unit(run["unitSystem"])
                        and g["fineBundleSha256"] == run["bundleSha256"]
                        and _gci_qoi_matches_clearance(str(g["qoiKey"]), exp_na, exp_nb, exp_cm, exp_dir)
                        and g["h1Um"] > 0
                        and g["h2Um"] * 1000 >= 1300 * g["h1Um"]
                        and g["h3Um"] * 1000 >= 1300 * g["h2Um"]
                        and g["f1Scaled"] != 0
                        and (e21 * e32 > 0)
                        and ((g["h2Um"] * g["h2Um"] > g["h1Um"] * g["h3Um"]) or (abs(e21) < abs(e32)))
                        and str(g["status"]).lower() == "pass"
                        and abs_ceil > 0
                        and max(0, int(g["gciFinePermille"]) - 1) * abs(int(g["f1Scaled"])) <= abs_ceil * 1_000_000
                        and int(fem_obj["uNumUm"]) >= abs_ceil
                    )
            if orient_ok and gci_ok:
                return _eval_wc(wc, req["gReqUm"])
    elif t == "cadLowerBound":
        b = _lookup_metric_bounds(cad.get("measurements", []), req["metric"])
        if b is not None and b[0] >= req["minVal"]:
            return "proved"
    elif t == "cadUpperBound":
        b = _lookup_metric_bounds(cad.get("measurements", []), req["metric"])
        if b is not None and b[1] <= req["maxVal"]:
            return "proved"
    elif t == "rkdPackage":
        rkd = _lookup_by_id(rkds, "packageId", req["packageId"])
        if rkd is not None and check_rkd_package(req["rkdCharter"], cad_hash, rkd):
            return "proved"
    elif t == "artifactBound":
        a = _lookup_by_id(arts, "artifactId", req["artifactId"])
        if a and a["mode"] == req["mode"]:
            b = _lookup_metric_bounds(a["metrics"], req["metric"])
            if b is not None and req["minVal"] <= b[0] and b[1] <= req["maxVal"]:
                return "proved"
    elif t == "externalCheckPassed":
        ec = _lookup_by_id(exts, "checkId", req["checkId"])
        req_items = list(req.get("requiredItems", []))
        allowed_skipped = list(req.get("allowedSkipped", []))
        if ec and ec["ownerTool"] == req["expectedOwner"] and ec["scope"] == req["expectedScope"]:
            modes_checked = list(ec.get("modesChecked", []))
            mode_agnostic = req["expectedScope"] in ("ssot_bom", "dfm_inspection", "tolerance_bearing")
            mode_ok = (req["mode"] in modes_checked) or (mode_agnostic and len(modes_checked) == 0)
            skipped = list(ec.get("skippedChecks", []))
            checked = list(ec.get("checkedItems", []))
            st = ec["status"]
            st_ok = st in ("pass", "qualified") or (st == "warn" and bool(req.get("allowWarn", False)))
            bound_rkd_id = str(req.get("boundRkdPackageId") or "").strip()
            ssot_ok = True
            if ec["scope"] == "ssot_bom":
                if bound_rkd_id:
                    rkd_b = _lookup_by_id(rkds, "packageId", bound_rkd_id)
                    if rkd_b is None:
                        ssot_ok = False
                    else:
                        ec_rev = str(ec.get("revision") or "").strip()
                        rkd_rev = str(rkd_b.get("revision") or "").strip()
                        ssot_ok = (ec["inputSha256"] == rkd_b["packageSha256"]) and (
                            not ec_rev or not rkd_rev or ec_rev == rkd_rev
                        )
                elif len(rkds) == 1:
                    rkd_b = rkds[0]
                    ec_rev = str(ec.get("revision") or "").strip()
                    rkd_rev = str(rkd_b.get("revision") or "").strip()
                    ssot_ok = (ec["inputSha256"] == rkd_b["packageSha256"]) and (
                        not ec_rev or not rkd_rev or ec_rev == rkd_rev
                    )
                elif len(rkds) > 1:
                    ssot_ok = False
            if (
                mode_ok
                and ec.get("hasAgentAssumption") is False
                and all(s in allowed_skipped for s in skipped)
                and all((it in checked and it not in skipped) for it in req_items)
                and st_ok
                and ssot_ok
            ):
                return "proved"
    return "refuted"


def _check_integrity(charter: dict[str, Any], pkg: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    reqs = charter.get("requirements", [])
    if not reqs:
        errs.append("[CHARTER] Empty requirements")
    if not _all_distinct([r["reqId"] for r in reqs]):
        errs.append("[CHARTER] Duplicate reqId")
    failed_hw = _collect_failed_experimental_reqs(charter)
    if failed_hw:
        errs.append(f"[CHARTER/HARDWARE] Failed physical hardware test(s): {failed_hw}")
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
        ims = r.get("intervals", [])
        pf_sha = str(r.get("primaryFileSha256") or "")
        # Q9: Reject non-boolean `hasPrestressedStaticStep` (e.g., string "false" or int 1)
        if "hasPrestressedStaticStep" in r and not isinstance(r["hasPrestressedStaticStep"], bool):
            errs.append(f"[FEM/INTEGRITY] {r['runId']} invalid non-bool hasPrestressedStaticStep")
        if not (
            r["cadHash"] == cad_hash
            and is_valid_sha256_hex(r["bundleSha256"])
            and (pf_sha == "" or is_valid_sha256_hex(pf_sha))
            and r["runCompleted"] is True
            and r["solverErrors"] == 0
            and _all_distinct([m["key"] for m in r.get("metrics", [])])
            and _all_distinct([im["metric"] for im in ims])
            and all(im["halfWidth"] >= 0 and _norm_prov(im["provenance"]) != "agentAssumption" for im in ims)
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
            and bool(ec.get("scope"))
            and ec.get("envelopeStatusOk") is True
            and ec.get("hasAgentAssumption") is False
            and ec.get("status") != "diagnostic"
            and is_valid_sha256_hex(ec["inputSha256"])
            and is_valid_sha256_hex(ec["reportSha256"])
        ):
            errs.append(f"[EXTCHECK/INTEGRITY] {ec['checkId']}")

    wcs = pkg.get("workingClearances", [])
    if not _all_distinct([wc["clearanceId"] for wc in wcs]):
        errs.append("[CLEARANCE] Duplicate clearanceId")
    for wc in wcs:
        if not _wc_integrity(cad_hash, wc):
            errs.append(f"[CLEARANCE/INTEGRITY] {wc['clearanceId']}")

    return errs


def check_package_outcome(charter: dict[str, Any], pkg: dict[str, Any]) -> tuple[str, list[str]]:
    """Return 3-valued outcome `('PROVED' | 'INDETERMINATE' | 'REFUTED', errors)` matching Lean 4 1:1."""
    int_errs = _check_integrity(charter, pkg)
    req_states = [(req["reqId"], _eval_requirement_state(charter, pkg, req)) for req in charter.get("requirements", [])]
    req_errs = [f"[REQ/{rid}] {st}" for rid, st in req_states if st != "proved"]
    all_errs = int_errs + req_errs
    if not all_errs:
        return "PROVED", []
    if (
        not int_errs
        and all(st in ("proved", "indeterminate") for _, st in req_states)
        and any(st == "indeterminate" for _, st in req_states)
    ):
        return "INDETERMINATE", all_errs
    return "REFUTED", all_errs


def check_package(charter: dict[str, Any], pkg: dict[str, Any]) -> list[str]:
    _, errs = check_package_outcome(charter, pkg)
    return errs


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("Usage: python_gate.py <charter.json> <evidence.json>", file=sys.stderr)
        return 1
    charter = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    pkg = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
    outcome, errs = check_package_outcome(charter, pkg)
    if outcome == "PROVED":
        print(f"GO (QUALIFIED/PROVED): {pkg.get('revision', 'unknown')}")
        return 0
    if outcome == "INDETERMINATE":
        print(f"NO-GO (INDETERMINATE): {pkg.get('revision', 'unknown')} ({len(errs)} obligations)")
        for e in errs:
            print(f"  - {e}")
        return 3
    print(f"NO-GO (WITHHELD/REFUTED): {pkg.get('revision', 'unknown')} ({len(errs)} obligations)")
    for e in errs:
        print(f"  - {e}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

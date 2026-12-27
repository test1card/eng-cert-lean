#!/usr/bin/env python3
"""Pure-Python reference oracle matching EngCert.Spec v4.3 (Triad 1.0) + EngCert.Core 1:1.

Used by the randomized logic fuzzer to cross-check Lean 4 kernel verdicts (`PROVED`, `INDETERMINATE`, `REFUTED`).
"""
from __future__ import annotations

import json
import math
import re
import sys
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_VALID_CLOSURE_METHODS = frozenset({"directional", "radial_xy", "radial_xz", "radial_yz", "omnidirectional"})
_VALID_AXIS_DIRS = frozenset({"+x", "-x", "+y", "-y", "+z", "-z"})
_DEC_TOK_RE = re.compile(r"^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z")


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _strict_int_opt(v: Any) -> int | None:
    return v if _is_strict_int(v) else None


def _strict_nonneg_int_opt(v: Any) -> int | None:
    return v if (_is_strict_int(v) and v >= 0) else None


def _parse_dec_tok(tok: str) -> tuple[int, int] | None:
    if not isinstance(tok, str) or not _DEC_TOK_RE.match(tok):
        return None
    neg = tok.startswith("-")
    rest = tok[1:] if neg else tok
    if "." in rest:
        ip, fp = rest.split(".", 1)
        den = 10 ** len(fp)
        mag = int(ip) * den + int(fp)
    else:
        den = 1
        mag = int(rest)
    return (-mag if neg else mag), den


def _is_valid_unit_normal_vec(d: Any) -> bool:
    if not isinstance(d, str):
        return False
    parts = d.split(",")
    if len(parts) != 3:
        return False
    parsed = [_parse_dec_tok(p) for p in parts]
    if any(p is None for p in parsed):
        return False
    (n1, d1), (n2, d2), (n3, d3) = parsed  # type: ignore[misc]
    big_d = d1 * d2 * d3
    a = n1 * d2 * d3
    b = n2 * d1 * d3
    c = n3 * d1 * d2
    norm_sq = abs(a * a + b * b + c * c)
    d_sq = abs(big_d * big_d)
    return (
        d_sq > 0
        and 999_998_000_001 * d_sq <= norm_sq * 1_000_000_000_000
        and norm_sq * 1_000_000_000_000 <= 1_000_002_000_001 * d_sq
    )


def _is_valid_nset_name(s: Any) -> bool:
    """R4-11 + R5-09 (§8.2, §9.3): Pure visible ASCII non-whitespace token (`0x21..0x7E`, literal `*`/`?` allowed)."""
    if not isinstance(s, str) or not s:
        return False
    return all(33 <= ord(ch) <= 126 for ch in s)


def _ascii_upper(s: str) -> str:
    return "".join(chr(ord(c) - 32) if "a" <= c <= "z" else c for c in s)


def _is_valid_direction(d: Any) -> bool:
    return isinstance(d, str) and (d in _VALID_AXIS_DIRS or _is_valid_unit_normal_vec(d))


def _canon_dec_tok(tok: str) -> str:
    """R5-11 (§9.4): Canonicalize validated §8.1 decimal token (strip trailing fractional zeros & normalize -0 -> 0)."""
    parsed = _parse_dec_tok(tok)
    if parsed is None:
        return ""
    if parsed[0] == 0:
        return "0"
    neg = tok.startswith("-")
    rest = tok[1:] if neg else tok
    if "." in rest:
        ip, fp = rest.split(".", 1)
        fp = fp.rstrip("0")
        core = f"{ip}.{fp}" if fp else ip
    else:
        core = rest
    return f"-{core}" if neg else core


def _negate_dec_tok(tok: str) -> str:
    c = _canon_dec_tok(tok)
    if not c:
        return ""
    if c == "0":
        return "0"
    return c[1:] if c.startswith("-") else f"-{c}"


def _canon_direction(d: Any) -> str:
    """R5-11 (§9.4): Canonical axis or normalized unit normal (`0.60,0.80,-0.00 -> 0.6,0.8,0`)."""
    if not isinstance(d, str):
        return ""
    if d in _VALID_AXIS_DIRS:
        return d
    if _is_valid_unit_normal_vec(d):
        s1, s2, s3 = d.split(",")
        return f"{_canon_dec_tok(s1)},{_canon_dec_tok(s2)},{_canon_dec_tok(s3)}"
    return ""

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


_AXIS_RATVEC3: dict[str, tuple[int, int, int, int]] = {
    "+x": (1, 0, 0, 1),
    "-x": (-1, 0, 0, 1),
    "+y": (0, 1, 0, 1),
    "-y": (0, -1, 0, 1),
    "+z": (0, 0, 1, 1),
    "-z": (0, 0, -1, 1),
}
_NON_DIR_CLOSURE_METHODS = frozenset({"radial_xy", "radial_xz", "radial_yz", "omnidirectional"})


def _parse_ratvec3(raw: Any) -> tuple[int, int, int, int]:
    """Triad 1.2 §7.2: 1:1 mirror of pipeline `_parse_direction_to_ratvec3` -> `(nx, ny, nz, den)`."""
    if not isinstance(raw, str) or not raw or not _is_valid_nset_name(raw):
        return (0, 0, 0, 0)
    if raw in _AXIS_RATVEC3:
        return _AXIS_RATVEC3[raw]
    parts = raw.split(",")
    if len(parts) != 3:
        return (0, 0, 0, 0)
    fracs: list[Fraction] = []
    for p in parts:
        if not _DEC_TOK_RE.match(p):
            return (0, 0, 0, 0)
        try:
            d = Decimal(p)
        except InvalidOperation:
            return (0, 0, 0, 0)
        if not d.is_finite():
            return (0, 0, 0, 0)
        fracs.append(Fraction(d))
    den = math.lcm(fracs[0].denominator, fracs[1].denominator, fracs[2].denominator)
    nx = int(fracs[0] * den)
    ny = int(fracs[1] * den)
    nz = int(fracs[2] * den)
    g = math.gcd(abs(nx), abs(ny), abs(nz), den)
    if g > 1:
        nx //= g
        ny //= g
        nz //= g
        den //= g
    return (nx, ny, nz, den)


def _ratvec3_is_unit(v: tuple[int, int, int, int]) -> bool:
    nx, ny, nz, den = v
    if den <= 0:
        return False
    norm_sq = abs(nx * nx + ny * ny + nz * nz)
    d_sq = den * den
    return (
        999_998_000_001 * d_sq <= norm_sq * 1_000_000_000_000
        and norm_sq * 1_000_000_000_000 <= 1_000_002_000_001 * d_sq
    )


def _ratvec3_same_dir(u: tuple[int, int, int, int], v: tuple[int, int, int, int]) -> bool:
    return (
        u[3] > 0 and v[3] > 0
        and u[0] * v[3] == v[0] * u[3]
        and u[1] * v[3] == v[1] * u[3]
        and u[2] * v[3] == v[2] * u[3]
    )


def _ratvec3_opposite_dir(u: tuple[int, int, int, int], v: tuple[int, int, int, int]) -> bool:
    return (
        u[3] > 0 and v[3] > 0
        and u[0] * v[3] == -(v[0] * u[3])
        and u[1] * v[3] == -(v[1] * u[3])
        and u[2] * v[3] == -(v[2] * u[3])
    )


def metric_allowed_for_analysis_kind(metric: str, ak_raw: Any) -> bool:
    """Triad 1.2 §2: 1:1 mirror of Lean `EngCert.Core.metricAllowedForAnalysisKind` (fail-closed `False` on unknown!)."""
    ak = _norm_ak(ak_raw)
    if ak == "unknown":
        return False
    if metric in ("mesh_mass_g", "single_layer_pct"):
        return True
    if metric in ("max_temp_mK", "min_temp_mK") or metric.startswith(("temp_", "heat_", "energy_", "thermal_", "delta_temp_")):
        return ak in ("thermal", "thermoMechanical")
    if metric.startswith("mode_"):
        return ak == "modal"
    if metric.startswith(("buckling_", "min_signed_buckling")) or metric == "has_negative_buckling":
        return ak == "buckling"
    if metric.startswith("reaction_"):
        return ak in ("static", "thermoMechanical")
    if metric in (
        "max_disp_um", "max_mises_kPa", "stress_elset_coverage_permille", "rf_boundary_coverage_permille"
    ) or metric.startswith(("applied_pressure_kPa", "contact_area_")):
        return ak in ("static", "thermoMechanical")
    return False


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
    if pkg.get("missingMassItems"):
        return False
    return True


def _invert_direction(d: Any) -> str:
    if not isinstance(d, str):
        return ""
    axis_inv = {"+x": "-x", "-x": "+x", "+y": "-y", "-y": "+y", "+z": "-z", "-z": "+z"}
    if d in axis_inv:
        return axis_inv[d]
    if _is_valid_unit_normal_vec(d):
        s1, s2, s3 = d.split(",")
        return f"{_negate_dec_tok(s1)},{_negate_dec_tok(s2)},{_negate_dec_tok(s3)}"
    return ""


def _clearance_orientation_matches(
    s_a: Any, s_b: Any, s_method: Any, s_dir: Any,
    exp_a: Any, exp_b: Any, exp_method: Any, exp_dir: Any,
) -> bool:
    if not (
        _is_valid_nset_name(s_a) and _is_valid_nset_name(s_b)
        and _is_valid_nset_name(exp_a) and _is_valid_nset_name(exp_b)
    ):
        return False
    if _ascii_upper(s_a) == _ascii_upper(s_b) or _ascii_upper(exp_a) == _ascii_upper(exp_b):
        return False
    if (
        not isinstance(s_method, str) or not isinstance(exp_method, str)
        or s_method not in _VALID_CLOSURE_METHODS or exp_method not in _VALID_CLOSURE_METHODS
        or s_method != exp_method
    ):
        return False
    if not isinstance(s_dir, str) or not isinstance(exp_dir, str):
        return False
    s_vec = _parse_ratvec3(s_dir) if s_dir else (0, 0, 0, 0)
    exp_vec = _parse_ratvec3(exp_dir) if exp_dir else (0, 0, 0, 0)
    if exp_method == "directional":
        return _ratvec3_is_unit(exp_vec) and _ratvec3_is_unit(s_vec) and (
            (s_a == exp_a and s_b == exp_b and _ratvec3_same_dir(s_vec, exp_vec))
            or (s_a == exp_b and s_b == exp_a and _ratvec3_opposite_dir(s_vec, exp_vec))
        )
    return s_dir == "" and exp_dir == "" and s_vec[3] == 0 and exp_vec[3] == 0 and (
        (s_a == exp_a and s_b == exp_b) or (s_a == exp_b and s_b == exp_a)
    )


def _expand_qoi_dir_shorthand(d: str) -> str:
    return {"x": "+x", "y": "+y", "z": "+z"}.get(d, d)


def _parse_qoi_clearance_orientation(qoi_key: Any) -> tuple[str, str, str, tuple[int, int, int, int]]:
    if not isinstance(qoi_key, str) or not qoi_key.startswith("clearance_closure_") or "_um:" not in qoi_key:
        return ("", "", "", (0, 0, 0, 0))
    idx = qoi_key.find("_um:")
    mid = qoi_key[len("clearance_closure_"):idx]
    rest = qoi_key[idx + len("_um:"):]
    parts = rest.split(":")
    if len(parts) != 2:
        return ("", "", "", (0, 0, 0, 0))
    q_a, q_b = parts[0], parts[1]
    if not _is_valid_nset_name(q_a) or not _is_valid_nset_name(q_b):
        return ("", "", "", (0, 0, 0, 0))
    if mid in _NON_DIR_CLOSURE_METHODS:
        return (mid, q_a, q_b, (0, 0, 0, 0))
    q_dir = _expand_qoi_dir_shorthand(mid)
    vec = _parse_ratvec3(q_dir)
    if vec[3] <= 0:
        return ("", "", "", (0, 0, 0, 0))
    return ("directional", q_a, q_b, vec)


def _gci_qoi_matches_clearance(qoi_key: Any, exp_a: Any, exp_b: Any, exp_method: Any, exp_dir: Any) -> bool:
    q_method, q_a, q_b, q_vec = _parse_qoi_clearance_orientation(qoi_key)
    if not (_is_valid_nset_name(exp_a) and _is_valid_nset_name(exp_b)) or _ascii_upper(exp_a) == _ascii_upper(exp_b):
        return False
    if not isinstance(exp_method, str) or exp_method not in _VALID_CLOSURE_METHODS or q_method != exp_method:
        return False
    if not (_is_valid_nset_name(q_a) and _is_valid_nset_name(q_b)) or _ascii_upper(q_a) == _ascii_upper(q_b):
        return False
    if not isinstance(exp_dir, str):
        return False
    exp_vec = _parse_ratvec3(exp_dir) if exp_dir else (0, 0, 0, 0)
    if exp_method == "directional":
        return _ratvec3_is_unit(exp_vec) and _ratvec3_is_unit(q_vec) and (
            (q_a == exp_a and q_b == exp_b and _ratvec3_same_dir(q_vec, exp_vec))
            or (q_a == exp_b and q_b == exp_a and _ratvec3_opposite_dir(q_vec, exp_vec))
        )
    return exp_dir == "" and exp_vec[3] == 0 and q_vec[3] == 0 and (
        (q_a == exp_a and q_b == exp_b) or (q_a == exp_b and q_b == exp_a)
    )


def _gci_primary_cert_sound(g: dict[str, Any], check_abs: bool, max_gci_permille: int) -> bool:
    """R5-05 + R5-06 + R5-07 (§9.1): 1:1 mirror of Lean `GciPrimaryCertSound`."""
    h1 = _strict_nonneg_int_opt(g.get("h1Um"))
    h2 = _strict_nonneg_int_opt(g.get("h2Um"))
    h3 = _strict_nonneg_int_opt(g.get("h3Um"))
    h1_m = _strict_nonneg_int_opt(g.get("h1Micro", 0))
    h2_m = _strict_nonneg_int_opt(g.get("h2Micro", 0))
    h3_m = _strict_nonneg_int_opt(g.get("h3Micro", 0))
    f1 = _strict_int_opt(g.get("f1Scaled"))
    f2 = _strict_int_opt(g.get("f2Scaled"))
    f3 = _strict_int_opt(g.get("f3Scaled"))
    f1_pm = _strict_int_opt(g.get("f1Pm", 0))
    f2_pm = _strict_int_opt(g.get("f2Pm", 0))
    f3_pm = _strict_int_opt(g.get("f3Pm", 0))
    gci_pm = _strict_nonneg_int_opt(g.get("gciFinePermille"))
    gci_ppm = _strict_nonneg_int_opt(g.get("gciFinePpm", 0))
    abs_ceil = _strict_nonneg_int_opt(g.get("gciFineAbsUmCeil", 0))
    fs_num = _strict_nonneg_int_opt(g.get("gciFsNum", 125))
    fs_den = _strict_nonneg_int_opt(g.get("gciFsDen", 100))
    if any(
        v is None
        for v in (h1, h2, h3, h1_m, h2_m, h3_m, f1, f2, f3, f1_pm, f2_pm, f3_pm, gci_pm, gci_ppm, abs_ceil, fs_num, fs_den)
    ):
        return False
    e21_pm = f2_pm - f1_pm  # type: ignore[operator]
    e32_pm = f3_pm - f2_pm  # type: ignore[operator]
    e21_pm_abs = abs(e21_pm)
    e32_pm_abs = abs(e32_pm)
    f1_pm_abs = abs(f1_pm)  # type: ignore[arg-type]
    if not (
        h1_m > 0  # type: ignore[operator]
        and h2_m * 1000 >= 1300 * h1_m  # type: ignore[operator]
        and h3_m * 1000 >= 1300 * h2_m  # type: ignore[operator]
        and abs(h1_m - h1 * 1000) <= 1000  # type: ignore[operator]
        and abs(h2_m - h2 * 1000) <= 1000  # type: ignore[operator]
        and abs(h3_m - h3 * 1000) <= 1000  # type: ignore[operator]
        and f1_pm_abs > 0
        and e21_pm * e32_pm > 0
        and abs(f1_pm - f1 * 1000) <= 1000  # type: ignore[operator]
        and abs(f2_pm - f2 * 1000) <= 1000  # type: ignore[operator]
        and abs(f3_pm - f3 * 1000) <= 1000  # type: ignore[operator]
        and gci_ppm > 0  # type: ignore[operator]
        and gci_ppm <= gci_pm * 1000  # type: ignore[operator]
        and max(0, gci_pm - 1) * 1000 < gci_ppm  # type: ignore[operator]
        and fs_den > 0  # type: ignore[operator]
        and fs_num * 100 >= 125 * fs_den  # type: ignore[operator]
    ):
        return False
    if h2_m * h2_m == h1_m * h3_m:  # type: ignore[operator]
        if not (
            e32_pm_abs > e21_pm_abs
            and fs_num * e21_pm_abs * e21_pm_abs * 1_000_000 <= gci_ppm * fs_den * f1_pm_abs * (e32_pm_abs - e21_pm_abs)  # type: ignore[operator]
            and fs_num * e21_pm_abs * e21_pm_abs * 1_000 <= gci_pm * fs_den * f1_pm_abs * (e32_pm_abs - e21_pm_abs)  # type: ignore[operator]
            and fs_num * e21_pm_abs * e21_pm_abs * 1_000 <= max_gci_permille * fs_den * f1_pm_abs * (e32_pm_abs - e21_pm_abs)  # type: ignore[operator]
        ):
            return False
        if check_abs:
            return (
                abs_ceil > 0  # type: ignore[operator]
                and fs_num * e21_pm_abs * e21_pm_abs <= abs_ceil * fs_den * 1_000_000 * (e32_pm_abs - e21_pm_abs)  # type: ignore[operator]
            )
        return True
    k_l = _strict_nonneg_int_opt(g.get("pLowerNum", 0))
    d_l = _strict_nonneg_int_opt(g.get("pLowerDen", 1))
    r21_lo_n = _strict_nonneg_int_opt(g.get("r21PowLoNum", 0))
    r21_lo_d = _strict_nonneg_int_opt(g.get("r21PowLoDen", 1))
    r21_hi_n = _strict_nonneg_int_opt(g.get("r21PowHiNum", 0))
    r21_hi_d = _strict_nonneg_int_opt(g.get("r21PowHiDen", 1))
    r32_hi_n = _strict_nonneg_int_opt(g.get("r32PowHiNum", 0))
    r32_hi_d = _strict_nonneg_int_opt(g.get("r32PowHiDen", 1))
    if any(v is None for v in (k_l, d_l, r21_lo_n, r21_lo_d, r21_hi_n, r21_hi_d, r32_hi_n, r32_hi_d)):
        return False
    if not (
        0 < k_l <= 512  # type: ignore[operator]
        and 0 < d_l <= 64  # type: ignore[operator]
        and r21_lo_d > 0 and r21_hi_d > 0 and r32_hi_d > 0  # type: ignore[operator]
        and r21_lo_n > r21_lo_d and r21_hi_n > r21_hi_d and r32_hi_n > r32_hi_d  # type: ignore[operator]
        and (r21_lo_n ** d_l) * (h1_m ** k_l) <= (h2_m ** k_l) * (r21_lo_d ** d_l)  # type: ignore[operator]
        and (h2_m ** k_l) * (r21_hi_d ** d_l) <= (r21_hi_n ** d_l) * (h1_m ** k_l)  # type: ignore[operator]
        and (h3_m ** k_l) * (r32_hi_d ** d_l) <= (r32_hi_n ** d_l) * (h2_m ** k_l)  # type: ignore[operator]
        and e21_pm_abs * r21_hi_n * (r32_hi_n - r32_hi_d) * r21_lo_d  # type: ignore[operator]
            <= e32_pm_abs * (r21_lo_n - r21_lo_d) * r21_hi_d * r32_hi_d  # type: ignore[operator]
        and fs_num * e21_pm_abs * r21_lo_d * 1_000_000  # type: ignore[operator]
            <= gci_ppm * fs_den * f1_pm_abs * (r21_lo_n - r21_lo_d)  # type: ignore[operator]
        and fs_num * e21_pm_abs * r21_lo_d * 1_000  # type: ignore[operator]
            <= gci_pm * fs_den * f1_pm_abs * (r21_lo_n - r21_lo_d)  # type: ignore[operator]
        and fs_num * e21_pm_abs * r21_lo_d * 1_000  # type: ignore[operator]
            <= max_gci_permille * fs_den * f1_pm_abs * (r21_lo_n - r21_lo_d)  # type: ignore[operator]
    ):
        return False
    if check_abs:
        return (
            abs_ceil > 0  # type: ignore[operator]
            and fs_num * e21_pm_abs * r21_lo_d  # type: ignore[operator]
                <= abs_ceil * fs_den * 1_000_000 * (r21_lo_n - r21_lo_d)  # type: ignore[operator]
        )
    return True


def _wc_integrity(cad_hash: str, wc: dict[str, Any]) -> bool:
    c = wc["cad"]
    f = wc["fem"]
    c_ga = _norm_part_group(c.get("groupA"))
    c_gb = _norm_part_group(c.get("groupB"))
    f_ga = _norm_part_group(f.get("groupA"))
    f_gb = _norm_part_group(f.get("groupB"))
    f_ak = _norm_ak(f.get("analysisKind"))
    g_cad = _strict_int_opt(c.get("gCadMinUm"))
    dg_mfg = _strict_nonneg_int_opt(c.get("dgMfgUm"))
    dg_asm = _strict_nonneg_int_opt(c.get("dgAsmUm"))
    dg_th = _strict_nonneg_int_opt(f.get("dgThermalUm"))
    dg_mc = _strict_nonneg_int_opt(f.get("dgMechUm"))
    u_num = _strict_nonneg_int_opt(f.get("uNumUm"))
    live_dg = _strict_nonneg_int_opt(f.get("liveDgUm")) if "liveDgUm" in f else None
    if any(x is None for x in (g_cad, dg_mfg, dg_asm, dg_th, dg_mc, u_num, live_dg)):
        return False
    ak_ok = (f_ak == "thermoMechanical") or (dg_th == 0 and f_ak == "static")
    s_na = f.get("sourceNsetA", "")
    s_nb = f.get("sourceNsetB", "")
    nset_pair_ok = (s_na == "") or (
        _is_valid_nset_name(s_na) and _is_valid_nset_name(s_nb) and _ascii_upper(s_na) != _ascii_upper(s_nb)
    )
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
        and nset_pair_ok
        and f.get("liveDgVerified") is True
        and (
            not str(c.get("revision") or "").strip()
            or not str(f.get("revision") or "").strip()
            or str(c.get("revision")).strip() == str(f.get("revision")).strip()
        )
        and _group_pair_valid(c_ga, c_gb)
        and _group_pair_valid(f_ga, f_gb)
        and _group_pair_matches(c_ga, c_gb, f_ga, f_gb)
        and ak_ok
        and (dg_th + dg_mc >= live_dg)  # type: ignore[operator]
        and (_norm_uk(f["uncertaintyKind"]) != "gciBound" or u_num > 0)  # type: ignore[operator]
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
                and _gci_primary_cert_sound(g, False, req["maxGciPermille"])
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
        gci_sid = req.get("gciStudyId") if isinstance(req.get("gciStudyId"), str) else ""
        exp_na = req.get("nsetA") if isinstance(req.get("nsetA"), str) else ""
        exp_nb = req.get("nsetB") if isinstance(req.get("nsetB"), str) else ""
        exp_cm = req.get("closureMode") if isinstance(req.get("closureMode"), str) else ""
        exp_dir = req.get("direction") if isinstance(req.get("direction"), str) else ""
        g_req_um = _strict_int_opt(req.get("gReqUm"))
        if (
            wc
            and run
            and g_req_um is not None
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
            s_na = fem_obj.get("sourceNsetA") if isinstance(fem_obj.get("sourceNsetA"), str) else ""
            s_nb = fem_obj.get("sourceNsetB") if isinstance(fem_obj.get("sourceNsetB"), str) else ""
            s_cm = fem_obj.get("sourceMethod") if isinstance(fem_obj.get("sourceMethod"), str) else ""
            s_dir = fem_obj.get("sourceDirection") if isinstance(fem_obj.get("sourceDirection"), str) else ""
            orient_ok = _clearance_orientation_matches(s_na, s_nb, s_cm, s_dir, exp_na, exp_nb, exp_cm, exp_dir)
            gci_ok = True
            if _norm_uk(fem_obj["uncertaintyKind"]) == "gciBound":
                g = _lookup_by_id(gcis, "studyId", gci_sid) if gci_sid else None
                if g is None:
                    gci_ok = False
                else:
                    h1 = _strict_nonneg_int_opt(g.get("h1Um"))
                    h2 = _strict_nonneg_int_opt(g.get("h2Um"))
                    h3 = _strict_nonneg_int_opt(g.get("h3Um"))
                    f1 = _strict_int_opt(g.get("f1Scaled"))
                    f2 = _strict_int_opt(g.get("f2Scaled"))
                    f3 = _strict_int_opt(g.get("f3Scaled"))
                    f1_pm = _strict_int_opt(g.get("f1Pm", 0))
                    f2_pm = _strict_int_opt(g.get("f2Pm", 0))
                    f3_pm = _strict_int_opt(g.get("f3Pm", 0))
                    gci_pm = _strict_nonneg_int_opt(g.get("gciFinePermille"))
                    abs_ceil = _strict_nonneg_int_opt(g.get("gciFineAbsUmCeil", 0))
                    u_num = _strict_nonneg_int_opt(fem_obj.get("uNumUm"))
                    live_dg = _strict_nonneg_int_opt(fem_obj.get("liveDgUm"))
                    if any(
                        v is None
                        for v in (h1, h2, h3, f1, f2, f3, f1_pm, f2_pm, f3_pm, gci_pm, abs_ceil, u_num, live_dg)
                    ):
                        gci_ok = False
                    else:
                        e21 = f2 - f1  # type: ignore[operator]
                        e32 = f3 - f2  # type: ignore[operator]
                        e21_abs = abs(e21)
                        e32_abs = abs(e32)
                        gci_ok = (
                            g["mode"] == req["mode"]
                            and _norm_unit(g["unitSystem"]) == _norm_unit(run["unitSystem"])
                            and g["fineBundleSha256"] == run["bundleSha256"]
                            and _gci_qoi_matches_clearance(g.get("qoiKey"), exp_na, exp_nb, exp_cm, exp_dir)
                            and h1 > 0  # type: ignore[operator]
                            and h2 * 1000 >= 1300 * h1  # type: ignore[operator]
                            and h3 * 1000 >= 1300 * h2  # type: ignore[operator]
                            and f1 > 0 and f2 >= 0 and f3 >= 0  # type: ignore[operator]
                            and f1_pm > 0 and f2_pm >= 0 and f3_pm >= 0  # type: ignore[operator]
                            and (e21 * e32 > 0)
                            and ((h2 * h2 > h1 * h3) or (e21_abs < e32_abs))  # type: ignore[operator]
                            and str(g["status"]).lower() == "pass"
                            and _gci_primary_cert_sound(g, True, gci_pm)  # type: ignore[arg-type]
                            and f1_pm <= live_dg * 1_000_000 + 1  # type: ignore[operator]
                            and live_dg * 1_000_000 < f1_pm + 1_000_001  # type: ignore[operator]
                            and u_num >= abs_ceil  # type: ignore[operator]
                        )
            if orient_ok and gci_ok:
                return _eval_wc(wc, g_req_um)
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


def _validate_charter_req_types(req: dict[str, Any]) -> str | None:
    """R4-13: Strict Nat/Int/Bool type validation on every Charter requirement BEFORE any arithmetic."""
    rid = req.get("reqId")
    t = req.get("type")
    if t == "runParity":
        if (
            _strict_int_opt(req.get("target")) is None
            or _strict_nonneg_int_opt(req.get("absTol", 0)) is None
            or _strict_nonneg_int_opt(req.get("relTolPermille", 0)) is None
        ):
            return f"[CHARTER/TYPE] {rid} runParity non-int field"
    elif t == "runLowerBound":
        if _strict_int_opt(req.get("minVal")) is None:
            return f"[CHARTER/TYPE] {rid} runLowerBound non-int minVal"
    elif t == "runUpperBound":
        if _strict_int_opt(req.get("maxVal")) is None:
            return f"[CHARTER/TYPE] {rid} runUpperBound non-int maxVal"
    elif t == "submodelMassParity":
        if _strict_nonneg_int_opt(req.get("tolPermille")) is None:
            return f"[CHARTER/TYPE] {rid} submodelMassParity non-nat tolPermille"
        for pm in req.get("parts", []):
            if not isinstance(pm, dict) or _strict_nonneg_int_opt(pm.get("densityKgM3")) is None:
                return f"[CHARTER/TYPE] {rid} submodelMassParity non-nat densityKgM3"
    elif t == "crossSolver":
        if (
            _strict_nonneg_int_opt(req.get("absTol", 0)) is None
            or _strict_nonneg_int_opt(req.get("relTolPermille", 0)) is None
        ):
            return f"[CHARTER/TYPE] {rid} crossSolver non-nat tolerance"
    elif t == "gciConverged":
        if (
            _strict_nonneg_int_opt(req.get("formalOrderMilli")) is None
            or _strict_nonneg_int_opt(req.get("maxGciPermille")) is None
            or ("allowMarginal" in req and not isinstance(req["allowMarginal"], bool))
        ):
            return f"[CHARTER/TYPE] {rid} gciConverged invalid numeric/bool field"
    elif t in ("intervalUpperBound", "intervalLowerBound"):
        if _strict_int_opt(req.get("limit")) is None:
            return f"[CHARTER/TYPE] {rid} {t} non-int limit"
    elif t == "workingClearance":
        if _strict_int_opt(req.get("gReqUm")) is None:
            return f"[CHARTER/TYPE] {rid} workingClearance non-int gReqUm"
    elif t == "cadLowerBound":
        if _strict_int_opt(req.get("minVal")) is None:
            return f"[CHARTER/TYPE] {rid} cadLowerBound non-int minVal"
    elif t == "cadUpperBound":
        if _strict_int_opt(req.get("maxVal")) is None:
            return f"[CHARTER/TYPE] {rid} cadUpperBound non-int maxVal"
    elif t == "artifactBound":
        if _strict_int_opt(req.get("minVal")) is None or _strict_int_opt(req.get("maxVal")) is None:
            return f"[CHARTER/TYPE] {rid} artifactBound non-int minVal/maxVal"
    elif t == "rkdPackage":
        rc = req.get("rkdCharter") or {}
        if _strict_nonneg_int_opt(rc.get("massRollupTolPermille", 5)) is None:
            return f"[CHARTER/TYPE] {rid} rkdPackage non-nat massRollupTolPermille"
    elif t == "externalCheckPassed":
        if "allowWarn" in req and not isinstance(req["allowWarn"], bool):
            return f"[CHARTER/TYPE] {rid} externalCheckPassed non-bool allowWarn"
    return None


def _check_integrity(charter: dict[str, Any], pkg: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    reqs = charter.get("requirements", [])
    if not reqs:
        errs.append("[CHARTER] Empty requirements")
    if not _all_distinct([r["reqId"] for r in reqs]):
        errs.append("[CHARTER] Duplicate reqId")
    for r in reqs:
        terr = _validate_charter_req_types(r)
        if terr:
            errs.append(terr)
    failed_hw = _collect_failed_experimental_reqs(charter)
    if failed_hw:
        errs.append(f"[CHARTER/HARDWARE] Failed physical hardware test(s): {failed_hw}")
    # Triad 1.2 §1: 1:1 mirror of Lean `VcrmEntryValid` + `vcrmBindings`
    treqs = list(charter.get("triadRequirements") or [])
    if treqs:
        covered_vcrm: set[str] = set()
        for r in reqs:
            rid = str(r.get("reqId") or "").strip()
            if rid:
                covered_vcrm.add(rid)
            for cid in (r.get("coversVcrmIds") or []):
                if isinstance(cid, str) and cid.strip():
                    covered_vcrm.add(cid.strip())
        seen_tids: list[str] = []
        failed_hw_set = set(failed_hw)
        for tr in treqs:
            if not isinstance(tr, dict):
                errs.append("[VCRM] Non-object triadRequirement")
                continue
            tid = str(tr.get("id") or "").strip()
            seen_tids.append(tid)
            if not tid:
                errs.append("[VCRM] Empty triadRequirement id")
                continue
            excl = bool(tr.get("excluded", False))
            excl_reason = str(tr.get("exclusion_reason") or "").strip().strip("\ufeff").strip()
            a_st = str(tr.get("analysis_status", "PENDING")).strip().upper()
            imp_fail = a_st in ("FAIL", "REFUTED")
            exp_fail = tid in failed_hw_set
            if excl:
                if not excl_reason:
                    errs.append(f"[VCRM/{tid}] Excluded entry lacks non-blank exclusionReason")
            else:
                if imp_fail:
                    errs.append(f"[VCRM/{tid}] Imported analysis_status={a_st}")
                if exp_fail:
                    errs.append(f"[VCRM/{tid}] Failed hardware/experimental status")
                if tid not in covered_vcrm:
                    errs.append(f"[VCRM/{tid}] Mandatory VCRM entry not covered by any Charter requirement")
        if not _all_distinct(seen_tids):
            errs.append("[VCRM] Duplicate triadRequirements id")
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
    cad_ints_ok = (
        _strict_nonneg_int_opt(cad.get("volTolMilliMm3")) is not None
        and _strict_nonneg_int_opt(cad.get("contactTolUm")) is not None
        and _strict_nonneg_int_opt(cad.get("totalSolids")) is not None
        and _strict_nonneg_int_opt(cad.get("invalidSolids")) is not None
        and _strict_nonneg_int_opt(cad.get("booleanErrors")) is not None
        and _strict_nonneg_int_opt(cad.get("reportedCollisionCount")) is not None
        and _strict_nonneg_int_opt(cad.get("totalVolumeMm3")) is not None
        and all(
            _strict_int_opt(m.get("value")) is not None
            and ("hiVal" not in m or _strict_int_opt(m.get("hiVal")) is not None)
            for m in cad.get("measurements", [])
        )
    )
    if not cad_ints_ok:
        errs.append("[CAD] Invalid non-integer CAD numeric field")
    else:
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
        cvol = _strict_nonneg_int_opt(col.get("volumeMilliMm3"))
        ok = cvol is not None and any(
            ((a["partA"] == col["partA"] and a["partB"] == col["partB"]) or (a["partA"] == col["partB"] and a["partB"] == col["partA"]))
            and _strict_nonneg_int_opt(a.get("maxVolumeMilliMm3")) is not None
            and cvol <= a["maxVolumeMilliMm3"]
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
        # Q9 + R4-13: Strict bool/int validation on SolverRun fields (reject solverErrors=False, float metrics, etc.)
        if "hasPrestressedStaticStep" in r and not isinstance(r["hasPrestressedStaticStep"], bool):
            errs.append(f"[FEM/INTEGRITY] {r['runId']} invalid non-bool hasPrestressedStaticStep")
        run_types_ok = (
            _strict_nonneg_int_opt(r.get("solverErrors")) is not None
            and all(
                _strict_int_opt(m.get("value")) is not None
                and ("hiVal" not in m or _strict_int_opt(m.get("hiVal")) is not None)
                for m in r.get("metrics", [])
            )
            and all(
                _strict_int_opt(im.get("nominal")) is not None
                and _strict_nonneg_int_opt(im.get("halfWidth")) is not None
                for im in ims
            )
        )
        if not (
            run_types_ok
            and r["cadHash"] == cad_hash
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
        # R3-11 + R4-13: strict int validation on ALL numeric GCI fields (reject bool/float/str/None)
        gci_ints_ok = (
            _strict_nonneg_int_opt(g.get("medErrors")) is not None
            and _strict_nonneg_int_opt(g.get("coarseErrors")) is not None
            and _strict_nonneg_int_opt(g.get("h1Um")) is not None
            and _strict_nonneg_int_opt(g.get("h2Um")) is not None
            and _strict_nonneg_int_opt(g.get("h3Um")) is not None
            and _strict_int_opt(g.get("f1Scaled")) is not None
            and _strict_int_opt(g.get("f2Scaled")) is not None
            and _strict_int_opt(g.get("f3Scaled")) is not None
            and _strict_nonneg_int_opt(g.get("gciFinePermille")) is not None
            and _strict_nonneg_int_opt(g.get("formalOrderMilli")) is not None
            and ("gciFineAbsUmCeil" not in g or _strict_nonneg_int_opt(g.get("gciFineAbsUmCeil")) is not None)
            and ("gciFinePpm" not in g or _strict_nonneg_int_opt(g.get("gciFinePpm")) is not None)
            and ("h1Micro" not in g or _strict_nonneg_int_opt(g.get("h1Micro")) is not None)
            and ("h2Micro" not in g or _strict_nonneg_int_opt(g.get("h2Micro")) is not None)
            and ("h3Micro" not in g or _strict_nonneg_int_opt(g.get("h3Micro")) is not None)
            and ("f1Pm" not in g or _strict_int_opt(g.get("f1Pm")) is not None)
            and ("f2Pm" not in g or _strict_int_opt(g.get("f2Pm")) is not None)
            and ("f3Pm" not in g or _strict_int_opt(g.get("f3Pm")) is not None)
            and ("gciFsNum" not in g or _strict_nonneg_int_opt(g.get("gciFsNum")) is not None)
            and ("gciFsDen" not in g or _strict_nonneg_int_opt(g.get("gciFsDen")) is not None)
            and ("pLowerNum" not in g or _strict_nonneg_int_opt(g.get("pLowerNum")) is not None)
            and ("pLowerDen" not in g or _strict_nonneg_int_opt(g.get("pLowerDen")) is not None)
            and ("r21PowLoNum" not in g or _strict_nonneg_int_opt(g.get("r21PowLoNum")) is not None)
            and ("r21PowLoDen" not in g or _strict_nonneg_int_opt(g.get("r21PowLoDen")) is not None)
            and ("r21PowHiNum" not in g or _strict_nonneg_int_opt(g.get("r21PowHiNum")) is not None)
            and ("r21PowHiDen" not in g or _strict_nonneg_int_opt(g.get("r21PowHiDen")) is not None)
            and ("r32PowHiNum" not in g or _strict_nonneg_int_opt(g.get("r32PowHiNum")) is not None)
            and ("r32PowHiDen" not in g or _strict_nonneg_int_opt(g.get("r32PowHiDen")) is not None)
        )
        if not (
            gci_ints_ok
            and g["cadHash"] == cad_hash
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
    if int_errs:
        # R4-13: Stop before evaluating requirement arithmetic if any integrity/type check failed (0 TypeError).
        return "REFUTED", int_errs
    req_states = [(req["reqId"], _eval_requirement_state(charter, pkg, req)) for req in charter.get("requirements", [])]
    req_errs = [f"[REQ/{rid}] {st}" for rid, st in req_states if st != "proved"]
    if not req_errs:
        return "PROVED", []
    if (
        all(st in ("proved", "indeterminate") for _, st in req_states)
        and any(st == "indeterminate" for _, st in req_states)
    ):
        return "INDETERMINATE", req_errs
    return "REFUTED", req_errs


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

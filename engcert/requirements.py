#!/usr/bin/env python3
"""Canonical Triad 1.0 requirements (`triad_requirement.v1`), VCRM <-> Charter mapping,
semantic cross-validation, completeness warnings, and concise engineering summaries (§4, §10).

Hardened against Astra Red-Team findings:
  - `validate_triad_charter_alignment` verifies semantic consistency (mode, operator, numeric limit)
    between `triadRequirements` and matching Lean Charter `requirements` (fail-closed on drift!).
  - `export_charter_to_triad_requirements` NEVER emits `PROVED` when `kernel_verified != True`
    (e.g. Lean timeout) or when non-requirement integrity errors exist; validates `experimental_status`
    against `VALID_EXPERIMENTAL_STATUSES` (NEVER allows `"APPROVED"`!).
  - `compute_completeness_warnings` does NOT count `gciConverged` as a temperature limit bound.
  - `build_engineering_summary` reports `confirmed_requirements = 0` on timeout (`kernel_verified != True`)
    or integrity failures.

Python 3.11+ compatible, stdlib-only.
"""
from __future__ import annotations

import math
import re
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from typing import Any

TRIAD_REQUIREMENT_SCHEMA = "triad_requirement.v1"

# Addendum 1.0.1 §9.2 exact shared canonical enums (1:1 with MechDfX triad_contract.py)
VALID_OWNER_TOOLS = {"mechdfx", "femis", "engcert"}
VALID_VERIFICATION_METHODS = {
    "analysis", "inspection", "test", "analysis+test", "inspection+analysis", "demonstration",
}
VALID_CRITERION_OPS = {"<=", ">=", "<", ">", "==", "within"}
VALID_ANALYSIS_STATUSES = {
    "PENDING", "PASS", "FAIL", "WARN", "DIAGNOSTIC", "QUALIFIED",
    "PROVED", "INDETERMINATE", "REFUTED", "INCONCLUSIVE", "NOT_APPLICABLE",
}
VALID_EXPERIMENTAL_STATUSES = {
    "PENDING_HARDWARE", "IN_PROGRESS", "PASS", "FAIL", "FAILED", "INCONCLUSIVE", "NOT_REQUIRED",
}
FAILED_EXPERIMENTAL_STATUSES = {"FAIL", "FAILED"}
VALID_PROVENANCES = {
    "measured_cad",
    "extracted_drawing",
    "catalog_datasheet",
    "computed_solver",
    "confirmed_engineer",
    "agent_assumption",
}
CANONICAL_UNITS = {
    "m", "mm", "um",
    "N", "mN",
    "Pa", "kPa", "MPa",
    "W", "mW",
    "K", "degC",
    "Hz", "mHz",
    "kg", "g",
    "dimensionless",
}

_THERMAL_MODE_RE = re.compile(r"(?:^|[_\-\s])(cryo|thermal|hot)|^(cryo|thermal|hot)", re.IGNORECASE)
_HEAT_METRIC_RE = re.compile(r"(?:^|_)heat(?:_|$)|flux", re.IGNORECASE)
_TEMP_METRIC_RE = re.compile(r"(?:^|_)temp(?:_|$)|temperature|^t_max|^t_min", re.IGNORECASE)
_TEMP_BOUND_REQ_TYPES = {
    "runUpperBound", "runLowerBound", "runParity",
    "intervalUpperBound", "intervalLowerBound", "artifactBound",
}


def _to_exact_frac(val: Any, *, field: str) -> Fraction:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"{field} must be finite number, got {val!r}")
    if isinstance(val, Decimal):
        if not val.is_finite() or (val != 0 and abs(val.adjusted()) > 100):
            raise ValueError(f"{field} non-finite or overflow: {val!r}")
        return Fraction(val)
    if isinstance(val, int):
        return Fraction(val)
    if isinstance(val, float):
        if not math.isfinite(val) or abs(val) > 1e100:
            raise ValueError(f"{field} non-finite or overflow: {val!r}")
        return Fraction(Decimal(str(val)))
    raise ValueError(f"{field} must be finite number, got {val!r}")


def _lossless_export_float(val: Any, *, field: str) -> float:
    """N7: Convert exact numeric value to JSON float ONLY if zero precision is lost."""
    exact = _to_exact_frac(val, field=field)
    f = float(val)
    if not math.isfinite(f) or Fraction(Decimal(str(f))) != exact:
        raise ValueError(
            f"Precision loss exporting {field}={val!r} to JSON float ({f!r}); refusing silent truncation."
        )
    return f


def _preserve_exact_num(val: Any, *, field: str) -> int | float | Decimal:
    """N7: Validate finite number while preserving exact `Decimal` digits (no premature float64 cast)."""
    _to_exact_frac(val, field=field)
    if isinstance(val, (int, Decimal)):
        return val
    return float(val)


def validate_triad_requirement(req: Any, *, idx: int = 0) -> dict[str, Any]:
    """Validate a single `triad_requirement.v1` entry fail-closed (Addendum 1.0.1 §9.2 + X2/X3/X4/N7)."""
    if not isinstance(req, dict):
        raise ValueError(f"triad_requirement[{idx}] must be a JSON object")
    if req.get("schema") != TRIAD_REQUIREMENT_SCHEMA:
        raise ValueError(
            f"triad_requirement[{idx}] schema must be {TRIAD_REQUIREMENT_SCHEMA!r}, got {req.get('schema')!r}"
        )
    for key in ("id", "statement", "source_ref", "mode", "target_object", "verification_method", "owner_tool"):
        val = req.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"triad_requirement[{idx}] missing non-empty string field {key!r}")
    if req["id"] != req["id"].strip():
        raise ValueError(
            f"triad_requirement[{idx}] id must not have leading/trailing whitespace: {req['id']!r}"
        )
    owner = req["owner_tool"].strip().lower()
    if owner not in VALID_OWNER_TOOLS:
        raise ValueError(f"triad_requirement[{req['id']}] invalid owner_tool {owner!r}")
    vm = req["verification_method"].strip().lower()
    if vm not in VALID_VERIFICATION_METHODS:
        raise ValueError(f"triad_requirement[{req['id']}] invalid verification_method {vm!r}")

    crit = req.get("criterion")
    if not isinstance(crit, dict):
        raise ValueError(f"triad_requirement[{req['id']}] missing criterion object")
    if not isinstance(crit.get("metric"), str) or not crit["metric"].strip():
        raise ValueError(f"triad_requirement[{req['id']}] criterion.metric must be non-empty string")
    op = crit.get("op")
    if op not in VALID_CRITERION_OPS:
        raise ValueError(f"triad_requirement[{req['id']}] invalid criterion.op {op!r}")
    limit = _preserve_exact_num(crit.get("limit"), field=f"triad_requirement[{req['id']}].criterion.limit")
    unit_raw = crit.get("unit")
    if not isinstance(unit_raw, str) or unit_raw.strip() not in CANONICAL_UNITS:
        raise ValueError(
            f"triad_requirement[{req['id']}] invalid criterion.unit {unit_raw!r}; "
            f"expected one of {sorted(CANONICAL_UNITS)}"
        )
    unit_clean = unit_raw.strip()

    crit_out: dict[str, Any] = {
        "metric": crit["metric"].strip(),
        "op": op,
        "limit": limit,
        "unit": unit_clean,
    }
    if op == "within":
        abs_tol = crit.get("abs_tol")
        rel_tol = crit.get("rel_tol")
        if abs_tol is None and rel_tol is None:
            raise ValueError(
                f"triad_requirement[{req['id']}] criterion.op='within' requires explicit abs_tol and/or rel_tol"
            )
        if abs_tol is not None:
            af = _to_exact_frac(abs_tol, field=f"triad_requirement[{req['id']}].criterion.abs_tol")
            if af < 0:
                raise ValueError(f"triad_requirement[{req['id']}] negative abs_tol forbidden")
            crit_out["abs_tol"] = _preserve_exact_num(abs_tol, field=f"triad_requirement[{req['id']}].criterion.abs_tol")
        if rel_tol is not None:
            rf = _to_exact_frac(rel_tol, field=f"triad_requirement[{req['id']}].criterion.rel_tol")
            if rf < 0:
                raise ValueError(f"triad_requirement[{req['id']}] negative rel_tol forbidden")
            crit_out["rel_tol"] = _preserve_exact_num(rel_tol, field=f"triad_requirement[{req['id']}].criterion.rel_tol")
    else:
        for tol_k in ("abs_tol", "rel_tol"):
            if tol_k in crit and crit.get(tol_k) is not None:
                raise ValueError(
                    f"triad_requirement[{req['id']}] {tol_k} is only allowed when criterion.op == 'within' (got {op!r})"
                )

    deps = req.get("depends_on", [])
    if not isinstance(deps, list) or not all(isinstance(d, str) and d.strip() for d in deps):
        raise ValueError(f"triad_requirement[{req['id']}] depends_on must be a list of non-empty strings")

    a_st = str(req.get("analysis_status", "PENDING")).strip().upper()
    if a_st not in VALID_ANALYSIS_STATUSES:
        raise ValueError(f"triad_requirement[{req['id']}] invalid analysis_status {a_st!r}")
    e_st = str(req.get("experimental_status", "NOT_REQUIRED")).strip().upper()
    if e_st not in VALID_EXPERIMENTAL_STATUSES:
        raise ValueError(f"triad_requirement[{req['id']}] invalid experimental_status {e_st!r}")

    prov_clean: str | None = None
    if "provenance" in req and req["provenance"] is not None:
        pr = req["provenance"]
        if not isinstance(pr, str) or pr.strip() not in VALID_PROVENANCES:
            raise ValueError(
                f"triad_requirement[{req['id']}] invalid provenance {pr!r}; expected one of {sorted(VALID_PROVENANCES)}"
            )
        prov_clean = pr.strip()

    out = {
        "schema": TRIAD_REQUIREMENT_SCHEMA,
        "id": req["id"].strip(),
        "statement": req["statement"].strip(),
        "source_ref": req["source_ref"].strip(),
        "mode": req["mode"].strip(),
        "load_spec": str(req.get("load_spec", "")).strip(),
        "target_object": req["target_object"].strip(),
        "verification_method": vm,
        "owner_tool": owner,
        "criterion": crit_out,
        "depends_on": [d.strip() for d in deps],
        "analysis_status": a_st,
        "experimental_status": e_st,
    }
    if prov_clean is not None:
        out["provenance"] = prov_clean
    return out


def _assert_unique_requirement_ids(
    triad_reqs: list[dict[str, Any]],
    charter_reqs: list[dict[str, Any]],
) -> None:
    """S5 + T4: Reject whitespace-padded IDs and duplicate IDs within EACH collection BEFORE building any dictionary!"""
    seen_t: set[str] = set()
    for idx, raw in enumerate(triad_reqs):
        if isinstance(raw, dict) and raw.get("id") is not None:
            raw_tid = raw["id"]
            if not isinstance(raw_tid, str) or not raw_tid.strip() or raw_tid != raw_tid.strip():
                raise ValueError(
                    f"triadRequirements[{idx}].id must be non-empty without leading/trailing whitespace: {raw_tid!r}"
                )
            if raw_tid in seen_t:
                raise ValueError(f"Duplicate requirement ID {raw_tid!r} inside triadRequirements (index {idx})")
            seen_t.add(raw_tid)
    seen_c: set[str] = set()
    for idx, raw in enumerate(charter_reqs):
        if isinstance(raw, dict) and raw.get("reqId") is not None:
            raw_cid = raw["reqId"]
            if not isinstance(raw_cid, str) or not raw_cid.strip() or raw_cid != raw_cid.strip():
                raise ValueError(
                    f"Charter requirements[{idx}].reqId must be non-empty without leading/trailing whitespace: {raw_cid!r}"
                )
            if raw_cid in seen_c:
                raise ValueError(f"Duplicate requirement ID {raw_cid!r} inside Charter requirements (index {idx})")
            seen_c.add(raw_cid)


def assert_no_unconfirmed_requirement_provenance(charter: dict[str, Any]) -> None:
    """X2 + S5: Reject duplicate IDs and fail closed in `audit`/`verify` if any requirement carries `agent_assumption`."""
    _assert_unique_requirement_ids(
        list(charter.get("triadRequirements", [])),
        list(charter.get("requirements", [])),
    )
    for idx, raw in enumerate(charter.get("triadRequirements", [])):
        if isinstance(raw, dict) and raw.get("provenance") is not None:
            pr = str(raw["provenance"]).strip()
            if pr not in VALID_PROVENANCES or pr == "agent_assumption":
                raise ValueError(
                    f"Requirement '{raw.get('id', idx)}' carries unconfirmed provenance={pr!r}; "
                    "explicit engineer confirmation ('confirmed_engineer') is required before EngCert audit/verify."
                )
    for idx, raw in enumerate(charter.get("requirements", [])):
        if isinstance(raw, dict) and raw.get("provenance") is not None:
            pr = str(raw["provenance"]).strip()
            if pr not in VALID_PROVENANCES or pr == "agent_assumption":
                raise ValueError(
                    f"Charter requirement '{raw.get('reqId', idx)}' carries unconfirmed provenance={pr!r}; "
                    "explicit engineer confirmation ('confirmed_engineer') is required before EngCert audit/verify."
                )


def _convert_criterion_to_charter_frac(metric: str, unit: str, value: Any) -> tuple[str, Fraction]:
    """X3: Strictly map `(metric, unit, value)` -> `(EngCert integer key, exact Fraction)` with dimensional checking!

    NEVER falls back to scale=1.0 for incompatible units (e.g. `kg` on `g_work_min_um` raises ValueError!).
    """
    m = metric.strip()
    u = unit.strip()
    if u not in CANONICAL_UNITS:
        raise ValueError(f"Non-canonical unit {u!r} for metric {m!r}")
    v = _to_exact_frac(value, field=f"criterion({m})")

    # 1. Working clearance & length/displacement -> micrometers (`um`)
    if m in ("g_work_min_um", "g_work_min_mm", "g_work_min_m", "working_clearance"):
        scales = {"um": Fraction(1), "mm": Fraction(1000), "m": Fraction(1_000_000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for clearance metric {m!r}; expected one of {sorted(scales)}")
        return "g_work_min_um", v * scales[u]

    if m in ("max_disp_um", "max_disp_mm", "max_disp_m", "disp_max", "displacement_max"):
        scales = {"um": Fraction(1), "mm": Fraction(1000), "m": Fraction(1_000_000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for displacement metric {m!r}; expected one of {sorted(scales)}")
        return "max_disp_um", v * scales[u]

    # 2. Temperature -> millikelvin (`mK`)
    if m in ("temp_max_K", "max_temp_K", "max_temp_mK", "temp_max", "temperature_max"):
        if u == "K":
            return "max_temp_mK", v * 1000
        if u == "degC":
            return "max_temp_mK", (v + Fraction(27315, 100)) * 1000
        raise ValueError(f"Incompatible unit {u!r} for temperature metric {m!r}; expected 'K' or 'degC'")

    if m in ("temp_min_K", "min_temp_K", "min_temp_mK", "temp_min", "temperature_min"):
        if u == "K":
            return "min_temp_mK", v * 1000
        if u == "degC":
            return "min_temp_mK", (v + Fraction(27315, 100)) * 1000
        raise ValueError(f"Incompatible unit {u!r} for temperature metric {m!r}; expected 'K' or 'degC'")

    # 3. Heat / power -> milliwatts (`mW`)
    if m in ("heat_abs_W", "heat_abs_mW", "heat_net_W", "heat_net_mW") or m.startswith("heat_set_abs_") or m.startswith("heat_flow"):
        scales = {"mW": Fraction(1), "W": Fraction(1000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for heat/power metric {m!r}; expected one of {sorted(scales)}")
        if m in ("heat_abs_W", "heat_abs_mW"):
            return "heat_abs_mW", v * scales[u]
        if m in ("heat_net_W", "heat_net_mW", "heat_flow_net"):
            return "heat_net_mW", v * scales[u]
        return m, v * scales[u]

    # 4. Stress / pressure -> kilopascals (`kPa`)
    if m in ("max_mises_MPa", "max_mises_kPa", "max_mises_Pa", "mises_max", "stress_mises_max"):
        scales = {"Pa": Fraction(1, 1000), "kPa": Fraction(1), "MPa": Fraction(1000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for stress metric {m!r}; expected one of {sorted(scales)}")
        return "max_mises_kPa", v * scales[u]

    # 5. Force / reaction -> millinewtons (`mN`)
    if m.startswith("reaction_"):
        scales = {"mN": Fraction(1), "N": Fraction(1000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for force metric {m!r}; expected one of {sorted(scales)}")
        target = m[:-2] + "_mN" if m.endswith("_N") else (m if m.endswith("_mN") else m + "_mN")
        return target, v * scales[u]

    # 6. Frequency -> millihertz (`mHz`)
    if m in ("mode_1_Hz", "mode_1_mHz", "mode_1", "modal_freq_1"):
        scales = {"mHz": Fraction(1), "Hz": Fraction(1000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for frequency metric {m!r}; expected one of {sorted(scales)}")
        return "mode_1_mHz", v * scales[u]

    # 7. Mass -> grams (`g`)
    if m in ("mesh_mass_g", "mesh_mass_kg", "total_mass", "total_mass_kg", "mass_g", "mass_kg"):
        scales = {"g": Fraction(1), "kg": Fraction(1000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for mass metric {m!r}; expected one of {sorted(scales)}")
        return "mesh_mass_g", v * scales[u]

    # 8. Buckling / dimensionless -> milli-ratio
    if m in ("buckling_sf_milli", "min_signed_buckling_sf_milli", "buckling_factor_1", "gci_fine_ratio"):
        if u != "dimensionless":
            raise ValueError(f"Incompatible unit {u!r} for dimensionless metric {m!r}; expected 'dimensionless'")
        target = "buckling_sf_milli" if m == "buckling_factor_1" else m
        return target, v * 1000

    raise ValueError(
        f"Unrecognized metric/unit pair ({m!r}, {u!r}); register explicit dimensional conversion before use."
    )


def _convert_tolerance_to_charter_frac(metric: str, unit: str, value: Any) -> tuple[str, Fraction]:
    """N12: Convert a tolerance DIFFERENCE (`abs_tol`) to EngCert target units WITHOUT affine temperature offset!

    For `degC`, `ΔT = 1 °C` equals `1000 mK` (NEVER `(1 + 273.15) * 1000 = 274150 mK`!).
    """
    m = metric.strip()
    u = unit.strip()
    v = _to_exact_frac(value, field=f"tolerance({m})")
    if m in ("temp_max_K", "max_temp_K", "max_temp_mK", "temp_max", "temperature_max") and u == "degC":
        return "max_temp_mK", v * 1000
    if m in ("temp_min_K", "min_temp_K", "min_temp_mK", "temp_min", "temperature_min") and u == "degC":
        return "min_temp_mK", v * 1000
    return _convert_criterion_to_charter_frac(metric, unit, value)


def _merge_requirement_provenance(req_id: str, t_prov: Any, c_prov: Any) -> str | None:
    """N1: Validate and merge provenance from `triadRequirements` and `requirements`; fail closed on conflict."""
    tp: str | None = None
    if t_prov is not None:
        if not isinstance(t_prov, str) or t_prov.strip() not in VALID_PROVENANCES:
            raise ValueError(f"Invalid triadRequirement provenance {t_prov!r} on requirement {req_id!r}")
        tp = t_prov.strip()
    cp: str | None = None
    if c_prov is not None:
        if not isinstance(c_prov, str) or c_prov.strip() not in VALID_PROVENANCES:
            raise ValueError(f"Invalid Charter provenance {c_prov!r} on requirement {req_id!r}")
        cp = c_prov.strip()
    if tp is not None and cp is not None and tp != cp:
        raise ValueError(
            f"Conflicting provenance for requirement {req_id!r}: triadRequirement={tp!r} != Charter={cp!r}"
        )
    return tp if tp is not None else cp


def _export_charter_metric_to_canonical(metric: str, value_int: int, *, abs_tol_int: int = 0) -> tuple[str, float, str, float | None]:
    """X4: Map EngCert integer Charter metric -> `(exported_metric, float_value, §9.2 canonical unit, abs_tol_in_unit)`.

    NEVER emits `"raw"` or `"permille"`! Raises `ValueError` for unrepresentable metrics.
    """
    m = metric.strip()
    if m in ("max_temp_mK", "min_temp_mK"):
        return m, float(Fraction(value_int, 1000)), "K", (float(Fraction(abs_tol_int, 1000)) if abs_tol_int > 0 else None)
    if m in ("g_work_min_um", "max_disp_um"):
        return m, float(value_int), "um", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m in ("heat_abs_mW", "heat_net_mW") or (m.startswith("heat_set_abs_") and m.endswith("_mW")):
        return m, float(value_int), "mW", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m.startswith("reaction_") and m.endswith("_mN"):
        return m, float(value_int), "mN", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m == "max_mises_kPa":
        return m, float(value_int), "kPa", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m == "mode_1_mHz":
        return m, float(value_int), "mHz", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m == "mesh_mass_g":
        return m, float(value_int), "g", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m in ("buckling_sf_milli", "min_signed_buckling_sf_milli"):
        return m, float(Fraction(value_int, 1000)), "dimensionless", (float(Fraction(abs_tol_int, 1000)) if abs_tol_int > 0 else None)
    raise ValueError(
        f"Unrepresentable Charter metric {m!r} for triad_requirement.v1 export (no canonical §9.2 physical unit; 'raw' is forbidden)."
    )


def validate_triad_charter_alignment(
    triad_reqs: list[dict[str, Any]],
    charter_reqs: list[dict[str, Any]],
) -> None:
    """P0-8 + X3 + S4 + S5: Reject duplicate IDs and fail closed if any `triadRequirement` contradicts Lean Charter!"""
    _assert_unique_requirement_ids(triad_reqs, charter_reqs)
    ch_by_id = {str(r["reqId"]).strip(): r for r in charter_reqs}
    for treq in triad_reqs:
        tid = str(treq["id"]).strip()
        creq = ch_by_id.get(tid)
        if creq is None:
            continue
        if creq.get("mode") and str(creq["mode"]) != treq["mode"]:
            raise ValueError(
                f"Semantic mismatch for requirement '{tid}': triadRequirement mode={treq['mode']!r} "
                f"!= Charter mode={creq['mode']!r}"
            )
        # N1: Reject conflicting provenance between triadRequirement and Charter requirement
        _merge_requirement_provenance(tid, treq.get("provenance"), creq.get("provenance"))
        crit = treq["criterion"]
        op = crit["op"]
        m_key, scaled_frac = _convert_criterion_to_charter_frac(crit["metric"], crit["unit"], crit["limit"])
        rtype = creq["type"]

        if rtype == "workingClearance":
            if m_key != "g_work_min_um":
                raise ValueError(
                    f"Semantic mismatch for '{tid}': triadRequirement metric={m_key!r} "
                    "!= Charter workingClearance ('g_work_min_um')"
                )
            if op != ">=" or scaled_frac != Fraction(int(creq["gReqUm"])):
                raise ValueError(
                    f"Semantic mismatch for '{tid}': triadRequirement ({op} {float(scaled_frac)} um) "
                    f"!= Charter workingClearance (>= {creq['gReqUm']} um)"
                )
        elif rtype in ("runUpperBound", "runLowerBound", "intervalUpperBound", "intervalLowerBound", "runParity"):
            ch_metric = str(creq.get("metric") or "")
            if m_key != ch_metric:
                raise ValueError(
                    f"Semantic mismatch for '{tid}': triadRequirement metric={m_key!r} "
                    f"!= Charter metric={ch_metric!r}"
                )
            if rtype == "runUpperBound":
                if op != "<=" or scaled_frac != Fraction(int(creq["maxVal"])):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {float(scaled_frac)}) "
                        f"!= Charter runUpperBound (<= {creq['maxVal']})"
                    )
            elif rtype == "runLowerBound":
                if op != ">=" or scaled_frac != Fraction(int(creq["minVal"])):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {float(scaled_frac)}) "
                        f"!= Charter runLowerBound (>= {creq['minVal']})"
                    )
            elif rtype == "intervalUpperBound":
                if op != "<=" or scaled_frac != Fraction(int(creq["limit"])):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {float(scaled_frac)}) "
                        f"!= Charter intervalUpperBound (<= {creq['limit']})"
                    )
            elif rtype == "intervalLowerBound":
                if op != ">=" or scaled_frac != Fraction(int(creq["limit"])):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {float(scaled_frac)}) "
                        f"!= Charter intervalLowerBound (>= {creq['limit']})"
                    )
            elif rtype == "runParity":
                if op not in ("==", "within") or scaled_frac != Fraction(int(creq["target"])):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {float(scaled_frac)}) "
                        f"!= Charter runParity (target={creq['target']})"
                    )
                ch_abs = Fraction(int(creq.get("absTol", 0)))
                ch_rel = Fraction(int(creq.get("relTolPermille", 0)))
                if op == "==":
                    if ch_abs != 0 or ch_rel != 0:
                        raise ValueError(
                            f"Semantic mismatch for '{tid}': triadRequirement exact '==' "
                            f"!= Charter runParity with non-zero tolerances (absTol={creq.get('absTol')}, relTolPermille={creq.get('relTolPermille')})"
                        )
                else:
                    # N2 & N12: verify BOTH normalized tolerances (abs_tol and rel_tol) match Charter!
                    exp_abs = Fraction(0)
                    if crit.get("abs_tol") is not None:
                        _, exp_abs = _convert_tolerance_to_charter_frac(crit["metric"], crit["unit"], crit["abs_tol"])
                    exp_rel = Fraction(0)
                    if crit.get("rel_tol") is not None:
                        exp_rel = _to_exact_frac(crit["rel_tol"], field=f"triadRequirement[{tid}].rel_tol") * 1000
                    if exp_abs != ch_abs or exp_rel != ch_rel:
                        raise ValueError(
                            f"Semantic mismatch for '{tid}': triadRequirement within tolerances "
                            f"(abs={float(exp_abs)}, rel={float(exp_rel)} permille) "
                            f"!= Charter runParity (absTol={creq.get('absTol', 0)}, relTolPermille={creq.get('relTolPermille', 0)})"
                        )
        elif rtype == "artifactBound":
            # S4: Strictly verify metric AND both [minVal, maxVal] bounds against normalized criterion!
            ch_metric = str(creq.get("metric") or "")
            if m_key != ch_metric:
                raise ValueError(
                    f"Semantic mismatch for '{tid}': triadRequirement metric={m_key!r} "
                    f"!= Charter artifactBound metric={ch_metric!r}"
                )
            ch_lo = int(creq["minVal"])
            ch_hi = int(creq["maxVal"])
            if ch_lo > ch_hi:
                raise ValueError(f"Semantic mismatch for '{tid}': invalid artifactBound [{ch_lo}, {ch_hi}]")
            if op == "==":
                if Fraction(ch_lo) != scaled_frac or Fraction(ch_hi) != scaled_frac:
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement (== {float(scaled_frac)}) "
                        f"!= Charter artifactBound [{ch_lo}, {ch_hi}]"
                    )
            elif op == "within":
                exp_abs = Fraction(0)
                if crit.get("abs_tol") is not None:
                    _, exp_abs = _convert_tolerance_to_charter_frac(crit["metric"], crit["unit"], crit["abs_tol"])
                exp_rel_abs = Fraction(0)
                if crit.get("rel_tol") is not None:
                    exp_rel_abs = abs(scaled_frac) * _to_exact_frac(crit["rel_tol"], field=f"triadRequirement[{tid}].rel_tol")
                tol_f = max(exp_abs, exp_rel_abs)
                exp_lo = math.ceil(scaled_frac - tol_f)
                exp_hi = math.floor(scaled_frac + tol_f)
                if ch_lo != exp_lo or ch_hi != exp_hi:
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement within [{exp_lo}, {exp_hi}] "
                        f"!= Charter artifactBound [{ch_lo}, {ch_hi}]"
                    )
            elif op == "<=":
                if Fraction(ch_hi) != scaled_frac:
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement (<= {float(scaled_frac)}) "
                        f"!= Charter artifactBound maxVal={ch_hi}"
                    )
            elif op == "<":
                if ch_hi != math.ceil(scaled_frac) - 1:
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement (< {float(scaled_frac)}) "
                        f"!= Charter artifactBound maxVal={ch_hi}"
                    )
            elif op == ">=":
                if Fraction(ch_lo) != scaled_frac:
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement (>= {float(scaled_frac)}) "
                        f"!= Charter artifactBound minVal={ch_lo}"
                    )
            elif op == ">":
                if ch_lo != math.floor(scaled_frac) + 1:
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement (> {float(scaled_frac)}) "
                        f"!= Charter artifactBound minVal={ch_lo}"
                    )


def map_triad_requirement_to_charter_req(
    treq: dict[str, Any],
    *,
    binding: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Convert a validated `triad_requirement.v1` + explicit binding into a Lean Charter requirement (X3 conservative rounding)."""
    b = binding or {}
    rid = treq["id"]
    mode = treq["mode"]
    crit = treq["criterion"]
    op = crit["op"]
    m_key, scaled_frac = _convert_criterion_to_charter_frac(crit["metric"], crit["unit"], crit["limit"])

    def _upper_int(f: Fraction, strict: bool) -> int:
        return (math.ceil(f) - 1) if strict else math.floor(f)

    def _lower_int(f: Fraction, strict: bool) -> int:
        return (math.floor(f) + 1) if strict else math.ceil(f)

    extra_prov = {"provenance": treq["provenance"]} if "provenance" in treq else {}

    if b.get("clearanceId"):
        if op not in (">=", ">"):
            raise ValueError(
                f"workingClearance mapping for '{rid}' requires criterion.op in ('>=', '>'), got {op!r}"
            )
        if m_key != "g_work_min_um":
            raise ValueError(
                f"workingClearance mapping for '{rid}' requires clearance length metric, got {m_key!r}"
            )
        out_wc: dict[str, Any] = {
            "reqId": rid,
            "type": "workingClearance",
            "mode": mode,
            "clearanceId": str(b["clearanceId"]),
            "gReqUm": _lower_int(scaled_frac, op == ">"),
            "allowedUncertaintyKinds": list(b.get("allowedUncertaintyKinds") or ["gci_bound", "interval_bound"]),
            "dependsOn": list(treq["depends_on"]),
            **extra_prov,
        }
        if b.get("solverRunId"):
            out_wc["solverRunId"] = str(b["solverRunId"])
        if b.get("expectedGroupA") is not None:
            out_wc["expectedGroupA"] = list(b["expectedGroupA"])
        if b.get("expectedGroupB") is not None:
            out_wc["expectedGroupB"] = list(b["expectedGroupB"])
        return out_wc

    if b.get("runId"):
        run_id = str(b["runId"])
        if b.get("interval"):
            kinds = list(b.get("allowedUncertaintyKinds") or ["gci_bound", "interval_bound"])
            if op in ("<=", "<"):
                return {
                    "reqId": rid,
                    "type": "intervalUpperBound",
                    "mode": mode,
                    "runId": run_id,
                    "metric": m_key,
                    "limit": _upper_int(scaled_frac, op == "<"),
                    "allowedUncertaintyKinds": kinds,
                    "dependsOn": list(treq["depends_on"]),
                    **extra_prov,
                }
            if op in (">=", ">"):
                return {
                    "reqId": rid,
                    "type": "intervalLowerBound",
                    "mode": mode,
                    "runId": run_id,
                    "metric": m_key,
                    "limit": _lower_int(scaled_frac, op == ">"),
                    "allowedUncertaintyKinds": kinds,
                    "dependsOn": list(treq["depends_on"]),
                    **extra_prov,
                }
        if op in ("<=", "<"):
            return {
                "reqId": rid,
                "type": "runUpperBound",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "maxVal": _upper_int(scaled_frac, op == "<"),
                "dependsOn": list(treq["depends_on"]),
                **extra_prov,
            }
        if op in (">=", ">"):
            return {
                "reqId": rid,
                "type": "runLowerBound",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "minVal": _lower_int(scaled_frac, op == ">"),
                "dependsOn": list(treq["depends_on"]),
                **extra_prov,
            }
        if op == "==":
            return {
                "reqId": rid,
                "type": "runParity",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "target": int(round(float(scaled_frac))),
                "absTol": int(b.get("absTol", 0)),
                "relTolPermille": int(b.get("relTolPermille", 0)),
                "dependsOn": list(treq["depends_on"]),
                **extra_prov,
            }
        if op == "within":
            # N2 & N12: exact normalized tolerances (no degC +273.15 shift on ΔT, no silent override by binding!)
            crit_abs_tol = 0
            if crit.get("abs_tol") is not None:
                _, at_frac = _convert_tolerance_to_charter_frac(crit["metric"], crit["unit"], crit["abs_tol"])
                crit_abs_tol = math.floor(at_frac)
            crit_rel_tol = 0
            if crit.get("rel_tol") is not None:
                crit_rel_tol = math.floor(_to_exact_frac(crit["rel_tol"], field="rel_tol") * 1000)
            if "absTol" in b and int(b["absTol"]) != crit_abs_tol:
                raise ValueError(
                    f"Binding absTol={b['absTol']} conflicts with criterion.abs_tol ({crit_abs_tol}) on '{rid}'"
                )
            if "relTolPermille" in b and int(b["relTolPermille"]) != crit_rel_tol:
                raise ValueError(
                    f"Binding relTolPermille={b['relTolPermille']} conflicts with criterion.rel_tol ({crit_rel_tol}) on '{rid}'"
                )
            return {
                "reqId": rid,
                "type": "runParity",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "target": int(round(float(scaled_frac))),
                "absTol": crit_abs_tol,
                "relTolPermille": crit_rel_tol,
                "dependsOn": list(treq["depends_on"]),
                **extra_prov,
            }

    if b.get("artifactId"):
        art_id = str(b["artifactId"])
        if op in ("<=", "<"):
            lo = int(b.get("minVal", -10**9))
            hi = _upper_int(scaled_frac, op == "<")
            if "maxVal" in b and int(b["maxVal"]) != hi:
                raise ValueError(f"Binding maxVal={b['maxVal']} conflicts with criterion ({hi}) on '{rid}'")
        elif op in (">=", ">"):
            lo = _lower_int(scaled_frac, op == ">")
            hi = int(b.get("maxVal", 10**9))
            if "minVal" in b and int(b["minVal"]) != lo:
                raise ValueError(f"Binding minVal={b['minVal']} conflicts with criterion ({lo}) on '{rid}'")
        elif op == "==":
            if scaled_frac.denominator != 1:
                raise ValueError(f"Exact '==' criterion ({float(scaled_frac)}) on '{rid}' is non-integer for artifactBound")
            lo = hi = int(scaled_frac)
            if "absTol" in b and int(b["absTol"]) != 0:
                raise ValueError(f"Binding absTol={b['absTol']} conflicts with exact '==' on '{rid}'")
        else:
            # S4: Derive artifactBound [minVal, maxVal] strictly from normalized criterion tolerances; reject conflicting binding!
            exp_abs = Fraction(0)
            if crit.get("abs_tol") is not None:
                _, exp_abs = _convert_tolerance_to_charter_frac(crit["metric"], crit["unit"], crit["abs_tol"])
            exp_rel_abs = Fraction(0)
            if crit.get("rel_tol") is not None:
                exp_rel_abs = abs(scaled_frac) * _to_exact_frac(crit["rel_tol"], field=f"triadRequirement[{rid}].rel_tol")
            tol_f = max(exp_abs, exp_rel_abs)
            if "absTol" in b and Fraction(int(b["absTol"])) != tol_f:
                raise ValueError(
                    f"Binding absTol={b['absTol']} conflicts with criterion tolerance ({float(tol_f)}) on '{rid}'"
                )
            lo = math.ceil(scaled_frac - tol_f)
            hi = math.floor(scaled_frac + tol_f)
            if lo > hi:
                raise ValueError(f"Unrepresentable empty integer artifactBound [{lo}, {hi}] for '{rid}'")
            if "minVal" in b and int(b["minVal"]) != lo:
                raise ValueError(f"Binding minVal={b['minVal']} conflicts with criterion ({lo}) on '{rid}'")
            if "maxVal" in b and int(b["maxVal"]) != hi:
                raise ValueError(f"Binding maxVal={b['maxVal']} conflicts with criterion ({hi}) on '{rid}'")
        return {
            "reqId": rid,
            "type": "artifactBound",
            "mode": mode,
            "artifactId": art_id,
            "metric": m_key,
            "minVal": lo,
            "maxVal": hi,
            "dependsOn": list(treq["depends_on"]),
            **extra_prov,
        }

    if b.get("checkId") and b.get("expectedScope"):
        return {
            "reqId": rid,
            "type": "externalCheckPassed",
            "mode": mode,
            "checkId": str(b["checkId"]),
            "expectedOwner": treq["owner_tool"],
            "expectedScope": str(b["expectedScope"]),
            "allowWarn": bool(b.get("allowWarn", False)),
            "requiredItems": list(b.get("requiredItems") or []),
            "allowedSkipped": list(b.get("allowedSkipped") or []),
            "dependsOn": list(treq["depends_on"]),
            **extra_prov,
        }

    if b.get("packageId") and b.get("rkdCharter"):
        return {
            "reqId": rid,
            "type": "rkdPackage",
            "mode": mode,
            "packageId": str(b["packageId"]),
            "rkdCharter": dict(b["rkdCharter"]),
            "dependsOn": list(treq["depends_on"]),
            **extra_prov,
        }

    return None


def export_charter_to_triad_requirements(
    charter: dict[str, Any],
    report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Export canonical `triad_requirement.v1` entries from a Charter + optional audit report.

    NEVER emits `APPROVED` and NEVER emits `PROVED` unless `report["kernel_verified"] is True`
    and zero package-level integrity failures exist!
    """
    validated_treqs = [validate_triad_requirement(raw, idx=i) for i, raw in enumerate(charter.get("triadRequirements", []))]
    validate_triad_charter_alignment(validated_treqs, list(charter.get("requirements", [])))
    existing_by_id = {v["id"]: v for v in validated_treqs}

    req_ids_sorted = sorted((str(r["reqId"]) for r in charter.get("requirements", [])), key=len, reverse=True)
    failed_ids: set[str] = set()
    indet_ids: set[str] = set()
    has_integrity_failure = False
    kernel_verified = bool(report.get("kernel_verified") is True) if isinstance(report, dict) else False
    if report:
        for ob in report.get("open_obligations", []):
            s = str(ob)
            matched_rid: str | None = None
            for rid in req_ids_sorted:
                if s.startswith(f"[REQ/{rid}] "):
                    matched_rid = rid
                    break
            if matched_rid is not None:
                if "IntervalVerdict.indeterminate" in s or "INDETERMINATE" in s:
                    indet_ids.add(matched_rid)
                else:
                    failed_ids.add(matched_rid)
            else:
                has_integrity_failure = True

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for req in charter.get("requirements", []):
        rid = str(req["reqId"])
        seen.add(rid)
        if report is None:
            a_status = "PENDING"
        elif not kernel_verified:
            a_status = "INDETERMINATE" if report.get("outcome") == "INDETERMINATE" else "PENDING"
        elif rid in indet_ids:
            a_status = "INDETERMINATE"
        elif rid in failed_ids:
            a_status = "REFUTED"
        elif has_integrity_failure:
            a_status = "PENDING"
        elif report.get("outcome") in ("PROVED", "INDETERMINATE"):
            a_status = "PROVED"
        else:
            a_status = "PROVED"

        # N1: Merge provenance from BOTH triadRequirements and Charter requirements BEFORE branching!
        existing_entry = existing_by_id.get(rid)
        merged_prov = _merge_requirement_provenance(
            rid,
            existing_entry.get("provenance") if existing_entry is not None else None,
            req.get("provenance"),
        )
        if merged_prov == "agent_assumption" and a_status == "PROVED":
            a_status = "INCONCLUSIVE"

        if existing_entry is not None:
            entry = dict(existing_entry)
            crit_e = dict(entry["criterion"])
            crit_e["limit"] = _lossless_export_float(crit_e["limit"], field=f"{rid}.criterion.limit")
            if "abs_tol" in crit_e:
                crit_e["abs_tol"] = _lossless_export_float(crit_e["abs_tol"], field=f"{rid}.criterion.abs_tol")
            if "rel_tol" in crit_e:
                crit_e["rel_tol"] = _lossless_export_float(crit_e["rel_tol"], field=f"{rid}.criterion.rel_tol")
            entry["criterion"] = crit_e
            entry["analysis_status"] = a_status
            if merged_prov is not None:
                entry["provenance"] = merged_prov
            out.append(entry)
            continue

        rtype = req["type"]
        mode = str(req.get("mode", "cad_global"))
        if rtype in ("rkdPackage", "cadLowerBound", "cadUpperBound"):
            owner = "mechdfx"
        elif rtype == "externalCheckPassed":
            owner = str(req.get("expectedOwner", "mechdfx")).lower()
            if owner not in VALID_OWNER_TOOLS:
                owner = "mechdfx"
        elif rtype == "workingClearance":
            owner = "engcert"
        else:
            owner = "femis"

        exp_status = str(req.get("experimentalStatus") or "NOT_REQUIRED").strip().upper()
        if exp_status not in VALID_EXPERIMENTAL_STATUSES:
            raise ValueError(
                f"Invalid experimentalStatus {exp_status!r} on requirement {rid!r}; "
                f"allowed: {sorted(VALID_EXPERIMENTAL_STATUSES)}"
            )

        raw_metric = str(req.get("metric") or req.get("qoiKey") or "")
        crit_obj: dict[str, Any]
        if rtype in ("runUpperBound", "cadUpperBound"):
            em, lim, unit, _ = _export_charter_metric_to_canonical(raw_metric, int(req["maxVal"]))
            crit_obj = {"metric": em, "op": "<=", "limit": lim, "unit": unit}
        elif rtype in ("runLowerBound", "cadLowerBound"):
            em, lim, unit, _ = _export_charter_metric_to_canonical(raw_metric, int(req["minVal"]))
            crit_obj = {"metric": em, "op": ">=", "limit": lim, "unit": unit}
        elif rtype == "intervalUpperBound":
            em, lim, unit, _ = _export_charter_metric_to_canonical(raw_metric, int(req["limit"]))
            crit_obj = {"metric": em, "op": "<=", "limit": lim, "unit": unit}
        elif rtype == "intervalLowerBound":
            em, lim, unit, _ = _export_charter_metric_to_canonical(raw_metric, int(req["limit"]))
            crit_obj = {"metric": em, "op": ">=", "limit": lim, "unit": unit}
        elif rtype == "workingClearance":
            crit_obj = {"metric": "g_work_min_um", "op": ">=", "limit": float(int(req["gReqUm"])), "unit": "um"}
        elif rtype == "runParity":
            abs_t = int(req.get("absTol", 0))
            rel_t = int(req.get("relTolPermille", 0))
            em, lim, unit, abs_tol_u = _export_charter_metric_to_canonical(raw_metric, int(req["target"]), abs_tol_int=abs_t)
            if abs_t == 0 and rel_t == 0:
                crit_obj = {"metric": em, "op": "==", "limit": lim, "unit": unit}
            else:
                crit_obj = {"metric": em, "op": "within", "limit": lim, "unit": unit}
                if abs_tol_u is not None:
                    crit_obj["abs_tol"] = abs_tol_u
                if rel_t > 0:
                    crit_obj["rel_tol"] = float(Fraction(rel_t, 1000))
        elif rtype == "gciConverged":
            crit_obj = {
                "metric": "gci_fine_ratio",
                "op": "<=",
                "limit": float(Fraction(int(req["maxGciPermille"]), 1000)),
                "unit": "dimensionless",
            }
        else:
            raise ValueError(
                f"Requirement '{rid}' of type {rtype!r} cannot be losslessly represented as a numeric "
                "triad_requirement.v1 criterion without an explicit triadRequirements entry."
            )

        pr_clean = merged_prov

        entry_out: dict[str, Any] = {
            "schema": TRIAD_REQUIREMENT_SCHEMA,
            "id": rid,
            "statement": str(req.get("statement") or f"{rtype} on {crit_obj['metric']} ({mode})"),
            "source_ref": str(req.get("sourceRef") or "charter.json"),
            "mode": mode,
            "load_spec": str(req.get("loadSpec") or mode),
            "target_object": str(req.get("runId") or req.get("clearanceId") or req.get("packageId") or req.get("checkId") or charter.get("projectName", "")),
            "verification_method": str(req.get("verificationMethod") or ("inspection" if owner == "mechdfx" else "analysis")),
            "owner_tool": owner,
            "criterion": crit_obj,
            "depends_on": list(req.get("dependsOn") or []),
            "analysis_status": a_status,
            "experimental_status": exp_status,
        }
        if pr_clean is not None:
            entry_out["provenance"] = pr_clean
        out.append(validate_triad_requirement(entry_out))

    for tid, entry in existing_by_id.items():
        if tid not in seen:
            e_copy = dict(entry)
            crit_e = dict(e_copy["criterion"])
            crit_e["limit"] = _lossless_export_float(crit_e["limit"], field=f"{tid}.criterion.limit")
            if "abs_tol" in crit_e:
                crit_e["abs_tol"] = _lossless_export_float(crit_e["abs_tol"], field=f"{tid}.criterion.abs_tol")
            if "rel_tol" in crit_e:
                crit_e["rel_tol"] = _lossless_export_float(crit_e["rel_tol"], field=f"{tid}.criterion.rel_tol")
            e_copy["criterion"] = crit_e
            if e_copy.get("provenance") == "agent_assumption" and e_copy.get("analysis_status") == "PROVED":
                e_copy["analysis_status"] = "INCONCLUSIVE"
            out.append(e_copy)
    return out


def collect_failed_experimental_reqs(charter: dict[str, Any]) -> list[str]:
    """Triad 1.1 §3: Collect sorted unique requirement IDs with failed physical hardware tests (`FAIL` / `FAILED`)."""
    failed: set[str] = set()
    for raw in charter.get("triadRequirements", []):
        if not isinstance(raw, dict):
            continue
        st = str(raw.get("experimental_status") or "").strip().upper()
        if st in FAILED_EXPERIMENTAL_STATUSES:
            rid = str(raw.get("id") or "").strip()
            if rid:
                failed.add(rid)
    for req in charter.get("requirements", []):
        if not isinstance(req, dict):
            continue
        st_raw = req.get("experimentalStatus") if req.get("experimentalStatus") is not None else req.get("experimental_status")
        st = str(st_raw or "").strip().upper()
        if st in FAILED_EXPERIMENTAL_STATUSES:
            rid = str(req.get("reqId") or "").strip()
            if rid:
                failed.add(rid)
    return sorted(failed)


def compute_completeness_warnings(charter: dict[str, Any]) -> list[dict[str, str]]:
    """Detect coverage gaps & failed physical tests in Charter & Triad requirements (§4, Triad 1.1 §3).

    - Thermal/cryogenic mode (`cryo*`, `thermal*`, `hot*`) checking heat flows (`heat_*`)
      with ZERO temperature-bound requirements emits `THERMAL_MODE_MISSING_TEMP_BOUND`.
    - ANY requirement (in `triadRequirements` OR `requirements`) with `experimental_status` in
      `{"FAIL", "FAILED"}` emits `EXPERIMENTAL_VERIFICATION_FAILED` (`severity: "ERROR"`),
      regardless of `verification_method`.
    - Physical test requirement with `experimental_status` in `{"PENDING_HARDWARE", "IN_PROGRESS", ""}`
      emits `EXPERIMENTAL_VERIFICATION_OPEN` (`severity: "INFO"`).
    """
    warnings: list[dict[str, str]] = []
    mode_heat_metrics: dict[str, set[str]] = {}
    mode_temp_bound_metrics: dict[str, set[str]] = {}
    seen_failed_ids: set[str] = set()
    seen_open_ids: set[str] = set()

    for ms in charter.get("requiredModes", []):
        if isinstance(ms, dict) and ms.get("name"):
            m = str(ms["name"])
            mode_heat_metrics.setdefault(m, set())
            mode_temp_bound_metrics.setdefault(m, set())

    for req in charter.get("requirements", []):
        if not isinstance(req, dict):
            continue
        rid = str(req.get("reqId") or "")
        mode = str(req.get("mode") or "")
        rtype = str(req.get("type") or "")
        if mode:
            hset = mode_heat_metrics.setdefault(mode, set())
            tset = mode_temp_bound_metrics.setdefault(mode, set())
            for k in ("metric", "qoiKey"):
                mval = str(req.get(k) or "")
                if not mval:
                    continue
                if _HEAT_METRIC_RE.search(mval):
                    hset.add(mval)
                # Only actual limit/bound checks satisfy temperature bounds (NOT gciConverged alone!)
                if _TEMP_METRIC_RE.search(mval) and rtype in _TEMP_BOUND_REQ_TYPES:
                    tset.add(mval)
        exp_raw = req.get("experimentalStatus") if req.get("experimentalStatus") is not None else req.get("experimental_status")
        exp_st = str(exp_raw or "").strip().upper()
        vm = str(req.get("verificationMethod") or req.get("verification_method") or "").lower()
        if exp_st in FAILED_EXPERIMENTAL_STATUSES and rid not in seen_failed_ids:
            seen_failed_ids.add(rid)
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_FAILED",
                    "severity": "ERROR",
                    "mode": mode or "global",
                    "requirement_id": rid,
                    "message": (
                        f"Requirement '{rid}' has failed physical hardware verification "
                        f"(experimental_status={exp_st}); package is fail-closed NO-GO / REFUTED."
                    ),
                }
            )
        elif "test" in vm and exp_st in ("PENDING_HARDWARE", "IN_PROGRESS", "") and rid not in seen_open_ids:
            seen_open_ids.add(rid)
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_OPEN",
                    "severity": "INFO",
                    "mode": mode or "global",
                    "requirement_id": rid,
                    "message": (
                        f"Requirement '{rid}' requires physical test ({vm}) and "
                        f"experimental_status={exp_st or 'PENDING_HARDWARE'}; analysis PROVED does NOT grant APPROVED."
                    ),
                }
            )

    triad_reqs = charter.get("triadRequirements", [])
    for raw in triad_reqs:
        if not isinstance(raw, dict):
            continue
        rid = str(raw.get("id") or "")
        mode = str(raw.get("mode") or "")
        crit = raw.get("criterion") or {}
        if mode and crit.get("metric"):
            mval = str(crit["metric"])
            if _HEAT_METRIC_RE.search(mval):
                mode_heat_metrics.setdefault(mode, set()).add(mval)
            if _TEMP_METRIC_RE.search(mval):
                mode_temp_bound_metrics.setdefault(mode, set()).add(mval)
        vm = str(raw.get("verification_method") or "").lower()
        exp_st = str(raw.get("experimental_status") or "").strip().upper()
        if exp_st in FAILED_EXPERIMENTAL_STATUSES and rid not in seen_failed_ids:
            seen_failed_ids.add(rid)
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_FAILED",
                    "severity": "ERROR",
                    "mode": mode or "global",
                    "requirement_id": rid,
                    "message": (
                        f"Requirement '{rid}' has failed physical hardware verification "
                        f"(experimental_status={exp_st}); package is fail-closed NO-GO / REFUTED."
                    ),
                }
            )
        elif "test" in vm and exp_st in ("PENDING_HARDWARE", "IN_PROGRESS", "") and rid not in seen_open_ids:
            seen_open_ids.add(rid)
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_OPEN",
                    "severity": "INFO",
                    "mode": mode or "global",
                    "requirement_id": rid,
                    "message": (
                        f"Requirement '{rid}' requires physical test ({vm}) and "
                        f"experimental_status={exp_st or 'PENDING_HARDWARE'}; analysis PROVED does NOT grant APPROVED."
                    ),
                }
            )

    for mode in sorted(mode_heat_metrics):
        if not _THERMAL_MODE_RE.search(mode):
            continue
        heat_metrics = sorted(mode_heat_metrics[mode])
        temp_metrics = sorted(mode_temp_bound_metrics.get(mode, set()))
        if heat_metrics and not temp_metrics:
            warnings.append(
                {
                    "code": "THERMAL_MODE_MISSING_TEMP_BOUND",
                    "severity": "WARNING",
                    "mode": mode,
                    "message": (
                        f"Thermal/cryogenic mode '{mode}' checks heat flow ({', '.join(heat_metrics)}) "
                        "with ZERO temperature-bound requirements (temp_* / max_temp_mK / min_temp_mK); "
                        "heat-flux parity alone does not prove temperature limits."
                    ),
                }
            )

    return warnings


def build_engineering_summary(
    charter: dict[str, Any],
    report: dict[str, Any],
) -> dict[str, Any]:
    """Build concise §10 engineering summary (confirmed N of M, open blockers, completeness warnings)."""
    reqs = charter.get("requirements", [])
    total = len(reqs)
    obs = list(report.get("open_obligations") or [])
    req_fail_ids: set[str] = set()
    req_indet_ids: set[str] = set()
    integrity_obs: list[str] = []

    req_ids_sorted = sorted((str(r["reqId"]) for r in reqs), key=len, reverse=True)
    for ob in obs:
        s = str(ob)
        matched_rid: str | None = None
        for rid in req_ids_sorted:
            if s.startswith(f"[REQ/{rid}] "):
                matched_rid = rid
                break
        if matched_rid is not None:
            if "IntervalVerdict.indeterminate" in s or "INDETERMINATE" in s:
                req_indet_ids.add(matched_rid)
            else:
                req_fail_ids.add(matched_rid)
        else:
            integrity_obs.append(s)

    kernel_verified = bool(report.get("kernel_verified") is True)
    outcome = str(report.get("outcome", "REFUTED"))
    if not kernel_verified or integrity_obs:
        confirmed = 0
    elif outcome == "PROVED":
        confirmed = total
    else:
        confirmed = max(0, total - len(req_fail_ids) - len(req_indet_ids))

    revision = str(report.get("revision", "unknown"))
    project = str(report.get("project", charter.get("projectName", "")))
    comp_warnings = list(report.get("completeness_warnings") or [])

    if outcome == "PROVED" and kernel_verified:
        headline = (
            f"Revision {revision} ({project}): Lean 4 PROVED ({confirmed}/{total} requirements confirmed; "
            "formal check complete — human engineer sign-off still required for APPROVED)."
        )
    elif outcome == "INDETERMINATE" and not kernel_verified:
        headline = (
            f"Revision {revision} ({project}): INDETERMINATE (kernel NOT verified / timeout) — "
            f"0/{total} requirements confirmed."
        )
    elif outcome == "INDETERMINATE":
        headline = (
            f"Revision {revision} ({project}): INDETERMINATE — insufficient numerical precision "
            f"({confirmed}/{total} requirements confirmed, {len(req_indet_ids)} indeterminate)."
        )
    else:
        headline = (
            f"Revision {revision} ({project}): NOT READY (REFUTED / NO-GO) — "
            f"{confirmed}/{total} requirements confirmed, {len(obs)} open obligation(s)."
        )

    return {
        "project": project,
        "revision": revision,
        "outcome": outcome,
        "confirmed_requirements": confirmed,
        "total_requirements": total,
        "indeterminate_requirements": len(req_indet_ids),
        "failed_requirements": len(req_fail_ids),
        "integrity_failures": len(integrity_obs),
        "completeness_warnings_count": len(comp_warnings),
        "headline": headline,
    }

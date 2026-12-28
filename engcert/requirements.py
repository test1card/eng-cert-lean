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

import hashlib
import json
import math
import re
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any

TRIAD_REQUIREMENT_SCHEMA = "triad_requirement.v1"
QUANTITY_CATALOG_PATH = Path(__file__).resolve().parent / "quantity_catalog.json"


def _load_quantity_catalog() -> dict[str, Any]:
    raw = json.loads(QUANTITY_CATALOG_PATH.read_text(encoding="utf-8"))
    if raw.get("schema") != "triad.quantity_catalog.v1.2":
        raise RuntimeError(f"Unexpected quantity catalog schema: {raw.get('schema')!r}")
    return raw


QUANTITY_CATALOG: dict[str, Any] = _load_quantity_catalog()
UNIT_TO_DIMENSION: dict[str, str] = {}
UNIT_SCALE_TO_BASE: dict[str, Fraction] = {}
UNIT_OFFSET_TO_BASE: dict[str, Fraction] = {}
for _dim_name, _dim_spec in QUANTITY_CATALOG["dimensions"].items():
    for _uname, _uspec in _dim_spec["units"].items():
        UNIT_TO_DIMENSION[_uname] = _dim_name
        UNIT_SCALE_TO_BASE[_uname] = Fraction(Decimal(str(_uspec["scale_to_base"])))
        UNIT_OFFSET_TO_BASE[_uname] = Fraction(Decimal(str(_uspec.get("offset_to_base", "0"))))

CANONICAL_UNITS: set[str] = set(UNIT_TO_DIMENSION.keys())
METRIC_SUFFIX_DIMENSIONS: list[tuple[str, str]] = sorted(
    ((str(k), str(v)) for k, v in QUANTITY_CATALOG["metric_suffix_dimensions"].items()),
    key=lambda kv: len(kv[0]),
    reverse=True,
)
SEMANTIC_DIMENSION_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (str(r["id"]), re.compile(str(r["pattern"]), re.IGNORECASE), str(r["dimension"]))
    for r in QUANTITY_CATALOG.get("semantic_dimension_rules", [])
]
VALID_VCRM_STAGES = {"analysis", "hardware", "release"}


def canonical_charter_sha256(charter: dict[str, Any]) -> str:
    """Deterministic SHA-256 of canonical Charter semantics (invariant to omitted default fields between raw & normalized Charter dicts)."""
    gp = charter.get("geometryPolicy") or {}
    raw_treqs = charter.get("triadRequirements") or []
    norm_treqs: list[Any] = []
    for i, tr in enumerate(raw_treqs):
        if isinstance(tr, dict):
            try:
                norm_treqs.append(validate_triad_requirement(tr, idx=i))
            except Exception:
                norm_treqs.append(tr)
        else:
            norm_treqs.append(tr)
    canon = {
        "projectName": str(charter.get("projectName") or ""),
        "geometryPolicy": {
            "volTolMm3": float(gp.get("volTolMm3", 0.001)),
            "contactTolMm": float(gp.get("contactTolMm", 0.20)),
        },
        "requiredModes": list(charter.get("requiredModes") or []),
        "allowedDetachedParts": [str(x) for x in (charter.get("allowedDetachedParts") or [])],
        "allowedCollisions": list(charter.get("allowedCollisions") or []),
        "artifactPolicies": dict(charter.get("artifactPolicies") or {}),
        "runAuditPolicies": dict(charter.get("runAuditPolicies") or {}),
        "requirements": list(charter.get("requirements") or []),
        "triadRequirements": norm_treqs,
    }
    blob = json.dumps(canon, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()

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
_HEAT_METRIC_RE = re.compile(r"(?:^|_)heat(?:_|$)|flux", re.IGNORECASE)
_TEMP_METRIC_RE = re.compile(r"(?:^|_)temp(?:_|$)|temperature|^t_max|^t_min", re.IGNORECASE)
_TEMP_BOUND_REQ_TYPES = {
    "runUpperBound", "runLowerBound", "runParity",
    "intervalUpperBound", "intervalLowerBound", "artifactBound",
}


def _metric_suffix_and_semantic_dims(metric: str) -> tuple[str | None, str | None]:
    """Addendum 1.2.1 §A1: Exact shared `(suffix_dim, semantic_dim)` resolution from `quantity_catalog.json`."""
    m = metric.strip()
    if not m:
        return None, None
    base_m = m.split(":", 1)[0].strip()
    suffix_dim: str | None = None
    for suffix, dim in METRIC_SUFFIX_DIMENSIONS:
        if base_m.endswith(suffix):
            suffix_dim = dim
            break
    semantic_dim: str | None = None
    for _rid, pat, dim in SEMANTIC_DIMENSION_RULES:
        if pat.search(base_m):
            semantic_dim = dim
            break
    return suffix_dim, semantic_dim


def infer_metric_dimension(metric: str) -> str | None:
    """Triad 1.2 §2 + Addendum 1.2.1 §A1: Infer physical dimension of a metric name; raises ValueError on internal suffix/semantic conflict!"""
    suffix_dim, semantic_dim = _metric_suffix_and_semantic_dims(metric)
    if suffix_dim is not None and semantic_dim is not None and suffix_dim != semantic_dim:
        raise ValueError(
            f"Conflicting internal dimensions in metric name {metric!r}: "
            f"suffix implies {suffix_dim!r} while semantic rule implies {semantic_dim!r}"
        )
    return suffix_dim or semantic_dim


def validate_metric_unit_dimension(metric: str, unit: str, *, context: str = "") -> None:
    """Triad 1.2 §2 + Addendum 1.2.1 §A1: Fail-closed dimensional check against `quantity_catalog.v1.2`."""
    u = unit.strip()
    if u not in CANONICAL_UNITS:
        raise ValueError(
            f"{context}invalid unit {unit!r}; expected one of {sorted(CANONICAL_UNITS)}"
        )
    suffix_dim, semantic_dim = _metric_suffix_and_semantic_dims(metric)
    if suffix_dim is not None and semantic_dim is not None and suffix_dim != semantic_dim:
        raise ValueError(
            f"{context}conflicting internal dimensions in metric name {metric!r}: "
            f"suffix implies {suffix_dim!r} while semantic rule implies {semantic_dim!r}"
        )
    exp_dim = suffix_dim or semantic_dim
    got_dim = UNIT_TO_DIMENSION[u]
    if exp_dim is not None and got_dim != exp_dim:
        raise ValueError(
            f"{context}dimensional mismatch for metric {metric!r}: "
            f"expected dimension {exp_dim!r}, got unit {u!r} (dimension {got_dim!r})"
        )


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
    validate_metric_unit_dimension(
        crit["metric"].strip(),
        unit_clean,
        context=f"triad_requirement[{req['id']}] ",
    )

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
    # E4: Read BOTH `experimental_status` and `experimentalStatus` aliases; reject conflicts fail-closed!
    exp_vals_raw: list[tuple[str, str]] = []
    for alias in ("experimental_status", "experimentalStatus"):
        if alias in req and req.get(alias) is not None:
            exp_vals_raw.append((alias, str(req.get(alias)).strip().upper()))
    if len(exp_vals_raw) == 2 and exp_vals_raw[0][1] != exp_vals_raw[1][1]:
        raise ValueError(
            f"triad_requirement[{req['id']}] conflicting experimental_status={exp_vals_raw[0][1]!r} "
            f"vs experimentalStatus={exp_vals_raw[1][1]!r}"
        )
    e_st = exp_vals_raw[0][1] if exp_vals_raw else "NOT_REQUIRED"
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

    stage_clean: str | None = None
    if "stage" in req and req["stage"] is not None:
        st_raw = req["stage"]
        if not isinstance(st_raw, str) or st_raw.strip().lower() not in VALID_VCRM_STAGES:
            raise ValueError(
                f"triad_requirement[{req['id']}] invalid stage {st_raw!r}; expected one of {sorted(VALID_VCRM_STAGES)}"
            )
        stage_clean = st_raw.strip().lower()

    excluded_val: bool | None = None
    if "excluded" in req and req["excluded"] is not None:
        if not isinstance(req["excluded"], bool):
            raise ValueError(f"triad_requirement[{req['id']}] excluded must be boolean, got {req['excluded']!r}")
        excluded_val = req["excluded"]

    excl_reason_val: str | None = None
    if "exclusion_reason" in req and req["exclusion_reason"] is not None:
        if not isinstance(req["exclusion_reason"], str):
            raise ValueError(f"triad_requirement[{req['id']}] exclusion_reason must be string, got {req['exclusion_reason']!r}")
        excl_reason_val = req["exclusion_reason"].strip()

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
    if stage_clean is not None:
        out["stage"] = stage_clean
    if excluded_val is not None:
        out["excluded"] = excluded_val
    if excl_reason_val is not None:
        out["exclusion_reason"] = excl_reason_val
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
        scales = {"uW": Fraction(1, 1000), "mW": Fraction(1), "W": Fraction(1000), "kW": Fraction(1_000_000)}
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
        scales = {"mN": Fraction(1), "N": Fraction(1000), "kN": Fraction(1_000_000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for force metric {m!r}; expected one of {sorted(scales)}")
        target = m[:-2] + "_mN" if m.endswith("_N") else (m if m.endswith("_mN") else m + "_mN")
        return target, v * scales[u]

    # 6. Frequency -> millihertz (`mHz`)
    if m in ("mode_1_Hz", "mode_1_mHz", "mode_1", "modal_freq_1"):
        scales = {"mHz": Fraction(1), "Hz": Fraction(1000), "kHz": Fraction(1_000_000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for frequency metric {m!r}; expected one of {sorted(scales)}")
        return "mode_1_mHz", v * scales[u]

    # 7. Mass -> grams (`g`)
    if m in ("mesh_mass_g", "mesh_mass_kg", "total_mass", "total_mass_kg", "mass_g", "mass_kg"):
        scales = {"mg": Fraction(1, 1000), "g": Fraction(1), "kg": Fraction(1000)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for mass metric {m!r}; expected one of {sorted(scales)}")
        return "mesh_mass_g", v * scales[u]

    # 8. Buckling / dimensionless -> milli-ratio
    if m in ("buckling_sf_milli", "min_signed_buckling_sf_milli", "buckling_factor_1", "gci_fine_ratio"):
        scales = {"dimensionless": Fraction(1000), "percent": Fraction(10), "permille": Fraction(1)}
        if u not in scales:
            raise ValueError(f"Incompatible unit {u!r} for dimensionless metric {m!r}; expected one of {sorted(scales)}")
        target = "buckling_sf_milli" if m == "buckling_factor_1" else m
        return target, v * scales[u]

    # 9. Triad 1.2 §2 + Addendum 1.2.1 §A1 extended catalog dimensions
    dim = infer_metric_dimension(m)
    if dim is not None:
        validate_metric_unit_dimension(m, u)
        if dim == "power":
            scales = {"uW": Fraction(1, 1000), "mW": Fraction(1), "W": Fraction(1000), "kW": Fraction(1_000_000)}
            target = m if m.endswith("_mW") else (m.rsplit("_", 1)[0] + "_mW" if m.endswith(("_uW", "_W", "_kW")) else m + "_mW")
            return target, v * scales[u]
        if dim == "length":
            scales = {"um": Fraction(1), "mm": Fraction(1000), "m": Fraction(1_000_000)}
            target = m if m.endswith("_um") else (m.rsplit("_", 1)[0] + "_um" if m.endswith(("_mm", "_m")) else m + "_um")
            return target, v * scales[u]
        if dim == "area":
            scales = {"mm2": Fraction(1), "m2": Fraction(1_000_000)}
            target = m[:-3] + "_mm2" if m.endswith("_m2") else (m if m.endswith("_mm2") else m + "_mm2")
            return target, v * scales[u]
        if dim == "volume":
            if m.startswith("part_vol_milli_mm3:"):
                scales = {"mm3": Fraction(1000), "cm3": Fraction(1_000_000), "m3": Fraction(10**12)}
                return m, v * scales[u]
            scales = {"mm3": Fraction(1), "cm3": Fraction(1000), "m3": Fraction(10**9)}
            if m.startswith("part_vol_mm3:"):
                return m, v * scales[u]
            target = m[:-4] + "_mm3" if m.endswith("_cm3") else (m[:-3] + "_mm3" if m.endswith("_m3") else (m if m.endswith("_mm3") else m + "_mm3"))
            return target, v * scales[u]
        if dim == "energy":
            scales = {"mJ": Fraction(1), "J": Fraction(1000), "kJ": Fraction(1_000_000)}
            target = m[:-3] + "_mJ" if m.endswith("_kJ") else (m[:-2] + "_mJ" if m.endswith("_J") else (m if m.endswith("_mJ") else m + "_mJ"))
            return target, v * scales[u]
        if dim == "temperature_delta":
            scales = {"deltaK": Fraction(1000), "deltaC": Fraction(1000)}
            target = m if m.endswith("_mK") else (m.rsplit("_", 1)[0] + "_mK" if (m.endswith("_deltaK") or m.endswith("_deltaC")) else m + "_mK")
            return target, v * scales[u]
        if dim == "thermal_resistance":
            return (m if m.endswith("_K_per_W") else m + "_K_per_W"), v
        if dim == "thermal_contact_resistance":
            return (m if m.endswith("_m2K_per_W") else m + "_m2K_per_W"), v
        if dim == "time":
            scales = {"ms": Fraction(1), "s": Fraction(1000), "min": Fraction(60_000), "h": Fraction(3_600_000)}
            target = m[:-2] + "_ms" if m.endswith("_s") else (m if m.endswith("_ms") else m + "_ms")
            return target, v * scales[u]
        if dim == "voltage":
            scales = {"mV": Fraction(1), "V": Fraction(1000)}
            target = m[:-2] + "_mV" if m.endswith("_V") else (m if m.endswith("_mV") else m + "_mV")
            return target, v * scales[u]
        if dim == "current":
            scales = {"mA": Fraction(1), "A": Fraction(1000)}
            target = m[:-2] + "_mA" if m.endswith("_A") else (m if m.endswith("_mA") else m + "_mA")
            return target, v * scales[u]
        if dim == "resistance":
            scales = {"mOhm": Fraction(1), "Ohm": Fraction(1000), "kOhm": Fraction(1_000_000)}
            target = m[:-5] + "_mOhm" if m.endswith("_kOhm") else (m[:-4] + "_mOhm" if m.endswith("_Ohm") else (m if m.endswith("_mOhm") else m + "_mOhm"))
            return target, v * scales[u]
        if dim == "mass":
            scales = {"mg": Fraction(1, 1000), "g": Fraction(1), "kg": Fraction(1000)}
            target = m if m.endswith("_g") else (m.rsplit("_", 1)[0] + "_g" if m.endswith(("_mg", "_kg")) else m + "_g")
            return target, v * scales[u]
        if dim == "force":
            scales = {"mN": Fraction(1), "N": Fraction(1000), "kN": Fraction(1_000_000)}
            target = m if m.endswith("_mN") else (m.rsplit("_", 1)[0] + "_mN" if m.endswith(("_N", "_kN")) else m + "_mN")
            return target, v * scales[u]
        if dim == "pressure_stress":
            scales = {"Pa": Fraction(1, 1000), "kPa": Fraction(1), "MPa": Fraction(1000)}
            target = m if m.endswith("_kPa") else (m.rsplit("_", 1)[0] + "_kPa" if m.endswith(("_Pa", "_MPa")) else m + "_kPa")
            return target, v * scales[u]
        if dim == "frequency":
            scales = {"mHz": Fraction(1), "Hz": Fraction(1000), "kHz": Fraction(1_000_000)}
            target = m if m.endswith("_mHz") else (m.rsplit("_", 1)[0] + "_mHz" if m.endswith(("_Hz", "_kHz")) else m + "_mHz")
            return target, v * scales[u]
        if dim == "temperature_abs":
            if u == "K":
                target = m if m.endswith("_mK") else (m.rsplit("_", 1)[0] + "_mK" if m.endswith(("_K", "_degC")) else m + "_mK")
                return target, v * 1000
            if u == "degC":
                target = m if m.endswith("_mK") else (m.rsplit("_", 1)[0] + "_mK" if m.endswith(("_K", "_degC")) else m + "_mK")
                return target, (v + Fraction(27315, 100)) * 1000
        if dim == "dimensionless":
            scales = {"dimensionless": Fraction(1000), "percent": Fraction(10), "permille": Fraction(1)}
            return m, v * scales[u]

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
    if m.endswith("_mm2") or m.startswith("contact_area"):
        return m, float(value_int), "mm2", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m.startswith("part_vol_mm3:") or m.endswith("_mm3"):
        return m, float(value_int), "mm3", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m.startswith("part_vol_milli_mm3:"):
        return m, float(Fraction(value_int, 1000)), "mm3", (float(Fraction(abs_tol_int, 1000)) if abs_tol_int > 0 else None)
    if m.endswith("_mJ"):
        return m, float(value_int), "mJ", (float(abs_tol_int) if abs_tol_int > 0 else None)
    if m.startswith("delta_temp") and m.endswith("_mK"):
        return m, float(Fraction(value_int, 1000)), "deltaK", (float(Fraction(abs_tol_int, 1000)) if abs_tol_int > 0 else None)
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
    # E5: Always propagate experimental_status through every Charter mapping branch!
    extra_meta: dict[str, Any] = {
        "experimentalStatus": treq["experimental_status"],
        "verificationMethod": treq["verification_method"],
        **extra_prov,
    }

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
            **extra_meta,
        }
        if b.get("solverRunId"):
            out_wc["solverRunId"] = str(b["solverRunId"])
        if b.get("expectedGroupA") is not None:
            out_wc["expectedGroupA"] = list(b["expectedGroupA"])
        if b.get("expectedGroupB") is not None:
            out_wc["expectedGroupB"] = list(b["expectedGroupB"])
        for opt_k in ("gciStudyId", "nsetA", "nsetB", "closureMode", "direction"):
            if b.get(opt_k):
                out_wc[opt_k] = str(b[opt_k])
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
                    **extra_meta,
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
                    **extra_meta,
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
                **extra_meta,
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
                **extra_meta,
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
                **extra_meta,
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
                **extra_meta,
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
            **extra_meta,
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
            **extra_meta,
        }

    if b.get("packageId") and b.get("rkdCharter"):
        return {
            "reqId": rid,
            "type": "rkdPackage",
            "mode": mode,
            "packageId": str(b["packageId"]),
            "rkdCharter": dict(b["rkdCharter"]),
            "dependsOn": list(treq["depends_on"]),
            **extra_meta,
        }

    return None


def _extract_entry_exp_statuses(entry: dict[str, Any]) -> list[str]:
    """E4: Collect all non-empty experimental status values from BOTH aliases (`experimental_status`, `experimentalStatus`)."""
    vals: list[str] = []
    for alias in ("experimental_status", "experimentalStatus"):
        if alias in entry and entry.get(alias) is not None:
            v = str(entry.get(alias)).strip().upper()
            if v:
                vals.append(v)
    return vals


_EXP_STATUS_EXPORT_PRIORITY = {
    "FAILED": 0,
    "FAIL": 1,
    "INCONCLUSIVE": 2,
    "PENDING_HARDWARE": 3,
    "IN_PROGRESS": 4,
    "PASS": 5,
    "NOT_REQUIRED": 6,
}


def _merge_experimental_status_for_export(
    rid: str,
    existing_entry: dict[str, Any] | None,
    req_entry: dict[str, Any] | None,
) -> str:
    """E4/E5: Merge experimental status across BOTH twin entries and BOTH aliases before branching.
    FAIL/FAILED unconditionally overrides PASS/NOT_REQUIRED; invalid statuses raise ValueError unless a failed status dominates."""
    vals: list[str] = []
    if existing_entry is not None:
        vals.extend(_extract_entry_exp_statuses(existing_entry))
    if req_entry is not None:
        vals.extend(_extract_entry_exp_statuses(req_entry))
    if not vals:
        return "NOT_REQUIRED"
    if any(v in FAILED_EXPERIMENTAL_STATUSES for v in vals):
        return "FAILED" if "FAILED" in vals else "FAIL"
    for v in vals:
        if v not in VALID_EXPERIMENTAL_STATUSES:
            raise ValueError(
                f"Invalid experimentalStatus {v!r} on requirement {rid!r}; "
                f"allowed: {sorted(VALID_EXPERIMENTAL_STATUSES)}"
            )
    return min(vals, key=lambda s: _EXP_STATUS_EXPORT_PRIORITY.get(s, 99))


def export_charter_to_triad_requirements(
    charter: dict[str, Any],
    report: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Export canonical `triad_requirement.v1` entries from a Charter + optional audit report.

    NEVER emits `APPROVED` and NEVER emits `PROVED` unless `report["kernel_verified"] is True`,
    zero package-level integrity failures exist, zero failed hardware tests exist, AND the report
    matches this exact Charter (when `charter_canonical_sha256` is recorded on `report`)!
    """
    validated_treqs = [validate_triad_requirement(raw, idx=i) for i, raw in enumerate(charter.get("triadRequirements", []))]
    validate_triad_charter_alignment(validated_treqs, list(charter.get("requirements", [])))
    existing_by_id = {v["id"]: v for v in validated_treqs}
    failed_exp_ids = set(collect_failed_experimental_reqs(charter))

    req_ids_sorted = sorted((str(r["reqId"]) for r in charter.get("requirements", [])), key=len, reverse=True)
    failed_ids: set[str] = set()
    indet_ids: set[str] = set()
    has_integrity_failure = False
    report_stale = False
    kernel_verified = bool(report.get("kernel_verified") is True) if isinstance(report, dict) else False
    if report:
        rep_canon = report.get("charter_canonical_sha256")
        if isinstance(rep_canon, str) and rep_canon.strip():
            if rep_canon.strip().lower() != canonical_charter_sha256(charter).lower():
                report_stale = True
                has_integrity_failure = True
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
        if report is None or report_stale:
            a_status = "PENDING"
        elif not kernel_verified:
            a_status = "INDETERMINATE" if report.get("outcome") == "INDETERMINATE" else "PENDING"
        elif rid in indet_ids:
            a_status = "INDETERMINATE"
        elif rid in failed_ids:
            a_status = "REFUTED"
        elif has_integrity_failure or bool(failed_exp_ids):
            a_status = "PENDING"
        elif report.get("outcome") in ("PROVED", "INDETERMINATE"):
            a_status = "PROVED"
        else:
            a_status = "PROVED"

        # N1 + E4/E5: Merge provenance AND experimental_status across BOTH twin entries and BOTH aliases BEFORE branching!
        existing_entry = existing_by_id.get(rid)
        merged_prov = _merge_requirement_provenance(
            rid,
            existing_entry.get("provenance") if existing_entry is not None else None,
            req.get("provenance"),
        )
        merged_exp = _merge_experimental_status_for_export(rid, existing_entry, req)
        if merged_prov == "agent_assumption" and a_status == "PROVED":
            a_status = "INCONCLUSIVE"
        if merged_exp in FAILED_EXPERIMENTAL_STATUSES and a_status == "PROVED":
            a_status = "PENDING"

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
            entry["experimental_status"] = merged_exp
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

        exp_status = merged_exp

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


_VCRM_OP_TO_LEAN = {
    "<=": "le",
    "<": "lt",
    ">=": "ge",
    ">": "gt",
    "==": "eq",
    "within": "within",
}


def _normalize_vcrm_criterion_for_lean(treq: dict[str, Any]) -> dict[str, Any]:
    """Addendum 1.2.1 §A4 + Round-2 P1: Convert a validated `triad_requirement.v1` criterion into exact rational
    `(criterionMetric, criterionOp, criterionLimitNum, criterionLimitDen, criterionTolNum, criterionTolDen)`
    for Lean 4 kernel & Python oracle verification.
    Dimensional mismatches STILL raise `ValueError` fail-closed via `validate_metric_unit_dimension`;
    dimensionally valid but unregistered/non-convertible metrics (e.g. `eps_3d_max_mw/mW`) return
    `criterionOp='unsupported'` so `audit --json` / `verify_package` / `python_gate` emit a structured
    `REFUTED / NO-GO` with `kernel_verified=True` instead of a raw Python traceback."""
    crit = treq["criterion"]
    m_raw = str(crit["metric"]).strip()
    u_raw = str(crit["unit"]).strip()
    op_raw = str(crit["op"])
    lim_raw = crit["limit"]
    # Always enforce strict quantity_catalog.v1.2 dimensional check first!
    validate_metric_unit_dimension(m_raw, u_raw, context=f"triad_requirement[{treq['id']}] ")
    try:
        m_key, lim_frac = _convert_criterion_to_charter_frac(m_raw, u_raw, lim_raw)
    except ValueError:
        # Generic dimensionless inspection metrics without a physical unit map to `nonNumeric` (for RKD/externalCheck);
        # any other unregistered metric name with a valid physical unit maps to `unsupported` (never raw traceback!).
        if u_raw == "dimensionless" and m_raw not in ("buckling_sf_milli", "min_signed_buckling_sf_milli", "buckling_factor_1", "gci_fine_ratio"):
            return {
                "criterionMetric": m_raw,
                "criterionOp": "nonNumeric",
                "criterionLimitNum": 0,
                "criterionLimitDen": 1,
                "criterionTolNum": 0,
                "criterionTolDen": 1,
            }
        return {
            "criterionMetric": m_raw,
            "criterionOp": "unsupported",
            "criterionLimitNum": 0,
            "criterionLimitDen": 1,
            "criterionTolNum": 0,
            "criterionTolDen": 1,
        }
    tol_frac = Fraction(0)
    if op_raw == "within":
        exp_abs = Fraction(0)
        if crit.get("abs_tol") is not None:
            _, exp_abs = _convert_tolerance_to_charter_frac(m_raw, u_raw, crit["abs_tol"])
        exp_rel = Fraction(0)
        if crit.get("rel_tol") is not None:
            exp_rel = abs(lim_frac) * _to_exact_frac(crit["rel_tol"], field=f"triadRequirement[{treq['id']}].rel_tol")
        tol_frac = max(exp_abs, exp_rel)
    return {
        "criterionMetric": m_key,
        "criterionOp": _VCRM_OP_TO_LEAN[op_raw],
        "criterionLimitNum": int(lim_frac.numerator),
        "criterionLimitDen": int(lim_frac.denominator),
        "criterionTolNum": int(tol_frac.numerator),
        "criterionTolDen": int(tol_frac.denominator),
    }


def _req_compatible_with_vcrm_entry(req: dict[str, Any], entry: dict[str, Any]) -> bool:
    """1:1 Python mirror of Lean `EngCert.reqCompatibleWithVcrm`."""
    t = req.get("type")
    op = entry["criterionOp"]
    if op == "unsupported":
        return False
    m_v = entry["mode"]
    met_v = entry["criterionMetric"]
    if t in ("runUpperBound", "runLowerBound", "runParity", "intervalUpperBound", "intervalLowerBound", "artifactBound"):
        return op != "nonNumeric" and str(req.get("mode") or "") == m_v and str(req.get("metric") or "") == met_v
    if t in ("cadUpperBound", "cadLowerBound"):
        return op != "nonNumeric" and str(req.get("metric") or "") == met_v
    if t == "workingClearance":
        return op != "nonNumeric" and str(req.get("mode") or "") == m_v and met_v == "g_work_min_um"
    if t == "gciConverged":
        return op != "nonNumeric" and str(req.get("mode") or "") == m_v and met_v == "gci_fine_ratio"
    if t == "rkdPackage":
        return op == "nonNumeric" and str(req.get("mode") or "") == m_v and entry.get("ownerTool") == "mechdfx"
    if t == "externalCheckPassed":
        scope = str(req.get("expectedScope") or "")
        owner = str(req.get("expectedOwner") or "")
        return (
            op == "nonNumeric"
            and owner == entry.get("ownerTool")
            and (str(req.get("mode") or "") == m_v or scope in ("ssot_bom", "dfm_inspection", "tolerance_bearing"))
        )
    return False


def _req_target_matches_vcrm_entry(
    req: dict[str, Any],
    entry: dict[str, Any],
    charter_reqs: list[dict[str, Any]],
    evidence: dict[str, Any] | None = None,
) -> bool:
    """Addendum 1.2.1 §A4 (Round 2 E1): 1:1 Python mirror of Lean `EngCert.reqTargetMatchesVcrm`."""
    tgt = str(entry.get("targetObject") or "").strip()
    if not tgt:
        return False
    e_mode = str(entry.get("mode") or "")
    ev = evidence if isinstance(evidence, dict) else {}

    all_runs: set[str] = {str(rn.get("runId") or "") for rn in ev.get("runs", []) if isinstance(rn, dict) and rn.get("runId")}
    mode_runs: set[str] = {
        str(rn.get("runId") or "")
        for rn in ev.get("runs", [])
        if isinstance(rn, dict) and rn.get("runId") and str(rn.get("mode") or "") == e_mode
    }
    all_wcs: set[str] = {str(w.get("clearanceId") or "") for w in ev.get("workingClearances", []) if isinstance(w, dict) and w.get("clearanceId")}
    mode_wcs: set[str] = {
        str(w.get("clearanceId") or "")
        for w in ev.get("workingClearances", [])
        if isinstance(w, dict) and w.get("clearanceId") and str((w.get("fem") or {}).get("mode") or "") == e_mode
    }
    all_rkds: set[str] = {str(rk.get("packageId") or "") for rk in ev.get("rkdPackages", []) if isinstance(rk, dict) and rk.get("packageId")}
    mode_rkds: set[str] = set(all_rkds)
    all_arts: set[str] = {str(a.get("artifactId") or "") for a in ev.get("artifacts", []) if isinstance(a, dict) and a.get("artifactId")}
    mode_arts: set[str] = {
        str(a.get("artifactId") or "")
        for a in ev.get("artifacts", [])
        if isinstance(a, dict) and a.get("artifactId") and str(a.get("mode") or "") == e_mode
    }
    all_exts: set[str] = {str(ec.get("checkId") or "") for ec in ev.get("externalChecks", []) if isinstance(ec, dict) and ec.get("checkId")}
    mode_exts: set[str] = set()

    for q in charter_reqs:
        if not isinstance(q, dict):
            continue
        qt = q.get("type")
        qm = str(q.get("mode") or "")
        if qt in ("runParity", "runLowerBound", "runUpperBound", "runUnitSystem", "submodelMassParity", "intervalUpperBound", "intervalLowerBound"):
            rid_q = str(q.get("runId") or "")
            if rid_q:
                all_runs.add(rid_q)
                if qm == e_mode:
                    mode_runs.add(rid_q)
        elif qt == "gciConverged":
            rid_q = str(q.get("targetRunId") or "")
            if rid_q:
                all_runs.add(rid_q)
                if qm == e_mode:
                    mode_runs.add(rid_q)
        elif qt == "workingClearance":
            cid_q = str(q.get("clearanceId") or "")
            if cid_q:
                all_wcs.add(cid_q)
                if qm == e_mode:
                    mode_wcs.add(cid_q)
        elif qt == "rkdPackage":
            pid_q = str(q.get("packageId") or "")
            if pid_q:
                all_rkds.add(pid_q)
                if qm == e_mode:
                    mode_rkds.add(pid_q)
        elif qt == "artifactBound":
            aid_q = str(q.get("artifactId") or "")
            if aid_q:
                all_arts.add(aid_q)
                if qm == e_mode:
                    mode_arts.add(aid_q)
        elif qt == "externalCheckPassed":
            cid_q = str(q.get("checkId") or "")
            if cid_q:
                all_exts.add(cid_q)
                if qm == e_mode:
                    mode_exts.add(cid_q)

    t = req.get("type")
    if t in ("runUpperBound", "runLowerBound", "runParity", "intervalUpperBound", "intervalLowerBound", "gciConverged"):
        rid = str(req.get("targetRunId") if t == "gciConverged" else req.get("runId") or "")
        if rid == tgt:
            return True
        if tgt in all_runs:
            return False
        return not any(other != rid for other in mode_runs)
    if t == "workingClearance":
        cid = str(req.get("clearanceId") or "")
        srid = str(req.get("solverRunId") or "")
        if cid == tgt or (srid and srid == tgt):
            return True
        if tgt in all_wcs or tgt in all_runs:
            return False
        return not any(other != cid for other in mode_wcs)
    if t == "rkdPackage":
        pid = str(req.get("packageId") or "")
        if pid == tgt:
            return True
        if tgt in all_rkds:
            return False
        return not any(other != pid for other in mode_rkds)
    if t == "artifactBound":
        aid = str(req.get("artifactId") or "")
        if aid == tgt:
            return True
        if tgt in all_arts:
            return False
        return not any(other != aid for other in mode_arts)
    if t == "externalCheckPassed":
        cid = str(req.get("checkId") or "")
        if cid == tgt:
            return True
        if tgt in all_exts:
            return False
        return not any(other != cid for other in mode_exts)
    if t in ("cadUpperBound", "cadLowerBound"):
        return True
    return False


def _req_implies_lower_for_vcrm(req: dict[str, Any], entry: dict[str, Any]) -> bool:
    """1:1 Python mirror of Lean `EngCert.reqImpliesLowerForVcrm`."""
    if not _req_compatible_with_vcrm_entry(req, entry):
        return False
    l_den = int(entry["criterionLimitDen"])
    t_den = int(entry["criterionTolDen"])
    if l_den <= 0 or t_den <= 0:
        return False
    l_num = int(entry["criterionLimitNum"])
    t_num = int(entry["criterionTolNum"])
    op = entry["criterionOp"]
    tol_scaled = (t_num * l_den) if op == "within" else 0
    low_num = l_num * t_den - tol_scaled
    low_den = l_den * t_den
    t = req.get("type")
    if t in ("runLowerBound", "cadLowerBound", "intervalLowerBound", "workingClearance"):
        val_key = "minVal" if t in ("runLowerBound", "cadLowerBound") else ("limit" if t == "intervalLowerBound" else "gReqUm")
        raw_v = req.get(val_key)
        if not isinstance(raw_v, int) or isinstance(raw_v, bool):
            return False
        if op == "gt":
            return raw_v * l_den > l_num
        if op in ("ge", "eq", "within"):
            return raw_v * low_den >= low_num
        return False
    if t == "artifactBound":
        lo, hi = req.get("minVal"), req.get("maxVal")
        if not isinstance(lo, int) or isinstance(lo, bool) or not isinstance(hi, int) or isinstance(hi, bool) or lo > hi:
            return False
        if op == "gt":
            return lo * l_den > l_num
        if op in ("ge", "eq", "within"):
            return lo * low_den >= low_num
        return False
    if t == "runParity":
        target = req.get("target")
        abs_tol = req.get("absTol", 0)
        rel_tol = req.get("relTolPermille", 0)
        if any(not isinstance(x, int) or isinstance(x, bool) for x in (target, abs_tol, rel_tol)) or abs_tol < 0 or rel_tol < 0:
            return False
        w_num = max(abs_tol * 1000, abs(target) * rel_tol)
        r_low = target * 1000 - w_num
        if op == "gt":
            return r_low * l_den > l_num * 1000
        if op in ("ge", "eq", "within"):
            return r_low * low_den >= low_num * 1000
        return False
    return False


def _req_implies_upper_for_vcrm(req: dict[str, Any], entry: dict[str, Any]) -> bool:
    """1:1 Python mirror of Lean `EngCert.reqImpliesUpperForVcrm`."""
    if not _req_compatible_with_vcrm_entry(req, entry):
        return False
    l_den = int(entry["criterionLimitDen"])
    t_den = int(entry["criterionTolDen"])
    if l_den <= 0 or t_den <= 0:
        return False
    l_num = int(entry["criterionLimitNum"])
    t_num = int(entry["criterionTolNum"])
    op = entry["criterionOp"]
    tol_scaled = (t_num * l_den) if op == "within" else 0
    hi_num = l_num * t_den + tol_scaled
    hi_den = l_den * t_den
    t = req.get("type")
    if t in ("runUpperBound", "cadUpperBound", "intervalUpperBound"):
        val_key = "maxVal" if t in ("runUpperBound", "cadUpperBound") else "limit"
        raw_v = req.get(val_key)
        if not isinstance(raw_v, int) or isinstance(raw_v, bool):
            return False
        if op == "lt":
            return raw_v * l_den < l_num
        if op in ("le", "eq", "within"):
            return raw_v * hi_den <= hi_num
        return False
    if t == "gciConverged":
        mg = req.get("maxGciPermille")
        if not isinstance(mg, int) or isinstance(mg, bool) or mg < 0:
            return False
        if op == "lt":
            return mg * l_den < l_num
        if op == "le":
            return mg * l_den <= l_num
        return False
    if t == "artifactBound":
        lo, hi = req.get("minVal"), req.get("maxVal")
        if not isinstance(lo, int) or isinstance(lo, bool) or not isinstance(hi, int) or isinstance(hi, bool) or lo > hi:
            return False
        if op == "lt":
            return hi * l_den < l_num
        if op in ("le", "eq", "within"):
            return hi * hi_den <= hi_num
        return False
    if t == "runParity":
        target = req.get("target")
        abs_tol = req.get("absTol", 0)
        rel_tol = req.get("relTolPermille", 0)
        if any(not isinstance(x, int) or isinstance(x, bool) for x in (target, abs_tol, rel_tol)) or abs_tol < 0 or rel_tol < 0:
            return False
        w_num = max(abs_tol * 1000, abs(target) * rel_tol)
        r_hi = target * 1000 + w_num
        if op == "lt":
            return r_hi * l_den < l_num * 1000
        if op in ("le", "eq", "within"):
            return r_hi * hi_den <= hi_num * 1000
        return False
    return False


def _req_semantically_implies_vcrm(req: dict[str, Any], entry: dict[str, Any]) -> bool:
    """1:1 Python mirror of Lean `EngCert.reqSemanticallyImpliesVcrm`."""
    if not _req_compatible_with_vcrm_entry(req, entry):
        return False
    op = entry["criterionOp"]
    if op == "nonNumeric":
        return True
    if op in ("le", "lt"):
        return _req_implies_upper_for_vcrm(req, entry)
    if op in ("ge", "gt"):
        return _req_implies_lower_for_vcrm(req, entry)
    if op in ("eq", "within"):
        return _req_implies_lower_for_vcrm(req, entry) and _req_implies_upper_for_vcrm(req, entry)
    return False


def vcrm_entry_semantically_covered(
    charter_reqs: list[dict[str, Any]],
    vcrm_bindings: list[tuple[str, list[str]]],
    entry: dict[str, Any],
    *,
    evidence: dict[str, Any] | None = None,
) -> bool:
    """Addendum 1.2.1 §A4 (Round 2 E1): 1:1 Python mirror of Lean `EngCert.vcrmCoveredSemantically`."""
    tid = entry["reqId"]
    bind_map = {rid: set(cids) for rid, cids in vcrm_bindings}
    bound = [
        r for r in charter_reqs
        if isinstance(r, dict)
        and (
            str(r.get("reqId") or "") == tid
            or tid in bind_map.get(str(r.get("reqId") or ""), set())
        )
    ]
    if not bound:
        return False
    if not all(
        _req_compatible_with_vcrm_entry(r, entry)
        and _req_target_matches_vcrm_entry(r, entry, charter_reqs, evidence=evidence)
        for r in bound
    ):
        return False
    if any(_req_semantically_implies_vcrm(r, entry) for r in bound):
        return True
    if entry["criterionOp"] in ("eq", "within"):
        return (
            any(_req_implies_lower_for_vcrm(r, entry) for r in bound)
            and any(_req_implies_upper_for_vcrm(r, entry) for r in bound)
        )
    return False


def build_vcrm_coverage_data(
    charter: dict[str, Any],
    *,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Triad 1.2 §1 + Addendum 1.2.1 §A4: Build Lean-ready `vcrmEntries`, `vcrmBindings`, and semantic coverage metadata."""
    raw_treqs = list(charter.get("triadRequirements") or [])
    raw_creqs = list(charter.get("requirements") or [])
    validated_treqs = [validate_triad_requirement(raw, idx=i) for i, raw in enumerate(raw_treqs)]
    failed_exp_ids = set(collect_failed_experimental_reqs(charter))

    vcrm_bindings: list[tuple[str, list[str]]] = []
    for idx, req in enumerate(raw_creqs):
        if not isinstance(req, dict):
            continue
        rid = str(req.get("reqId") or "").strip()
        raw_covers = req.get("coversVcrmIds")
        if raw_covers is not None:
            if not isinstance(raw_covers, list):
                raise ValueError(f"Charter requirements[{idx}].coversVcrmIds must be a list of strings")
            cleaned: list[str] = []
            for j, cid in enumerate(raw_covers):
                if not isinstance(cid, str) or not cid.strip() or cid != cid.strip():
                    raise ValueError(
                        f"Charter requirements[{idx}].coversVcrmIds[{j}] must be non-empty trimmed string, got {cid!r}"
                    )
                if cid not in cleaned:
                    cleaned.append(cid)
            if cleaned and rid:
                vcrm_bindings.append((rid, cleaned))

    vcrm_entries: list[dict[str, Any]] = []
    uncovered_ids: list[str] = []
    excluded_ids: list[str] = []
    excluded_blank_reason_ids: list[str] = []
    excluded_reqs: list[dict[str, Any]] = []

    for treq in validated_treqs:
        tid = treq["id"]
        stage = str(treq.get("stage") or "analysis")
        excluded = bool(treq.get("excluded", False))
        excl_reason = str(treq.get("exclusion_reason") or "")
        imp_failed = treq["analysis_status"] in ("FAIL", "REFUTED")
        exp_failed = (tid in failed_exp_ids) or (treq["experimental_status"] in FAILED_EXPERIMENTAL_STATUSES)
        crit_norm = _normalize_vcrm_criterion_for_lean(treq)
        entry_obj = {
            "reqId": tid,
            "mode": treq["mode"],
            "stage": stage,
            "excluded": excluded,
            "exclusionReason": excl_reason,
            "importedAnalysisFailed": imp_failed,
            "experimentalFailed": exp_failed,
            "ownerTool": treq["owner_tool"],
            "targetObject": treq["target_object"],
            **crit_norm,
        }
        vcrm_entries.append(entry_obj)
        if excluded:
            excluded_ids.append(tid)
            excluded_reqs.append(
                {
                    "id": tid,
                    "mode": treq["mode"],
                    "stage": stage,
                    "exclusion_reason": excl_reason,
                }
            )
            if not excl_reason.strip():
                excluded_blank_reason_ids.append(tid)
        elif not vcrm_entry_semantically_covered(raw_creqs, vcrm_bindings, entry_obj, evidence=evidence):
            uncovered_ids.append(tid)

    coverage_complete = (len(uncovered_ids) == 0) and (len(excluded_blank_reason_ids) == 0)
    return {
        "vcrmEntries": vcrm_entries,
        "vcrmBindings": vcrm_bindings,
        "coverage_status": "COMPLETE" if coverage_complete else "INCOMPLETE",
        "uncovered_vcrm_ids": sorted(uncovered_ids),
        "excluded_vcrm_ids": sorted(excluded_ids),
        "excluded_requirements": excluded_reqs,
    }


def compute_hardware_test_status(charter: dict[str, Any]) -> str:
    """Triad 1.2 §1: Classify overall hardware/physical verification status independently of formal analysis.
    Returns one of: 'FAILED', 'OPEN', 'PASSED', 'NOT_REQUIRED'."""
    if collect_failed_experimental_reqs(charter):
        return "FAILED"
    has_open = False
    has_pass = False
    for coll in (charter.get("triadRequirements") or [], charter.get("requirements") or []):
        for entry in coll:
            if not isinstance(entry, dict):
                continue
            vals = _extract_entry_exp_statuses(entry)
            vm = str(entry.get("verification_method") or entry.get("verificationMethod") or "").lower()
            if any(v in FAILED_EXPERIMENTAL_STATUSES for v in vals):
                return "FAILED"
            if any(v in ("PENDING_HARDWARE", "IN_PROGRESS", "INCONCLUSIVE") for v in vals):
                has_open = True
            elif not vals and "test" in vm:
                has_open = True
            if "PASS" in vals:
                has_pass = True
    if has_open:
        return "OPEN"
    if has_pass:
        return "PASSED"
    return "NOT_REQUIRED"


def collect_failed_experimental_reqs(charter: dict[str, Any]) -> list[str]:
    """Triad 1.1 §3 + E4: Collect sorted unique requirement IDs with failed OR conflicting hardware tests
    across BOTH `triadRequirements` and `requirements` and BOTH aliases (`experimental_status`, `experimentalStatus`)."""
    by_id: dict[str, set[str]] = {}
    failed: set[str] = set()

    def _record(entry: dict[str, Any], id_key: str) -> None:
        rid = str(entry.get(id_key) or "").strip()
        vals = _extract_entry_exp_statuses(entry)
        if not vals:
            return
        key = rid or "<unnamed>"
        bucket = by_id.setdefault(key, set())
        bucket.update(vals)
        if any(v in FAILED_EXPERIMENTAL_STATUSES for v in vals):
            failed.add(key)

    for raw in charter.get("triadRequirements", []):
        if isinstance(raw, dict):
            _record(raw, "id")
    for req in charter.get("requirements", []):
        if isinstance(req, dict):
            _record(req, "reqId")
    for rid, vals in by_id.items():
        if len(vals) > 1:
            # Any conflicting experimental status on the same requirement ID fails closed!
            failed.add(rid)
    return sorted(failed)


def compute_completeness_warnings(charter: dict[str, Any]) -> list[dict[str, str]]:
    """Detect coverage gaps & failed physical tests in Charter & Triad requirements (§4, Triad 1.1 §3, E4, E8).

    - Thermal/cryogenic mode (`cryo*`, `thermal*`, `hot*`) checking heat flows (`heat_*`)
      with ZERO temperature-bound requirements emits `THERMAL_MODE_MISSING_TEMP_BOUND`.
    - ANY requirement (in `triadRequirements` OR `requirements`, checking BOTH `experimental_status`
      and `experimentalStatus`) with `FAIL`/`FAILED` or conflicting statuses on the same ID emits
      `EXPERIMENTAL_VERIFICATION_FAILED` (`severity: "ERROR"`), dominating any open warning for that ID.
    - Explicit `PENDING_HARDWARE` or `IN_PROGRESS` emits `EXPERIMENTAL_VERIFICATION_OPEN` (`severity: "INFO"`)
      regardless of `verification_method`; empty status `""` emits it when `"test"` is in `verification_method`.
    """
    warnings: list[dict[str, str]] = []
    mode_heat_metrics: dict[str, set[str]] = {}
    mode_temp_bound_metrics: dict[str, set[str]] = {}

    # E4 + E8: Merge experimental statuses & verification methods per requirement ID across both collections.
    exp_by_id: dict[str, dict[str, Any]] = {}
    ordered_ids: list[str] = []

    def _rec_exp(rid: str, mode: str, vm: str, entry: dict[str, Any]) -> None:
        key = rid.strip() or "<unnamed>"
        rec = exp_by_id.get(key)
        if rec is None:
            rec = {"mode": mode or "global", "vms": [], "statuses": set(), "saw_empty": False}
            exp_by_id[key] = rec
            ordered_ids.append(key)
        elif rec["mode"] == "global" and mode:
            rec["mode"] = mode
        if vm:
            rec["vms"].append(vm)
        vals = _extract_entry_exp_statuses(entry)
        if vals:
            rec["statuses"].update(vals)
        else:
            rec["saw_empty"] = True

    thermal_tagged_modes: set[str] = set()
    for ms in charter.get("requiredModes", []):
        if isinstance(ms, dict) and ms.get("name"):
            m = str(ms["name"])
            mode_heat_metrics.setdefault(m, set())
            mode_temp_bound_metrics.setdefault(m, set())
            raw_tags = ms.get("physicsTags") or ms.get("physics_tags") or []
            if isinstance(raw_tags, list) and any(str(t).strip().lower() == "thermal" for t in raw_tags):
                thermal_tagged_modes.add(m)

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
        vm = str(req.get("verificationMethod") or req.get("verification_method") or "").lower()
        _rec_exp(rid, mode, vm, req)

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
        vm = str(raw.get("verification_method") or raw.get("verificationMethod") or "").lower()
        _rec_exp(rid, mode, vm, raw)

    for rid in ordered_ids:
        rec = exp_by_id[rid]
        statuses: set[str] = rec["statuses"]
        mode = rec["mode"]
        vms = rec["vms"]
        has_failed = any(s in FAILED_EXPERIMENTAL_STATUSES for s in statuses)
        has_conflict = len(statuses) > 1
        if has_failed or has_conflict:
            st_desc = "/".join(sorted(statuses))
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_FAILED",
                    "severity": "ERROR",
                    "mode": mode,
                    "requirement_id": rid,
                    "message": (
                        f"Requirement '{rid}' has failed or conflicting physical hardware verification "
                        f"(experimental_status={st_desc}); package is fail-closed NO-GO / REFUTED."
                    ),
                }
            )
        elif any(s in ("PENDING_HARDWARE", "IN_PROGRESS") for s in statuses):
            st_desc = "/".join(sorted(s for s in statuses if s in ("PENDING_HARDWARE", "IN_PROGRESS")))
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_OPEN",
                    "severity": "INFO",
                    "mode": mode,
                    "requirement_id": rid,
                    "message": (
                        f"Requirement '{rid}' has open physical verification "
                        f"(experimental_status={st_desc}); analysis PROVED does NOT grant APPROVED."
                    ),
                }
            )
        elif not statuses and rec["saw_empty"] and any("test" in vm for vm in vms):
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_OPEN",
                    "severity": "INFO",
                    "mode": mode,
                    "requirement_id": rid,
                    "message": (
                        f"Requirement '{rid}' requires physical test ({vms[0]}) and "
                        "experimental_status=PENDING_HARDWARE; analysis PROVED does NOT grant APPROVED."
                    ),
                }
            )

    # Triad 1.2 §7.1: Domain-neutral check — ANY mode checking heat flows (or tagged physicsTags=['thermal'] with heat)
    # without temperature bounds emits THERMAL_MODE_MISSING_TEMP_BOUND (zero cryo/hot mode-name regex bias!).
    for mode in sorted(mode_heat_metrics):
        heat_metrics = sorted(mode_heat_metrics[mode])
        temp_metrics = sorted(mode_temp_bound_metrics.get(mode, set()))
        if heat_metrics and not temp_metrics:
            warnings.append(
                {
                    "code": "THERMAL_MODE_MISSING_TEMP_BOUND",
                    "severity": "WARNING",
                    "mode": mode,
                    "message": (
                        f"Mode '{mode}' checks heat flow ({', '.join(heat_metrics)}) "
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
    """Build concise §10 + Triad 1.2 §1 engineering summary with 5 separated status fields."""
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

    coverage_status = str(report.get("coverage_status") or "COMPLETE")
    uncovered_vcrm_ids = list(report.get("uncovered_vcrm_ids") or [])
    excluded_vcrm_ids = list(report.get("excluded_vcrm_ids") or [])
    hardware_test_status = str(report.get("hardware_test_status") or compute_hardware_test_status(charter))
    human_signoff_status = "REQUIRED"

    if outcome == "PROVED" and kernel_verified:
        headline = (
            f"Revision {revision} ({project}): Lean 4 PROVED ({confirmed}/{total} requirements confirmed, "
            f"coverage={coverage_status}, hardware={hardware_test_status}, signoff={human_signoff_status})."
        )
    elif outcome == "INDETERMINATE" and not kernel_verified:
        headline = (
            f"Revision {revision} ({project}): INDETERMINATE (kernel NOT verified / timeout) — "
            f"0/{total} requirements confirmed (coverage={coverage_status}, hardware={hardware_test_status}, signoff={human_signoff_status})."
        )
    elif outcome == "INDETERMINATE":
        headline = (
            f"Revision {revision} ({project}): INDETERMINATE — insufficient numerical precision "
            f"({confirmed}/{total} requirements confirmed, {len(req_indet_ids)} indeterminate, "
            f"coverage={coverage_status}, hardware={hardware_test_status}, signoff={human_signoff_status})."
        )
    else:
        headline = (
            f"Revision {revision} ({project}): NOT READY (REFUTED / NO-GO) — "
            f"{confirmed}/{total} requirements confirmed, {len(obs)} open obligation(s) "
            f"(coverage={coverage_status}, hardware={hardware_test_status}, signoff={human_signoff_status})."
        )

    return {
        "project": project,
        "revision": revision,
        "outcome": outcome,
        "coverage_status": coverage_status,
        "uncovered_vcrm_ids": uncovered_vcrm_ids,
        "excluded_vcrm_ids": excluded_vcrm_ids,
        "analysis_status": outcome,
        "kernel_verified": kernel_verified,
        "hardware_test_status": hardware_test_status,
        "human_signoff_status": human_signoff_status,
        "confirmed_requirements": confirmed,
        "total_requirements": total,
        "indeterminate_requirements": len(req_indet_ids),
        "failed_requirements": len(req_fail_ids),
        "integrity_failures": len(integrity_obs),
        "completeness_warnings_count": len(comp_warnings),
        "headline": headline,
    }

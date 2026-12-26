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
from typing import Any

TRIAD_REQUIREMENT_SCHEMA = "triad_requirement.v1"

VALID_OWNER_TOOLS = {"mechdfx", "femis", "engcert"}
VALID_VERIFICATION_METHODS = {"analysis", "inspection", "test", "demonstration", "analysis+test", "inspection+test"}
VALID_CRITERION_OPS = {"<=", ">=", "==", "within"}
VALID_ANALYSIS_STATUSES = {
    "PENDING", "PASS", "DIAGNOSTIC", "QUALIFIED", "PROVED",
    "INDETERMINATE", "REFUTED", "FAIL", "WARN", "INCONCLUSIVE",
}
VALID_EXPERIMENTAL_STATUSES = {
    "NOT_REQUIRED", "PENDING_HARDWARE", "IN_PROGRESS", "PASS", "FAIL", "CONFIRMED_ENGINEER",
}

_THERMAL_MODE_RE = re.compile(r"(?:^|[_\-\s])(cryo|thermal|hot)|^(cryo|thermal|hot)", re.IGNORECASE)
_HEAT_METRIC_RE = re.compile(r"(?:^|_)heat(?:_|$)|flux", re.IGNORECASE)
_TEMP_METRIC_RE = re.compile(r"(?:^|_)temp(?:_|$)|temperature|^t_max|^t_min", re.IGNORECASE)
_TEMP_BOUND_REQ_TYPES = {
    "runUpperBound", "runLowerBound", "runParity",
    "intervalUpperBound", "intervalLowerBound", "artifactBound",
}


def validate_triad_requirement(req: Any, *, idx: int = 0) -> dict[str, Any]:
    """Validate a single `triad_requirement.v1` entry fail-closed."""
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
    if crit.get("op") not in VALID_CRITERION_OPS:
        raise ValueError(f"triad_requirement[{req['id']}] invalid criterion.op {crit.get('op')!r}")
    limit = crit.get("limit")
    if isinstance(limit, bool) or not isinstance(limit, (int, float)) or not math.isfinite(float(limit)):
        raise ValueError(f"triad_requirement[{req['id']}] criterion.limit must be finite number")
    if not isinstance(crit.get("unit"), str) or not crit["unit"].strip():
        raise ValueError(f"triad_requirement[{req['id']}] criterion.unit must be non-empty string")

    deps = req.get("depends_on", [])
    if not isinstance(deps, list) or not all(isinstance(d, str) and d.strip() for d in deps):
        raise ValueError(f"triad_requirement[{req['id']}] depends_on must be a list of non-empty strings")

    a_st = str(req.get("analysis_status", "PENDING")).strip().upper()
    if a_st not in VALID_ANALYSIS_STATUSES:
        raise ValueError(f"triad_requirement[{req['id']}] invalid analysis_status {a_st!r}")
    e_st = str(req.get("experimental_status", "NOT_REQUIRED")).strip().upper()
    if e_st not in VALID_EXPERIMENTAL_STATUSES:
        raise ValueError(f"triad_requirement[{req['id']}] invalid experimental_status {e_st!r}")

    return {
        "schema": TRIAD_REQUIREMENT_SCHEMA,
        "id": req["id"].strip(),
        "statement": req["statement"].strip(),
        "source_ref": req["source_ref"].strip(),
        "mode": req["mode"].strip(),
        "load_spec": str(req.get("load_spec", "")).strip(),
        "target_object": req["target_object"].strip(),
        "verification_method": vm,
        "owner_tool": owner,
        "criterion": {
            "metric": crit["metric"].strip(),
            "op": crit["op"],
            "limit": float(limit),
            "unit": crit["unit"].strip(),
        },
        "depends_on": [d.strip() for d in deps],
        "analysis_status": a_st,
        "experimental_status": e_st,
    }


def _unit_scale_for_charter_metric(metric: str, unit: str) -> tuple[str, float]:
    """Map canonical triad_requirement (metric, unit) -> (EngCert integer metric key, scale)."""
    u = unit.strip()
    m = metric.strip()
    if m in ("temp_max_K", "max_temp_K", "max_temp_mK") and u == "K":
        return "max_temp_mK", 1000.0
    if m in ("temp_min_K", "min_temp_K", "min_temp_mK") and u == "K":
        return "min_temp_mK", 1000.0
    if m in ("heat_abs_W", "heat_abs_mW") and u == "W":
        return "heat_abs_mW", 1000.0
    if m in ("max_disp_mm", "max_disp_um") and u == "mm":
        return "max_disp_um", 1000.0
    if m in ("max_mises_MPa", "max_mises_kPa") and u == "MPa":
        return "max_mises_kPa", 1000.0
    if m in ("mode_1_Hz", "mode_1_mHz") and u == "Hz":
        return "mode_1_mHz", 1000.0
    if m in ("g_work_min_mm", "g_work_min_um") and u == "mm":
        return "g_work_min_um", 1000.0
    return m, 1.0


def validate_triad_charter_alignment(
    triad_reqs: list[dict[str, Any]],
    charter_reqs: list[dict[str, Any]],
) -> None:
    """P0-8 (Pass-2 hardened): Fail closed if any `triadRequirement` contradicts Lean Charter on mode, metric, op, tolerance, or exact bound!"""
    ch_by_id = {str(r["reqId"]): r for r in charter_reqs}
    for treq in triad_reqs:
        tid = treq["id"]
        creq = ch_by_id.get(tid)
        if creq is None:
            continue
        if creq.get("mode") and str(creq["mode"]) != treq["mode"]:
            raise ValueError(
                f"Semantic mismatch for requirement '{tid}': triadRequirement mode={treq['mode']!r} "
                f"!= Charter mode={creq['mode']!r}"
            )
        crit = treq["criterion"]
        op = crit["op"]
        m_key, scale = _unit_scale_for_charter_metric(crit["metric"], crit["unit"])
        scaled = float(crit["limit"]) * scale
        rtype = creq["type"]

        if rtype == "workingClearance":
            if m_key != "g_work_min_um":
                raise ValueError(
                    f"Semantic mismatch for '{tid}': triadRequirement metric={m_key!r} "
                    "!= Charter workingClearance ('g_work_min_um')"
                )
            if op != ">=" or not math.isclose(scaled, float(int(creq["gReqUm"])), rel_tol=0.0, abs_tol=1e-9):
                raise ValueError(
                    f"Semantic mismatch for '{tid}': triadRequirement ({op} {scaled} um) "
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
                if op != "<=" or not math.isclose(scaled, float(int(creq["maxVal"])), rel_tol=0.0, abs_tol=1e-9):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {scaled}) "
                        f"!= Charter runUpperBound (<= {creq['maxVal']})"
                    )
            elif rtype == "runLowerBound":
                if op != ">=" or not math.isclose(scaled, float(int(creq["minVal"])), rel_tol=0.0, abs_tol=1e-9):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {scaled}) "
                        f"!= Charter runLowerBound (>= {creq['minVal']})"
                    )
            elif rtype == "intervalUpperBound":
                if op != "<=" or not math.isclose(scaled, float(int(creq["limit"])), rel_tol=0.0, abs_tol=1e-9):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {scaled}) "
                        f"!= Charter intervalUpperBound (<= {creq['limit']})"
                    )
            elif rtype == "intervalLowerBound":
                if op != ">=" or not math.isclose(scaled, float(int(creq["limit"])), rel_tol=0.0, abs_tol=1e-9):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {scaled}) "
                        f"!= Charter intervalLowerBound (>= {creq['limit']})"
                    )
            elif rtype == "runParity":
                if op not in ("==", "within") or not math.isclose(scaled, float(int(creq["target"])), rel_tol=0.0, abs_tol=1e-9):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement ({op} {scaled}) "
                        f"!= Charter runParity (target={creq['target']})"
                    )
                if op == "==" and (int(creq.get("absTol", 0)) != 0 or int(creq.get("relTolPermille", 0)) != 0):
                    raise ValueError(
                        f"Semantic mismatch for '{tid}': triadRequirement exact '==' "
                        f"!= Charter runParity with non-zero tolerances (absTol={creq.get('absTol')}, relTolPermille={creq.get('relTolPermille')})"
                    )


def map_triad_requirement_to_charter_req(
    treq: dict[str, Any],
    *,
    binding: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Convert a validated `triad_requirement.v1` + explicit binding into a Lean Charter requirement."""
    b = binding or {}
    rid = treq["id"]
    mode = treq["mode"]
    crit = treq["criterion"]
    op = crit["op"]
    m_key, scale = _unit_scale_for_charter_metric(crit["metric"], crit["unit"])
    scaled_limit = float(crit["limit"]) * scale

    if b.get("clearanceId"):
        if op != ">=":
            raise ValueError(
                f"workingClearance mapping for '{rid}' requires criterion.op == '>=', got {op!r}"
            )
        return {
            "reqId": rid,
            "type": "workingClearance",
            "mode": mode,
            "clearanceId": str(b["clearanceId"]),
            "gReqUm": int(round(scaled_limit)),
            "allowedUncertaintyKinds": list(b.get("allowedUncertaintyKinds") or ["gci_bound", "interval_bound"]),
            "dependsOn": list(treq["depends_on"]),
        }

    if b.get("runId"):
        run_id = str(b["runId"])
        if b.get("interval"):
            kinds = list(b.get("allowedUncertaintyKinds") or ["gci_bound", "interval_bound"])
            if op == "<=":
                return {
                    "reqId": rid,
                    "type": "intervalUpperBound",
                    "mode": mode,
                    "runId": run_id,
                    "metric": m_key,
                    "limit": int(math.floor(scaled_limit)),
                    "allowedUncertaintyKinds": kinds,
                    "dependsOn": list(treq["depends_on"]),
                }
            if op == ">=":
                return {
                    "reqId": rid,
                    "type": "intervalLowerBound",
                    "mode": mode,
                    "runId": run_id,
                    "metric": m_key,
                    "limit": int(math.ceil(scaled_limit)),
                    "allowedUncertaintyKinds": kinds,
                    "dependsOn": list(treq["depends_on"]),
                }
        if op == "<=":
            return {
                "reqId": rid,
                "type": "runUpperBound",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "maxVal": int(math.floor(scaled_limit)),
                "dependsOn": list(treq["depends_on"]),
            }
        if op == ">=":
            return {
                "reqId": rid,
                "type": "runLowerBound",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "minVal": int(math.ceil(scaled_limit)),
                "dependsOn": list(treq["depends_on"]),
            }
        if op == "==":
            return {
                "reqId": rid,
                "type": "runParity",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "target": int(round(scaled_limit)),
                "absTol": int(b.get("absTol", 0)),
                "relTolPermille": int(b.get("relTolPermille", 0)),
                "dependsOn": list(treq["depends_on"]),
            }
        if op == "within":
            return {
                "reqId": rid,
                "type": "runParity",
                "mode": mode,
                "runId": run_id,
                "metric": m_key,
                "target": int(round(scaled_limit)),
                "absTol": int(b.get("absTol", 0)),
                "relTolPermille": int(b.get("relTolPermille", 10)),
                "dependsOn": list(treq["depends_on"]),
            }

    if b.get("artifactId"):
        art_id = str(b["artifactId"])
        if op == "<=":
            lo = int(b.get("minVal", -10**9))
            hi = int(math.floor(scaled_limit))
        elif op == ">=":
            lo = int(math.ceil(scaled_limit))
            hi = int(b.get("maxVal", 10**9))
        elif op == "==":
            lo = hi = int(round(scaled_limit))
        else:
            tol = int(b.get("absTol", 0))
            lo = int(round(scaled_limit)) - tol
            hi = int(round(scaled_limit)) + tol
        return {
            "reqId": rid,
            "type": "artifactBound",
            "mode": mode,
            "artifactId": art_id,
            "metric": m_key,
            "minVal": lo,
            "maxVal": hi,
            "dependsOn": list(treq["depends_on"]),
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
        }

    if b.get("packageId") and b.get("rkdCharter"):
        return {
            "reqId": rid,
            "type": "rkdPackage",
            "mode": mode,
            "packageId": str(b["packageId"]),
            "rkdCharter": dict(b["rkdCharter"]),
            "dependsOn": list(treq["depends_on"]),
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

        if rid in existing_by_id:
            entry = dict(existing_by_id[rid])
            entry["analysis_status"] = a_status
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

        metric = str(req.get("metric") or req.get("qoiKey") or rtype)
        op = "<="
        limit = 0.0
        unit = "raw"
        if rtype == "runUpperBound" or rtype == "cadUpperBound":
            op, limit = "<=", float(req["maxVal"])
        elif rtype == "runLowerBound" or rtype == "cadLowerBound":
            op, limit = ">=", float(req["minVal"])
        elif rtype == "intervalUpperBound":
            op, limit = "<=", float(req["limit"])
        elif rtype == "intervalLowerBound":
            op, limit = ">=", float(req["limit"])
        elif rtype == "workingClearance":
            metric, op, limit, unit = "g_work_min_um", ">=", float(req["gReqUm"]), "um"
        elif rtype == "runParity":
            op, limit = "within", float(req["target"])
        elif rtype == "gciConverged":
            op, limit, unit = "<=", float(req["maxGciPermille"]), "permille"

        exp_status = str(req.get("experimentalStatus") or "NOT_REQUIRED").strip().upper()
        if exp_status not in VALID_EXPERIMENTAL_STATUSES:
            raise ValueError(
                f"Invalid experimentalStatus {exp_status!r} on requirement {rid!r}; "
                f"allowed: {sorted(VALID_EXPERIMENTAL_STATUSES)}"
            )

        out.append(
            {
                "schema": TRIAD_REQUIREMENT_SCHEMA,
                "id": rid,
                "statement": str(req.get("statement") or f"{rtype} on {metric} ({mode})"),
                "source_ref": str(req.get("sourceRef") or "charter.json"),
                "mode": mode,
                "load_spec": str(req.get("loadSpec") or mode),
                "target_object": str(req.get("runId") or req.get("clearanceId") or req.get("packageId") or req.get("checkId") or charter.get("projectName", "")),
                "verification_method": str(req.get("verificationMethod") or ("inspection" if owner == "mechdfx" else "analysis")),
                "owner_tool": owner,
                "criterion": {"metric": metric, "op": op, "limit": limit, "unit": unit},
                "depends_on": list(req.get("dependsOn") or []),
                "analysis_status": a_status,
                "experimental_status": exp_status,
            }
        )

    for tid, entry in existing_by_id.items():
        if tid not in seen:
            out.append(dict(entry))
    return out


def compute_completeness_warnings(charter: dict[str, Any]) -> list[dict[str, str]]:
    """Detect coverage gaps in Charter & Triad requirements (§4 & Contract §6).

    - Thermal/cryogenic mode (`cryo*`, `thermal*`, `hot*`) checking heat flows (`heat_*`)
      with ZERO temperature-bound requirements (`runUpperBound`/`runLowerBound`/`interval*`/`artifactBound`
      on `temp_*`) emits `THERMAL_MODE_MISSING_TEMP_BOUND`. (`gciConverged` alone does NOT count as a
      temperature bound!)
    - Physical test requirement with `experimental_status == "PENDING_HARDWARE"` emits
      `EXPERIMENTAL_VERIFICATION_OPEN`.
    """
    warnings: list[dict[str, str]] = []
    mode_heat_metrics: dict[str, set[str]] = {}
    mode_temp_bound_metrics: dict[str, set[str]] = {}

    for ms in charter.get("requiredModes", []):
        if isinstance(ms, dict) and ms.get("name"):
            m = str(ms["name"])
            mode_heat_metrics.setdefault(m, set())
            mode_temp_bound_metrics.setdefault(m, set())

    for req in charter.get("requirements", []):
        mode = str(req.get("mode") or "")
        if not mode:
            continue
        rtype = str(req.get("type") or "")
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

    triad_reqs = charter.get("triadRequirements", [])
    for raw in triad_reqs:
        if not isinstance(raw, dict):
            continue
        mode = str(raw.get("mode") or "")
        crit = raw.get("criterion") or {}
        if mode and crit.get("metric"):
            mval = str(crit["metric"])
            if _HEAT_METRIC_RE.search(mval):
                mode_heat_metrics.setdefault(mode, set()).add(mval)
            if _TEMP_METRIC_RE.search(mval):
                mode_temp_bound_metrics.setdefault(mode, set()).add(mval)
        vm = str(raw.get("verification_method") or "").lower()
        exp_st = str(raw.get("experimental_status") or "").upper()
        if "test" in vm and exp_st in ("PENDING_HARDWARE", "IN_PROGRESS", ""):
            warnings.append(
                {
                    "code": "EXPERIMENTAL_VERIFICATION_OPEN",
                    "severity": "INFO",
                    "mode": mode or "global",
                    "requirement_id": str(raw.get("id") or ""),
                    "message": (
                        f"Requirement '{raw.get('id')}' requires physical test ({vm}) and "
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

#!/usr/bin/env python3
"""Selective invalidation engine (`triad_invalidation.v1`, Triad 1.0 §9 / Contract §8).

Hardened against Astra Red-Team P0-9 findings:
  - Transitive dependency closure over `runId` / `targetRunId` / `runA` / `runB`: invalidating a
    solver run automatically invalidates every `gciConverged`, `crossSolver`, and requirement bound
    to that run!
  - Per-requirement `depends_on` narrowing (NEVER lets one requirement's `depends_on` suppress
    conservative semantic matching on other requirements that did NOT declare `depends_on` for that facet!).
  - `torque` matches fastener/preload/stress solver runs (`bolt`/`preload`/`torque`/`mises`/`stress`/`contact`)
    and matching target tokens.
  - `load_case` matches external FEM checks (`solver_evidence`, `gci_convergence`, `working_clearance_fem`,
    `units_parity`) and artifacts of that mode.
  - `temp_limit` keeps `rerun_and_reverify` for `externalCheckPassed` (`cots_envelope`) even when matched
    via explicit `depends_on` (`reverify_only` ONLY for pure numeric threshold comparisons!).
  - Fail-closed: ANY unknown facet OR any change that matches ZERO requirements triggers
    `fail_closed_full_invalidation = True` and invalidates ALL requirements and checks!

Python 3.11+ compatible, stdlib-only.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

INVALIDATION_SCHEMA = "triad_invalidation.v1"

KNOWN_FACETS = {
    "material",
    "wall_thickness",
    "sensor_pn",
    "torque",
    "load_case",
    "temp_limit",
    "drawing_designation",
}

_MASS_STRENGTH_THERMAL_METRICS = (
    "mass", "mises", "stress", "disp", "buckling", "mode_", "freq",
    "heat", "temp", "reaction", "single_layer", "g_work",
)
_THERMAL_METRICS = ("heat", "temp", "g_work")
_TEMP_ONLY_METRICS = ("temp", "t_max", "t_min")
_TORQUE_RUN_KEYWORDS = ("bolt", "preload", "torque", "fastener", "flange", "contact", "clamp")
_FEM_EXT_SCOPES = {"solver_evidence", "gci_convergence", "units_parity", "working_clearance_fem"}
_PURE_THRESHOLD_REQ_TYPES = {"runUpperBound", "runLowerBound", "runParity", "intervalUpperBound", "intervalLowerBound"}


def _parse_change(raw: str) -> tuple[str, str]:
    tok = raw.strip()
    if ":" not in tok:
        return "", tok
    facet, target = tok.split(":", 1)
    return facet.strip().lower(), target.strip()


def _normalize_token(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def _target_matches_text(target: str, text: str) -> bool:
    if not target or target == "*":
        return True
    nt = _normalize_token(target)
    nx = _normalize_token(text)
    if not nt or not nx:
        return False
    return nt == nx or nt in nx or nx in nt


def _collect_depends_on(charter: dict[str, Any]) -> dict[str, list[str]]:
    by_req: dict[str, list[str]] = {}
    for req in charter.get("requirements", []):
        rid = str(req["reqId"])
        deps = [str(d).strip() for d in (req.get("dependsOn") or req.get("depends_on") or []) if str(d).strip()]
        by_req[rid] = deps
    for treq in charter.get("triadRequirements", []):
        if isinstance(treq, dict) and treq.get("id"):
            rid = str(treq["id"])
            deps = [str(d).strip() for d in (treq.get("depends_on") or []) if str(d).strip()]
            existing = by_req.setdefault(rid, [])
            for d in deps:
                if d not in existing:
                    existing.append(d)
    return by_req


def _dep_matches(dep: str, facet: str, target: str) -> bool:
    df, dt = _parse_change(dep)
    if df != facet:
        return False
    if target == "*" or dt == "*":
        return True
    return _normalize_token(dt) == _normalize_token(target)


def _req_declares_facet(deps: list[str], facet: str) -> bool:
    return any(_parse_change(d)[0] == facet for d in deps)


def _req_search_blob(req: dict[str, Any]) -> str:
    parts = [
        str(req.get("reqId", "")),
        str(req.get("mode", "")),
        str(req.get("runId", "")),
        str(req.get("runA", "")),
        str(req.get("runB", "")),
        str(req.get("studyId", "")),
        str(req.get("targetRunId", "")),
        str(req.get("solverRunId", "")),
        str(req.get("clearanceId", "")),
        str(req.get("packageId", "")),
        str(req.get("artifactId", "")),
        str(req.get("checkId", "")),
        str(req.get("metric", "")),
        str(req.get("qoiKey", "")),
        str(req.get("expectedScope", "")),
    ]
    for grp_k in ("expectedGroupA", "expectedGroupB"):
        for gpart in req.get(grp_k, []):
            parts.append(str(gpart))
    for pm in req.get("parts", []):
        if isinstance(pm, dict):
            parts.append(str(pm.get("partName", "")))
    return " ".join(p for p in parts if p)


def _req_run_ids(req: dict[str, Any]) -> set[str]:
    ids: set[str] = set()
    for k in ("runId", "runA", "runB", "targetRunId", "solverRunId"):
        if req.get(k):
            ids.add(str(req[k]))
    return ids


def _build_manifest_file_map(
    manifest: dict[str, Any] | None,
    *,
    manifest_dir: Path | None = None,
) -> dict[tuple[str, str], set[str]]:
    """Map `(entity_kind, entity_id)` -> set of canonically resolved file paths for shared-file transitive closure (R2)."""
    out: dict[tuple[str, str], set[str]] = {}
    if not isinstance(manifest, dict):
        return out
    base = Path(manifest_dir).resolve() if manifest_dir is not None else None

    def _norm(raw_p: str) -> str:
        p = Path(raw_p.strip())
        if p.is_absolute():
            return str(p.resolve())
        if base is not None:
            return str((base / p).resolve())
        return os.path.normpath(raw_p.strip())

    def _add(kind: str, eid: Any, *paths: Any) -> None:
        if not eid:
            return
        bucket = out.setdefault((kind, str(eid)), set())
        for p in paths:
            if isinstance(p, str) and p.strip():
                bucket.add(_norm(p))

    for r in manifest.get("runs", []):
        _add(
            "run",
            r.get("runId"),
            r.get("path"),
            r.get("meshManifestPath"),
            r.get("provenanceManifestPath"),
            r.get("singleLayerAuditJson"),
        )
    for g in manifest.get("gciStudies", []):
        _add(
            "gci",
            g.get("studyId"),
            g.get("finePath"),
            g.get("medPath"),
            g.get("coarsePath"),
            g.get("meshManifestPath"),
            g.get("provenanceManifestPath"),
            g.get("medMeshManifestPath"),
            g.get("medProvenanceManifestPath"),
            g.get("coarseMeshManifestPath"),
            g.get("coarseProvenanceManifestPath"),
        )
    for e in manifest.get("externalChecks", []):
        _add("ext", e.get("checkId"), e.get("reportJsonPath"), e.get("inputPath"), e.get("provenanceManifestPath"))
    for a in manifest.get("artifacts", []):
        _add("art", a.get("artifactId"), a.get("jsonPath"), a.get("provenanceManifestPath"))
    for w in manifest.get("workingClearances", []):
        _add("wc", w.get("clearanceId"), w.get("cadReportPath"), w.get("femReportPath"))
    for p in manifest.get("rkdPackages", []):
        _add("rkd", p.get("packageId"), p.get("ssotPackagePath"), p.get("provenanceManifestPath"))
    return out


def _req_entities(req: dict[str, Any]) -> set[tuple[str, str]]:
    ents: set[tuple[str, str]] = set()
    for k in ("runId", "runA", "runB", "targetRunId", "solverRunId"):
        if req.get(k):
            ents.add(("run", str(req[k])))
    if req.get("studyId"):
        ents.add(("gci", str(req["studyId"])))
    if req.get("checkId"):
        ents.add(("ext", str(req["checkId"])))
    if req.get("artifactId"):
        ents.add(("art", str(req["artifactId"])))
    if req.get("clearanceId"):
        ents.add(("wc", str(req["clearanceId"])))
    if req.get("packageId"):
        ents.add(("rkd", str(req["packageId"])))
    return ents


def _infer_thermal_modes(charter: dict[str, Any]) -> set[str]:
    """Triad 1.2 §7.1: Identify thermal modes strictly from explicit ModeSpec `physicsTags`/`physics_tags`
    or presence of heat/temperature metrics in that mode (ZERO cryo/hot mode-name regex bias!)."""
    thermal: set[str] = set()
    for ms in charter.get("requiredModes", []):
        if isinstance(ms, dict) and ms.get("name"):
            tags = ms.get("physicsTags") or ms.get("physics_tags") or []
            if isinstance(tags, list) and any(str(t).strip().lower() == "thermal" for t in tags):
                thermal.add(str(ms["name"]))
    for req in charter.get("requirements", []):
        if not isinstance(req, dict):
            continue
        mode = str(req.get("mode") or "")
        metric = str(req.get("metric") or req.get("qoiKey") or "").lower()
        if mode and any(k in metric for k in ("temp", "t_max", "t_min", "heat", "thermal")):
            thermal.add(mode)
    for treq in charter.get("triadRequirements", []):
        if not isinstance(treq, dict):
            continue
        mode = str(treq.get("mode") or "")
        crit = treq.get("criterion") or {}
        metric = str(crit.get("metric") or "").lower()
        if mode and any(k in metric for k in ("temp", "t_max", "t_min", "heat", "thermal")):
            thermal.add(mode)
    return thermal


def _match_requirement_by_facet(
    req: dict[str, Any],
    *,
    facet: str,
    target: str,
    deps: list[str],
    thermal_modes: set[str] | None = None,
) -> tuple[bool, str, str]:
    """Return `(is_affected, action, reason)` where action is `rerun_and_reverify` or `reverify_only`."""
    rtype = str(req["type"])
    metric = str(req.get("metric") or req.get("qoiKey") or "").lower()
    scope = str(req.get("expectedScope") or "").lower()
    mode = str(req.get("mode") or "")
    blob = _req_search_blob(req)
    blob_l = blob.lower()

    # 1. Explicit `depends_on` match always triggers!
    for d in deps:
        if _dep_matches(d, facet, target):
            # Only pure numeric threshold comparisons can be `reverify_only` on `temp_limit`!
            action = "reverify_only" if (facet == "temp_limit" and rtype in _PURE_THRESHOLD_REQ_TYPES) else "rerun_and_reverify"
            return True, action, f"explicit depends_on match ({d})"

    # If THIS specific requirement explicitly declared `depends_on` for this facet targeting a
    # strictly different component, respect its declared independence for `material`/`wall_thickness`/`load_case`/`temp_limit`.
    req_scoped_this_facet = _req_declares_facet(deps, facet) and target != "*"

    # 2. Canonical §9 facet impact rules
    if facet == "drawing_designation":
        if rtype == "rkdPackage":
            return True, "rerun_and_reverify", "drawing_designation affects RKD/ESKD documentation & traceability"
        if rtype == "externalCheckPassed" and scope in ("ssot_bom", "cad_bom_ssot", "cad_bom_drawings_ssot"):
            return True, "rerun_and_reverify", "drawing_designation affects SSOT BOM/drawing traceability"
        return False, "", ""

    if facet == "sensor_pn":
        if rtype == "rkdPackage":
            return True, "rerun_and_reverify", "sensor_pn affects BOM, E4 schematic designators, and RKD traceability"
        if rtype == "externalCheckPassed" and scope in ("ssot_bom", "cad_bom_ssot", "cad_bom_drawings_ssot", "cots_envelope"):
            return True, "rerun_and_reverify", f"sensor_pn affects {scope} check"
        if rtype == "artifactBound" and any(k in blob_l for k in ("cots", "sensor", "calib", "temp")):
            return True, "rerun_and_reverify", "sensor_pn affects sensor/COTS artifact bounds"
        return False, "", ""

    if facet == "temp_limit":
        if req_scoped_this_facet:
            return False, "", ""
        if any(k in metric for k in _TEMP_ONLY_METRICS) or (thermal_modes is not None and mode in thermal_modes):
            if rtype in _PURE_THRESHOLD_REQ_TYPES:
                return True, "reverify_only", "temp_limit changes requirement comparison & interval precision check"
        if rtype == "externalCheckPassed" and scope == "cots_envelope":
            return True, "rerun_and_reverify", "temp_limit affects COTS operating envelope"
        return False, "", ""

    if facet == "torque":
        if rtype == "rkdPackage":
            return True, "rerun_and_reverify", "torque change affects assembly manual / BOM fastener specs"
        if rtype == "externalCheckPassed" and scope in ("tolerance_bearing", "cad_dfa", "ssot_bom", "cad_bom_ssot"):
            return True, "rerun_and_reverify", f"torque affects fastener/preload/contact check ({scope})"
        if rtype == "artifactBound" and any(k in blob_l for k in ("tol", "bolt", "torque", "preload", "bearing", "m3", "m4", "m6", "m16")):
            return True, "rerun_and_reverify", "torque affects fastener bearing/preload artifact bounds"
        if rtype == "workingClearance" or any(k in metric for k in _THERMAL_METRICS):
            return True, "rerun_and_reverify", "torque affects contact pressure, thermal contact conductance, or joint deformation"
        if rtype in ("runParity", "runLowerBound", "runUpperBound", "intervalUpperBound", "intervalLowerBound", "crossSolver", "gciConverged"):
            if any(k in blob_l for k in _TORQUE_RUN_KEYWORDS) or _target_matches_text(target, blob):
                return True, "rerun_and_reverify", f"torque '{target}' affects bolt/preload/contact solver run"
        return False, "", ""

    if facet == "load_case":
        if req_scoped_this_facet:
            return False, "", ""
        if rtype in (
            "runParity", "runLowerBound", "runUpperBound", "runUnitSystem",
            "submodelMassParity", "crossSolver", "gciConverged",
            "intervalUpperBound", "intervalLowerBound", "workingClearance",
        ):
            if _target_matches_text(target, mode) or _target_matches_text(target, blob):
                return True, "rerun_and_reverify", f"load_case '{target}' matches mode/run/clearance"
        if rtype == "externalCheckPassed" and (scope in _FEM_EXT_SCOPES or _target_matches_text(target, mode)):
            if _target_matches_text(target, mode) or _target_matches_text(target, blob):
                return True, "rerun_and_reverify", f"load_case '{target}' affects external FEM check ({scope})"
        if rtype == "artifactBound" and _target_matches_text(target, mode):
            return True, "rerun_and_reverify", f"load_case '{target}' affects mode artifact bound"
        return False, "", ""

    if facet == "material":
        if rtype == "rkdPackage":
            return True, "rerun_and_reverify", "material change affects BOM/drawing material callouts and mass rollup"
        if rtype == "externalCheckPassed" and scope in ("ssot_bom", "cad_bom_ssot", "cad_bom_drawings_ssot", "cots_envelope", "ergonomics"):
            return True, "rerun_and_reverify", f"material change affects {scope}"
        if req_scoped_this_facet:
            return False, "", ""
        if rtype in ("submodelMassParity", "workingClearance", "gciConverged", "crossSolver", "intervalUpperBound", "intervalLowerBound"):
            return True, "rerun_and_reverify", "material change affects mass, stiffness, thermal expansion, or numerical convergence"
        if rtype in ("runParity", "runLowerBound", "runUpperBound"):
            if any(k in metric for k in _MASS_STRENGTH_THERMAL_METRICS):
                return True, "rerun_and_reverify", f"material change affects physical metric '{metric}'"
        return False, "", ""

    if facet == "wall_thickness":
        if rtype == "rkdPackage":
            return True, "rerun_and_reverify", "wall_thickness affects part mass & drawing revision"
        if rtype == "externalCheckPassed" and scope in ("dfm_inspection", "cad_dfa", "tolerance_bearing", "ergonomics", "ssot_bom", "cad_bom_ssot"):
            return True, "rerun_and_reverify", f"wall_thickness affects {scope}"
        if rtype == "artifactBound":
            return True, "rerun_and_reverify", "wall_thickness affects tolerance/DFM artifact bounds"
        if req_scoped_this_facet:
            return False, "", ""
        if rtype in ("cadLowerBound", "cadUpperBound", "workingClearance", "submodelMassParity", "gciConverged", "crossSolver", "intervalUpperBound", "intervalLowerBound"):
            return True, "rerun_and_reverify", "wall_thickness affects geometry, mass, strength, buckling, or clearance"
        if rtype in ("runParity", "runLowerBound", "runUpperBound"):
            return True, "rerun_and_reverify", f"wall_thickness affects solver metric '{metric}'"
        return False, "", ""

    return False, "", ""


def compute_invalidation_impact(
    charter: dict[str, Any],
    changed: list[str],
    *,
    manifest: dict[str, Any] | None = None,
    manifest_dir: Path | str | None = None,
) -> dict[str, Any]:
    """Compute selective invalidation set for a list of changed design facets (fail-closed + transitive closure)."""
    if not changed:
        raise ValueError("At least one changed facet (e.g. 'material:S1') is required.")

    reqs = list(charter.get("requirements", []))
    deps_by_req = _collect_depends_on(charter)
    thermal_modes = _infer_thermal_modes(charter)
    all_declared_deps = {d for ds in deps_by_req.values() for d in ds}

    unknown_changes: list[str] = []
    parsed_changes: list[tuple[str, str, str]] = []
    for raw in changed:
        facet, target = _parse_change(raw)
        if not facet or not target:
            unknown_changes.append(raw)
            continue
        if facet not in KNOWN_FACETS:
            if not any(_dep_matches(d, facet, target) for d in all_declared_deps):
                unknown_changes.append(raw)
                continue
        parsed_changes.append((raw, facet, target))

    affected_map: dict[str, dict[str, Any]] = {}
    fail_closed_reason: str | None = None

    if unknown_changes:
        fail_closed_reason = (
            f"Unknown/unmapped change facet(s) {unknown_changes}: independence cannot be proved -> "
            "fail-closed full invalidation of ALL requirements and checks."
        )
    else:
        for raw, facet, target in parsed_changes:
            matched_any = False
            for req in reqs:
                rid = str(req["reqId"])
                is_aff, action, reason = _match_requirement_by_facet(
                    req,
                    facet=facet,
                    target=target,
                    deps=deps_by_req.get(rid, []),
                    thermal_modes=thermal_modes,
                )
                if is_aff:
                    matched_any = True
                    cur = affected_map.get(rid)
                    if cur is None:
                        affected_map[rid] = {
                            "reqId": rid,
                            "type": req["type"],
                            "mode": req.get("mode", "cad_global"),
                            "action": action,
                            "triggers": [{"change": raw, "reason": reason}],
                        }
                    else:
                        if action == "rerun_and_reverify":
                            cur["action"] = "rerun_and_reverify"
                        cur["triggers"].append({"change": raw, "reason": reason})
            # Fail-closed if a changed facet matched ZERO requirements in the Charter!
            if not matched_any:
                unknown_changes.append(raw)
                fail_closed_reason = (
                    f"Change '{raw}' matched ZERO requirements in Charter; independence cannot be proved -> "
                    "fail-closed full invalidation of ALL requirements and checks."
                )
                break

    # P0-9 transitive closure: invalidate any requirement referencing an invalidated run OR sharing
    # a physical artifact/report file in `manifest` (e.g. runs[r].path == externalChecks[ext].reportJsonPath)!
    if fail_closed_reason is None:
        req_by_id = {str(r["reqId"]): r for r in reqs}
        mdir = Path(manifest_dir) if manifest_dir is not None else None
        file_map = _build_manifest_file_map(manifest, manifest_dir=mdir)
        changed_iter = True
        while changed_iter:
            changed_iter = False
            invalid_runs: set[str] = set()
            invalid_files: set[str] = set()
            for rid, aff in affected_map.items():
                if aff["action"] == "rerun_and_reverify":
                    r_obj = req_by_id[rid]
                    invalid_runs.update(_req_run_ids(r_obj))
                    for ent in _req_entities(r_obj):
                        invalid_files.update(file_map.get(ent, set()))
            if not invalid_runs and not invalid_files:
                break
            for req in reqs:
                rid = str(req["reqId"])
                if rid in affected_map and affected_map[rid]["action"] == "rerun_and_reverify":
                    continue
                shared_runs = sorted(_req_run_ids(req) & invalid_runs)
                req_files = set()
                for ent in _req_entities(req):
                    req_files.update(file_map.get(ent, set()))
                shared_files = sorted(req_files & invalid_files)
                if shared_runs or shared_files:
                    parts_r = []
                    if shared_runs:
                        parts_r.append(f"invalidated solver run(s): {', '.join(shared_runs)}")
                    if shared_files:
                        parts_r.append(f"shared artifact file(s): {', '.join(shared_files)}")
                    reason = "transitive dependency on " + "; ".join(parts_r)
                    if rid not in affected_map:
                        affected_map[rid] = {
                            "reqId": rid,
                            "type": req["type"],
                            "mode": req.get("mode", "cad_global"),
                            "action": "rerun_and_reverify",
                            "triggers": [{"change": "transitive", "reason": reason}],
                        }
                    else:
                        affected_map[rid]["action"] = "rerun_and_reverify"
                        affected_map[rid]["triggers"].append({"change": "transitive", "reason": reason})
                    changed_iter = True

    fail_closed = fail_closed_reason is not None
    if fail_closed:
        affected_map = {}
        for req in reqs:
            rid = str(req["reqId"])
            affected_map[rid] = {
                "reqId": rid,
                "type": req["type"],
                "mode": req.get("mode", "cad_global"),
                "action": "rerun_and_reverify",
                "triggers": [{"change": ", ".join(unknown_changes), "reason": fail_closed_reason}],
            }

    affected_reqs = [affected_map[str(r["reqId"])] for r in reqs if str(r["reqId"]) in affected_map]
    unaffected_reqs = [str(r["reqId"]) for r in reqs if str(r["reqId"]) not in affected_map]

    solver_runs: set[str] = set()
    gci_studies: set[str] = set()
    working_clearances: set[str] = set()
    rkd_packages: set[str] = set()
    external_checks: set[str] = set()
    artifacts: set[str] = set()
    reverify_only_reqs: list[str] = []

    req_by_id = {str(r["reqId"]): r for r in reqs}
    for aff in affected_reqs:
        req = req_by_id[aff["reqId"]]
        if aff["action"] == "reverify_only":
            reverify_only_reqs.append(aff["reqId"])
            continue
        t = req["type"]
        if t in ("runParity", "runLowerBound", "runUpperBound", "runUnitSystem", "submodelMassParity", "intervalUpperBound", "intervalLowerBound"):
            solver_runs.add(str(req["runId"]))
        elif t == "crossSolver":
            solver_runs.add(str(req["runA"]))
            solver_runs.add(str(req["runB"]))
        elif t == "gciConverged":
            gci_studies.add(str(req["studyId"]))
            solver_runs.add(str(req["targetRunId"]))
        elif t == "workingClearance":
            working_clearances.add(str(req["clearanceId"]))
            if req.get("solverRunId"):
                solver_runs.add(str(req["solverRunId"]))
        elif t == "rkdPackage":
            rkd_packages.add(str(req["packageId"]))
        elif t == "externalCheckPassed":
            external_checks.add(str(req["checkId"]))
        elif t == "artifactBound":
            artifacts.add(str(req["artifactId"]))

    if fail_closed and isinstance(manifest, dict):
        for r in manifest.get("runs", []):
            if r.get("runId"):
                solver_runs.add(str(r["runId"]))
        for g in manifest.get("gciStudies", []):
            if g.get("studyId"):
                gci_studies.add(str(g["studyId"]))
        for w in manifest.get("workingClearances", []):
            if w.get("clearanceId"):
                working_clearances.add(str(w["clearanceId"]))
        for p in manifest.get("rkdPackages", []):
            if p.get("packageId"):
                rkd_packages.add(str(p["packageId"]))
        for e in manifest.get("externalChecks", []):
            if e.get("checkId"):
                external_checks.add(str(e["checkId"]))
        for a in manifest.get("artifacts", []):
            if a.get("artifactId"):
                artifacts.add(str(a["artifactId"]))

    rerun_checks = {
        "solver_runs": sorted(solver_runs),
        "gci_studies": sorted(gci_studies),
        "working_clearances": sorted(working_clearances),
        "rkd_packages": sorted(rkd_packages),
        "external_checks": sorted(external_checks),
        "artifacts": sorted(artifacts),
    }

    summary_lines = [
        f"Impact analysis for {charter.get('projectName', 'project')} on changes: {', '.join(changed)}",
        f"  Affected requirements  : {len(affected_reqs)} of {len(reqs)}"
        + (" [FAIL-CLOSED FULL INVALIDATION]" if fail_closed else ""),
    ]
    if rerun_checks["solver_runs"]:
        summary_lines.append(f"  Re-run solver runs     : {', '.join(rerun_checks['solver_runs'])}")
    if rerun_checks["gci_studies"]:
        summary_lines.append(f"  Re-run GCI studies     : {', '.join(rerun_checks['gci_studies'])}")
    if rerun_checks["working_clearances"]:
        summary_lines.append(f"  Re-check clearances    : {', '.join(rerun_checks['working_clearances'])}")
    if rerun_checks["rkd_packages"]:
        summary_lines.append(f"  Re-check RKD packages  : {', '.join(rerun_checks['rkd_packages'])}")
    if rerun_checks["external_checks"]:
        summary_lines.append(f"  Re-run external checks : {', '.join(rerun_checks['external_checks'])}")
    if rerun_checks["artifacts"]:
        summary_lines.append(f"  Re-check artifacts     : {', '.join(rerun_checks['artifacts'])}")
    if reverify_only_reqs:
        summary_lines.append(f"  Re-verify (no re-solve): {', '.join(sorted(reverify_only_reqs))}")
    if unaffected_reqs:
        summary_lines.append(f"  Unaffected (still valid): {len(unaffected_reqs)} requirement(s)")

    return {
        "schema": INVALIDATION_SCHEMA,
        "project": str(charter.get("projectName", "")),
        "changed": list(changed),
        "fail_closed_full_invalidation": fail_closed,
        "fail_closed_reason": fail_closed_reason,
        "unknown_changes": unknown_changes,
        "total_requirements": len(reqs),
        "affected_count": len(affected_reqs),
        "unaffected_count": len(unaffected_reqs),
        "affected_requirements": affected_reqs,
        "unaffected_requirements": unaffected_reqs,
        "reverify_only_requirements": sorted(reverify_only_reqs),
        "rerun_checks": rerun_checks,
        "summary_text": "\n".join(summary_lines),
    }

#!/usr/bin/env python3
"""Hardened artifact-first project scanner (`eng-cert init <project_dir> [--out-dir <dir>]`) (v4.5 / Triad 1.2).

Emits FOUR physically separated files:
  1. `charter.draft.json`  — pure frozen-format Charter (with `geometryPolicy`, typed `requiredModes`,
     `__CONFIRM_FROM_TZ__` sentinels, and ZERO observed solver values).
  2. `manifest.draft.json` — discovered STEP, solver runs, 3-mesh GCI triplets (with per-mesh manifests),
     and RKD SSOT JSONs (ZERO tolerance overrides).
  3. `scan_report.json`    — complete registry of found, skipped, and failed files + observed solver values
     + thin CSV BOM column inspection (NEVER copies BOM rows into drawing callouts!).
  4. `decisions.json`      — compact human decision table (ambiguous STEP candidates, ambiguous CSV BOM
     headers, unconfirmed TZ limits, missing mesh manifests, coverage map, starter diagnosis).
"""
from __future__ import annotations

import csv
import json
import os
import re
from pathlib import Path
from typing import Any

from engcert.fem_extractor import extract_solver_run
from engcert.step_extractor import extract_step_evidence

CONFIRM_SENTINEL = "__CONFIRM_FROM_TZ__"

_SKIP_DIRS = {".git", ".lake", ".pytest_cache", ".eng-cert-cache", "__pycache__", "node_modules", ".venv", "venv", ".eng-cert-init"}
_GCI_TOKEN_RE = re.compile(r"(coarse|medium|fine)", re.IGNORECASE)

# Triad 1.2 §7.1: Unambiguous CSV BOM column aliases vs ambiguous headers requiring explicit human confirmation
_BOM_COL_EXACT: dict[str, str] = {
    "part_number": "part_number",
    "partnumber": "part_number",
    "part_no": "part_number",
    "pn": "part_number",
    "p/n": "part_number",
    "обозначение": "part_number",
    "qty": "qty",
    "quantity": "qty",
    "количество": "qty",
    "кол-во": "qty",
    "mass_each_kg": "mass_each_kg",
    "unit_mass_kg": "mass_each_kg",
    "material": "material",
    "материал": "material",
    "balloon": "balloon",
    "pos": "balloon",
    "position": "balloon",
    "поз": "balloon",
    "позиция": "balloon",
    "uom": "uom",
    "unit": "uom",
    "ед_изм": "uom",
    "cad_status": "cad_status",
    "notes": "notes",
    "примечание": "notes",
    "standard_ref": "standard_ref",
}
_BOM_COL_AMBIGUOUS = {
    "mass", "weight", "масса", "вес", "mass_kg", "mass_g", "total_mass",
    "count", "num", "pcs", "item", "id", "code", "name", "desc", "description", "наименование",
}
_STD_CORPUS_EXTS = {".json", ".yml", ".yaml", ".md", ".txt", ".pdf"}


def _walk_files(root: Path, *, include_dirs: list[str] | None = None) -> list[Path]:
    found_set: set[Path] = set()

    def _crawl(start: Path, *, allow_root_hidden: bool = False) -> None:
        for dirpath, dirnames, filenames in os.walk(start):
            cur = Path(dirpath)
            if cur == start and allow_root_hidden:
                dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            else:
                dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
            for fn in sorted(filenames):
                found_set.add((cur / fn).resolve())

    _crawl(root, allow_root_hidden=False)
    for raw_inc in (include_dirs or []):
        inc_str = str(raw_inc).strip()
        if not inc_str:
            continue
        inc_path = (root / inc_str).resolve()
        try:
            inc_path.relative_to(root.resolve())
        except ValueError as exc:
            raise ValueError(f"--include-dir {raw_inc!r} escapes project root {root}") from exc
        if not inc_path.is_dir():
            raise FileNotFoundError(f"--include-dir path not found or not a directory: {inc_path}")
        if inc_path.name in _SKIP_DIRS:
            raise ValueError(f"--include-dir refuses forbidden internal directory: {inc_path.name!r}")
        _crawl(inc_path, allow_root_hidden=True)

    return sorted(found_set)


def _inspect_bom_csv(csv_path: Path, *, odir: Path) -> dict[str, Any] | None:
    """Thin CSV BOM column inspector (Triad 1.2 §7.1): maps unambiguous headers, flags ambiguous
    headers into `decisions.json` without guessing, and NEVER copies BOM rows into drawing callouts."""
    try:
        text = csv_path.read_text(encoding="utf-8-sig")
    except Exception:
        return None
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    try:
        sample = "\n".join(lines[:10])
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(lines, dialect=dialect)
        raw_headers = [h.strip() for h in (reader.fieldnames or []) if h and h.strip()]
    except Exception:
        return None
    if not raw_headers:
        return None

    mapped: dict[str, str] = {}
    ambiguous: list[str] = []
    unmapped: list[str] = []
    for h in raw_headers:
        hl = re.sub(r"\s+", "_", h.lower().strip())
        if hl in _BOM_COL_EXACT:
            canon = _BOM_COL_EXACT[hl]
            if canon in mapped and mapped[canon] != h:
                ambiguous.append(h)
            else:
                mapped[canon] = h
        elif hl in _BOM_COL_AMBIGUOUS:
            ambiguous.append(h)
        else:
            unmapped.append(h)

    fname_l = csv_path.name.lower()
    looks_like_bom = (
        any(tok in fname_l for tok in ("bom", "spec", "parts", "ведомость", "перечень"))
        or ("part_number" in mapped and "qty" in mapped)
    )
    if not looks_like_bom:
        return None

    row_count = 0
    for row in reader:
        if any((v or "").strip() for v in row.values()):
            row_count += 1

    missing_required = [k for k in ("part_number", "qty") if k not in mapped]
    return {
        "path": _rel_str(csv_path, odir),
        "raw_headers": raw_headers,
        "mapped_columns": mapped,
        "ambiguous_headers": sorted(set(ambiguous)),
        "unmapped_headers": sorted(set(unmapped)),
        "missing_required_columns": missing_required,
        "row_count": row_count,
        "drawing_callouts_copied": False,
    }


def _inspect_standards_dir(standards_dir: str | Path | None) -> dict[str, Any] | None:
    raw = str(standards_dir).strip() if standards_dir is not None else os.environ.get("TRIAD_STANDARDS_DIR", "").strip()
    if not raw:
        return None
    p = Path(raw).expanduser().resolve()
    if not p.is_dir():
        return {"path": str(p), "exists": False, "file_count": 0, "source": "cli" if standards_dir else "TRIAD_STANDARDS_DIR"}
    files = [f for f in p.rglob("*") if f.is_file() and f.suffix.lower() in _STD_CORPUS_EXTS]
    return {
        "path": str(p),
        "exists": True,
        "file_count": len(files),
        "source": "cli" if standards_dir else "TRIAD_STANDARDS_DIR",
    }


def _rel_str(target: Path, base_dir: Path) -> str:
    t, b = target.resolve(), base_dir.resolve()
    try:
        return t.relative_to(b).as_posix()
    except ValueError:
        rel = os.path.relpath(t, b)
        return rel if rel.count("..") <= 2 else str(t)


def _sanitize_id(rel_path: str) -> str:
    stem = Path(rel_path).with_suffix("").as_posix()
    return re.sub(r"[^A-Za-z0-9_]+", "_", stem).strip("_") or "run"


def _is_candidate_solver_file(p: Path) -> bool:
    return p.name.lower() != "spooles.out" and p.stat().st_size > 0 and p.suffix.lower() in (".dat", ".out")


def _detect_gci_triplets(solver_paths: list[Path], root: Path) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, Path]] = {}
    for p in solver_paths:
        rel = p.relative_to(root).as_posix()
        matches = list(_GCI_TOKEN_RE.finditer(rel))
        if not matches:
            continue
        tokens = {m.group(1).lower() for m in matches}
        if len(tokens) != 1:
            continue
        key = _GCI_TOKEN_RE.sub("<MESH>", rel)
        buckets.setdefault(key, {})[next(iter(tokens))] = p

    triplets: list[dict[str, Any]] = []
    by_rel = {p.relative_to(root).as_posix(): p for p in solver_paths}
    for key in sorted(buckets):
        levels = buckets[key]
        if {"coarse", "medium", "fine"}.issubset(levels):
            triplets.append({"studyId": _sanitize_id(key.replace("<MESH>", "gci")), "fine": levels["fine"], "medium": levels["medium"], "coarse": levels["coarse"]})
        elif {"coarse", "medium"}.issubset(levels) and "fine" not in levels:
            implied = key.replace("_<MESH>", "").replace("-<MESH>", "").replace("<MESH>", "")
            if implied in by_rel:
                triplets.append({"studyId": _sanitize_id(key.replace("<MESH>", "gci")), "fine": by_rel[implied], "medium": levels["medium"], "coarse": levels["coarse"]})
    return triplets


def scan_project_dir(
    project_dir: str | Path,
    *,
    out_dir: str | Path | None = None,
    step_override: str | Path | None = None,
    unit_system: str = "MM_N_tonne_s",
    skip_step_audit: bool = False,
    cache_dir: str | Path | None = None,
    include_dirs: list[str] | None = None,
    standards_dir: str | Path | None = None,
    max_runs: int = 24,
) -> dict[str, Any]:
    root = Path(project_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Project directory not found: {root}")
    odir = Path(out_dir).resolve() if out_dir is not None else (root / ".eng-cert-init").resolve()
    odir.mkdir(parents=True, exist_ok=True)

    all_files = _walk_files(root, include_dirs=include_dirs)
    std_corpus_info = _inspect_standards_dir(standards_dir)
    step_files = [p for p in all_files if p.suffix.lower() in (".step", ".stp")]
    # P1-2 fix: NEVER silently guess the largest STEP file when multiple STEP candidates exist!
    if step_override:
        selected_step = Path(step_override).resolve()
        step_selection_reason = "explicit_cli_override"
    elif len(step_files) == 1:
        selected_step = step_files[0]
        step_selection_reason = "single_step_in_project"
    elif len(step_files) > 1:
        selected_step = None
        step_selection_reason = "ambiguous_multiple_step_files_require_explicit_selection"
    else:
        selected_step = None
        step_selection_reason = "no_step_found"
    step_report = extract_step_evidence(selected_step, cache_dir=cache_dir) if (selected_step and not skip_step_audit) else None

    solver_candidates = [p for p in all_files if _is_candidate_solver_file(p)]
    manifest_runs: list[dict[str, Any]] = []
    observed_runs: dict[str, Any] = {}
    skipped_solver_files: list[dict[str, str]] = []
    used_ids: set[str] = set()

    for idx_s, sp in enumerate(solver_candidates):
        if idx_s >= max_runs:
            skipped_solver_files.append({"path": _rel_str(sp, odir), "reason": f"exceeded max_runs={max_runs}"})
            continue
        rel = sp.relative_to(root).as_posix()
        base_id = _sanitize_id(rel)
        run_id = base_id
        idx = 2
        while run_id in used_ids:
            run_id = f"{base_id}_{idx}"
            idx += 1
        used_ids.add(run_id)
        try:
            rec, prov = extract_solver_run(
                {"runId": run_id, "mode": "operating_default", "unitSystem": unit_system, "path": str(sp)},
                base_dir=root,
            )
        except Exception as exc:
            skipped_solver_files.append({"path": _rel_str(sp, odir), "reason": f"extraction_error: {exc}"})
            continue
        if not prov["metrics"] and not rec["runCompleted"]:
            skipped_solver_files.append({"path": _rel_str(sp, odir), "reason": "no_metrics_and_incomplete"})
            continue

        mm_cand = sp.with_name(f"{sp.stem}_mesh_manifest.json")
        manifest_runs.append({
            "runId": run_id,
            "mode": "operating_default",
            "unitSystem": unit_system,
            "path": _rel_str(sp, odir),
            "meshManifestPath": _rel_str(mm_cand, odir) if mm_cand.is_file() else CONFIRM_SENTINEL,
        })
        observed_runs[run_id] = {"solver": rec["solver"], "runCompleted": rec["runCompleted"], "metrics": prov["metrics"]}

    triplets = _detect_gci_triplets(solver_candidates, root)
    manifest_gcis: list[dict[str, Any]] = []
    for tr in triplets:
        fine_id = _sanitize_id(tr["fine"].relative_to(root).as_posix())
        m = observed_runs.get(fine_id, {}).get("metrics", {})
        qoi = "max_disp_um" if "max_disp_um" in m else ("heat_net_mW" if "heat_net_mW" in m else "mode_1_mHz")
        mm_f = tr["fine"].with_name(f"{tr['fine'].stem}_mesh_manifest.json")
        mm_m = tr["medium"].with_name(f"{tr['medium'].stem}_mesh_manifest.json")
        mm_c = tr["coarse"].with_name(f"{tr['coarse'].stem}_mesh_manifest.json")
        manifest_gcis.append({
            "studyId": tr["studyId"],
            "mode": "operating_default",
            "unitSystem": unit_system,
            "qoiKey": qoi,
            "formalOrder": CONFIRM_SENTINEL,
            "finePath": _rel_str(tr["fine"], odir),
            "medPath": _rel_str(tr["medium"], odir),
            "coarsePath": _rel_str(tr["coarse"], odir),
            "meshManifestPath": _rel_str(mm_f, odir) if mm_f.is_file() else CONFIRM_SENTINEL,
            "medMeshManifestPath": _rel_str(mm_m, odir) if mm_m.is_file() else CONFIRM_SENTINEL,
            "coarseMeshManifestPath": _rel_str(mm_c, odir) if mm_c.is_file() else CONFIRM_SENTINEL,
        })

    manifest_rkd: list[dict[str, Any]] = []
    bom_csv_candidates: list[dict[str, Any]] = []
    for jf in all_files:
        if jf.suffix.lower() == ".json" and "ssot_package" in jf.name.lower():
            manifest_rkd.append({
                "packageId": _sanitize_id(jf.relative_to(root).as_posix()),
                "ssotPackagePath": _rel_str(jf, odir),
            })
        elif jf.suffix.lower() == ".csv":
            csv_info = _inspect_bom_csv(jf, odir=odir)
            if csv_info is not None:
                bom_csv_candidates.append(csv_info)

    reqs: list[dict[str, Any]] = []
    req_idx = 1

    def _next_req(suffix: str) -> str:
        nonlocal req_idx
        rid = f"R{req_idx}_{suffix}"
        req_idx += 1
        return rid

    for run in manifest_runs:
        rid = run["runId"]
        m = observed_runs[rid]["metrics"]
        reqs.append({"reqId": _next_req(f"{rid}_units"), "type": "runUnitSystem", "mode": "operating_default", "runId": rid, "expectedUnits": unit_system})
        if "reaction_mag_mN" in m:
            reqs.append({"reqId": _next_req(f"{rid}_load"), "type": "runParity", "mode": "operating_default", "runId": rid, "metric": "reaction_mag_mN", "target": CONFIRM_SENTINEL, "absTol": 0, "relTolPermille": 10})
        if "rf_boundary_coverage_permille" in m:
            reqs.append({"reqId": _next_req(f"{rid}_rf_cov"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "rf_boundary_coverage_permille", "minVal": 1000})
        if "max_disp_um" in m:
            reqs.append({"reqId": _next_req(f"{rid}_disp"), "type": "runUpperBound", "mode": "operating_default", "runId": rid, "metric": "max_disp_um", "maxVal": CONFIRM_SENTINEL})
        if "max_mises_kPa" in m:
            reqs.append({"reqId": _next_req(f"{rid}_mises"), "type": "runUpperBound", "mode": "operating_default", "runId": rid, "metric": "max_mises_kPa", "maxVal": CONFIRM_SENTINEL})
        if "stress_elset_coverage_permille" in m:
            reqs.append({"reqId": _next_req(f"{rid}_stress_cov"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "stress_elset_coverage_permille", "minVal": CONFIRM_SENTINEL})
        if "mode_1_mHz" in m:
            reqs.append({"reqId": _next_req(f"{rid}_modal_f1"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "mode_1_mHz", "minVal": CONFIRM_SENTINEL})
        if "buckling_sf_milli" in m:
            reqs.append({"reqId": _next_req(f"{rid}_buckling"), "type": "runLowerBound", "mode": "operating_default", "runId": rid, "metric": "buckling_sf_milli", "minVal": CONFIRM_SENTINEL})
            reqs.append({"reqId": _next_req(f"{rid}_no_neg_buckle"), "type": "runUpperBound", "mode": "operating_default", "runId": rid, "metric": "has_negative_buckling", "maxVal": 0})
        if "heat_net_mW" in m:
            reqs.append({"reqId": _next_req(f"{rid}_heat"), "type": "runParity", "mode": "operating_default", "runId": rid, "metric": "heat_net_mW", "target": CONFIRM_SENTINEL, "absTol": 50, "relTolPermille": 10})

    for g in manifest_gcis:
        reqs.append({
            "reqId": _next_req(g["studyId"]),
            "type": "gciConverged",
            "mode": "operating_default",
            "studyId": g["studyId"],
            "targetRunId": CONFIRM_SENTINEL,
            "qoiKey": g["qoiKey"],
            "formalOrderMilli": CONFIRM_SENTINEL,
            "maxGciPermille": CONFIRM_SENTINEL,
            "allowMarginal": False,
        })

    for rkd in manifest_rkd:
        reqs.append({
            "reqId": _next_req(f"rkd_{rkd['packageId']}"),
            "type": "rkdPackage",
            "mode": "rkd_eskd",
            "packageId": rkd["packageId"],
            "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": True, "requireE4Schematic": CONFIRM_SENTINEL, "allowedStandards": []},
        })

    req_modes: list[dict[str, str]] = []
    if manifest_runs:
        req_modes.append({"name": "operating_default", "kind": "physics"})
    if manifest_rkd:
        req_modes.append({"name": "rkd_eskd", "kind": "rkd"})
    if not req_modes:
        req_modes.append({"name": "operating_default", "kind": "physics"})

    charter_draft = {
        "projectName": root.name,
        "geometryPolicy": {"volTolMm3": 0.001, "contactTolMm": 0.20},
        "requiredModes": req_modes,
        "allowedDetachedParts": [],
        "allowedCollisions": [],
        "artifactPolicies": {},
        "runAuditPolicies": {},
        "requirements": reqs,
    }
    manifest_draft = {
        "revision": f"{root.name} (draft)",
        "geometry": {
            "stepPath": _rel_str(selected_step, odir) if selected_step else CONFIRM_SENTINEL,
        },
        "runs": manifest_runs,
        "gciStudies": manifest_gcis,
        "rkdPackages": manifest_rkd,
        "artifacts": [],
    }

    def _count_sentinels(obj: Any) -> int:
        if obj == CONFIRM_SENTINEL:
            return 1
        if isinstance(obj, dict):
            return sum(_count_sentinels(v) for v in obj.values())
        if isinstance(obj, list):
            return sum(_count_sentinels(v) for v in obj)
        return 0

    decisions: list[dict[str, Any]] = []
    if len(step_files) > 1 and not step_override:
        decisions.append({
            "id": "DEC-STEP-SELECT",
            "category": "step_selection",
            "severity": "BLOCKER",
            "candidates": [_rel_str(p, odir) for p in step_files],
            "question": "Multiple STEP files found (auto-select forbidden). Pass `--step <path>` or set `manifest.draft.json` geometry.stepPath.",
        })
    elif len(step_files) == 0 and not step_override:
        decisions.append({
            "id": "DEC-STEP-MISSING",
            "category": "step_selection",
            "severity": "BLOCKER",
            "candidates": [],
            "question": "No STEP file discovered. Provide `--step <path>` or `--include-dir <relpath>` if stored in a hidden directory.",
        })

    for bcsv in bom_csv_candidates:
        if bcsv["ambiguous_headers"] or bcsv["missing_required_columns"]:
            decisions.append({
                "id": f"DEC-BOM-CSV-{_sanitize_id(bcsv['path'])}",
                "category": "bom_csv_columns",
                "severity": "BLOCKER",
                "file": bcsv["path"],
                "mapped_columns": bcsv["mapped_columns"],
                "ambiguous_headers": bcsv["ambiguous_headers"],
                "missing_required_columns": bcsv["missing_required_columns"],
                "question": (
                    "Confirm CSV BOM column semantics (never guessed; e.g. unit mass vs total mass). "
                    "Drawing callouts are NEVER copied from BOM CSV and must be attested separately from drawings."
                ),
            })
        else:
            decisions.append({
                "id": f"DEC-BOM-DRAWING-{_sanitize_id(bcsv['path'])}",
                "category": "bom_drawing_attestation",
                "severity": "INFO",
                "file": bcsv["path"],
                "mapped_columns": bcsv["mapped_columns"],
                "row_count": bcsv["row_count"],
                "question": "Unambiguous BOM CSV columns mapped; drawing callouts must still be independently extracted/attested from drawings.",
            })

    missing_mesh_manifests = [r["runId"] for r in manifest_runs if r.get("meshManifestPath") == CONFIRM_SENTINEL]
    if missing_mesh_manifests:
        decisions.append({
            "id": "DEC-MESH-MANIFESTS",
            "category": "provenance_binding",
            "severity": "BLOCKER",
            "runs": missing_mesh_manifests,
            "question": "Bind each solver run to its STEP SHA-256 via `meshManifestPath` or `provenanceManifestPath`.",
        })

    if std_corpus_info is not None and not std_corpus_info["exists"]:
        decisions.append({
            "id": "DEC-STANDARDS-DIR",
            "category": "standards_corpus",
            "severity": "WARNING",
            "path": std_corpus_info["path"],
            "question": "Configured standards directory does not exist on disk; check `--standards-dir` / `TRIAD_STANDARDS_DIR`.",
        })

    unconfirmed_charter_n = _count_sentinels(charter_draft)
    unconfirmed_manifest_n = _count_sentinels(manifest_draft)
    if unconfirmed_charter_n > 0:
        decisions.append({
            "id": "DEC-TZ-LIMITS",
            "category": "charter_limits",
            "severity": "BLOCKER",
            "unconfirmed_count": unconfirmed_charter_n,
            "question": f"Replace {unconfirmed_charter_n} '{CONFIRM_SENTINEL}' placeholder(s) in charter.draft.json with frozen TZ limits.",
        })

    coverage_map = {
        "step_files_discovered": len(step_files),
        "step_selected": _rel_str(selected_step, odir) if selected_step else None,
        "solver_runs_discovered": len(manifest_runs),
        "solver_files_skipped": len(skipped_solver_files),
        "gci_triplets_discovered": len(manifest_gcis),
        "rkd_packages_discovered": len(manifest_rkd),
        "bom_csv_candidates_discovered": len(bom_csv_candidates),
        "draft_requirements_generated": len(reqs),
        "standards_corpus": std_corpus_info,
    }
    blocker_count = sum(1 for d in decisions if d.get("severity") == "BLOCKER")
    starter_diagnosis = (
        f"Discovered STEP={len(step_files)} (selected={'yes' if selected_step else 'NO'}), "
        f"runs={len(manifest_runs)}, gci={len(manifest_gcis)}, rkd={len(manifest_rkd)}, "
        f"bom_csv={len(bom_csv_candidates)}; draft_reqs={len(reqs)}, "
        f"human_decisions={len(decisions)} ({blocker_count} blocker(s))."
    )

    decisions_payload = {
        "schema": "engcert.init_decisions.v1",
        "project_dir": str(root),
        "include_dirs": list(include_dirs or []),
        "standards_corpus": std_corpus_info,
        "starter_diagnosis": starter_diagnosis,
        "coverage_map": coverage_map,
        "decisions": decisions,
    }

    scan_report = {
        "project_dir": str(root),
        "include_dirs": list(include_dirs or []),
        "standards_corpus": std_corpus_info,
        "step_candidates": [_rel_str(p, odir) for p in step_files],
        "selected_step": _rel_str(selected_step, odir) if selected_step else None,
        "step_selection_reason": step_selection_reason,
        "step_audit": step_report,
        "observed_runs": observed_runs,
        "skipped_solver_files": skipped_solver_files,
        "bom_csv_candidates": bom_csv_candidates,
        "coverage_map": coverage_map,
        "starter_diagnosis": starter_diagnosis,
        "unconfirmed_charter_fields": unconfirmed_charter_n,
        "unconfirmed_manifest_fields": unconfirmed_manifest_n,
    }

    charter_file = odir / "charter.draft.json"
    manifest_file = odir / "manifest.draft.json"
    report_file = odir / "scan_report.json"
    decisions_file = odir / "decisions.json"
    charter_file.write_text(json.dumps(charter_draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    manifest_file.write_text(json.dumps(manifest_draft, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    report_file.write_text(json.dumps(scan_report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    decisions_file.write_text(json.dumps(decisions_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "out_dir": str(odir),
        "charter_path": str(charter_file),
        "manifest_path": str(manifest_file),
        "scan_report_path": str(report_file),
        "decisions_path": str(decisions_file),
        "decisions_count": len(decisions),
        "blocker_decisions_count": blocker_count,
        "coverage_map": coverage_map,
        "starter_diagnosis": starter_diagnosis,
        "runs_found": len(manifest_runs),
        "gci_triplets_found": len(manifest_gcis),
        "rkd_packages_found": len(manifest_rkd),
        "bom_csv_found": len(bom_csv_candidates),
        "skipped_solver_files_count": len(skipped_solver_files),
        "unconfirmed_charter_fields": unconfirmed_charter_n,
        "unconfirmed_manifest_fields": unconfirmed_manifest_n,
    }

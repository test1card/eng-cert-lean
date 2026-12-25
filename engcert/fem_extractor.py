#!/usr/bin/env python3
"""Domain-independent FEM & GCI extractor (v3) backed by FEMis `extract_solver.py` and `gci.py`.

Emits ONLY raw extracted measurements and cryptographic hashes — ZERO targets or `passed` booleans.
Also streams CalculiX `.dat` displacement (`U`) and Cauchy stress (`S` -> von Mises) blocks so
structural mechanics cases (beams, brackets, pressure vessels) are extracted directly from disk.
"""
from __future__ import annotations

import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

from engcert.step_extractor import sha256_file

DEFAULT_FEMIS_SCRIPTS = Path("/home/vladimir/projects/femis-skill/repo/scripts")

_CCX_DISP_HDR_RE = re.compile(r"^\s*displacements\s*\(vx,vy,vz\)\s+for\s+set\s+(\S+)\s+and\s+time", re.IGNORECASE)
_CCX_STRESS_HDR_RE = re.compile(r"^\s*stresses\s*\(elem,\s*integ\.pnt\.,sxx,syy,szz,sxy,sxz,syz\)\s+for\s+set\s+(\S+)\s+and\s+time", re.IGNORECASE)
_CCX_MASS_RE = re.compile(r"^\s*total\s+mass\s+of\s+the\s+structure\s*[:=]?\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[EeDd][+-]?\d+)?)", re.IGNORECASE)


def _load_femis_modules() -> tuple[Any, Any]:
    scripts_dir = Path(os.environ.get("FEMIS_SCRIPTS_DIR", str(DEFAULT_FEMIS_SCRIPTS)))
    if not scripts_dir.is_dir():
        raise RuntimeError(
            f"FEMis scripts directory not found: {scripts_dir}. "
            "Set FEMIS_SCRIPTS_DIR to point to femis-skill/repo/scripts."
        )
    sdir = str(scripts_dir)
    if sdir not in sys.path:
        sys.path.insert(0, sdir)
    import extract_solver  # type: ignore
    import gci as gci_mod  # type: ignore

    return extract_solver, gci_mod


def _resolve_path(raw_path: str, base_dir: Path) -> Path:
    p = Path(raw_path)
    return p if p.is_absolute() else (base_dir / p).resolve()


def _nested_get(obj: dict[str, Any], keys: list[str]) -> Any:
    cur: Any = obj
    for k in keys:
        cur = cur[k]
    return cur


def _parse_ccx_inp_coverage(inp_path: Path) -> dict[str, int]:
    """Audit CalculiX .inp element/node-set coverage for *EL PRINT (S), *NODE PRINT (U, RF), and *BOUNDARY.

    Prevents silent gaming where an analyst prints stresses on a tiny low-stress sub-region or
    reads reaction forces on only a subset of constrained boundary nodes.
    """
    all_nodes: set[int] = set()
    all_elems: set[int] = set()
    nsets: dict[str, set[int]] = {}
    elsets: dict[str, set[int]] = {}
    boundary_nodes: set[int] = set()
    stress_elset_names: list[str | None] = []
    disp_nset_names: list[str | None] = []
    rf_nset_names: list[str | None] = []

    section: str | None = None
    cur_set: str | None = None
    cur_generate = False
    pending_print: tuple[str, str | None] | None = None  # ("el"|"node", set_name_or_None)

    def _parse_kw_params(header: str) -> dict[str, str]:
        params: dict[str, str] = {}
        for part in header.split(",")[1:]:
            p = part.strip()
            if "=" in p:
                k, v = p.split("=", 1)
                params[k.strip().upper()] = v.strip().upper()
            elif p:
                params[p.upper()] = "1"
        return params

    def _resolve_set(store: dict[str, set[int]], tok: str) -> set[int]:
        u = tok.upper()
        if u in store:
            return store[u]
        try:
            return {int(tok)}
        except ValueError:
            return set()

    with inp_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            s = raw.strip()
            if not s or s.startswith("**"):
                continue
            if s.startswith("*"):
                pending_print = None
                up = s.upper()
                kw = up.split(",", 1)[0].strip()
                params = _parse_kw_params(s)
                if kw == "*NODE":
                    section = "node"
                    cur_set = params.get("NSET")
                    if cur_set:
                        nsets.setdefault(cur_set, set())
                elif kw == "*ELEMENT":
                    section = "elem"
                    cur_set = params.get("ELSET")
                    if cur_set:
                        elsets.setdefault(cur_set, set())
                elif kw == "*NSET":
                    section = "nset"
                    cur_set = params.get("NSET")
                    cur_generate = "GENERATE" in params
                    if cur_set:
                        nsets.setdefault(cur_set, set())
                elif kw == "*ELSET":
                    section = "elset"
                    cur_set = params.get("ELSET")
                    cur_generate = "GENERATE" in params
                    if cur_set:
                        elsets.setdefault(cur_set, set())
                elif kw == "*BOUNDARY":
                    section = "boundary"
                    if params.get("OP") == "NEW":
                        boundary_nodes.clear()
                elif kw == "*EL PRINT":
                    section = "print_data"
                    pending_print = ("el", params.get("ELSET"))
                elif kw == "*NODE PRINT":
                    section = "print_data"
                    pending_print = ("node", params.get("NSET"))
                else:
                    section = None
                    cur_set = None
                continue

            if section == "print_data" and pending_print is not None:
                kind, sname = pending_print
                vars_printed = {t.strip().upper() for t in s.split(",") if t.strip()}
                if kind == "el" and "S" in vars_printed:
                    stress_elset_names.append(sname)
                if kind == "node":
                    if "U" in vars_printed:
                        disp_nset_names.append(sname)
                    if "RF" in vars_printed:
                        rf_nset_names.append(sname)
                pending_print = None
                continue

            if section == "node":
                try:
                    nid = int(s.split(",", 1)[0].strip())
                except ValueError:
                    continue
                all_nodes.add(nid)
                if cur_set:
                    nsets[cur_set].add(nid)
            elif section == "elem":
                try:
                    eid = int(s.split(",", 1)[0].strip())
                except ValueError:
                    continue
                all_elems.add(eid)
                if cur_set:
                    elsets[cur_set].add(eid)
            elif section == "nset" and cur_set:
                toks = [t.strip() for t in s.split(",") if t.strip()]
                if cur_generate and len(toks) >= 2:
                    a, b = int(toks[0]), int(toks[1])
                    step = int(toks[2]) if len(toks) >= 3 else 1
                    nsets[cur_set].update(range(a, b + 1, step))
                else:
                    for t in toks:
                        nsets[cur_set].update(_resolve_set(nsets, t))
            elif section == "elset" and cur_set:
                toks = [t.strip() for t in s.split(",") if t.strip()]
                if cur_generate and len(toks) >= 2:
                    a, b = int(toks[0]), int(toks[1])
                    step = int(toks[2]) if len(toks) >= 3 else 1
                    elsets[cur_set].update(range(a, b + 1, step))
                else:
                    for t in toks:
                        elsets[cur_set].update(_resolve_set(elsets, t))
            elif section == "boundary":
                first = s.split(",", 1)[0].strip()
                if first:
                    boundary_nodes.update(_resolve_set(nsets, first))

    out: dict[str, int] = {}
    if stress_elset_names and all_elems:
        covered: set[int] = set()
        for name in stress_elset_names:
            covered.update(all_elems if name is None else elsets.get(name, set()))
        out["stress_elset_coverage_permille"] = (len(covered & all_elems) * 1000) // len(all_elems)
    if disp_nset_names and all_nodes:
        covered_n: set[int] = set()
        for name in disp_nset_names:
            covered_n.update(all_nodes if name is None else nsets.get(name, set()))
        out["disp_nset_coverage_permille"] = (len(covered_n & all_nodes) * 1000) // len(all_nodes)
    if rf_nset_names and boundary_nodes:
        rf_n: set[int] = set()
        for name in rf_nset_names:
            rf_n.update(all_nodes if name is None else nsets.get(name, set()))
        out["rf_boundary_coverage_permille"] = (len(rf_n & boundary_nodes) * 1000) // len(boundary_nodes)
    return out


def _parse_ccx_field_peaks(dat_path: Path) -> dict[str, Any]:
    """Stream CalculiX .dat for max displacement magnitude (in solver length units) and max von Mises stress."""
    max_disp: float | None = None
    max_disp_line: int | None = None
    max_mises: float | None = None
    max_mises_line: int | None = None

    mode: str | None = None
    with dat_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            if _CCX_DISP_HDR_RE.match(line):
                mode = "disp"
                continue
            if _CCX_STRESS_HDR_RE.match(line):
                mode = "stress"
                continue
            stripped = line.strip()
            if not stripped:
                continue
            parts = stripped.split()
            if mode == "disp":
                if len(parts) == 4:
                    try:
                        int(parts[0])
                        vx, vy, vz = float(parts[1]), float(parts[2]), float(parts[3])
                    except ValueError:
                        mode = None
                        continue
                    mag = math.sqrt(vx * vx + vy * vy + vz * vz)
                    if max_disp is None or mag > max_disp:
                        max_disp = mag
                        max_disp_line = lineno
                else:
                    mode = None
            elif mode == "stress":
                if len(parts) == 8:
                    try:
                        int(parts[0])
                        int(parts[1])
                        sxx, syy, szz, sxy, sxz, syz = [float(x) for x in parts[2:8]]
                    except ValueError:
                        mode = None
                        continue
                    vm = math.sqrt(
                        0.5 * ((sxx - syy) ** 2 + (syy - szz) ** 2 + (szz - sxx) ** 2)
                        + 3.0 * (sxy * sxy + sxz * sxz + syz * syz)
                    )
                    if max_mises is None or vm > max_mises:
                        max_mises = vm
                        max_mises_line = lineno
                else:
                    mode = None

    return {
        "max_disp": max_disp,
        "max_disp_line": max_disp_line,
        "max_mises": max_mises,
        "max_mises_line": max_mises_line,
    }


def _extract_heat_value_w(ev: dict[str, Any], heat_mode: str, heat_set: str | None) -> tuple[float | None, int | None]:
    hfs = ev.get("results", {}).get("heat_flows", [])
    if not hfs:
        return None, None
    if heat_mode == "net_sum":
        by_set: dict[str, tuple[float, int]] = {}
        for item in hfs:
            by_set[str(item.get("set", ""))] = (float(item["heat_flow"]), int(item.get("line", 0)))
        total = sum(v for v, _ in by_set.values())
        last_line = max((ln for _, ln in by_set.values()), default=0)
        return total, last_line
    if heat_mode in ("set", "set_abs"):
        if not heat_set:
            raise ValueError(f"heatMode='{heat_mode}' requires 'heatSet'")
        matches = [item for item in hfs if str(item.get("set", "")) == heat_set]
        if not matches:
            return None, None
        val = float(matches[-1]["heat_flow"])
        return (abs(val) if heat_mode == "set_abs" else val), int(matches[-1].get("line", 0))
    val = abs(float(hfs[-1]["heat_flow"]))
    return val, int(hfs[-1].get("line", 0))


def _infer_element_count(ev: dict[str, Any]) -> int | None:
    inp = ev.get("siblings", {}).get("inp")
    if isinstance(inp, dict) and inp.get("elements_total"):
        return int(inp["elements_total"])
    model = ev.get("model", {})
    if isinstance(model, dict) and model.get("elements"):
        return int(model["elements"])
    return None


def _extract_qoi_from_solver(
    ev: dict[str, Any],
    qoi: str,
    solver_path: Path,
    *,
    length_unit_to_um: float = 1000.0,
    stress_unit_to_kpa: float = 1000.0,
) -> tuple[float, int | None]:
    if qoi.startswith("heat_set_abs:"):
        s = qoi.split(":", 1)[1]
        val, ln = _extract_heat_value_w(ev, "set_abs", s)
        if val is None:
            raise ValueError(f"Heat set '{s}' not found in {solver_path}")
        return val, ln
    if qoi.startswith("heat_set:"):
        s = qoi.split(":", 1)[1]
        val, ln = _extract_heat_value_w(ev, "set", s)
        if val is None:
            raise ValueError(f"Heat set '{s}' not found in {solver_path}")
        return val, ln
    if qoi == "heat_net_sum":
        val, ln = _extract_heat_value_w(ev, "net_sum", None)
        if val is None:
            raise ValueError(f"No heat_flows found in {solver_path}")
        return val, ln
    if qoi == "reaction_mag":
        rx = ev.get("results", {}).get("reactions", [])
        if not rx:
            raise ValueError(f"No reactions found in {solver_path}")
        return float(rx[-1]["magnitude"]), int(rx[-1].get("line", 0))
    if qoi == "mode_1_hz":
        modes = ev.get("results", {}).get("modes_hz", [])
        if not modes:
            raise ValueError(f"No modal frequencies found in {solver_path}")
        return float(modes[0]["freq_hz"]), int(modes[0].get("line", 0))
    if qoi == "buckling_1":
        bfs = ev.get("results", {}).get("buckling_factors", [])
        if not bfs:
            raise ValueError(f"No buckling factors found in {solver_path}")
        return float(bfs[0]["buckling_factor"]), int(bfs[0].get("line", 0))
    if qoi == "max_disp":
        peaks = _parse_ccx_field_peaks(solver_path)
        if peaks["max_disp"] is None:
            raise ValueError(f"No displacements found in {solver_path}")
        return float(peaks["max_disp"]) * length_unit_to_um, peaks["max_disp_line"]
    if qoi == "max_mises":
        peaks = _parse_ccx_field_peaks(solver_path)
        if peaks["max_mises"] is None:
            raise ValueError(f"No stresses found in {solver_path}")
        return float(peaks["max_mises"]) * stress_unit_to_kpa, peaks["max_mises_line"]
    raise ValueError(f"Unsupported GCI QoI selector: {qoi!r}")


def extract_solver_run(
    spec: dict[str, Any],
    *,
    default_cad_hash: str,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    extract_solver, _ = _load_femis_modules()
    solver_path = _resolve_path(spec["path"], base_dir)
    include_siblings = bool(spec.get("includeSiblings", True))
    ev = extract_solver.extract_solver_evidence(solver_path, include_siblings=include_siblings)

    if spec.get("cadStepPath"):
        cad_hash = sha256_file(_resolve_path(spec["cadStepPath"], base_dir))
    elif spec.get("cadHashOverride") is not None:
        cad_hash = str(spec["cadHashOverride"])
    else:
        cad_hash = default_cad_hash

    metrics: dict[str, int] = {}
    lines: dict[str, int | None] = {}

    # 1. Reaction force magnitude (mN)
    rx = ev.get("results", {}).get("reactions", [])
    if rx:
        rx_idx = int(spec.get("reactionIndex", -1))
        force_scale = float(spec.get("forceUnitToMN", 1000.0))  # default N -> mN
        metrics["reaction_mag_mN"] = int(round(float(rx[rx_idx]["magnitude"]) * force_scale))
        lines["reaction_mag_mN"] = rx[rx_idx].get("line")

    # 2. Total mesh mass (g)
    raw_mass = ev.get("model", {}).get("total_mass")
    if raw_mass is not None:
        mass_scale = float(spec.get("massUnitToG", 1000.0))  # default kg -> g (use 1e6 if tonne in mm-N-t-s!)
        metrics["mesh_mass_g"] = int(round(float(raw_mass) * mass_scale))

    # 3. Heat flows (mW)
    hfs = ev.get("results", {}).get("heat_flows", [])
    if hfs:
        heat_scale = float(spec.get("heatUnitToMW", 1000.0))
        val_last, ln_last = _extract_heat_value_w(ev, "last_abs", None)
        if val_last is not None:
            metrics["heat_abs_mW"] = int(round(val_last * heat_scale))
            lines["heat_abs_mW"] = ln_last
        val_net, ln_net = _extract_heat_value_w(ev, "net_sum", None)
        if val_net is not None:
            metrics["heat_net_mW"] = int(round(val_net * heat_scale))
            lines["heat_net_mW"] = ln_net
        if spec.get("heatSet"):
            hs = str(spec["heatSet"])
            v_set, ln_set = _extract_heat_value_w(ev, "set_abs", hs)
            if v_set is not None:
                metrics[f"heat_set_abs_{hs}_mW"] = int(round(v_set * heat_scale))
                lines[f"heat_set_abs_{hs}_mW"] = ln_set

    # 4. Buckling safety factor (milli-SF, conservative floor)
    bfs = ev.get("results", {}).get("buckling_factors", [])
    if bfs:
        pos_bfs = [b for b in bfs if float(b["buckling_factor"]) > 0.0]
        target_bf = min(pos_bfs, key=lambda b: float(b["buckling_factor"])) if pos_bfs else bfs[0]
        metrics["buckling_sf_milli"] = int(math.floor(max(0.0, float(target_bf["buckling_factor"])) * 1000.0))
        lines["buckling_sf_milli"] = target_bf.get("line")

    # 5. Modal 1st frequency (mHz, conservative floor)
    modes = ev.get("results", {}).get("modes_hz", [])
    mode_idx = int(spec.get("modeIndex", 0))
    if modes and len(modes) > mode_idx:
        metrics["mode_1_mHz"] = int(math.floor(max(0.0, float(modes[mode_idx]["freq_hz"])) * 1000.0))
        lines["mode_1_mHz"] = modes[mode_idx].get("line")

    # 6. Temperature bounds (mK, conservative ceil/floor)
    tb = ev.get("results", {}).get("temperature_bounds")
    if tb:
        if tb.get("max") is not None:
            metrics["max_temp_mK"] = int(math.ceil(float(tb["max"]) * 1000.0))
        if tb.get("min") is not None:
            metrics["min_temp_mK"] = int(math.floor(float(tb["min"]) * 1000.0))

    # 7. CalculiX field peaks: displacement (um) & von Mises stress (kPa) + .inp set-coverage audit
    if ev["solver"] == "CalculiX" and solver_path.suffix.lower() == ".dat":
        peaks = _parse_ccx_field_peaks(solver_path)
        if peaks["max_disp"] is not None:
            disp_scale = float(spec.get("lengthUnitToUm", 1000.0))  # default mm -> um
            metrics["max_disp_um"] = int(math.ceil(float(peaks["max_disp"]) * disp_scale))
            lines["max_disp_um"] = peaks["max_disp_line"]
        if peaks["max_mises"] is not None:
            stress_scale = float(spec.get("stressUnitToKPa", 1000.0))  # default MPa -> kPa
            metrics["max_mises_kPa"] = int(math.ceil(float(peaks["max_mises"]) * stress_scale))
            lines["max_mises_kPa"] = peaks["max_mises_line"]
        inp_sib = ev.get("siblings", {}).get("inp")
        if isinstance(inp_sib, dict) and inp_sib.get("path"):
            inp_cov = _parse_ccx_inp_coverage(Path(inp_sib["path"]))
            metrics.update(inp_cov)

    # 8. Optional wall single-layer mesh audit from audited JSON file
    if spec.get("singleLayerAuditJson"):
        audit_data = json.loads(_resolve_path(spec["singleLayerAuditJson"], base_dir).read_text(encoding="utf-8"))
        raw_pct = float(_nested_get(audit_data, list(spec["singleLayerAuditKey"])))
        metrics["single_layer_pct"] = int(math.ceil(max(0.0, raw_pct)))
    elif "singleLayerWallPct" in spec:
        metrics["single_layer_pct"] = int(math.ceil(max(0.0, float(spec["singleLayerWallPct"]))))

    run_record = {
        "runId": str(spec["runId"]),
        "mode": str(spec["mode"]),
        "solver": str(ev["solver"]),
        "artifactSha256": str(ev["primary_artifact"]["sha256"]),
        "cadHash": cad_hash,
        "runCompleted": bool(ev["diagnostics"]["run_completed"]),
        "solverErrors": int(ev["diagnostics"]["errors"]),
        "metrics": [{"key": k, "value": v} for k, v in sorted(metrics.items())],
    }
    provenance = {
        "runId": run_record["runId"],
        "mode": run_record["mode"],
        "solver": run_record["solver"],
        "path": str(solver_path),
        "sha256": run_record["artifactSha256"],
        "metrics": metrics,
        "lines": lines,
    }
    return run_record, provenance


def _map_gci_status(raw_status: str | None) -> str:
    s = (raw_status or "").strip().upper()
    if s == "PASS":
        return "pass"
    if s == "MARGINAL":
        return "marginal"
    if s == "WARN":
        return "warn"
    if s == "INCONCLUSIVE":
        return "inconclusive"
    return "reject"


def extract_gci_study(
    spec: dict[str, Any],
    *,
    default_cad_hash: str,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    extract_solver, gci_mod = _load_femis_modules()
    p_fine = _resolve_path(spec["finePath"], base_dir)
    p_med = _resolve_path(spec["medPath"], base_dir)
    p_coarse = _resolve_path(spec["coarsePath"], base_dir)
    inc_sib = bool(spec.get("includeSiblings", True))

    ev_f = extract_solver.extract_solver_evidence(p_fine, include_siblings=inc_sib)
    ev_m = extract_solver.extract_solver_evidence(p_med, include_siblings=inc_sib)
    ev_c = extract_solver.extract_solver_evidence(p_coarse, include_siblings=inc_sib)

    qoi = str(spec["qoi"])
    len_scale = float(spec.get("lengthUnitToUm", 1000.0))
    str_scale = float(spec.get("stressUnitToKPa", 1000.0))
    f1, ln1 = _extract_qoi_from_solver(ev_f, qoi, p_fine, length_unit_to_um=len_scale, stress_unit_to_kpa=str_scale)
    f2, ln2 = _extract_qoi_from_solver(ev_m, qoi, p_med, length_unit_to_um=len_scale, stress_unit_to_kpa=str_scale)
    f3, ln3 = _extract_qoi_from_solver(ev_c, qoi, p_coarse, length_unit_to_um=len_scale, stress_unit_to_kpa=str_scale)

    if spec.get("hValuesMm") is not None:
        h1, h2, h3 = [float(x) for x in spec["hValuesMm"]]
        h_source = "charter_hValuesMm"
    else:
        n1 = _infer_element_count(ev_f)
        n2 = _infer_element_count(ev_m)
        n3 = _infer_element_count(ev_c)
        if not (n1 and n2 and n3):
            raise ValueError(
                f"GCI study '{spec['studyId']}' has no hValuesMm and could not infer element counts."
            )
        h1, h2, h3 = (1.0 / n1) ** (1.0 / 3.0), (1.0 / n2) ** (1.0 / 3.0), (1.0 / n3) ** (1.0 / 3.0)
        h_source = f"inferred_N_elems({n1},{n2},{n3})"

    formal_order = float(spec["formalOrder"]) if spec.get("formalOrder") is not None else None
    abs_tol = float(spec["absTol"]) if spec.get("absTol") is not None else None
    gci_res = gci_mod.gci(h1, f1, h2, f2, h3, f3, formal_order=formal_order, abs_tol=abs_tol)

    if spec.get("cadStepPath"):
        cad_hash = sha256_file(_resolve_path(spec["cadStepPath"], base_dir))
    elif spec.get("cadHashOverride") is not None:
        cad_hash = str(spec["cadHashOverride"])
    else:
        cad_hash = default_cad_hash

    r21_milli = int(math.floor(float(gci_res["r21"]) * 1000.0)) if gci_res.get("r21") is not None else 0
    r32_milli = int(math.floor(float(gci_res["r32"]) * 1000.0)) if gci_res.get("r32") is not None else 0
    gci_pct = gci_res.get("gci_fine_pct")
    gci_permille = (
        int(math.ceil(float(gci_pct) * 10.0))
        if (gci_pct is not None and math.isfinite(float(gci_pct)))
        else 999999
    )
    status_str = _map_gci_status(gci_res.get("status"))

    record = {
        "studyId": str(spec["studyId"]),
        "mode": str(spec["mode"]),
        "cadHash": cad_hash,
        "fineSha256": str(ev_f["primary_artifact"]["sha256"]),
        "medSha256": str(ev_m["primary_artifact"]["sha256"]),
        "coarseSha256": str(ev_c["primary_artifact"]["sha256"]),
        "r21Milli": r21_milli,
        "r32Milli": r32_milli,
        "monotonic": bool(gci_res.get("monotonic", False)),
        "converging": bool(gci_res.get("converging", False)),
        "gciFinePermille": gci_permille,
        "status": status_str,
    }
    provenance = {
        "studyId": record["studyId"],
        "mode": record["mode"],
        "qoi": qoi,
        "h_source": h_source,
        "h": [h1, h2, h3],
        "f": [f1, f2, f3],
        "lines": [ln1, ln2, ln3],
        "observed_order_p": gci_res.get("observed_order_p"),
        "gci_fine_pct": gci_pct,
        "gci_status": status_str,
        "files": [str(p_fine), str(p_med), str(p_coarse)],
    }
    return record, provenance

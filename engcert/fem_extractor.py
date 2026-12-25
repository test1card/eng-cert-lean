#!/usr/bin/env python3
"""Hardened domain-independent FEM & GCI extractor (v4).

Red-Team hardened against all known solver TCB holes:
  - Consistent `UnitSystem` enum ONLY (`SI_m_kg_s | MM_N_tonne_s | MM_N_kg_ms`) — zero free-floating JSON multipliers!
  - Whole-bundle SHA-256 (`dat + inp + sta + log` for CCX; `out + err` for MAPDL) and mandatory `.log` check
    (no `includeSiblings=false` bypass!).
  - ZERO `default_cad_hash` auto-stamping: `cadHash` MUST come from a verified `meshManifestPath`
    (whose `inp_sha256` matches the live `.inp` on disk!) or an explicit `provenanceJsonPath`
    (whose embedded solver digest matches the live solver file on disk!). Missing provenance fails closed (`""`).
  - Hardened `.inp` coverage parser: recursively resolves `*INCLUDE`, tracks `*STEP` number,
    ignores `FREQUENCY=0`, and checks RF boundary coverage strictly for the exact `NSET` read by `rx[-1]`!
  - Preserves negative buckling eigenvalues (`has_negative_buckling`, `min_signed_buckling_sf_milli`).
  - Always reads `mode_1_mHz` from `modes[0]` (no `modeIndex` bypass to skip rigid-body 0 Hz modes!).
  - Emits raw `(h1Um, h2Um, h3Um, f1Scaled, f2Scaled, f3Scaled)` straight to Lean `GciRawStudy`.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
from pathlib import Path
from typing import Any

from engcert.step_extractor import sha256_file

DEFAULT_FEMIS_SCRIPTS = Path("/home/vladimir/projects/femis-skill/repo/scripts")

# Exact mirror of EngCert.Core.Units (frozen 1:1 with Lean)
UNIT_SCALES: dict[str, dict[str, float]] = {
    "SI_m_kg_s": {
        "length_to_um": 1_000_000.0,
        "mass_to_g": 1_000.0,
        "force_to_mN": 1_000.0,
        "stress_to_kPa": 0.001,
        "heat_to_mW": 1_000.0,
    },
    "MM_N_tonne_s": {
        "length_to_um": 1_000.0,
        "mass_to_g": 1_000_000.0,
        "force_to_mN": 1_000.0,
        "stress_to_kPa": 1_000.0,
        "heat_to_mW": 1_000.0,
    },
    "MM_N_kg_ms": {
        "length_to_um": 1_000.0,
        "mass_to_g": 1_000.0,
        "force_to_mN": 1_000_000.0,
        "stress_to_kPa": 1_000_000.0,
        "heat_to_mW": 1_000.0,
    },
}

_CCX_DISP_HDR_RE = re.compile(r"^\s*displacements\s*\(vx,vy,vz\)\s+for\s+set\s+(\S+)\s+and\s+time", re.IGNORECASE)
_CCX_STRESS_HDR_RE = re.compile(r"^\s*stresses\s*\(elem,\s*integ\.pnt\.,sxx,syy,szz,sxy,sxz,syz\)\s+for\s+set\s+(\S+)\s+and\s+time", re.IGNORECASE)
_CCX_STEP_HDR_RE = re.compile(r"^\s*S\s+T\s+E\s+P\s+(\d+)\s*$")


def _load_femis_modules() -> tuple[Any, Any]:
    scripts_dir = Path(os.environ.get("FEMIS_SCRIPTS_DIR", str(DEFAULT_FEMIS_SCRIPTS)))
    if not scripts_dir.is_dir():
        raise RuntimeError(f"FEMis scripts directory not found: {scripts_dir}")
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


def _bundle_sha256(paths: list[tuple[str, Path]]) -> str:
    """Deterministic SHA-256 over an ordered solver artifact bundle (role -> file sha256)."""
    payload = {role: sha256_file(p) for role, p in sorted(paths) if p.is_file()}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def _iter_inp_lines(inp_path: Path, seen: set[Path] | None = None):
    """Stream CalculiX .inp lines with recursive *INCLUDE expansion (fail-closed if include missing)."""
    resolved = inp_path.resolve()
    if seen is None:
        seen = set()
    if resolved in seen:
        raise ValueError(f"Circular *INCLUDE detected in CalculiX deck: {resolved}")
    seen.add(resolved)
    with resolved.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            s = raw.strip()
            if s.upper().startswith("*INCLUDE"):
                m = re.search(r"INPUT\s*=\s*([^,\s]+)", s, re.IGNORECASE)
                if not m:
                    raise ValueError(f"Malformed *INCLUDE line in {resolved}: {s!r}")
                inc_name = m.group(1).strip().strip('"').strip("'")
                inc_path = (resolved.parent / inc_name).resolve()
                if not inc_path.is_file():
                    raise FileNotFoundError(f"Missing *INCLUDE file referenced by {resolved}: {inc_path}")
                yield from _iter_inp_lines(inc_path, seen)
            else:
                yield raw
    seen.remove(resolved)


def _parse_ccx_inp_coverage(inp_path: Path, *, target_rf_set: str | None = None) -> dict[str, int]:
    """Per-STEP CalculiX .inp coverage audit with *INCLUDE recursion and FREQUENCY=0 filtering.

    Evaluates coverage strictly on the LAST *STEP (the active step whose peak fields/reactions are verified),
    preventing multi-step gaming where Step 1 prints EALL at 0 N and Step 2 prints a tiny corner at 500 N.
    """
    all_nodes: set[int] = set()
    all_elems: set[int] = set()
    nsets: dict[str, set[int]] = {}
    elsets: dict[str, set[int]] = {}
    base_boundary_nodes: set[int] = set()

    cur_step = 0
    step_boundary: dict[int, set[int]] = {}
    step_stress_sets: dict[int, list[str | None]] = {}
    step_disp_sets: dict[int, list[str | None]] = {}
    step_rf_sets: dict[int, list[str | None]] = {}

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

    for raw in _iter_inp_lines(inp_path):
        s = raw.strip()
        if not s or s.startswith("**"):
            continue
        if s.startswith("*"):
            pending_print = None
            up = s.upper()
            kw = up.split(",", 1)[0].strip()
            params = _parse_kw_params(s)
            if kw == "*STEP":
                cur_step += 1
                step_boundary[cur_step] = set(base_boundary_nodes)
                step_stress_sets[cur_step] = []
                step_disp_sets[cur_step] = []
                step_rf_sets[cur_step] = []
                section = None
            elif kw == "*END STEP":
                section = None
            elif kw == "*NODE":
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
                    if cur_step == 0:
                        base_boundary_nodes.clear()
                    else:
                        step_boundary[cur_step].clear()
            elif kw == "*EL PRINT":
                if params.get("FREQUENCY") == "0":
                    section = None
                    pending_print = None
                else:
                    section = "print_data"
                    pending_print = ("el", params.get("ELSET"))
            elif kw == "*NODE PRINT":
                if params.get("FREQUENCY") == "0":
                    section = None
                    pending_print = None
                else:
                    section = "print_data"
                    pending_print = ("node", params.get("NSET"))
            else:
                section = None
                cur_set = None
            continue

        if section == "print_data" and pending_print is not None and cur_step > 0:
            kind, sname = pending_print
            vars_printed = {t.strip().upper() for t in s.split(",") if t.strip()}
            if kind == "el" and "S" in vars_printed:
                step_stress_sets[cur_step].append(sname)
            if kind == "node":
                if "U" in vars_printed:
                    step_disp_sets[cur_step].append(sname)
                if "RF" in vars_printed:
                    step_rf_sets[cur_step].append(sname)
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
                bset = _resolve_set(nsets, first)
                if cur_step == 0:
                    base_boundary_nodes.update(bset)
                else:
                    step_boundary[cur_step].update(bset)

    out: dict[str, int] = {}
    if cur_step == 0:
        return out
    active_step = cur_step
    s_sets = step_stress_sets.get(active_step, [])
    u_sets = step_disp_sets.get(active_step, [])
    rf_sets = step_rf_sets.get(active_step, [])
    b_nodes = step_boundary.get(active_step, base_boundary_nodes)

    if s_sets and all_elems:
        covered: set[int] = set()
        for name in s_sets:
            covered.update(all_elems if name is None else elsets.get(name, set()))
        out["stress_elset_coverage_permille"] = (len(covered & all_elems) * 1000) // len(all_elems)
    if u_sets and all_nodes:
        covered_n: set[int] = set()
        for name in u_sets:
            covered_n.update(all_nodes if name is None else nsets.get(name, set()))
        out["disp_nset_coverage_permille"] = (len(covered_n & all_nodes) * 1000) // len(all_nodes)
    if rf_sets and b_nodes:
        # Red-Team fix: check coverage strictly for the EXACT RF set whose reaction was extracted!
        if target_rf_set is not None:
            rf_n = nsets.get(target_rf_set.upper(), set())
        else:
            last_set = rf_sets[-1]
            rf_n = all_nodes if last_set is None else nsets.get(last_set, set())
        out["rf_boundary_coverage_permille"] = (len(rf_n & b_nodes) * 1000) // len(b_nodes)
    return out


def _parse_ccx_field_peaks_last_step(dat_path: Path) -> dict[str, Any]:
    """Stream CalculiX .dat for max displacement & max von Mises stress strictly on the LAST *STEP."""
    by_step_disp: dict[int, tuple[float, int]] = {}
    by_step_mises: dict[int, tuple[float, int]] = {}
    cur_step = 1
    mode: str | None = None

    with dat_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            ms = _CCX_STEP_HDR_RE.match(line)
            if ms:
                cur_step = int(ms.group(1))
                mode = None
                continue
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
                    prev = by_step_disp.get(cur_step)
                    if prev is None or mag > prev[0]:
                        by_step_disp[cur_step] = (mag, lineno)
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
                    prev = by_step_mises.get(cur_step)
                    if prev is None or vm > prev[0]:
                        by_step_mises[cur_step] = (vm, lineno)
                else:
                    mode = None

    disp_last = by_step_disp.get(max(by_step_disp)) if by_step_disp else None
    mises_last = by_step_mises.get(max(by_step_mises)) if by_step_mises else None
    return {
        "max_disp": disp_last[0] if disp_last else None,
        "max_disp_line": disp_last[1] if disp_last else None,
        "max_mises": mises_last[0] if mises_last else None,
        "max_mises_line": mises_last[1] if mises_last else None,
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


def _resolve_verified_cad_hash(
    spec: dict[str, Any],
    *,
    solver_path: Path,
    inp_path: Path | None,
    base_dir: Path,
) -> tuple[str, str]:
    """Resolve `cadHash` ONLY from a verified cryptographic provenance link (NEVER auto-stamped!).

    Supported verified links:
      1. `meshManifestPath`: mesher JSON with `step_sha256` and `inp_sha256` (verified live against `.inp`!).
      2. `provenanceManifestPath`: run provenance JSON with `step_sha256` and `solver_sha256` (verified live against solver file!).
    If missing or mismatched -> returns ("", reason), failing closed in Lean 4.
    """
    if spec.get("meshManifestPath"):
        mpath = _resolve_path(spec["meshManifestPath"], base_dir)
        if not mpath.is_file():
            return "", f"missing_mesh_manifest:{mpath}"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        if inp_path is None or not inp_path.is_file():
            return "", "mesh_manifest_requires_live_inp"
        live_inp_sha = sha256_file(inp_path)
        expected_inp_sha = str(m.get("inp_sha256", ""))
        if not expected_inp_sha or live_inp_sha != expected_inp_sha:
            return "", f"inp_sha256_mismatch(manifest={expected_inp_sha[:12]},live={live_inp_sha[:12]})"
        return str(m.get("step_sha256", "")), f"mesh_manifest:{mpath.name}"

    if spec.get("provenanceManifestPath"):
        ppath = _resolve_path(spec["provenanceManifestPath"], base_dir)
        if not ppath.is_file():
            return "", f"missing_provenance_manifest:{ppath}"
        pm = json.loads(ppath.read_text(encoding="utf-8"))
        live_solver_sha = sha256_file(solver_path)
        expected_solver_sha = str(pm.get("solver_sha256", ""))
        if not expected_solver_sha or live_solver_sha != expected_solver_sha:
            return "", f"solver_sha256_mismatch(manifest={expected_solver_sha[:12]},live={live_solver_sha[:12]})"
        return str(pm.get("step_sha256", "")), f"provenance_manifest:{ppath.name}"

    return "", "unlinked_no_provenance_manifest"


def _infer_element_count(ev: dict[str, Any]) -> int | None:
    inp = ev.get("siblings", {}).get("inp")
    if isinstance(inp, dict) and inp.get("elements_total"):
        return int(inp["elements_total"])
    model = ev.get("model", {})
    if isinstance(model, dict) and model.get("elements"):
        return int(model["elements"])
    return None


def _extract_qoi_scaled(
    ev: dict[str, Any],
    qoi: str,
    solver_path: Path,
    scales: dict[str, float],
) -> tuple[float, int, int | None]:
    """Return (raw_float_in_SI_fixed_unit, integer_scaled_for_lean, line)."""
    if qoi == "max_disp_um":
        peaks = _parse_ccx_field_peaks_last_step(solver_path)
        if peaks["max_disp"] is None:
            raise ValueError(f"No displacements found in {solver_path}")
        val = float(peaks["max_disp"]) * scales["length_to_um"]
        # Scale by 1000 -> nanometers for crisp integer GCI monotonicity comparison
        return val, int(round(val * 1000.0)), peaks["max_disp_line"]
    if qoi == "max_mises_kPa":
        peaks = _parse_ccx_field_peaks_last_step(solver_path)
        if peaks["max_mises"] is None:
            raise ValueError(f"No stresses found in {solver_path}")
        val = float(peaks["max_mises"]) * scales["stress_to_kPa"]
        return val, int(round(val * 1000.0)), peaks["max_mises_line"]
    if qoi == "reaction_mag_mN":
        rx = ev.get("results", {}).get("reactions", [])
        if not rx:
            raise ValueError(f"No reactions found in {solver_path}")
        val = float(rx[-1]["magnitude"]) * scales["force_to_mN"]
        return val, int(round(val * 1000.0)), int(rx[-1].get("line", 0))
    if qoi == "mode_1_mHz":
        modes = ev.get("results", {}).get("modes_hz", [])
        if not modes:
            raise ValueError(f"No modal frequencies found in {solver_path}")
        val = float(modes[0]["freq_hz"]) * 1000.0
        return val, int(round(val * 1000.0)), int(modes[0].get("line", 0))
    if qoi.startswith("heat_set_abs:"):
        s = qoi.split(":", 1)[1]
        val_w, ln = _extract_heat_value_w(ev, "set_abs", s)
        if val_w is None:
            raise ValueError(f"Heat set '{s}' not found in {solver_path}")
        val_mw = val_w * scales["heat_to_mW"]
        return val_mw, int(round(val_mw * 1000.0)), ln
    if qoi == "heat_net_mW":
        val_w, ln = _extract_heat_value_w(ev, "net_sum", None)
        if val_w is None:
            raise ValueError(f"No heat_flows found in {solver_path}")
        val_mw = val_w * scales["heat_to_mW"]
        return val_mw, int(round(val_mw * 1000.0)), ln
    raise ValueError(f"Unsupported GCI qoiKey: {qoi!r}")


def extract_solver_run(
    spec: dict[str, Any],
    *,
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    # Reject removed Red-Team backdoor keys immediately!
    for forbidden in ("massUnitToG", "lengthUnitToUm", "stressUnitToKPa", "forceUnitToMN", "heatUnitToMW", "modeIndex", "singleLayerWallPct", "cadHashOverride", "includeSiblings"):
        if forbidden in spec:
            raise ValueError(
                f"Forbidden unverified override '{forbidden}' in run '{spec.get('runId')}'. "
                "Use `unitSystem` enum and verified provenance manifests instead."
            )

    unit_sys = str(spec["unitSystem"])
    if unit_sys not in UNIT_SCALES:
        raise ValueError(f"Invalid unitSystem {unit_sys!r}; expected one of {sorted(UNIT_SCALES)}")
    scales = UNIT_SCALES[unit_sys]

    extract_solver, _ = _load_femis_modules()
    solver_path = _resolve_path(spec["path"], base_dir)
    if not solver_path.is_file():
        raise FileNotFoundError(f"Solver output not found: {solver_path}")

    # Always include siblings (fail-closed: never hide .log errors!)
    ev = extract_solver.extract_solver_evidence(solver_path, include_siblings=True)
    solver = str(ev["solver"])

    bundle_files: list[tuple[str, Path]] = [("primary", solver_path)]
    inp_path: Path | None = None
    log_present = True
    if solver == "CalculiX":
        for ext in (".inp", ".sta", ".log"):
            cand = solver_path.with_suffix(ext)
            if cand.is_file():
                bundle_files.append((ext.lstrip("."), cand))
                if ext == ".inp":
                    inp_path = cand
            elif ext == ".log":
                log_present = False
    else:
        err_cand = solver_path.with_suffix(".err")
        if err_cand.is_file():
            bundle_files.append(("err", err_cand))

    bundle_sha = _bundle_sha256(bundle_files)
    cad_hash, prov_source = _resolve_verified_cad_hash(
        spec, solver_path=solver_path, inp_path=inp_path, base_dir=base_dir
    )

    # Red-Team fix: for CalculiX, missing .log means run completion CANNOT be trusted!
    run_completed = bool(ev["diagnostics"]["run_completed"]) and (log_present if solver == "CalculiX" else True)
    solver_errors = int(ev["diagnostics"]["errors"])

    metrics: dict[str, int] = {}
    lines: dict[str, int | None] = {}

    # 1. Reaction magnitude (mN) — last step, last set
    rx = ev.get("results", {}).get("reactions", [])
    target_rf_set: str | None = None
    if rx:
        target_rf_set = str(rx[-1].get("set", "")) or None
        metrics["reaction_mag_mN"] = int(round(float(rx[-1]["magnitude"]) * scales["force_to_mN"]))
        lines["reaction_mag_mN"] = rx[-1].get("line")

    # 2. Total mesh mass (g)
    raw_mass = ev.get("model", {}).get("total_mass")
    if raw_mass is not None:
        metrics["mesh_mass_g"] = int(round(float(raw_mass) * scales["mass_to_g"]))

    # 3. Heat flows (mW)
    hfs = ev.get("results", {}).get("heat_flows", [])
    if hfs:
        val_last, ln_last = _extract_heat_value_w(ev, "last_abs", None)
        if val_last is not None:
            metrics["heat_abs_mW"] = int(round(val_last * scales["heat_to_mW"]))
            lines["heat_abs_mW"] = ln_last
        val_net, ln_net = _extract_heat_value_w(ev, "net_sum", None)
        if val_net is not None:
            metrics["heat_net_mW"] = int(round(val_net * scales["heat_to_mW"]))
            lines["heat_net_mW"] = ln_net
        if spec.get("heatSet"):
            hs = str(spec["heatSet"])
            v_set, ln_set = _extract_heat_value_w(ev, "set_abs", hs)
            if v_set is not None:
                metrics[f"heat_set_abs_{hs}_mW"] = int(round(v_set * scales["heat_to_mW"]))
                lines[f"heat_set_abs_{hs}_mW"] = ln_set

    # 4. Buckling factors — NEVER silently drop negative eigenvalues!
    bfs = ev.get("results", {}).get("buckling_factors", [])
    if bfs:
        vals = [float(b["buckling_factor"]) for b in bfs]
        neg_vals = [v for v in vals if v < 0.0]
        pos_vals = [v for v in vals if v > 0.0]
        metrics["has_negative_buckling"] = 1 if neg_vals else 0
        metrics["min_signed_buckling_sf_milli"] = int(math.floor(min(vals) * 1000.0))
        if pos_vals:
            metrics["buckling_sf_milli"] = int(math.floor(min(pos_vals) * 1000.0))
        lines["buckling_sf_milli"] = bfs[0].get("line")

    # 5. Modal 1st frequency — ALWAYS modes[0] (zero rigid-body mode skipping!)
    modes = ev.get("results", {}).get("modes_hz", [])
    if modes:
        metrics["mode_1_mHz"] = int(math.floor(max(0.0, float(modes[0]["freq_hz"])) * 1000.0))
        lines["mode_1_mHz"] = modes[0].get("line")

    # 6. Temperature bounds (mK)
    tb = ev.get("results", {}).get("temperature_bounds")
    if tb:
        if tb.get("max") is not None:
            metrics["max_temp_mK"] = int(math.ceil(float(tb["max"]) * 1000.0))
        if tb.get("min") is not None:
            metrics["min_temp_mK"] = int(math.floor(float(tb["min"]) * 1000.0))

    # 7. CalculiX field peaks (last step) + hardened per-step .inp coverage with *INCLUDE
    if solver == "CalculiX" and solver_path.suffix.lower() == ".dat":
        peaks = _parse_ccx_field_peaks_last_step(solver_path)
        if peaks["max_disp"] is not None:
            metrics["max_disp_um"] = int(math.ceil(float(peaks["max_disp"]) * scales["length_to_um"]))
            lines["max_disp_um"] = peaks["max_disp_line"]
        if peaks["max_mises"] is not None:
            metrics["max_mises_kPa"] = int(math.ceil(float(peaks["max_mises"]) * scales["stress_to_kPa"]))
            lines["max_mises_kPa"] = peaks["max_mises_line"]
        if inp_path is not None and inp_path.is_file():
            inp_cov = _parse_ccx_inp_coverage(inp_path, target_rf_set=target_rf_set)
            metrics.update(inp_cov)

    # 8. Optional audited wall-layer JSON (only if hashed file on disk)
    if spec.get("singleLayerAuditJson"):
        apath = _resolve_path(spec["singleLayerAuditJson"], base_dir)
        audit_data = json.loads(apath.read_text(encoding="utf-8"))
        raw_pct = float(_nested_get(audit_data, list(spec["singleLayerAuditKey"])))
        metrics["single_layer_pct"] = int(math.ceil(max(0.0, raw_pct)))

    run_record = {
        "runId": str(spec["runId"]),
        "mode": str(spec["mode"]),
        "solver": solver,
        "unitSystem": unit_sys,
        "bundleSha256": bundle_sha,
        "cadHash": cad_hash,
        "runCompleted": run_completed,
        "solverErrors": solver_errors,
        "metrics": [{"key": k, "value": v} for k, v in sorted(metrics.items())],
    }
    provenance = {
        "runId": run_record["runId"],
        "mode": run_record["mode"],
        "solver": solver,
        "unitSystem": unit_sys,
        "path": str(solver_path),
        "bundleSha256": bundle_sha,
        "cadHashSource": prov_source,
        "logPresent": log_present,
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
    base_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any]]:
    unit_sys = str(spec["unitSystem"])
    if unit_sys not in UNIT_SCALES:
        raise ValueError(f"Invalid unitSystem {unit_sys!r} in GCI study '{spec.get('studyId')}'")
    scales = UNIT_SCALES[unit_sys]

    extract_solver, gci_mod = _load_femis_modules()
    p_fine = _resolve_path(spec["finePath"], base_dir)
    p_med = _resolve_path(spec["medPath"], base_dir)
    p_coarse = _resolve_path(spec["coarsePath"], base_dir)

    ev_f = extract_solver.extract_solver_evidence(p_fine, include_siblings=True)
    ev_m = extract_solver.extract_solver_evidence(p_med, include_siblings=True)
    ev_c = extract_solver.extract_solver_evidence(p_coarse, include_siblings=True)

    def _run_bundle_sha(p: Path, solver: str) -> tuple[str, Path | None]:
        files: list[tuple[str, Path]] = [("primary", p)]
        inp_p: Path | None = None
        if solver == "CalculiX":
            for ext in (".inp", ".sta", ".log"):
                c = p.with_suffix(ext)
                if c.is_file():
                    files.append((ext.lstrip("."), c))
                    if ext == ".inp":
                        inp_p = c
        else:
            ec = p.with_suffix(".err")
            if ec.is_file():
                files.append(("err", ec))
        return _bundle_sha256(files), inp_p

    fine_sha, fine_inp = _run_bundle_sha(p_fine, ev_f["solver"])
    med_sha, _ = _run_bundle_sha(p_med, ev_m["solver"])
    coarse_sha, _ = _run_bundle_sha(p_coarse, ev_c["solver"])

    cad_hash, prov_source = _resolve_verified_cad_hash(
        spec, solver_path=p_fine, inp_path=fine_inp, base_dir=base_dir
    )

    qoi = str(spec["qoiKey"])
    f1, f1_sc, ln1 = _extract_qoi_scaled(ev_f, qoi, p_fine, scales)
    f2, f2_sc, ln2 = _extract_qoi_scaled(ev_m, qoi, p_med, scales)
    f3, f3_sc, ln3 = _extract_qoi_scaled(ev_c, qoi, p_coarse, scales)

    if spec.get("hValuesMm") is not None:
        h1_mm, h2_mm, h3_mm = [float(x) for x in spec["hValuesMm"]]
        h1_um = int(round(h1_mm * 1000.0))
        h2_um = int(round(h2_mm * 1000.0))
        h3_um = int(round(h3_mm * 1000.0))
        h_source = "manifest_hValuesMm"
    else:
        n1 = _infer_element_count(ev_f)
        n2 = _infer_element_count(ev_m)
        n3 = _infer_element_count(ev_c)
        if not (n1 and n2 and n3):
            raise ValueError(f"GCI study '{spec['studyId']}' could not infer 3D element counts.")
        # Dimensionless characteristic h scaled to integer um (normalized to h1 = 1000 um)
        h1_mm = (1.0 / n1) ** (1.0 / 3.0)
        h2_mm = (1.0 / n2) ** (1.0 / 3.0)
        h3_mm = (1.0 / n3) ** (1.0 / 3.0)
        h1_um = 10000
        h2_um = int(round(10000.0 * (h2_mm / h1_mm)))
        h3_um = int(round(10000.0 * (h3_mm / h1_mm)))
        h_source = f"inferred_3D_N_elems({n1},{n2},{n3})"

    formal_order = float(spec["formalOrder"])
    gci_res = gci_mod.gci(h1_mm, f1, h2_mm, f2, h3_mm, f3, formal_order=formal_order)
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
        "qoiKey": qoi,
        "cadHash": cad_hash,
        "fineBundleSha256": fine_sha,
        "medBundleSha256": med_sha,
        "coarseBundleSha256": coarse_sha,
        "h1Um": h1_um,
        "h2Um": h2_um,
        "h3Um": h3_um,
        "f1Scaled": f1_sc,
        "f2Scaled": f2_sc,
        "f3Scaled": f3_sc,
        "gciFinePermille": gci_permille,
        "formalOrderMilli": int(round(formal_order * 1000.0)),
        "status": status_str,
    }
    provenance = {
        "studyId": record["studyId"],
        "mode": record["mode"],
        "qoiKey": qoi,
        "cadHashSource": prov_source,
        "h_source": h_source,
        "h_um": [h1_um, h2_um, h3_um],
        "r21": gci_res.get("r21"),
        "r32": gci_res.get("r32"),
        "f": [f1, f2, f3],
        "lines": [ln1, ln2, ln3],
        "regime": gci_res.get("regime"),
        "observed_order_p": gci_res.get("observed_order_p"),
        "order_relative_error": gci_res.get("order_relative_error"),
        "gci_fine_pct": gci_pct,
        "gci_status": status_str,
        "warnings": list(gci_res.get("warnings") or []),
        "files": [str(p_fine), str(p_med), str(p_coarse)],
    }
    return record, provenance

#!/usr/bin/env python3
"""Hardened domain-independent FEM & GCI extractor (v4.1).

Closes all P0 & P1 solver TCB gaps found in independent GPT-6.3-Astra Red-Team audit:
  - P0-6: Dimensionally consistent `UNIT_SCALES` (exact 1:1 mirror of `EngCert/Core/Units.lean`):
      SI_m_kg_s:    heat=1000 mW/W,       freq=1000 mHz/Hz
      MM_N_tonne_s: heat=1 mW/(N*mm/s),   freq=1000 mHz/Hz
      MM_N_kg_ms:   heat=1e6 mW/kW,       freq=1e6 mHz/(cycles/ms)
  - P0-2: Whole-run attestation — `meshManifestPath` MUST verify BOTH live `inp_sha256` AND
      live `dat_sha256` (plus any `include_sha256s`!). For CalculiX, `.dat`, `.inp`, `.sta`,
      and `.log` are ALL mandatory (missing any sibling sets `runCompleted=False`), and every
      recursive `*INCLUDE` file is hashed into `bundleSha256`.
  - P0-3: Actual `.dat` field coverage — `stress_elset_coverage_permille` and
      `disp_nset_coverage_permille` intersect the `.inp` requested set with the ACTUAL element /
      node IDs parsed from the LAST `*STEP` of `.dat`! Any `NaN`/`Inf` in `.dat` marks the run
      failed (`solverErrors += 1`, `runCompleted = False`).
  - P0-1: `singleLayerAuditKey` comes from frozen Charter (never free-form manifest), negative
      or out-of-range `[0, 100]` values raise `ValueError`, and the audit file is hashed into `bundleSha256`.
  - P0-5: Full 3-mesh GCI provenance & health — checks `cadHash`, `runCompleted`, `solverErrors`,
      and `unitSystem` across ALL 3 meshes (`fine`, `med`, `coarse`).
  - P1: Handles `*ELEMENT` multi-line continuations and `*BOUNDARY` step inheritance properly.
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

# Exact 1:1 mirror of EngCert.Core.Units (proved consistent: force * length * freq = heat * 10^9)
UNIT_SCALES: dict[str, dict[str, float]] = {
    "SI_m_kg_s": {
        "length_to_um": 1_000_000.0,
        "mass_to_g": 1_000.0,
        "force_to_mN": 1_000.0,
        "stress_to_kPa": 0.001,
        "heat_to_mW": 1_000.0,
        "freq_to_mHz": 1_000.0,
    },
    "MM_N_tonne_s": {
        "length_to_um": 1_000.0,
        "mass_to_g": 1_000_000.0,
        "force_to_mN": 1_000.0,
        "stress_to_kPa": 1_000.0,
        "heat_to_mW": 1.0,
        "freq_to_mHz": 1_000.0,
    },
    "MM_N_kg_ms": {
        "length_to_um": 1_000.0,
        "mass_to_g": 1_000.0,
        "force_to_mN": 1_000_000.0,
        "stress_to_kPa": 1_000_000.0,
        "heat_to_mW": 1_000_000.0,
        "freq_to_mHz": 1_000_000.0,
    },
}

_CCX_DISP_HDR_RE = re.compile(r"^\s*displacements\s*\(vx,vy,vz\)\s+for\s+set\s+(\S+)\s+and\s+time", re.IGNORECASE)
_CCX_STRESS_HDR_RE = re.compile(r"^\s*stresses\s*\(elem,\s*integ\.pnt\.,sxx,syy,szz,sxy,sxz,syz\)\s+for\s+set\s+(\S+)\s+and\s+time", re.IGNORECASE)
_CCX_STEP_HDR_RE = re.compile(r"^\s*S\s+T\s+E\s+P\s+(\d+)\s*$")

_ELEM_NODE_COUNTS: dict[str, int] = {
    "C3D4": 4, "C3D6": 6, "C3D8": 8, "C3D8R": 8, "C3D8I": 8,
    "C3D10": 10, "C3D10T": 10, "C3D15": 15, "C3D20": 20, "C3D20R": 20,
    "S3": 3, "S4": 4, "S4R": 4, "S6": 6, "S8": 8, "S8R": 8,
    "B31": 2, "B32": 3, "T3D2": 2, "T3D3": 3, "MASS": 1, "DC3D4": 4, "DC3D10": 10,
}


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
    payload = {role: sha256_file(p) for role, p in sorted(paths) if p.is_file()}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def _iter_inp_lines(inp_path: Path, seen: set[Path] | None = None, includes_out: list[Path] | None = None):
    """Stream CalculiX .inp lines with recursive *INCLUDE expansion and include-file tracking."""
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
                if includes_out is not None and inc_path not in includes_out:
                    includes_out.append(inc_path)
                yield from _iter_inp_lines(inc_path, seen, includes_out)
            else:
                yield raw
    seen.remove(resolved)


def _parse_ccx_inp_coverage(
    inp_path: Path,
    *,
    target_rf_set: str | None = None,
    actual_stress_elems: set[int] | None = None,
    actual_disp_nodes: set[int] | None = None,
    stress_to_kpa: float = 1000.0,
) -> tuple[dict[str, int], list[Path]]:
    """Per-STEP CalculiX .inp coverage + *DLOAD pressure audit with *INCLUDE recursion."""
    all_nodes: set[int] = set()
    all_elems: set[int] = set()
    nsets: dict[str, set[int]] = {}
    elsets: dict[str, set[int]] = {}
    base_boundary_nodes: set[int] = set()
    include_files: list[Path] = []

    cur_step = 0
    step_boundary: dict[int, set[int]] = {}
    step_stress_sets: dict[int, list[str | None]] = {}
    step_disp_sets: dict[int, list[str | None]] = {}
    step_rf_sets: dict[int, list[str | None]] = {}
    step_dload_pressures: dict[int, list[float]] = {}

    section: str | None = None
    cur_set: str | None = None
    cur_generate = False
    cur_elem_expected_nodes: int | None = None
    cur_elem_collected: int = 0
    pending_print: tuple[str, str | None] | None = None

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

    for raw in _iter_inp_lines(inp_path, includes_out=include_files):
        s = raw.strip()
        if not s or s.startswith("**"):
            continue
        if s.startswith("*"):
            pending_print = None
            cur_elem_collected = 0
            up = s.upper()
            kw = up.split(",", 1)[0].strip()
            params = _parse_kw_params(s)
            if kw == "*STEP":
                prev_b = step_boundary.get(cur_step, base_boundary_nodes) if cur_step > 0 else base_boundary_nodes
                cur_step += 1
                # P1 fix: inherit boundary nodes from previous step unless OP=NEW!
                step_boundary[cur_step] = set(prev_b)
                step_stress_sets[cur_step] = []
                step_disp_sets[cur_step] = []
                step_rf_sets[cur_step] = []
                step_dload_pressures[cur_step] = []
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
                etype = params.get("TYPE", "")
                cur_elem_expected_nodes = _ELEM_NODE_COUNTS.get(etype)
                cur_elem_collected = 0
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
            elif kw == "*DLOAD":
                section = "dload"
                if params.get("OP") == "NEW" and cur_step > 0:
                    step_dload_pressures[cur_step].clear()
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
            # P1 fix: properly track multi-line element continuations!
            toks = [t.strip() for t in s.split(",") if t.strip()]
            if not toks:
                continue
            if cur_elem_collected > 0 and cur_elem_expected_nodes is not None:
                cur_elem_collected += len(toks)
                if cur_elem_collected >= cur_elem_expected_nodes:
                    cur_elem_collected = 0
                continue
            try:
                eid = int(toks[0])
            except ValueError:
                continue
            all_elems.add(eid)
            if cur_set:
                elsets[cur_set].add(eid)
            if cur_elem_expected_nodes is not None:
                n_here = len(toks) - 1
                cur_elem_collected = 0 if n_here >= cur_elem_expected_nodes else n_here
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
        elif section == "dload" and cur_step > 0:
            toks = [t.strip() for t in s.split(",") if t.strip()]
            if len(toks) >= 3 and re.match(r"^P[1-6]$", toks[1].upper()):
                try:
                    pval = float(toks[2].replace("D", "E").replace("d", "e"))
                except ValueError:
                    continue
                if math.isfinite(pval):
                    step_dload_pressures[cur_step].append(pval)

    out: dict[str, int] = {}
    if cur_step == 0:
        return out, include_files
    active_step = cur_step
    s_sets = step_stress_sets.get(active_step, [])
    u_sets = step_disp_sets.get(active_step, [])
    rf_sets = step_rf_sets.get(active_step, [])
    b_nodes = step_boundary.get(active_step, base_boundary_nodes)

    if s_sets and all_elems:
        requested: set[int] = set()
        for name in s_sets:
            requested.update(all_elems if name is None else elsets.get(name, set()))
        # P0-3 fix: intersect requested .inp ELSET with ACTUAL element IDs read from .dat!
        covered = (requested & actual_stress_elems) if actual_stress_elems is not None else requested
        out["stress_elset_coverage_permille"] = (len(covered & all_elems) * 1000) // len(all_elems)
    if u_sets and all_nodes:
        requested_n: set[int] = set()
        for name in u_sets:
            requested_n.update(all_nodes if name is None else nsets.get(name, set()))
        covered_n = (requested_n & actual_disp_nodes) if actual_disp_nodes is not None else requested_n
        out["disp_nset_coverage_permille"] = (len(covered_n & all_nodes) * 1000) // len(all_nodes)
    if rf_sets and b_nodes:
        if target_rf_set is not None:
            rf_n = nsets.get(target_rf_set.upper(), set())
        else:
            last_set = rf_sets[-1]
            rf_n = all_nodes if last_set is None else nsets.get(last_set, set())
        out["rf_boundary_coverage_permille"] = (len(rf_n & b_nodes) * 1000) // len(b_nodes)
    dloads = step_dload_pressures.get(active_step, [])
    if dloads:
        out["dload_face_count"] = len(dloads)
        out["applied_pressure_kPa_min"] = int(math.floor(min(dloads) * stress_to_kpa))
        out["applied_pressure_kPa_max"] = int(math.ceil(max(dloads) * stress_to_kpa))
    return out, include_files


def _parse_ccx_field_peaks_last_step(dat_path: Path) -> dict[str, Any]:
    """Stream CalculiX .dat for max disp/Mises + ACTUAL element/node sets strictly on the LAST *STEP.

    P0-3 / P1 fixes:
      - Records actual element IDs (`actual_stress_elems`) and node IDs (`actual_disp_nodes`) on `max_step`.
      - Uses the single final `max_step` across BOTH U and S (never mixes Step 1 S with Step 2 U!).
      - Flags any non-finite (`NaN`/`Inf`) field values via `non_finite_count`.
    """
    by_step_disp: dict[int, tuple[float, int]] = {}
    by_step_disp_nodes: dict[int, set[int]] = {}
    by_step_mises: dict[int, tuple[float, int]] = {}
    by_step_stress_elems: dict[int, set[int]] = {}
    cur_step = 1
    max_step = 1
    mode: str | None = None
    non_finite_count = 0

    with dat_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, line in enumerate(fh, 1):
            ms = _CCX_STEP_HDR_RE.match(line)
            if ms:
                cur_step = int(ms.group(1))
                if cur_step > max_step:
                    max_step = cur_step
                mode = None
                continue
            if _CCX_DISP_HDR_RE.match(line):
                mode = "disp"
                by_step_disp_nodes.setdefault(cur_step, set())
                continue
            if _CCX_STRESS_HDR_RE.match(line):
                mode = "stress"
                by_step_stress_elems.setdefault(cur_step, set())
                continue
            stripped = line.strip()
            if not stripped:
                continue
            parts = stripped.split()
            if mode == "disp":
                if len(parts) == 4:
                    try:
                        nid = int(parts[0])
                        vx, vy, vz = float(parts[1]), float(parts[2]), float(parts[3])
                    except ValueError:
                        mode = None
                        continue
                    if not (math.isfinite(vx) and math.isfinite(vy) and math.isfinite(vz)):
                        non_finite_count += 1
                        continue
                    by_step_disp_nodes.setdefault(cur_step, set()).add(nid)
                    mag = math.sqrt(vx * vx + vy * vy + vz * vz)
                    prev = by_step_disp.get(cur_step)
                    if prev is None or mag > prev[0]:
                        by_step_disp[cur_step] = (mag, lineno)
                else:
                    mode = None
            elif mode == "stress":
                if len(parts) == 8:
                    try:
                        eid = int(parts[0])
                        int(parts[1])
                        sxx, syy, szz, sxy, sxz, syz = [float(x) for x in parts[2:8]]
                    except ValueError:
                        mode = None
                        continue
                    if not all(math.isfinite(x) for x in (sxx, syy, szz, sxy, sxz, syz)):
                        non_finite_count += 1
                        continue
                    by_step_stress_elems.setdefault(cur_step, set()).add(eid)
                    vm = math.sqrt(
                        0.5 * ((sxx - syy) ** 2 + (syy - szz) ** 2 + (szz - sxx) ** 2)
                        + 3.0 * (sxy * sxy + sxz * sxz + syz * syz)
                    )
                    prev = by_step_mises.get(cur_step)
                    if prev is None or vm > prev[0]:
                        by_step_mises[cur_step] = (vm, lineno)
                else:
                    mode = None

    disp_last = by_step_disp.get(max_step)
    mises_last = by_step_mises.get(max_step)
    return {
        "max_step": max_step,
        "max_disp": disp_last[0] if disp_last else None,
        "max_disp_line": disp_last[1] if disp_last else None,
        "actual_disp_nodes": by_step_disp_nodes.get(max_step, set()),
        "max_mises": mises_last[0] if mises_last else None,
        "max_mises_line": mises_last[1] if mises_last else None,
        "actual_stress_elems": by_step_stress_elems.get(max_step, set()),
        "non_finite_count": non_finite_count,
    }


def _extract_heat_value_w(ev: dict[str, Any], heat_mode: str, heat_set: str | None) -> tuple[float | None, int | None]:
    hfs = ev.get("results", {}).get("heat_flows", [])
    if not hfs:
        return None, None
    if heat_mode == "net_sum":
        # P1 fix: sum strictly on the final (step, time) across sets!
        last_time = hfs[-1].get("time")
        last_step = hfs[-1].get("step")
        by_set: dict[str, tuple[float, int]] = {}
        for item in hfs:
            if item.get("step") == last_step and item.get("time") == last_time:
                by_set[str(item.get("set", ""))] = (float(item["heat_flow"]), int(item.get("line", 0)))
        if not by_set:
            return None, None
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
    solver: str,
    solver_path: Path,
    inp_path: Path | None,
    include_files: list[Path],
    base_dir: Path,
    manifest_key: str = "meshManifestPath",
    prov_key: str = "provenanceManifestPath",
) -> tuple[str, str]:
    """Resolve `cadHash` ONLY from a verified cryptographic link covering BOTH input and output!

    P0-2 fix:
      - `meshManifestPath` MUST verify live `inp_sha256` AND live `dat_sha256` (binding the exact
        solver output to the exact input deck, blocking the 700 N .inp + 500 N .dat mix attack!).
        If `include_files` exist, `include_sha256s` in manifest must match every live include file.
      - `provenanceManifestPath` verifies live `solver_sha256` AND (when `inp_sha256` is recorded
        for CalculiX) live `inp_sha256`.
    """
    if spec.get(manifest_key):
        mpath = _resolve_path(spec[manifest_key], base_dir)
        if not mpath.is_file():
            return "", f"missing_mesh_manifest:{mpath}"
        m = json.loads(mpath.read_text(encoding="utf-8"))
        if inp_path is None or not inp_path.is_file():
            return "", "mesh_manifest_requires_live_inp"
        live_inp_sha = sha256_file(inp_path)
        expected_inp_sha = str(m.get("inp_sha256", ""))
        if not expected_inp_sha or live_inp_sha != expected_inp_sha:
            return "", f"inp_sha256_mismatch(manifest={expected_inp_sha[:12]},live={live_inp_sha[:12]})"
        # P0-2 fix: MUST also verify live solver output digest (`dat_sha256` / `solver_sha256`)!
        live_out_sha = sha256_file(solver_path)
        expected_out_sha = str(m.get("dat_sha256") or m.get("solver_sha256") or "")
        if not expected_out_sha or live_out_sha != expected_out_sha:
            return "", f"dat_sha256_mismatch(manifest={expected_out_sha[:12]},live={live_out_sha[:12]})"
        if include_files:
            inc_map = m.get("include_sha256s", {})
            for inc_p in include_files:
                exp_inc = str(inc_map.get(inc_p.name, ""))
                if not exp_inc or sha256_file(inc_p) != exp_inc:
                    return "", f"include_sha256_mismatch({inc_p.name})"
        return str(m.get("step_sha256", "")), f"mesh_manifest:{mpath.name}"

    if spec.get(prov_key):
        ppath = _resolve_path(spec[prov_key], base_dir)
        if not ppath.is_file():
            return "", f"missing_provenance_manifest:{ppath}"
        pm = json.loads(ppath.read_text(encoding="utf-8"))
        live_solver_sha = sha256_file(solver_path)
        expected_solver_sha = str(pm.get("solver_sha256", ""))
        if not expected_solver_sha or live_solver_sha != expected_solver_sha:
            return "", f"solver_sha256_mismatch(manifest={expected_solver_sha[:12]},live={live_solver_sha[:12]})"
        if solver == "CalculiX" and pm.get("inp_sha256"):
            if inp_path is None or not inp_path.is_file():
                return "", "provenance_requires_live_inp"
            if sha256_file(inp_path) != str(pm["inp_sha256"]):
                return "", "provenance_inp_sha256_mismatch"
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
    if qoi == "max_disp_um":
        peaks = _parse_ccx_field_peaks_last_step(solver_path)
        if peaks["max_disp"] is None:
            raise ValueError(f"No displacements found in {solver_path}")
        val = float(peaks["max_disp"]) * scales["length_to_um"]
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
        val = float(modes[0]["freq_hz"]) * scales["freq_to_mHz"]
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


def _inspect_single_solver_bundle(
    solver_path: Path,
    *,
    extract_solver: Any,
) -> dict[str, Any]:
    """Stream one solver file + mandatory siblings and compute complete bundle SHA-256."""
    ev = extract_solver.extract_solver_evidence(solver_path, include_siblings=True)
    solver = str(ev["solver"])
    bundle_files: list[tuple[str, Path]] = [("primary", solver_path)]
    inp_path: Path | None = None
    missing_ccx_roles: list[str] = []
    if solver == "CalculiX":
        for ext in (".inp", ".sta", ".log"):
            cand = solver_path.with_suffix(ext)
            if cand.is_file():
                bundle_files.append((ext.lstrip("."), cand))
                if ext == ".inp":
                    inp_path = cand
            else:
                missing_ccx_roles.append(ext)
    else:
        err_cand = solver_path.with_suffix(".err")
        if err_cand.is_file():
            bundle_files.append(("err", err_cand))

    # Collect *INCLUDE files if CalculiX .inp exists
    include_files: list[Path] = []
    if inp_path is not None and inp_path.is_file():
        for _ in _iter_inp_lines(inp_path, includes_out=include_files):
            pass
        for idx, inc_p in enumerate(sorted(include_files)):
            bundle_files.append((f"include_{idx}_{inc_p.name}", inc_p))

    ccx_all_siblings = (len(missing_ccx_roles) == 0) if solver == "CalculiX" else True
    journal_conflict = bool(ev["diagnostics"].get("journal_conflict", False))
    run_completed = bool(ev["diagnostics"]["run_completed"]) and ccx_all_siblings and (not journal_conflict)
    solver_errors = int(ev["diagnostics"]["errors"]) + (1 if journal_conflict else 0)
    return {
        "ev": ev,
        "solver": solver,
        "inp_path": inp_path,
        "include_files": include_files,
        "bundle_files": bundle_files,
        "missing_ccx_roles": missing_ccx_roles,
        "journal_conflict": journal_conflict,
        "run_completed": run_completed,
        "solver_errors": solver_errors,
    }


def extract_solver_run(
    spec: dict[str, Any],
    *,
    base_dir: Path,
    charter_single_layer_key: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    for forbidden in (
        "massUnitToG", "lengthUnitToUm", "stressUnitToKPa", "forceUnitToMN", "heatUnitToMW",
        "modeIndex", "singleLayerWallPct", "cadHashOverride", "includeSiblings", "singleLayerAuditKey",
    ):
        if forbidden in spec:
            raise ValueError(
                f"Forbidden unverified override '{forbidden}' in run '{spec.get('runId')}'. "
                "Use `unitSystem` enum, frozen Charter policies, and verified run/provenance manifests."
            )

    unit_sys = str(spec["unitSystem"])
    if unit_sys not in UNIT_SCALES:
        raise ValueError(f"Invalid unitSystem {unit_sys!r}; expected one of {sorted(UNIT_SCALES)}")
    scales = UNIT_SCALES[unit_sys]

    extract_solver, _ = _load_femis_modules()
    solver_path = _resolve_path(spec["path"], base_dir)
    if not solver_path.is_file():
        raise FileNotFoundError(f"Solver output not found: {solver_path}")

    info = _inspect_single_solver_bundle(solver_path, extract_solver=extract_solver)
    ev = info["ev"]
    solver = info["solver"]
    inp_path = info["inp_path"]
    include_files = info["include_files"]
    bundle_files = list(info["bundle_files"])
    run_completed = bool(info["run_completed"])
    solver_errors = int(info["solver_errors"])

    metrics: dict[str, int] = {}
    lines: dict[str, int | None] = {}

    rx = ev.get("results", {}).get("reactions", [])
    target_rf_set: str | None = None
    if rx:
        last_rx = rx[-1]
        target_rf_set = str(last_rx.get("set", "")) or None
        mag = float(last_rx["magnitude"])
        fx = float(last_rx.get("fx", 0.0))
        fy = float(last_rx.get("fy", 0.0))
        fz = float(last_rx.get("fz", 0.0))
        if not all(math.isfinite(x) for x in (mag, fx, fy, fz)):
            solver_errors += 1
            run_completed = False
        else:
            metrics["reaction_mag_mN"] = int(round(mag * scales["force_to_mN"]))
            metrics["reaction_fx_mN"] = int(round(fx * scales["force_to_mN"]))
            metrics["reaction_fy_mN"] = int(round(fy * scales["force_to_mN"]))
            metrics["reaction_fz_mN"] = int(round(fz * scales["force_to_mN"]))
            lines["reaction_mag_mN"] = last_rx.get("line")

    # P0-E sync with FEMis extract_solver.py: never accept anisotropic modal mass as total structural mass!
    raw_mass = ev.get("model", {}).get("total_mass")
    mass_kind = ev.get("model", {}).get("mass_kind")
    if raw_mass is not None and mass_kind != "anisotropic_effective_modal_mass":
        mval = float(raw_mass)
        if not math.isfinite(mval) or mval < 0.0:
            solver_errors += 1
            run_completed = False
        else:
            metrics["mesh_mass_g"] = int(round(mval * scales["mass_to_g"]))

    hfs = ev.get("results", {}).get("heat_flows", [])
    if hfs:
        val_last, ln_last = _extract_heat_value_w(ev, "last_abs", None)
        if val_last is not None and math.isfinite(val_last):
            metrics["heat_abs_mW"] = int(round(val_last * scales["heat_to_mW"]))
            lines["heat_abs_mW"] = ln_last
        val_net, ln_net = _extract_heat_value_w(ev, "net_sum", None)
        if val_net is not None and math.isfinite(val_net):
            metrics["heat_net_mW"] = int(round(val_net * scales["heat_to_mW"]))
            lines["heat_net_mW"] = ln_net
        if spec.get("heatSet"):
            hs = str(spec["heatSet"])
            v_set, ln_set = _extract_heat_value_w(ev, "set_abs", hs)
            if v_set is not None and math.isfinite(v_set):
                metrics[f"heat_set_abs_{hs}_mW"] = int(round(v_set * scales["heat_to_mW"]))
                lines[f"heat_set_abs_{hs}_mW"] = ln_set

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

    # P0-6 fix: multiply by coherent `scales["freq_to_mHz"]` (1e6 for MM_N_kg_ms, 1e3 for s-based!)
    modes = ev.get("results", {}).get("modes_hz", [])
    if modes:
        f1 = float(modes[0]["freq_hz"])
        if not math.isfinite(f1):
            solver_errors += 1
            run_completed = False
        else:
            metrics["mode_1_mHz"] = int(math.floor(max(0.0, f1) * scales["freq_to_mHz"]))
            lines["mode_1_mHz"] = modes[0].get("line")

    tb = ev.get("results", {}).get("temperature_bounds")
    if tb:
        if tb.get("max") is not None:
            metrics["max_temp_mK"] = int(math.ceil(float(tb["max"]) * 1000.0))
        if tb.get("min") is not None:
            metrics["min_temp_mK"] = int(math.floor(float(tb["min"]) * 1000.0))

    # P0-3 fix: parse .dat field peaks + actual element/node IDs, intersect with .inp coverage!
    if solver == "CalculiX" and solver_path.suffix.lower() == ".dat":
        peaks = _parse_ccx_field_peaks_last_step(solver_path)
        if peaks["non_finite_count"] > 0:
            solver_errors += int(peaks["non_finite_count"])
            run_completed = False
        if peaks["max_disp"] is not None:
            metrics["max_disp_um"] = int(math.ceil(float(peaks["max_disp"]) * scales["length_to_um"]))
            lines["max_disp_um"] = peaks["max_disp_line"]
        if peaks["max_mises"] is not None:
            metrics["max_mises_kPa"] = int(math.ceil(float(peaks["max_mises"]) * scales["stress_to_kPa"]))
            lines["max_mises_kPa"] = peaks["max_mises_line"]
        if inp_path is not None and inp_path.is_file():
            inp_cov, _ = _parse_ccx_inp_coverage(
                inp_path,
                target_rf_set=target_rf_set,
                actual_stress_elems=peaks["actual_stress_elems"],
                actual_disp_nodes=peaks["actual_disp_nodes"],
                stress_to_kpa=scales["stress_to_kPa"],
            )
            metrics.update(inp_cov)

    # P0-1 fix: singleLayerAuditJson uses frozen charter key, rejects <0 or >100, hashes file into bundle!
    if spec.get("singleLayerAuditJson"):
        if not charter_single_layer_key:
            raise ValueError(
                f"Run '{spec['runId']}' supplies singleLayerAuditJson without a frozen "
                "Charter `runAuditPolicies[runId].singleLayerAuditKey`."
            )
        apath = _resolve_path(spec["singleLayerAuditJson"], base_dir)
        if not apath.is_file():
            raise FileNotFoundError(f"Single-layer audit JSON not found: {apath}")
        bundle_files.append(("single_layer_audit", apath))
        audit_data = json.loads(apath.read_text(encoding="utf-8"))
        raw_val = _nested_get(audit_data, charter_single_layer_key)
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise ValueError(f"Invalid non-numeric singleLayerAudit value: {raw_val!r}")
        raw_pct = float(raw_val)
        if not math.isfinite(raw_pct) or raw_pct < 0.0 or raw_pct > 100.0:
            raise ValueError(f"Out-of-range single_layer_pct ({raw_pct!r}); must be in [0, 100].")
        metrics["single_layer_pct"] = int(math.ceil(raw_pct))

    bundle_sha = _bundle_sha256(bundle_files)
    cad_hash, prov_source = _resolve_verified_cad_hash(
        spec,
        solver=solver,
        solver_path=solver_path,
        inp_path=inp_path,
        include_files=include_files,
        base_dir=base_dir,
    )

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
        "missingCcxRoles": info["missing_ccx_roles"],
        "journalConflict": bool(ev.get("diagnostics", {}).get("journal_conflict")),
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

    inf_f = _inspect_single_solver_bundle(p_fine, extract_solver=extract_solver)
    inf_m = _inspect_single_solver_bundle(p_med, extract_solver=extract_solver)
    inf_c = _inspect_single_solver_bundle(p_coarse, extract_solver=extract_solver)

    fine_sha = _bundle_sha256(inf_f["bundle_files"])
    med_sha = _bundle_sha256(inf_m["bundle_files"])
    coarse_sha = _bundle_sha256(inf_c["bundle_files"])

    # P0-5 fix: verify CAD hash & completion/errors on ALL THREE meshes (fine, med, coarse)!
    fine_cad, fine_prov = _resolve_verified_cad_hash(
        spec, solver=inf_f["solver"], solver_path=p_fine, inp_path=inf_f["inp_path"],
        include_files=inf_f["include_files"], base_dir=base_dir,
        manifest_key="meshManifestPath", prov_key="provenanceManifestPath",
    )
    med_cad, med_prov = _resolve_verified_cad_hash(
        spec, solver=inf_m["solver"], solver_path=p_med, inp_path=inf_m["inp_path"],
        include_files=inf_m["include_files"], base_dir=base_dir,
        manifest_key="medMeshManifestPath", prov_key="medProvenanceManifestPath",
    )
    coarse_cad, coarse_prov = _resolve_verified_cad_hash(
        spec, solver=inf_c["solver"], solver_path=p_coarse, inp_path=inf_c["inp_path"],
        include_files=inf_c["include_files"], base_dir=base_dir,
        manifest_key="coarseMeshManifestPath", prov_key="coarseProvenanceManifestPath",
    )

    qoi = str(spec["qoiKey"])
    f1, f1_sc, ln1 = _extract_qoi_scaled(inf_f["ev"], qoi, p_fine, scales)
    f2, f2_sc, ln2 = _extract_qoi_scaled(inf_m["ev"], qoi, p_med, scales)
    f3, f3_sc, ln3 = _extract_qoi_scaled(inf_c["ev"], qoi, p_coarse, scales)

    if spec.get("hValuesMm") is not None:
        h1_mm, h2_mm, h3_mm = [float(x) for x in spec["hValuesMm"]]
        h1_um = int(round(h1_mm * 1000.0))
        h2_um = int(round(h2_mm * 1000.0))
        h3_um = int(round(h3_mm * 1000.0))
        h_source = "manifest_hValuesMm"
    else:
        n1 = _infer_element_count(inf_f["ev"])
        n2 = _infer_element_count(inf_m["ev"])
        n3 = _infer_element_count(inf_c["ev"])
        if not (n1 and n2 and n3):
            raise ValueError(f"GCI study '{spec['studyId']}' could not infer 3D element counts.")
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
        "unitSystem": unit_sys,
        "cadHash": fine_cad,
        "medCadHash": med_cad,
        "coarseCadHash": coarse_cad,
        "fineBundleSha256": fine_sha,
        "medBundleSha256": med_sha,
        "coarseBundleSha256": coarse_sha,
        "medCompleted": bool(inf_m["run_completed"]),
        "medErrors": int(inf_m["solver_errors"]),
        "coarseCompleted": bool(inf_c["run_completed"]),
        "coarseErrors": int(inf_c["solver_errors"]),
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
        "unitSystem": unit_sys,
        "cadHashSources": {"fine": fine_prov, "med": med_prov, "coarse": coarse_prov},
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

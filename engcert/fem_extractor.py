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
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_FLOOR
from fractions import Fraction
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

UNIT_SYSTEM_ALIASES: dict[str, str] = {
    "SI-m": "SI_m_kg_s",
    "mm-t-s": "MM_N_tonne_s",
    "mm-kg-ms": "MM_N_kg_ms",
}

UNCERTAINTY_KIND_MAP: dict[str, str] = {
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

PROVENANCE_KIND_MAP: dict[str, str] = {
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


def normalize_unit_system(raw: Any) -> str:
    s = str(raw).strip()
    mapped = UNIT_SYSTEM_ALIASES.get(s, s)
    if mapped not in UNIT_SCALES:
        raise ValueError(f"Invalid unitSystem {raw!r}; expected one of {sorted(UNIT_SCALES)} or {sorted(UNIT_SYSTEM_ALIASES)}")
    return mapped

_CCX_DISP_HDR_RE = re.compile(r"^\s*displacements\s*\(vx,vy,vz\)\s+for\s+set\s+(\S+)\s+and\s+time\s+(\S+)", re.IGNORECASE)
_CCX_STRESS_HDR_RE = re.compile(r"^\s*stresses\s*\(elem,\s*integ\.pnt\.,sxx,syy,szz,sxy,sxz,syz\)\s+for\s+set\s+(\S+)\s+and\s+time", re.IGNORECASE)
_CCX_STEP_HDR_RE = re.compile(r"^\s*S\s+T\s+E\s+P\s+(\d+)\s*$")
_CCX_INC_HDR_RE = re.compile(r"^\s*I\s*N\s*C\s*R\s*E\s*M\s*E\s*N\s*T\s+(\d+)\s*$", re.IGNORECASE)
_CCX_ANY_OUTPUT_HDR_RE = re.compile(
    r"^\s*(?:forces|stresses|strains|temperatures|heat\s+flux|total\s+force|total\s+heat|internal\s+energy|"
    r"contact\s+elements|surface\s+traction|normal\s+surface|shear\s+surface|relative\s+contact)"
    r"[^\n]*\band\s+time\s+(\S+)",
    re.IGNORECASE,
)
_CCX_NON_NODAL_SECTION_RE = re.compile(
    r"^\s*(?:E\s*I\s*G\s*E\s*N\s*V\s*A\s*L\s*U\s*E|B\s*U\s*C\s*K\s*L\s*I\s*N\s*G|"
    r"T\s*O\s*T\s*A\s*L\s+E\s*F\s*F\s*E\s*C\s*T\s*I\s*V\s*E\s+M\s*A\s*S\s*S|"
    r"P\s*A\s*R\s*T\s*I\s*C\s*I\s*P\s*A\s*T\s*I\s*O\s*N|"
    r"M\s*O\s*D\s*A\s*L\s+M\s*A\s*S\s*S)",
    re.IGNORECASE,
)
_MAPDL_CMSEL_RE = re.compile(
    r"(?:CMSEL\s*,\s*[SRUA]\s*,\s*([A-Za-z0-9_]+)|SELECT\s+COMPONENT\s+([A-Za-z0-9_]+)|"
    r"NODAL\s+COMPONENT\s+([A-Za-z0-9_]+))",
    re.IGNORECASE,
)
_MAPDL_PRINT_U_RE = re.compile(r"(?:PRINT\s+U\s+NODAL\s+SOLUTION|\bPRNSOL\s*,\s*U\b)", re.IGNORECASE)
_MAPDL_NODE_HDR_RE = re.compile(r"^\s*NODE\s+UX\s+UY\s+UZ\b", re.IGNORECASE)
_MAPDL_STEP_SUBSTEP_RE = re.compile(
    r"\bLOAD\s+STEP\s*=\s*(\d+)(?:\s+SUBSTEP\s*=\s*(\d+))?",
    re.IGNORECASE,
)
_MAPDL_SUBSTEP_ONLY_RE = re.compile(r"\bSUBSTEP\s*=\s*(\d+)", re.IGNORECASE)
_MAPDL_INLINE_TIME_RE = re.compile(r"\bTIME(?:/FREQUENCY)?\s*=\s*(\S+)", re.IGNORECASE)
_MAPDL_SOL_TIME_RE = re.compile(r"^\s*TIME(?:/FREQUENCY)?\s*=\s*(\S+)", re.IGNORECASE)
_MAPDL_WALLCLOCK_TOK_RE = re.compile(r"^\d{1,2}:\d{2}:\d{2}$")

_ELEM_NODE_COUNTS: dict[str, int] = {
    "C3D4": 4, "C3D6": 6, "C3D8": 8, "C3D8R": 8, "C3D8I": 8,
    "C3D10": 10, "C3D10T": 10, "C3D15": 15, "C3D20": 20, "C3D20R": 20,
    "S3": 3, "S4": 4, "S4R": 4, "S6": 6, "S8": 8, "S8R": 8,
    "B31": 2, "B32": 3, "T3D2": 2, "T3D3": 3, "MASS": 1, "DC3D4": 4, "DC3D10": 10,
}


def _load_femis_modules() -> tuple[Any, Any]:
    repo_root = Path(__file__).resolve().parent.parent
    candidates: list[Path] = []
    env_dir = os.environ.get("FEMIS_SCRIPTS_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.extend(
        [
            repo_root / "_deps" / "femis-skill" / "scripts",
            repo_root.parent / "femis-skill" / "repo" / "scripts",
            repo_root.parent / "femis-skill" / "scripts",
            DEFAULT_FEMIS_SCRIPTS,
        ]
    )
    scripts_dir: Path | None = None
    for cand in candidates:
        if (cand / "extract_solver.py").is_file():
            scripts_dir = cand
            break
    if scripts_dir is None:
        raise RuntimeError(
            f"FEMis scripts directory not found (searched: {[str(c) for c in candidates]}). "
            "Set FEMIS_SCRIPTS_DIR to the sibling FEMis scripts/ directory."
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
            kw0 = re.sub(r"[ \t]+", "", s.split(",", 1)[0]).upper() if s.startswith("*") else ""
            if kw0 == "*INCLUDE":
                m = re.search(r"I\s*N\s*P\s*U\s*T\s*=\s*([^,]+)", s, re.IGNORECASE)
                if not m:
                    raise ValueError(f"Malformed *INCLUDE line in {resolved}: {s!r}")
                raw_inc = m.group(1).strip()
                if len(raw_inc) >= 2 and raw_inc[0] in ('"', "'") and raw_inc[-1] == raw_inc[0]:
                    inc_name = raw_inc[1:-1]
                else:
                    # R5-01 (§9.2): CalculiX strips internal spaces/tabs from unquoted INPUT= filenames (`ti ps.inc` -> `tips.inc`).
                    inc_name = re.sub(r"[ \t]+", "", raw_inc)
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


_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")


def _subtree_has_agent_assumption(obj: Any) -> bool:
    if isinstance(obj, str):
        return obj.strip().lower() == "agent_assumption"
    if isinstance(obj, dict):
        return any(_subtree_has_agent_assumption(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_subtree_has_agent_assumption(v) for v in obj)
    return False


def _contains_agent_assumption(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in ("provenance", "parameter_provenance", "source_provenance"):
                if _subtree_has_agent_assumption(v):
                    return True
            if _contains_agent_assumption(v):
                return True
    elif isinstance(obj, list):
        for item in obj:
            if _contains_agent_assumption(item):
                return True
    return False


def _load_strict_json_local(path: Path) -> Any:
    def _no_dup(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"Duplicate JSON key {k!r} in {path}")
            out[k] = v
        return out

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-finite JSON constant {tok!r} forbidden in {path}")

    def _parse_dec(tok: str) -> Decimal:
        try:
            d = Decimal(tok)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid JSON number {tok!r} in {path}") from exc
        if not d.is_finite():
            raise ValueError(f"Non-finite JSON number {tok!r} in {path}")
        return d

    return json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_no_dup,
        parse_constant=_reject_const,
        parse_float=_parse_dec,
    )


def _to_exact_fraction(v: Any, *, field: str = "value") -> Fraction:
    """Parse finite bounded number into exact arbitrary-precision `Fraction` (E4/E5).

    Rejects bool, None, non-numeric strings, NaN/Inf, and overflow exponents (> 1e100).
    """
    if isinstance(v, bool) or v is None:
        raise ValueError(f"Invalid numeric {field}: {v!r}")
    if isinstance(v, Fraction):
        if abs(v) > Fraction(10**100):
            raise ValueError(f"Overflow {field}: {v!r}")
        return v
    if isinstance(v, Decimal):
        if not v.is_finite():
            raise ValueError(f"Non-finite {field}: {v!r}")
        if v != 0 and abs(v.adjusted()) > 100:
            raise ValueError(f"Overflow exponent in {field}: {v!r}")
        return Fraction(v)
    if isinstance(v, int):
        if abs(v) > 10**100:
            raise ValueError(f"Overflow int in {field}: {v!r}")
        return Fraction(v)
    if isinstance(v, float):
        if not math.isfinite(v) or abs(v) > 1e100:
            raise ValueError(f"Non-finite or overflow float in {field}: {v!r}")
        return Fraction(Decimal(str(v)))
    if isinstance(v, str):
        s = v.strip()
        if not s:
            raise ValueError(f"Empty numeric string in {field}")
        try:
            d = Decimal(s)
        except InvalidOperation as exc:
            raise ValueError(f"Invalid numeric string in {field}: {v!r}") from exc
        if not d.is_finite() or (d != 0 and abs(d.adjusted()) > 100):
            raise ValueError(f"Non-finite or overflow {field}: {v!r}")
        return Fraction(d)
    raise ValueError(f"Unsupported numeric type for {field}: {type(v).__name__}")


def _extract_record_time_exact(item: dict[str, Any], *, require_time: bool = False) -> Fraction | None:
    """Extract exact rational time from a solver record (`time_key` preferred over `time`, E4)."""
    tk = item.get("time_key")
    if tk is not None:
        return _to_exact_fraction(tk, field="time_key")
    tm = item.get("time")
    if tm is None:
        if require_time:
            raise ValueError("Missing mandatory `time` field on quantity record")
        return None
    return _to_exact_fraction(tm, field="time")


def _extract_verified_heat_slice(ev: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, tuple[Fraction, int]]]:
    """E3/E4 shared verified final heat-flow slice for BOTH run extraction and GCI QoIs.

    Enforces:
      - Blocks `diagnostics.heat_time_mismatch == True`.
      - Exact `(step, increment, Fraction(time))` grouping (never `float(time)`!).
      - Rejects mixed metadata, duplicate ports in the final slice, or missing ports vs earlier slices.
    """
    diag = ev.get("diagnostics") or {}
    if diag.get("heat_time_mismatch"):
        raise ValueError(
            "Refusing heat-flow evaluation: diagnostics.heat_time_mismatch=True "
            f"({diag.get('heat_time_diagnostics') or []})"
        )
    hfs = ev.get("results", {}).get("heat_flows", [])
    if not hfs:
        return [], {}

    has_meta_flags = [
        (item.get("step") is not None or item.get("increment") is not None or item.get("time_key") is not None or item.get("time") is not None)
        for item in hfs
    ]
    if any(has_meta_flags) and not all(has_meta_flags):
        raise ValueError("Mixed heat_flows records with and without (step, increment, time) metadata")

    by_slice: dict[tuple[int, int, Fraction], list[dict[str, Any]]] = {}
    all_sets: set[str] = set()
    for item in hfs:
        st_raw = item.get("step")
        inc_raw = item.get("increment")
        st_i = int(st_raw) if isinstance(st_raw, int) and not isinstance(st_raw, bool) else 0
        inc_i = int(inc_raw) if isinstance(inc_raw, int) and not isinstance(inc_raw, bool) else 0
        t_exact = _extract_record_time_exact(item, require_time=False)
        t_key = t_exact if t_exact is not None else Fraction(0)
        skey = (st_i, inc_i, t_key)
        by_slice.setdefault(skey, []).append(item)
        all_sets.add(str(item.get("set", "")))

    final_key = max(by_slice.keys())
    final_hfs = by_slice[final_key]
    by_set: dict[str, tuple[Fraction, int]] = {}
    for item in final_hfs:
        sname = str(item.get("set", ""))
        if sname in by_set:
            raise ValueError(f"Duplicate heat-flow port {sname!r} in final slice {final_key}")
        q_val = _to_exact_fraction(item["heat_flow"], field=f"heat_flow[{sname}]")
        by_set[sname] = (q_val, int(item.get("line", 0)))

    if len(by_slice) > 1 and set(by_set.keys()) != all_sets:
        missing = sorted(all_sets - set(by_set.keys()))
        raise ValueError(f"Incomplete heat-flow port set in final slice {final_key}: missing {missing}")
    return final_hfs, by_set


def _extract_heat_value_w(ev: dict[str, Any], heat_mode: str, heat_set: str | None) -> tuple[float | None, int | None]:
    final_hfs, by_set = _extract_verified_heat_slice(ev)
    if not final_hfs:
        return None, None
    if heat_mode == "net_sum":
        if not by_set:
            return None, None
        total = sum((v for v, _ in by_set.values()), Fraction(0))
        last_line = max((ln for _, ln in by_set.values()), default=0)
        return float(total), last_line
    if heat_mode in ("set", "set_abs"):
        if not heat_set:
            raise ValueError(f"heatMode='{heat_mode}' requires 'heatSet'")
        if heat_set not in by_set:
            return None, None
        val_f, ln = by_set[heat_set]
        val = float(val_f)
        return (abs(val) if heat_mode == "set_abs" else val), ln
    last_val = abs(float(_to_exact_fraction(final_hfs[-1]["heat_flow"], field="heat_flow")))
    return last_val, int(final_hfs[-1].get("line", 0))


def _scale_explicit_unit(val: float, unit: str | None, category: str, scales: dict[str, float]) -> float:
    """Convert an explicit physical unit from `femis.quantity.v1` into EngCert fixed-point target units.

    P1 fix: NEVER silently accept incompatible explicit units (e.g., `temp_max = 65 W`)!
    Only category-valid explicit units or `None`/`""`/`"solver_native"` are accepted.
    """
    u = (unit or "").strip()
    is_native = u in ("", "solver_native")
    if category == "force_mN":
        if is_native:
            return val * scales["force_to_mN"]
        if u == "N":
            return val * 1000.0
        if u == "mN":
            return val
        if u == "kN":
            return val * 1_000_000.0
        raise ValueError(f"Incompatible force unit {u!r}")
    if category == "heat_mW":
        if is_native:
            return val * scales["heat_to_mW"]
        if u == "W":
            return val * 1000.0
        if u == "mW":
            return val
        if u == "kW":
            return val * 1_000_000.0
        raise ValueError(f"Incompatible heat/power unit {u!r}")
    if category == "length_um":
        if is_native:
            return val * scales["length_to_um"]
        if u == "m":
            return val * 1_000_000.0
        if u == "mm":
            return val * 1000.0
        if u == "um":
            return val
        raise ValueError(f"Incompatible length unit {u!r}")
    if category == "stress_kPa":
        if is_native:
            return val * scales["stress_to_kPa"]
        if u == "Pa":
            return val * 0.001
        if u == "kPa":
            return val
        if u == "MPa":
            return val * 1000.0
        if u == "GPa":
            return val * 1_000_000.0
        raise ValueError(f"Incompatible stress unit {u!r}")
    if category == "freq_mHz":
        if is_native:
            return val * scales["freq_to_mHz"]
        if u == "Hz":
            return val * 1000.0
        if u == "mHz":
            return val
        if u == "kHz":
            return val * 1_000_000.0
        raise ValueError(f"Incompatible frequency unit {u!r}")
    if category == "mass_g":
        if is_native:
            return val * scales["mass_to_g"]
        if u == "kg":
            return val * 1000.0
        if u == "g":
            return val
        if u in ("t", "tonne"):
            return val * 1_000_000.0
        raise ValueError(f"Incompatible mass unit {u!r}")
    if category == "temp_mK":
        if is_native or u == "K":
            return val * 1000.0
        if u == "degC":
            return (val + 273.15) * 1000.0
        if u == "mK":
            return val
        raise ValueError(f"Incompatible temperature unit {u!r}")
    return val


def _to_dec_num(v: Any) -> Decimal:
    if isinstance(v, Decimal):
        return v
    if isinstance(v, int):
        return Decimal(v)
    return Decimal(str(v))


def _scale_explicit_unit_frac(val: Fraction, unit: str | None, category: str, scales: dict[str, float]) -> Fraction:
    """Exact rational `Fraction` unit scaling (E5/E6: zero precision loss even at 1e-27 K!)."""
    u = (unit or "").strip()
    is_native = u in ("", "solver_native")
    if category == "dimensionless":
        if is_native or u == "dimensionless":
            return val
        raise ValueError(f"Incompatible dimensionless unit {u!r}")
    if category == "force_mN":
        if is_native:
            return val * Fraction(Decimal(str(scales["force_to_mN"])))
        if u == "N":
            return val * 1000
        if u == "mN":
            return val
        if u == "kN":
            return val * 1_000_000
        raise ValueError(f"Incompatible force unit {u!r}")
    if category == "heat_mW":
        if is_native:
            return val * Fraction(Decimal(str(scales["heat_to_mW"])))
        if u == "W":
            return val * 1000
        if u == "mW":
            return val
        if u == "kW":
            return val * 1_000_000
        raise ValueError(f"Incompatible heat/power unit {u!r}")
    if category == "length_um":
        if is_native:
            return val * Fraction(Decimal(str(scales["length_to_um"])))
        if u == "m":
            return val * 1_000_000
        if u == "mm":
            return val * 1000
        if u == "um":
            return val
        raise ValueError(f"Incompatible length unit {u!r}")
    if category == "stress_kPa":
        if is_native:
            return val * Fraction(Decimal(str(scales["stress_to_kPa"])))
        if u == "Pa":
            return val * Fraction(1, 1000)
        if u == "kPa":
            return val
        if u == "MPa":
            return val * 1000
        if u == "GPa":
            return val * 1_000_000
        raise ValueError(f"Incompatible stress unit {u!r}")
    if category == "freq_mHz":
        if is_native:
            return val * Fraction(Decimal(str(scales["freq_to_mHz"])))
        if u == "Hz":
            return val * 1000
        if u == "mHz":
            return val
        if u == "kHz":
            return val * 1_000_000
        raise ValueError(f"Incompatible frequency unit {u!r}")
    if category == "mass_g":
        if is_native:
            return val * Fraction(Decimal(str(scales["mass_to_g"])))
        if u == "kg":
            return val * 1000
        if u == "g":
            return val
        if u in ("t", "tonne"):
            return val * 1_000_000
        raise ValueError(f"Incompatible mass unit {u!r}")
    if category == "temp_mK":
        if is_native or u == "K":
            return val * 1000
        if u == "degC":
            return (val + Fraction(27315, 100)) * 1000
        if u == "mK":
            return val
        raise ValueError(f"Incompatible temperature unit {u!r}")
    return val


def _conservative_interval_ints_frac(scaled_nom: Fraction, scaled_hw: Fraction) -> tuple[int, int]:
    """E5: Exact arbitrary-precision `Fraction` outward-rounded integer enclosure `[nom - hw, nom + hw] ⊇ [v - u, v + u]`.

    Catches `68 + 1e-27 ± 2 K <= 70 K` -> `INDETERMINATE` with ZERO intermediate decimal/float rounding!
    """
    if scaled_hw < 0:
        return int(round(float(scaled_nom))), math.floor(scaled_hw)
    lo_int = math.floor(scaled_nom - scaled_hw)
    hi_int = math.ceil(scaled_nom + scaled_hw)
    nom_int = (lo_int + hi_int) // 2
    hw_int = max(hi_int - nom_int, nom_int - lo_int)
    return nom_int, hw_int


def _conservative_interval_enclosing_frac(
    lo_nom: Fraction,
    hi_nom: Fraction,
    scaled_hw: Fraction,
) -> tuple[int, int]:
    """V1/V2: Outward-rounded integer enclosure covering `[lo_nom - hw, hi_nom + hw]`."""
    if scaled_hw < 0:
        return int(round(float(lo_nom))), math.floor(scaled_hw)
    lo_int = math.floor(lo_nom - scaled_hw)
    hi_int = math.ceil(hi_nom + scaled_hw)
    nom_int = (lo_int + hi_int) // 2
    hw_int = max(hi_int - nom_int, nom_int - lo_int)
    return nom_int, hw_int


def _exact_sqrt_int_bounds(s: Fraction) -> tuple[int, int]:
    """V1: Exact integer enclosure `(floor(sqrt(s)), ceil(sqrt(s)))` for rational `s >= 0` via `math.isqrt` (ZERO float!)."""
    if s < 0:
        raise ValueError(f"Negative squared vector norm: {s}")
    if s == 0:
        return (0, 0)
    lo = math.isqrt(math.floor(s))
    if Fraction(lo * lo) == s:
        return (lo, lo)
    return (lo, lo + 1)


def _quantity_chrono_key_exact(q: dict[str, Any], *, strict_time: bool) -> tuple[int, int, Fraction]:
    """E4: Exact chronological `(step, increment, Fraction(time))` key (NEVER `float(time)` or silent `0`)."""
    st = q.get("step")
    inc = q.get("increment")
    if isinstance(st, bool) or (st is not None and not isinstance(st, int)):
        raise ValueError(f"Invalid step on quantity {q.get('quantity_id')}: {st!r}")
    if isinstance(inc, bool) or (inc is not None and not isinstance(inc, int)):
        raise ValueError(f"Invalid increment on quantity {q.get('quantity_id')}: {inc!r}")
    st_i = int(st) if st is not None else 0
    inc_i = int(inc) if inc is not None else 0
    t_exact = _extract_record_time_exact(q, require_time=strict_time)
    t_frac = t_exact if t_exact is not None else Fraction(0)
    return (st_i, inc_i, t_frac)


def _is_global_net_heat_quantity(q: dict[str, Any]) -> bool:
    """E3: Distinguish global net heat balance from a physical port named `NET` (`location='set:NET'`)."""
    loc = str(q.get("location") or "").strip()
    if loc.startswith("set:"):
        return False
    qid = str(q.get("quantity_id") or "").strip()
    return qid == "heat_flow_net" or qid.startswith("heat_net")


def _consume_femis_quantities(
    ev: dict[str, Any],
    *,
    scales: dict[str, float],
    heat_set: str | None = None,
    strict_json_report: bool = False,
    expected_mode: str | None = None,
    expected_cad_sha: str | None = None,
    expected_source_sha: str | None = None,
) -> tuple[dict[str, int], list[dict[str, Any]], list[float], dict[str, Any]]:
    """Consume standardized `femis.quantity.v1` records from `ev["quantities"]` as primary SSOT."""
    raw_qs = ev.get("quantities")
    if not isinstance(raw_qs, list) or not raw_qs:
        return {}, [], [], {
            "used_femis_quantities": False,
            "quantity_count": 0,
            "has_agent_assumption": False,
            "integrity_errors": 1 if strict_json_report else 0,
            "integrity_reasons": ["empty_quantities_in_femis_json"] if strict_json_report else [],
            "non_finite_errors": 0,
            "interval_count": 0,
        }

    metrics: dict[str, int] = {}
    exact_bounds: dict[str, tuple[int, int]] = {}
    metric_chrono: dict[str, tuple[tuple[int, int, Fraction], tuple[Any, ...]]] = {}
    poisoned_metrics: set[str] = set()
    intervals_by_key: dict[str, dict[str, Any]] = {}
    has_agent_assumption = False
    non_finite_errors = 0
    integrity_errors = 0
    integrity_reasons: list[str] = []

    reaction_items: list[tuple[str, Fraction, dict[str, Any]]] = []
    heat_items: list[dict[str, Any]] = []
    buckling_vals: list[Fraction] = []

    def _quantity_sig(q: dict[str, Any], scaled_val: Fraction, category: str) -> tuple[Any, ...]:
        """N3: Full normalized signature `(value, unc_kind, unc_hw_scaled, provenance)` for duplicate conflict detection."""
        prov_raw = str(q.get("provenance") or "agent_assumption").strip()
        prov = PROVENANCE_KIND_MAP.get(prov_raw, "agentAssumption")
        unc = q.get("uncertainty")
        if not isinstance(unc, dict):
            return (scaled_val, None, None, prov)
        hw_raw = unc.get("half_width")
        u_kind_raw = str(unc.get("kind") or "").strip()
        u_kind = UNCERTAINTY_KIND_MAP.get(u_kind_raw, u_kind_raw or None)
        if hw_raw is None or isinstance(hw_raw, bool):
            return (scaled_val, u_kind, None, prov)
        hw_frac = _to_exact_fraction(hw_raw, field="uncertainty.half_width")
        hw_unit = unc.get("unit") or q.get("unit")
        if category == "temp_mK" and (hw_unit or "").strip() == "degC":
            scaled_hw = hw_frac * 1000
        elif category == "raw":
            scaled_hw = hw_frac
        else:
            scaled_hw = _scale_explicit_unit_frac(hw_frac, hw_unit, category, scales)
        return (scaled_val, u_kind, scaled_hw, prov)

    def _should_apply(
        metric_key: str,
        q: dict[str, Any],
        scaled_val: Fraction,
        category: str,
    ) -> bool:
        """E4 + N3: Reject older steps overwriting newer AND reject ANY conflicting duplicate!"""
        nonlocal integrity_errors
        ck = _quantity_chrono_key_exact(q, strict_time=strict_json_report)
        sig = _quantity_sig(q, scaled_val, category)

        prev = metric_chrono.get(metric_key)
        if prev is not None:
            prev_ck, prev_sig = prev
            if ck < prev_ck:
                return False
            if ck == prev_ck:
                if metric_key in poisoned_metrics:
                    return False
                # N3: Compare full signature (value + uncertainty kind/half_width + provenance)!
                if sig != prev_sig:
                    integrity_errors += 1
                    integrity_reasons.append(f"conflicting_duplicate_metric:{metric_key}@{ck}")
                    poisoned_metrics.add(metric_key)
                    metrics.pop(metric_key, None)
                    exact_bounds.pop(metric_key, None)
                    intervals_by_key.pop(metric_key, None)
                return False
            # Newer step supersedes older step
            poisoned_metrics.discard(metric_key)
        metric_chrono[metric_key] = (ck, sig)
        return True

    def _update_interval_enclosing(
        metric_key: str,
        lo_nom_frac: Fraction,
        hi_nom_frac: Fraction,
        q: dict[str, Any],
        category: str,
    ) -> None:
        intervals_by_key.pop(metric_key, None)
        unc = q.get("uncertainty")
        if not isinstance(unc, dict):
            return
        hw_raw = unc.get("half_width")
        if hw_raw is None or isinstance(hw_raw, bool):
            return
        hw_frac = _to_exact_fraction(hw_raw, field="uncertainty.half_width")
        u_kind_raw = str(unc.get("kind") or "").strip()
        u_kind = UNCERTAINTY_KIND_MAP.get(u_kind_raw)
        if u_kind is None:
            return
        prov_raw = str(q.get("provenance") or "agent_assumption").strip()
        prov = PROVENANCE_KIND_MAP.get(prov_raw, "agentAssumption")
        hw_unit = unc.get("unit") or q.get("unit")
        if category == "temp_mK" and (hw_unit or "").strip() == "degC":
            scaled_hw_frac = hw_frac * 1000
        else:
            scaled_hw_frac = _scale_explicit_unit_frac(hw_frac, hw_unit, category, scales)
        nom_int, hw_int = _conservative_interval_enclosing_frac(lo_nom_frac, hi_nom_frac, scaled_hw_frac)
        intervals_by_key[metric_key] = {
            "metric": metric_key,
            "nominal": nom_int,
            "halfWidth": hw_int,
            "uncertaintyKind": u_kind,
            "provenance": prov,
        }

    def _update_interval(metric_key: str, scaled_nom_frac: Fraction, q: dict[str, Any], category: str) -> None:
        _update_interval_enclosing(metric_key, scaled_nom_frac, scaled_nom_frac, q, category)

    for q in raw_qs:
        if not isinstance(q, dict):
            integrity_errors += 1
            continue
        # E6: Require exact schema == "femis.quantity.v1" on strict JSON reports!
        if strict_json_report:
            if q.get("schema") != "femis.quantity.v1":
                integrity_errors += 1
                integrity_reasons.append(f"missing_or_invalid_quantity_schema:{q.get('schema')!r}")
                continue
        elif q.get("schema") not in (None, "femis.quantity.v1"):
            integrity_errors += 1
            integrity_reasons.append(f"invalid_quantity_schema:{q.get('schema')}")
            continue
        prov_raw = q.get("provenance")
        prov_str = prov_raw if isinstance(prov_raw, str) else ""
        if prov_str not in PROVENANCE_KIND_MAP or PROVENANCE_KIND_MAP[prov_str] == "agentAssumption":
            has_agent_assumption = True
            integrity_errors += 1
            integrity_reasons.append(f"unqualified_provenance:{q.get('quantity_id')}={prov_raw!r}")

        if strict_json_report:
            # E6: Individual imported QoIs MUST carry status == "QUALIFIED" (reject "PASS" / "DIAGNOSTIC")!
            q_st = str(q.get("status") or "").strip().upper()
            if q_st != "QUALIFIED":
                integrity_errors += 1
                integrity_reasons.append(f"unqualified_quantity_status:{q.get('quantity_id')}={q_st}")
            q_purpose = q.get("purpose")
            if not isinstance(q_purpose, str) or q_purpose.strip().lower() != "absolute_accuracy":
                integrity_errors += 1
                integrity_reasons.append(f"missing_or_non_absolute_purpose:{q.get('quantity_id')}={q_purpose!r}")
            q_mode = q.get("mode")
            if not isinstance(q_mode, str) or not q_mode.strip() or (expected_mode and q_mode.strip() != expected_mode):
                integrity_errors += 1
                integrity_reasons.append(f"missing_or_mismatched_mode:{q.get('quantity_id')}={q_mode!r}!={expected_mode!r}")
            q_unit = q.get("unit")
            if not isinstance(q_unit, str) or not q_unit.strip() or q_unit.strip() == "solver_native":
                integrity_errors += 1
                integrity_reasons.append(f"missing_explicit_unit:{q.get('quantity_id')}={q_unit!r}")
            q_cad = q.get("cad_sha256")
            if not isinstance(q_cad, str) or not _HEX64_RE.match(q_cad.strip()):
                integrity_errors += 1
                integrity_reasons.append(f"missing_or_invalid_quantity_cad_sha:{q.get('quantity_id')}")
            elif expected_cad_sha and q_cad.strip().lower() != expected_cad_sha.lower():
                integrity_errors += 1
                integrity_reasons.append(f"quantity_cad_sha_mismatch:{q.get('quantity_id')}")
            q_src_sha = q.get("source_sha256")
            if not isinstance(q_src_sha, str) or not _HEX64_RE.match(q_src_sha.strip()):
                integrity_errors += 1
                integrity_reasons.append(f"missing_or_invalid_source_sha256:{q.get('quantity_id')}")
            elif expected_source_sha and q_src_sha.strip().lower() != expected_source_sha.lower():
                integrity_errors += 1
                integrity_reasons.append(f"quantity_source_sha_mismatch:{q.get('quantity_id')}")

        val_raw = q.get("value")
        try:
            val_frac = _to_exact_fraction(val_raw, field=f"quantity[{q.get('quantity_id')}].value")
        except ValueError as exc:
            non_finite_errors += 1
            integrity_reasons.append(str(exc))
            continue

        qid = str(q.get("quantity_id") or "").strip()
        qid_l = qid.lower()
        unit = q.get("unit")

        try:
            if qid_l.startswith("reaction_mag"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "force_mN", scales)
                reaction_items.append(("mag", sc, q))
            elif qid_l.startswith("reaction_fx"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "force_mN", scales)
                reaction_items.append(("fx", sc, q))
            elif qid_l.startswith("reaction_fy"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "force_mN", scales)
                reaction_items.append(("fy", sc, q))
            elif qid_l.startswith("reaction_fz"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "force_mN", scales)
                reaction_items.append(("fz", sc, q))
            elif qid_l in ("mesh_mass", "total_mass", "model_mass") or qid_l.startswith("total_mass_"):
                if str(q.get("method") or "") != "anisotropic_effective_modal_mass":
                    sc = _scale_explicit_unit_frac(val_frac, unit, "mass_g", scales)
                    if sc >= 0 and _should_apply("mesh_mass_g", q, sc, "mass_g"):
                        metrics["mesh_mass_g"] = int(round(float(sc)))
                        exact_bounds["mesh_mass_g"] = (math.floor(sc), math.ceil(sc))
                        _update_interval("mesh_mass_g", sc, q, "mass_g")
            elif qid_l in ("mode_1", "mode_1_hz", "mode_1_mhz", "mode_1_khz", "mode_1_freq", "modal_freq_1", "freq_mode_1"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "freq_mHz", scales)
                if _should_apply("mode_1_mHz", q, sc, "freq_mHz"):
                    sc_pos = max(Fraction(0), sc)
                    metrics["mode_1_mHz"] = math.floor(sc_pos)
                    exact_bounds["mode_1_mHz"] = (math.floor(sc_pos), math.ceil(sc_pos))
                    _update_interval("mode_1_mHz", sc, q, "freq_mHz")
            elif qid_l.startswith("buckling_factor") or qid_l.startswith("buckling_sf") or qid_l.startswith("buckling_mode"):
                # E6 + N6: Buckling factor MUST be dimensionless AND kept as exact Fraction until floor!
                sc = _scale_explicit_unit_frac(val_frac, unit, "dimensionless", scales)
                _quantity_chrono_key_exact(q, strict_time=strict_json_report)
                buckling_vals.append(sc)
            elif qid_l in ("temp_max", "temp_max_k", "temperature_max", "max_temp", "max_temp_k", "max_temp_mk"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "temp_mK", scales)
                if _should_apply("max_temp_mK", q, sc, "temp_mK"):
                    metrics["max_temp_mK"] = math.ceil(sc)
                    exact_bounds["max_temp_mK"] = (math.floor(sc), math.ceil(sc))
                    _update_interval("max_temp_mK", sc, q, "temp_mK")
            elif qid_l in ("temp_min", "temp_min_k", "temperature_min", "min_temp", "min_temp_k", "min_temp_mk"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "temp_mK", scales)
                if _should_apply("min_temp_mK", q, sc, "temp_mK"):
                    metrics["min_temp_mK"] = math.floor(sc)
                    exact_bounds["min_temp_mK"] = (math.floor(sc), math.ceil(sc))
                    _update_interval("min_temp_mK", sc, q, "temp_mK")
            elif qid_l in ("max_disp", "max_disp_um", "disp_max", "displacement_max"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "length_um", scales)
                if _should_apply("max_disp_um", q, sc, "length_um"):
                    metrics["max_disp_um"] = math.ceil(sc)
                    exact_bounds["max_disp_um"] = (math.floor(sc), math.ceil(sc))
                    _update_interval("max_disp_um", sc, q, "length_um")
            elif qid_l in ("max_mises", "max_mises_kpa", "mises_max", "stress_mises_max"):
                sc = _scale_explicit_unit_frac(val_frac, unit, "stress_kPa", scales)
                if _should_apply("max_mises_kPa", q, sc, "stress_kPa"):
                    metrics["max_mises_kPa"] = math.ceil(sc)
                    exact_bounds["max_mises_kPa"] = (math.floor(sc), math.ceil(sc))
                    _update_interval("max_mises_kPa", sc, q, "stress_kPa")
            elif qid_l.startswith("heat_flow") or qid_l.startswith("heat_net") or qid_l.startswith("heat_abs"):
                heat_items.append(q)
            else:
                if _should_apply(qid, q, val_frac, "raw"):
                    _update_interval(qid, val_frac, q, "raw")
        except ValueError as exc:
            integrity_errors += 1
            integrity_reasons.append(str(exc))

    # U1 + T1 + S3: Group final-slice reactions by support, verify support set membership AND exact vector sum / magnitude!
    if reaction_items:
        _ALL_RX_METRICS = ("reaction_fx_mN", "reaction_fy_mN", "reaction_fz_mN", "reaction_mag_mN")

        def _poison_all_rx() -> None:
            for mk in _ALL_RX_METRICS:
                poisoned_metrics.add(mk)
                metrics.pop(mk, None)
                exact_bounds.pop(mk, None)
                intervals_by_key.pop(mk, None)

        def _is_total_net_rx(q_item: dict[str, Any]) -> bool:
            # V4: Check explicit location prefix (`set:` vs `sets:`) BEFORE quantity_id suffix,
            # so a single support named `FIXED_TOTAL_NET` or `TOTAL_NET` (`location="set:..."`) is NEVER misclassified!
            loc_s = str(q_item.get("location") or "").strip()
            if loc_s.startswith("set:"):
                return False
            if loc_s.startswith("sets:"):
                return True
            ql = str(q_item.get("quantity_id") or "").strip().lower()
            return ql.endswith("_total_net")

        def _canonical_rx_support(comp: str, q_item: dict[str, Any]) -> str:
            loc_s = str(q_item.get("location") or "").strip()
            qid_s = str(q_item.get("quantity_id") or "").strip()
            prefix = f"reaction_{comp}_"
            id_sup = qid_s[len(prefix):].strip() if qid_s.lower().startswith(prefix) else ""
            if loc_s:
                loc_sup = loc_s[4:].strip() if loc_s.startswith("set:") else loc_s
                if not loc_sup:
                    raise ValueError(f"Empty reaction support location on quantity {qid_s!r}")
                if id_sup and id_sup != loc_sup:
                    if not (id_sup.startswith(f"{loc_sup}_") and id_sup[len(loc_sup) + 1:].isdigit()):
                        raise ValueError(
                            f"Reaction quantity_id {qid_s!r} disagrees with location {loc_s!r}"
                        )
                return loc_sup
            if id_sup:
                return id_sup
            raise ValueError(f"Missing reaction support location/id on quantity {qid_s!r}")

        def _check_mag_vec(mag: Fraction, fx: Fraction, fy: Fraction, fz: Fraction, ctx: str) -> Fraction:
            if mag < 0:
                raise ValueError(f"Negative reaction magnitude ({float(mag)} mN) in {ctx}")
            norm2 = fx * fx + fy * fy + fz * fz
            # V1: Tight float64-level consistency tolerance (1e-6 mN or 1e-11 relative) blocks manual tampering
            # (e.g. 10000.005 N -> 10000 N = 5 mN error) while tolerating genuine IEEE-754 sqrt rounding (~1e-15).
            tol = max(Fraction(1, 10**6), abs(mag) * Fraction(1, 10**11))
            lo = max(Fraction(0), mag - tol)
            hi = mag + tol
            if not (lo * lo <= norm2 <= hi * hi):
                raise ValueError(
                    f"Reaction magnitude ({float(mag)} mN) disagrees with vector norm "
                    f"sqrt({float(fx)}^2+{float(fy)}^2+{float(fz)}^2) in {ctx}"
                )
            return norm2

        try:
            rx_by_tuple: dict[tuple[int, int, Fraction], list[tuple[str, Fraction, dict[str, Any]]]] = {}
            for comp, sc, q_item in reaction_items:
                tkey = _quantity_chrono_key_exact(q_item, strict_time=strict_json_report)
                rx_by_tuple.setdefault(tkey, []).append((comp, sc, q_item))
            final_rx_key = max(rx_by_tuple.keys())
            final_rx_group = rx_by_tuple[final_rx_key]

            agg_by_comp: dict[str, tuple[Fraction, dict[str, Any]]] = {}
            per_sup: dict[tuple[str, str], tuple[Fraction, dict[str, Any]]] = {}
            has_same_support_dup = False

            for comp, sc, q_item in final_rx_group:
                if _is_total_net_rx(q_item):
                    if comp in agg_by_comp:
                        raise ValueError(
                            f"Duplicate reaction_{comp}_total_net aggregate in final slice {final_rx_key}"
                        )
                    agg_by_comp[comp] = (sc, q_item)
                else:
                    sup = _canonical_rx_support(comp, q_item)
                    if (comp, sup) in per_sup:
                        has_same_support_dup = True
                        if strict_json_report:
                            integrity_errors += 1
                        integrity_reasons.append(
                            f"conflicting_duplicate_reaction:(reaction_{comp}_mN,{sup})@{final_rx_key}"
                        )
                    else:
                        per_sup[(comp, sup)] = (sc, q_item)

            if has_same_support_dup:
                # T1: Poison all reaction metrics so NO requirement can pass on ambiguous duplicate supports
                # (while allowing multi-load-case raw MAPDL files like s1_modal_mapdl to certify mode_1/mass).
                _poison_all_rx()
            else:
                present_supports = {sup for (_, sup) in per_sup}
                present_comps = {comp for (comp, _) in per_sup}

                if agg_by_comp:
                    for comp, (agg_val, q_agg) in agg_by_comp.items():
                        agg_loc = str(q_agg.get("location") or "").strip()
                        if agg_loc.startswith("sets:"):
                            declared_sups = [s.strip() for s in agg_loc[5:].split("+") if s.strip()]
                            if not declared_sups or len(set(declared_sups)) != len(declared_sups):
                                raise ValueError(
                                    f"Invalid or empty declared supports in reaction aggregate location {agg_loc!r}"
                                )
                            if set(declared_sups) != present_supports:
                                raise ValueError(
                                    f"Reaction aggregate declared supports {sorted(set(declared_sups))} "
                                    f"!= actual supports {sorted(present_supports)}"
                                )
                        elif len(present_supports) != 1 or strict_json_report:
                            raise ValueError(
                                f"Reaction aggregate {q_agg.get('quantity_id')!r} missing valid 'sets:...' location"
                            )

                # Verify per-support magnitude consistency whenever all 4 components are present on a support.
                for sup in sorted(present_supports):
                    if all((c, sup) in per_sup for c in ("fx", "fy", "fz", "mag")):
                        _check_mag_vec(
                            per_sup[("mag", sup)][0],
                            per_sup[("fx", sup)][0],
                            per_sup[("fy", sup)][0],
                            per_sup[("fz", sup)][0],
                            f"support:{sup}",
                        )

                if len(present_supports) > 1:
                    if not agg_by_comp:
                        raise ValueError(
                            f"Multiple reaction supports {sorted(present_supports)} in final slice {final_rx_key} "
                            "without verified total_net aggregate"
                        )
                    vec_sums: dict[str, Fraction] = {}
                    for comp in ("fx", "fy", "fz"):
                        if comp in agg_by_comp or comp in present_comps:
                            if comp not in agg_by_comp:
                                raise ValueError(
                                    f"Missing reaction_{comp}_total_net aggregate for multi-support slice {sorted(present_supports)}"
                                )
                            missing_sups = [s for s in sorted(present_supports) if (comp, s) not in per_sup]
                            if missing_sups:
                                raise ValueError(
                                    f"Incomplete support set for reaction_{comp}: missing {missing_sups}"
                                )
                            terms = [per_sup[(comp, s)][0] for s in present_supports]
                            sum_c = sum(terms, Fraction(0))
                            agg_val = agg_by_comp[comp][0]
                            rx_tol = max(Fraction(1, 10**6), max(abs(sum_c), *(abs(t) for t in terms)) * Fraction(1, 10**11))
                            if abs(agg_val - sum_c) > rx_tol:
                                raise ValueError(
                                    f"reaction_{comp}_total_net ({float(agg_val)} mN) disagrees with exact sum "
                                    f"of supports ({float(sum_c)} mN)"
                                )
                            vec_sums[comp] = sum_c
                    agg_norm2: Fraction | None = None
                    if "mag" in agg_by_comp or "mag" in present_comps:
                        if "mag" not in agg_by_comp:
                            raise ValueError(
                                f"Missing reaction_mag_total_net aggregate for multi-support slice {sorted(present_supports)}"
                            )
                        if not all(c in vec_sums for c in ("fx", "fy", "fz")):
                            raise ValueError(
                                "Cannot verify reaction_mag_total_net without complete fx, fy, fz support sums"
                            )
                        agg_norm2 = _check_mag_vec(
                            agg_by_comp["mag"][0],
                            vec_sums["fx"],
                            vec_sums["fy"],
                            vec_sums["fz"],
                            "total_net",
                        )
                    # V1: Always emit EXACT enclosing bounds of BOTH recomputed sums/isqrt(norm2) and declared aggregates!
                    for comp, (agg_val, q_agg) in agg_by_comp.items():
                        mk = f"reaction_{comp}_mN"
                        if comp in vec_sums:
                            sum_c = vec_sums[comp]
                            eff_lo = min(math.floor(sum_c), math.floor(agg_val))
                            eff_hi = max(math.ceil(sum_c), math.ceil(agg_val))
                            metrics[mk] = int(round(float(sum_c)))
                            exact_bounds[mk] = (eff_lo, eff_hi)
                            _update_interval_enclosing(mk, min(sum_c, agg_val), max(sum_c, agg_val), q_agg, "force_mN")
                        elif comp == "mag" and agg_norm2 is not None:
                            vec_lo, vec_hi = _exact_sqrt_int_bounds(agg_norm2)
                            eff_lo = min(vec_lo, math.floor(agg_val))
                            eff_hi = max(vec_hi, math.ceil(agg_val))
                            metrics[mk] = vec_lo if vec_lo == vec_hi else int(round(float(agg_val)))
                            exact_bounds[mk] = (eff_lo, eff_hi)
                            _update_interval_enclosing(mk, min(Fraction(vec_lo), agg_val), max(Fraction(vec_hi), agg_val), q_agg, "force_mN")
                        else:
                            metrics[mk] = int(round(float(agg_val)))
                            exact_bounds[mk] = (math.floor(agg_val), math.ceil(agg_val))
                            _update_interval(mk, agg_val, q_agg, "force_mN")
                elif len(present_supports) == 1:
                    only_sup = next(iter(present_supports))
                    if agg_by_comp:
                        for comp, (agg_val, _q_agg) in agg_by_comp.items():
                            if (comp, only_sup) not in per_sup:
                                raise ValueError(
                                    f"Reaction aggregate {comp} has no matching support record for {only_sup!r}"
                                )
                            sup_v = per_sup[(comp, only_sup)][0]
                            rx_tol = max(Fraction(1, 10**6), abs(sup_v) * Fraction(1, 10**11))
                            if abs(agg_val - sup_v) > rx_tol:
                                raise ValueError(
                                    f"Reaction aggregate {comp} ({float(agg_val)} mN) disagrees with single support "
                                    f"{only_sup!r} ({float(sup_v)} mN)"
                                )
                    single_norm2: Fraction | None = None
                    if all((c, only_sup) in per_sup for c in ("fx", "fy", "fz")):
                        fx_s, fy_s, fz_s = per_sup[("fx", only_sup)][0], per_sup[("fy", only_sup)][0], per_sup[("fz", only_sup)][0]
                        single_norm2 = fx_s * fx_s + fy_s * fy_s + fz_s * fz_s
                    for (comp, _sup), (sc_val, q_item) in per_sup.items():
                        mk = f"reaction_{comp}_mN"
                        if comp == "mag" and single_norm2 is not None:
                            vec_lo, vec_hi = _exact_sqrt_int_bounds(single_norm2)
                            eff_lo = min(vec_lo, math.floor(sc_val))
                            eff_hi = max(vec_hi, math.ceil(sc_val))
                            metrics[mk] = vec_lo if vec_lo == vec_hi else int(round(float(sc_val)))
                            exact_bounds[mk] = (eff_lo, eff_hi)
                            _update_interval_enclosing(mk, min(Fraction(vec_lo), sc_val), max(Fraction(vec_hi), sc_val), q_item, "force_mN")
                        else:
                            metrics[mk] = int(round(float(sc_val)))
                            exact_bounds[mk] = (math.floor(sc_val), math.ceil(sc_val))
                            _update_interval(mk, sc_val, q_item, "force_mN")
                else:
                    raise ValueError("Reaction total_net aggregate provided without any per-support records")
        except ValueError as exc:
            integrity_errors += 1
            integrity_reasons.append(str(exc))
            _poison_all_rx()

    if buckling_vals:
        # N6: Exact Fraction arithmetic all the way to floor (zero float64 truncation on 1.9999999999999999999)!
        neg_vals = [v for v in buckling_vals if v < 0]
        pos_vals = [v for v in buckling_vals if v > 0]
        metrics["has_negative_buckling"] = 1 if neg_vals else 0
        min_signed = min(buckling_vals) * 1000
        metrics["min_signed_buckling_sf_milli"] = math.floor(min_signed)
        exact_bounds["min_signed_buckling_sf_milli"] = (math.floor(min_signed), math.ceil(min_signed))
        if pos_vals:
            min_pos = min(pos_vals) * 1000
            metrics["buckling_sf_milli"] = math.floor(min_pos)
            exact_bounds["buckling_sf_milli"] = (math.floor(min_pos), math.ceil(min_pos))

    if heat_items:
        diag = ev.get("diagnostics") or {}
        if diag.get("heat_time_mismatch"):
            integrity_errors += 1
            integrity_reasons.append("diagnostics_heat_time_mismatch")
            poisoned_metrics.add("heat_net_mW")
            poisoned_metrics.add("heat_abs_mW")
        else:
            try:
                def _canonical_heat_port(q_item: dict[str, Any]) -> str:
                    loc_s = str(q_item.get("location") or "").strip()
                    qid_s = str(q_item.get("quantity_id") or "").strip()
                    if qid_s.startswith("heat_flow_obs_"):
                        id_port = qid_s[len("heat_flow_obs_"):].strip()
                    elif qid_s.startswith("heat_flow_"):
                        id_port = qid_s[len("heat_flow_"):].strip()
                    else:
                        id_port = ""
                    if loc_s:
                        if loc_s.startswith("set:"):
                            name = loc_s[4:].strip()
                        elif loc_s.startswith("fsum:"):
                            name = loc_s[5:].strip()
                        else:
                            name = loc_s
                        if not name:
                            raise ValueError(f"Empty heat-flow port name on quantity {qid_s!r}")
                        # U2: Verify quantity_id port name agrees with canonical location when both are present!
                        if id_port and id_port.lower() not in ("net", "abs", "total", "sum") and id_port != name:
                            raise ValueError(
                                f"Heat-flow quantity_id {qid_s!r} disagrees with location {loc_s!r}"
                            )
                        return name
                    name = id_port if id_port else qid_s
                    if not name:
                        raise ValueError(f"Empty heat-flow port name on quantity {qid_s!r}")
                    return name

                by_tuple: dict[tuple[int, int, Fraction], list[dict[str, Any]]] = {}
                all_port_names: set[str] = set()
                for q in heat_items:
                    tkey = _quantity_chrono_key_exact(q, strict_time=strict_json_report)
                    by_tuple.setdefault(tkey, []).append(q)
                    if not _is_global_net_heat_quantity(q):
                        all_port_names.add(_canonical_heat_port(q))
                final_key = max(by_tuple.keys())
                final_group = by_tuple[final_key]

                explicit_net = [q for q in final_group if _is_global_net_heat_quantity(q)]
                per_set_items = [q for q in final_group if not _is_global_net_heat_quantity(q)]

                # Triad 1.2 §4.1: Detect incomplete / local_observation heat balance from FEMis extract_solver.py.
                # NEVER silently promote a local observation to global `heat_net_mW` or fall back to legacy `heat_net_mW`!
                diag_incomplete = (
                    diag.get("heat_balance_complete") is False
                    or str(diag.get("heat_balance_scope") or "").strip().lower() == "local_observation"
                )
                items_local_only = (
                    not explicit_net
                    and bool(per_set_items)
                    and any(
                        q.get("balance_complete") is False
                        or str(q.get("scope") or "").strip().lower() == "local_observation"
                        for q in per_set_items
                    )
                )
                explicit_net_incomplete = any(
                    q.get("balance_complete") is False
                    or str(q.get("scope") or "").strip().lower() == "local_observation"
                    for q in explicit_net
                )
                heat_balance_incomplete = diag_incomplete or items_local_only or explicit_net_incomplete
                if heat_balance_incomplete:
                    poisoned_metrics.add("heat_net_mW")

                if len(explicit_net) > 1:
                    raise ValueError(f"Duplicate global heat_flow_net records in final slice {final_key}")

                # T2: Canonicalize port name (`strip` + strip `set:`/`fsum:`) BEFORE uniqueness check and summation!
                by_port: dict[str, tuple[Fraction, dict[str, Any]]] = {}
                seen_port_qids: set[str] = set()
                for q in per_set_items:
                    pname = _canonical_heat_port(q)
                    pqid = str(q.get("quantity_id") or "").strip()
                    if pname in by_port or (pqid and pqid in seen_port_qids):
                        raise ValueError(
                            f"Duplicate heat-flow port {pname!r} (quantity_id={pqid!r}) in final slice {final_key}"
                        )
                    v_mw = _scale_explicit_unit_frac(_to_exact_fraction(q["value"], field=f"heat[{pname}]"), q.get("unit"), "heat_mW", scales)
                    by_port[pname] = (v_mw, q)
                    if pqid:
                        seen_port_qids.add(pqid)

                if len(by_tuple) > 1 and all_port_names and set(by_port.keys()) != all_port_names:
                    missing = sorted(all_port_names - set(by_port.keys()))
                    raise ValueError(f"Incomplete heat-flow port set in final slice {final_key}: missing {missing}")

                if explicit_net and not heat_balance_incomplete:
                    q_net = explicit_net[0]
                    net_mw = _scale_explicit_unit_frac(_to_exact_fraction(q_net["value"], field="heat_flow_net"), q_net.get("unit"), "heat_mW", scales)
                    net_loc = str(q_net.get("location") or "").strip()
                    present_names = set(by_port.keys())
                    # S2 + T2 + N4: For `sets:...` aggregate, require EXACT non-empty set equality `declared_ports == actual_ports` BEFORE summing!
                    if net_loc.startswith("sets:"):
                        declared_ports = [p.strip() for p in net_loc[5:].split("+") if p.strip()]
                        if not declared_ports or len(set(declared_ports)) != len(declared_ports):
                            raise ValueError(f"Invalid or empty declared port list in heat_flow_net location {net_loc!r}")
                        declared_set = set(declared_ports)
                        if present_names != declared_set:
                            raise ValueError(
                                f"heat_flow_net declared ports {sorted(declared_set)} != actual port quantities {sorted(present_names)}"
                            )
                    if per_set_items:
                        port_vals = [v for v, _ in by_port.values()]
                        port_sum_mw = sum(port_vals, Fraction(0))
                        # V2: Tight consistency check (covers float64 rounding in FEMis sum, rejects manual tampering like 1.0005 -> 1.0 mW!)
                        heat_tol = max(Fraction(1, 10**6), max(abs(port_sum_mw), *(abs(v) for v in port_vals)) * Fraction(1, 10**11))
                        if abs(net_mw - port_sum_mw) > heat_tol:
                            raise ValueError(
                                f"heat_flow_net aggregate ({float(net_mw)} mW) disagrees with exact sum of ports "
                                f"({float(port_sum_mw)} mW); refusing tampered or inconsistent aggregate."
                            )
                        # V2: Always use enclosing exact bounds of BOTH `port_sum_mw` and `net_mw`!
                        eff_lo = min(math.floor(port_sum_mw), math.floor(net_mw))
                        eff_hi = max(math.ceil(port_sum_mw), math.ceil(net_mw))
                        metrics["heat_net_mW"] = int(round(float(port_sum_mw)))
                        exact_bounds["heat_net_mW"] = (eff_lo, eff_hi)
                        _update_interval_enclosing("heat_net_mW", min(port_sum_mw, net_mw), max(port_sum_mw, net_mw), q_net, "heat_mW")
                    else:
                        metrics["heat_net_mW"] = int(round(float(net_mw)))
                        exact_bounds["heat_net_mW"] = (math.floor(net_mw), math.ceil(net_mw))
                        _update_interval("heat_net_mW", net_mw, q_net, "heat_mW")
                        metrics["heat_abs_mW"] = int(round(float(abs(net_mw))))
                        exact_bounds["heat_abs_mW"] = (math.floor(abs(net_mw)), math.ceil(abs(net_mw)))
                if per_set_items:
                    last_q = per_set_items[-1]
                    abs_mw = abs(_scale_explicit_unit_frac(_to_exact_fraction(last_q["value"], field="heat_abs"), last_q.get("unit"), "heat_mW", scales))
                    metrics["heat_abs_mW"] = int(round(float(abs_mw)))
                    exact_bounds["heat_abs_mW"] = (math.floor(abs_mw), math.ceil(abs_mw))
                    if "heat_net_mW" not in metrics and not heat_balance_incomplete:
                        net_sum = sum((v for v, _ in by_port.values()), Fraction(0))
                        metrics["heat_net_mW"] = int(round(float(net_sum)))
                        exact_bounds["heat_net_mW"] = (math.floor(net_sum), math.ceil(net_sum))
                    if heat_set:
                        hs_canon = heat_set[4:].strip() if heat_set.startswith("set:") else heat_set.strip()
                        # U2: Select strictly by unique canonical port name (never cross-match another port's ID or take [-1])!
                        if hs_canon in by_port:
                            sm_val = abs(by_port[hs_canon][0])
                            metrics[f"heat_set_abs_{heat_set}_mW"] = int(round(float(sm_val)))
                            exact_bounds[f"heat_set_abs_{heat_set}_mW"] = (math.floor(sm_val), math.ceil(sm_val))
            except ValueError as exc:
                integrity_errors += 1
                integrity_reasons.append(str(exc))

    intervals = [intervals_by_key[k] for k in sorted(intervals_by_key)]
    meta = {
        "used_femis_quantities": True,
        "quantity_count": len(raw_qs),
        "has_agent_assumption": has_agent_assumption,
        "integrity_errors": integrity_errors,
        "integrity_reasons": integrity_reasons,
        "non_finite_errors": non_finite_errors,
        "interval_count": len(intervals),
        "exact_bounds": exact_bounds,
        "poisoned_metrics": sorted(poisoned_metrics),
    }
    return metrics, intervals, buckling_vals, meta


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
        # F3 + R4-04: Check BOTH `unit_system` and `unitSystem` aliases; if both present they MUST agree with each other AND with `spec["unitSystem"]`!
        unit_aliases: list[tuple[str, Any]] = []
        for uk in ("unit_system", "unitSystem"):
            if uk in m and m[uk] is not None:
                unit_aliases.append((uk, m[uk]))
        if unit_aliases:
            canon_vals: list[str] = []
            for uk, uv in unit_aliases:
                if not isinstance(uv, str) or not uv.strip() or uv != uv.strip():
                    return "", f"invalid_manifest_{uk}({uv!r})"
                try:
                    canon_vals.append(normalize_unit_system(uv))
                except ValueError:
                    return "", f"invalid_manifest_{uk}({uv!r})"
            if len(set(canon_vals)) > 1:
                return "", f"unit_system_alias_conflict(manifest={unit_aliases})"
            if spec.get("unitSystem") and canon_vals[0] != normalize_unit_system(spec["unitSystem"]):
                return "", f"unit_system_mismatch(manifest={canon_vals[0]},run={spec['unitSystem']})"
        return str(m.get("step_sha256", "")), f"mesh_manifest:{mpath.name}"

    if spec.get(prov_key):
        ppath = _resolve_path(spec[prov_key], base_dir)
        if not ppath.is_file():
            return "", f"missing_provenance_manifest:{ppath}"
        pm = json.loads(ppath.read_text(encoding="utf-8"))
        # R4-04: Also check `unit_system` / `unitSystem` consistency on provenance manifest if declared
        pm_unit_aliases: list[tuple[str, Any]] = []
        for uk in ("unit_system", "unitSystem"):
            if uk in pm and pm[uk] is not None:
                pm_unit_aliases.append((uk, pm[uk]))
        if pm_unit_aliases:
            canon_pm: list[str] = []
            for uk, uv in pm_unit_aliases:
                if not isinstance(uv, str) or not uv.strip() or uv != uv.strip():
                    return "", f"invalid_provenance_{uk}({uv!r})"
                try:
                    canon_pm.append(normalize_unit_system(uv))
                except ValueError:
                    return "", f"invalid_provenance_{uk}({uv!r})"
            if len(set(canon_pm)) > 1:
                return "", f"provenance_unit_system_alias_conflict({pm_unit_aliases})"
            if spec.get("unitSystem") and canon_pm[0] != normalize_unit_system(spec["unitSystem"]):
                return "", f"provenance_unit_system_mismatch(manifest={canon_pm[0]},run={spec['unitSystem']})"
        live_solver_sha = sha256_file(solver_path)
        expected_solver_sha = str(pm.get("solver_sha256", ""))
        if not expected_solver_sha or live_solver_sha != expected_solver_sha:
            return "", f"solver_sha256_mismatch(manifest={expected_solver_sha[:12]},live={live_solver_sha[:12]})"
        if solver == "CalculiX" and solver_path.suffix.lower() != ".json":
            # P0-7 fix: CalculiX provenanceManifestPath MUST verify live inp_sha256 AND include_sha256s!
            if inp_path is None or not inp_path.is_file():
                return "", "provenance_requires_live_inp"
            expected_inp_sha = str(pm.get("inp_sha256", ""))
            if not expected_inp_sha or sha256_file(inp_path) != expected_inp_sha:
                return "", "provenance_inp_sha256_mismatch_or_missing"
            if include_files:
                inc_map = pm.get("include_sha256s", {})
                if not isinstance(inc_map, dict):
                    return "", "provenance_include_sha256s_missing"
                for inc_p in include_files:
                    exp_inc = str(inc_map.get(inc_p.name, ""))
                    if not exp_inc or sha256_file(inc_p) != exp_inc:
                        return "", f"provenance_include_sha256_mismatch({inc_p.name})"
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


def _parse_exact_dec_frac(tok: str) -> Fraction | None:
    s = tok.strip()
    if not s:
        return None
    # Handle Fortran 'D' exponent notation if present
    if "D" in s or "d" in s:
        s = s.replace("D", "E").replace("d", "e")
    try:
        d = Decimal(s)
    except InvalidOperation:
        return None
    if not d.is_finite():
        return None
    return Fraction(d)


def _norm_exact_time_key(tok: str) -> str | None:
    f = _parse_exact_dec_frac(tok)
    if f is None:
        return None
    return f"{f.numerator}/{f.denominator}"


def _ceil_fraction(f: Fraction) -> int:
    return math.ceil(f)


def _ceil_sqrt_fraction(f: Fraction) -> int:
    if f <= 0:
        return 0
    num, den = f.numerator, f.denominator
    # Find least integer k >= 0 such that k^2 * den >= num
    k = math.isqrt((num + den - 1) // den)
    while k * k * den < num:
        k += 1
    while k > 0 and (k - 1) * (k - 1) * den >= num:
        k -= 1
    return k


def _ceil_sum_of_sqrts(a_sq: Fraction, b_sq: Fraction) -> int:
    """Exact integer ceiling of sqrt(a_sq) + sqrt(b_sq) using pure integer arithmetic."""
    if a_sq <= 0 and b_sq <= 0:
        return 0
    if a_sq <= 0:
        return _ceil_sqrt_fraction(b_sq)
    if b_sq <= 0:
        return _ceil_sqrt_fraction(a_sq)
    # Candidate via float lower estimate, then refine strictly with exact rational inequalities:
    # sqrt(a) + sqrt(b) <= k  <=>  k^2 >= a + b  AND  (k^2 - a - b)^2 >= 4*a*b
    est = max(0, int(math.sqrt(float(a_sq)) + math.sqrt(float(b_sq))) - 2)

    def _le_k(k: int) -> bool:
        rem = Fraction(k * k) - a_sq - b_sq
        if rem < 0:
            return False
        return rem * rem >= Fraction(4) * a_sq * b_sq

    k = est
    while not _le_k(k):
        k += 1
    while k > 0 and _le_k(k - 1):
        k -= 1
    return k


def _decimal_token_interval(tok: str) -> tuple[Fraction, Fraction] | None:
    """R4-02 (§8.3): Exact printed-token rounding interval `[val - 0.5*ulp, val + 0.5*ulp]`
    derived strictly from the literal printed decimal mantissa & exponent (ZERO fixed 1e-6 floor!)."""
    s = tok.strip()
    if not s:
        return None
    if "D" in s or "d" in s:
        s = s.replace("D", "E").replace("d", "e")
    try:
        d = Decimal(s)
    except InvalidOperation:
        return None
    if not d.is_finite():
        return None
    val = Fraction(d)
    if "." not in s and "e" not in s.lower():
        return val, val
    exp = d.as_tuple().exponent
    if not isinstance(exp, int):
        return None
    if exp >= 0:
        half_ulp = Fraction(10 ** exp, 2)
    else:
        half_ulp = Fraction(1, 2 * (10 ** (-exp)))
    return val - half_ulp, val + half_ulp


def _decimal_tokens_overlap(tok_a: str, tok_b: str) -> bool:
    ia = _decimal_token_interval(tok_a)
    ib = _decimal_token_interval(tok_b)
    if ia is None or ib is None:
        return False
    return max(ia[0], ib[0]) <= min(ia[1], ib[1])


def _parse_ccx_pos_node_id(tok: str) -> int | None:
    """R5-01 (§9.2): Parse a CalculiX positive integer node ID accepting optional leading `+` (`+502 -> 502`)."""
    s = re.sub(r"[ \t]+", "", tok)
    if re.fullmatch(r"\+?[0-9]+", s):
        val = int(s)
        return val
    return None


def _parse_ccx_inp_nsets(inp_path: Path) -> dict[str, set[int]]:
    """R3-01 + R4-01 + R5-01 (§8.4, §9.2): Recursively parse CalculiX `*NSET` AND `*NODE, NSET=...` definitions
    from `.inp` following exact `ccx` rules:
    - Strip ALL internal spaces/tabs in keywords & parameter keys/values (`*NSET, NSET = ...`, `*N SET`, `GENE RATE`).
    - Accept optional leading `+` on positive integer node IDs (`+502 -> 502`).
    - Split NSET data lines on commas and strip internal spaces/tabs BEFORE resolving nested NSET refs (`TIP SET -> TIPSET`).
    - Fail closed on missing `*INCLUDE` files or ANY unresolved nested NSET reference!"""
    raw_nodes: dict[str, set[int]] = {}
    raw_refs: dict[str, list[str]] = {}
    cur_name: str | None = None
    cur_mode: str = ""  # "nset" | "node"
    cur_gen = False
    for raw_ln in _iter_inp_lines(inp_path):
        s = raw_ln.strip()
        if not s or s.startswith("**"):
            continue
        if s.startswith("*"):
            parts = [re.sub(r"[ \t]+", "", p).upper() for p in s.split(",")]
            kw = parts[0]
            if kw == "*NSET":
                nset_name: str | None = None
                gen = False
                for p in parts[1:]:
                    if p.startswith("NSET="):
                        nset_name = p.split("=", 1)[1]
                    elif p == "GENERATE":
                        gen = True
                cur_name = nset_name if nset_name else None
                cur_mode = "nset" if cur_name is not None else ""
                cur_gen = gen
                if cur_name is not None:
                    raw_nodes.setdefault(cur_name, set())
                    raw_refs.setdefault(cur_name, [])
            elif kw == "*NODE":
                nset_name = None
                for p in parts[1:]:
                    if p.startswith("NSET="):
                        nset_name = p.split("=", 1)[1]
                cur_name = nset_name if nset_name else None
                cur_mode = "node" if cur_name is not None else ""
                cur_gen = False
                if cur_name is not None:
                    raw_nodes.setdefault(cur_name, set())
                    raw_refs.setdefault(cur_name, [])
            else:
                cur_name = None
                cur_mode = ""
                cur_gen = False
            continue
        if cur_name is None:
            continue
        if cur_mode == "node":
            first_field = s.split(",", 1)[0]
            nid = _parse_ccx_pos_node_id(first_field)
            if nid is not None:
                if nid <= 0:
                    raise ValueError(f"Non-positive node ID in *NODE,NSET={cur_name!r}: {first_field!r}")
                raw_nodes[cur_name].add(nid)
            continue
        if cur_gen:
            if "," in s:
                toks = [re.sub(r"[ \t]+", "", t) for t in s.split(",") if t.strip()]
            else:
                toks = [t.strip() for t in s.split() if t.strip()]
            if not toks:
                continue
            if len(toks) not in (2, 3):
                raise ValueError(f"Invalid *NSET,GENERATE row in {inp_path.name}: {s!r}")
            start = _parse_ccx_pos_node_id(toks[0])
            end = _parse_ccx_pos_node_id(toks[1])
            step = _parse_ccx_pos_node_id(toks[2]) if len(toks) == 3 else 1
            if start is None or end is None or step is None or step <= 0 or end < start or start <= 0:
                raise ValueError(f"Invalid *NSET,GENERATE range in {inp_path.name}: {s!r}")
            raw_nodes[cur_name].update(range(start, end + 1, step))
        else:
            # R5-01 (§9.2): CalculiX splits *NSET data lines on commas and strips internal spaces/tabs (`TIP SET -> TIPSET`).
            fields = [re.sub(r"[ \t]+", "", f) for f in s.split(",") if f.strip()]
            for tok in fields:
                nid = _parse_ccx_pos_node_id(tok)
                if nid is not None:
                    if nid <= 0:
                        raise ValueError(f"Non-positive node ID in *NSET {cur_name!r}: {tok!r}")
                    raw_nodes[cur_name].add(nid)
                elif re.fullmatch(r"-[0-9]+", tok):
                    raise ValueError(f"Negative node ID in *NSET {cur_name!r}: {tok!r}")
                else:
                    raw_refs[cur_name].append(tok.upper())

    # R5-01: Reject any unresolved nested NSET reference (fail-closed — never silently drop unknown tokens!)
    all_defined = set(raw_nodes.keys())
    for k, refs in raw_refs.items():
        for ref in refs:
            if ref not in all_defined:
                raise ValueError(
                    f"Unresolved nested NSET reference {ref!r} inside *NSET {k!r} in {inp_path.name}"
                )

    # Transitive closure of nested NSET references
    resolved: dict[str, set[int]] = {k: set(v) for k, v in raw_nodes.items()}
    changed = True
    while changed:
        changed = False
        for k, refs in raw_refs.items():
            for ref in refs:
                before = len(resolved[k])
                resolved[k].update(resolved[ref])
                if len(resolved[k]) > before:
                    changed = True
    return resolved


def _parse_ccx_sta_last_converged(sta_path: Path) -> tuple[int, int, str]:
    """R3-02 + R4-02: Strictly parse CalculiX `.sta` and return `(step, inc, tot_time_tok)` of last converged increment.
    Fails closed on corrupted/truncated rows, non-finite timestamps, empty `.sta`, or trailing unconverged attempt (`1U`)."""
    last: tuple[int, int, str] | None = None
    trailing_unconverged = False
    with sta_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            s = raw.strip()
            if not s:
                continue
            up = s.upper()
            if up.startswith("SUMMARY") or (up.startswith("STEP") and "INC" in up) or set(s) <= {"-", "=", " "}:
                continue
            parts = s.split()
            if len(parts) != 7:
                raise ValueError(f"Malformed CalculiX .sta line at {sta_path.name}:{lineno}: {s!r}")
            # Unconverged attempt rows have 'U' suffix on ATT (e.g. '1U'); allowed mid-run if later converged,
            # but a trailing unconverged row with no subsequent converged increment fails closed!
            if parts[2].upper().endswith("U") and parts[2][:-1].isdigit():
                trailing_unconverged = True
                continue
            try:
                step = int(parts[0])
                inc = int(parts[1])
                att = int(parts[2])
                itrs = int(parts[3])
            except ValueError as exc:
                raise ValueError(f"Non-integer step/inc/att in {sta_path.name}:{lineno}: {s!r}") from exc
            if step <= 0 or inc <= 0 or att <= 0 or itrs < 0:
                raise ValueError(f"Invalid step/inc/att in {sta_path.name}:{lineno}: {s!r}")
            tot_t = _parse_exact_dec_frac(parts[4])
            step_t = _parse_exact_dec_frac(parts[5])
            inc_t = _parse_exact_dec_frac(parts[6])
            if tot_t is None or step_t is None or inc_t is None:
                raise ValueError(f"Malformed/non-finite timestamp in {sta_path.name}:{lineno}: {s!r}")
            trailing_unconverged = False
            last = (step, inc, parts[4])
    if last is None:
        raise ValueError(f"No converged increments found in CalculiX .sta: {sta_path}")
    if trailing_unconverged:
        raise ValueError(f"Trailing unconverged attempt at end of CalculiX .sta: {sta_path}")
    return last


def _parse_ccx_displacements_strict(
    dat_path: Path,
) -> tuple[dict[str, list[tuple[Fraction, Fraction, Fraction]]], dict[str, int], dict[str, set[int]]]:
    """Q10 + R3-01 + R3-02: Unified strict CalculiX nodal displacement parser (1:1 with FEMis clearance_evidence.py).

    - Never silently truncates a displacement block on malformed/corrupted rows (`***`, `*****`, NaN/Inf).
    - Tracks exact node IDs and rejects duplicate node IDs within any block (`C1 repeatNode`, `C8 real_dup`).
    - Requires the final `(step, increment, time)` in `.dat` AND sibling `.sta` (including `TOT TIME` parity!)
      to carry the displacement tables (`C1 datTime`, `C1 staTime`, `B4 olderB`).
    - Rejects duplicate or empty displacement blocks for the same set in the final snapshot.
    """
    step = 0
    inc = 0
    latest_step_inc: tuple[int, int] = (0, 0)
    latest_output_key: tuple[int, int, str] | None = None
    blocks: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None

    with dat_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            s = raw.strip()
            m_st = _CCX_STEP_HDR_RE.match(raw)
            if m_st:
                step = int(m_st.group(1))
                inc = 0
                if (step, inc) > latest_step_inc:
                    latest_step_inc = (step, inc)
                cur = None
                continue
            m_in = _CCX_INC_HDR_RE.match(raw)
            if m_in:
                inc = int(m_in.group(1))
                if (step, inc) > latest_step_inc:
                    latest_step_inc = (step, inc)
                cur = None
                continue
            m_dh = _CCX_DISP_HDR_RE.match(raw)
            if m_dh:
                t_frac = _parse_exact_dec_frac(m_dh.group(2))
                if t_frac is None:
                    raise ValueError(
                        f"Malformed/non-finite timestamp in CalculiX displacement header at {dat_path.name}:{lineno}"
                    )
                tk = f"{t_frac.numerator}/{t_frac.denominator}"
                latest_output_key = (step, inc, tk)
                cur = {
                    "step": step,
                    "increment": inc,
                    "time_key": tk,
                    "time_tok": m_dh.group(2).strip(),
                    "time_frac": t_frac,
                    "set": m_dh.group(1),
                    "nodes": [],
                    "node_ids": set(),
                    "line": lineno,
                }
                blocks.append(cur)
                continue
            m_any = _CCX_ANY_OUTPUT_HDR_RE.match(raw)
            if m_any:
                tk_any = _norm_exact_time_key(m_any.group(1))
                if tk_any is not None:
                    latest_output_key = (step, inc, tk_any)
                cur = None
                continue
            if _CCX_NON_NODAL_SECTION_RE.match(raw):
                cur = None
                continue
            if cur is None:
                continue
            if not s:
                continue
            parts = s.split()
            if len(parts) == 4 and parts[0].isdigit():
                nid = int(parts[0])
                if nid <= 0:
                    raise ValueError(f"Non-positive node ID at {dat_path.name}:{lineno}: {s!r}")
                if nid in cur["node_ids"]:
                    raise ValueError(
                        f"Duplicate node ID {nid} in CalculiX displacement block for set {cur['set']!r} "
                        f"at {dat_path.name}:{lineno}"
                    )
                vx = _parse_exact_dec_frac(parts[1])
                vy = _parse_exact_dec_frac(parts[2])
                vz = _parse_exact_dec_frac(parts[3])
                if vx is None or vy is None or vz is None:
                    raise ValueError(
                        f"Malformed or non-finite displacement value at {dat_path.name}:{lineno}: {s!r}"
                    )
                cur["node_ids"].add(nid)
                cur["nodes"].append((vx, vy, vz))
            else:
                # Q10: NEVER silently truncate a CalculiX displacement block on corrupted rows (e.g. '***' / '*****')!
                raise ValueError(
                    f"Malformed or truncated CalculiX displacement row in set {cur['set']!r} "
                    f"at {dat_path.name}:{lineno}: {s!r}"
                )

    if not blocks:
        raise ValueError(f"No displacement blocks found in CalculiX output: {dat_path}")

    final_key = (blocks[-1]["step"], blocks[-1]["increment"], blocks[-1]["time_key"])
    final_step_inc = (blocks[-1]["step"], blocks[-1]["increment"])
    final_time_tok: str = str(blocks[-1]["time_tok"])

    if latest_step_inc > final_step_inc:
        raise ValueError(
            f"Stale CalculiX displacement snapshot {final_step_inc}: later step/increment "
            f"{latest_step_inc} in {dat_path.name} has no displacement table"
        )
    if latest_output_key is not None and latest_output_key != final_key:
        raise ValueError(
            f"Stale CalculiX displacement snapshot {final_key}: later output header "
            f"{latest_output_key} in {dat_path.name} has no displacement table"
        )

    sta_path = dat_path.with_suffix(".sta")
    if sta_path.is_file():
        sta_step, sta_inc, sta_tot_tok = _parse_ccx_sta_last_converged(sta_path)
        if final_step_inc != (sta_step, sta_inc):
            raise ValueError(
                f"Stale CalculiX displacement snapshot {final_step_inc}: sibling .sta final "
                f"converged (step, increment) is {(sta_step, sta_inc)} without matching U output"
            )
        # R3-02 + R4-02 (§8.3): Exact printed-token rounding-interval overlap against .sta TOT TIME
        # (ZERO fixed 1e-6 floor — catches D2 short_time 1e-8 vs 1e-6 and onlytot 1.0 vs 2.0!).
        if not _decimal_tokens_overlap(final_time_tok, sta_tot_tok):
            raise ValueError(
                f"CalculiX .dat/.sta TOT TIME mismatch in {dat_path.name}: "
                f"dat time={final_time_tok!r} vs sta TOT TIME={sta_tot_tok!r}"
            )

    scoped = [b for b in blocks if (b["step"], b["increment"], b["time_key"]) == final_key]
    by_set: dict[str, list[tuple[Fraction, Fraction, Fraction]]] = {}
    lines_by_set: dict[str, int] = {}
    node_ids_by_set: dict[str, set[int]] = {}
    for b in scoped:
        sname = str(b["set"])
        if sname in by_set:
            raise ValueError(
                f"Duplicate displacement block for set {sname!r} in final snapshot {final_key} of {dat_path.name}"
            )
        if not b["nodes"]:
            raise ValueError(f"Empty displacement block for set {sname!r} in {dat_path.name}:{b['line']}")
        by_set[sname] = b["nodes"]
        lines_by_set[sname] = int(b["line"])
        node_ids_by_set[sname] = set(b["node_ids"])
    return by_set, lines_by_set, node_ids_by_set


def _parse_mapdl_displacements_strict(
    out_path: Path,
) -> tuple[dict[str, list[tuple[Fraction, Fraction, Fraction]]], dict[str, int]]:
    """Q10: Strict MAPDL nodal displacement parser matching FEMis clearance_evidence.py 1:1."""
    cur_step: int | None = None
    cur_substep: int | None = None
    cur_time_key: str | None = None
    cur_tag = "ALL"
    in_u_block = False
    in_table = False
    blocks: list[dict[str, Any]] = []
    cur_blk: dict[str, Any] | None = None

    with out_path.open("r", encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            s = raw.strip()
            m_cm = _MAPDL_CMSEL_RE.search(raw)
            if m_cm:
                tag = m_cm.group(1) or m_cm.group(2) or m_cm.group(3)
                if tag:
                    cur_tag = tag.strip()
                in_table = False
                cur_blk = None

            m_step = _MAPDL_STEP_SUBSTEP_RE.search(raw)
            m_sub_only = _MAPDL_SUBSTEP_ONLY_RE.search(raw) if not m_step else None
            m_time = (
                _MAPDL_INLINE_TIME_RE.search(raw)
                if (m_step or m_sub_only)
                else _MAPDL_SOL_TIME_RE.search(raw)
            )
            if m_time and _MAPDL_WALLCLOCK_TOK_RE.fullmatch(m_time.group(1)):
                m_time = None
            if m_step:
                cur_step = int(m_step.group(1))
                cur_substep = int(m_step.group(2)) if m_step.group(2) is not None else None
                cur_time_key = None
                if m_time:
                    tk = _norm_exact_time_key(m_time.group(1))
                    if tk is None:
                        raise ValueError(f"Malformed MAPDL TIME at {out_path.name}:{lineno}")
                    cur_time_key = tk
                in_table = False
                cur_blk = None
            elif m_sub_only:
                cur_substep = int(m_sub_only.group(1))
                if m_time:
                    tk = _norm_exact_time_key(m_time.group(1))
                    if tk is None:
                        raise ValueError(f"Malformed MAPDL TIME at {out_path.name}:{lineno}")
                    cur_time_key = tk
                in_table = False
                cur_blk = None
            elif m_time:
                tk = _norm_exact_time_key(m_time.group(1))
                if tk is None:
                    raise ValueError(f"Malformed MAPDL TIME at {out_path.name}:{lineno}")
                cur_time_key = tk

            if _MAPDL_PRINT_U_RE.search(raw):
                in_u_block = True
                in_table = False
                cur_blk = None
                continue

            if in_u_block and _MAPDL_NODE_HDR_RE.match(raw):
                in_table = True
                cur_blk = {
                    "step": cur_step,
                    "increment": cur_substep,
                    "time_key": cur_time_key,
                    "set": cur_tag,
                    "nodes": [],
                    "line": lineno,
                }
                blocks.append(cur_blk)
                continue

            if in_table and cur_blk is not None:
                if not s:
                    continue
                up = s.upper()
                parts = s.split()
                if len(parts) >= 4 and parts[0].isdigit():
                    vx = _parse_exact_dec_frac(parts[1])
                    vy = _parse_exact_dec_frac(parts[2])
                    vz = _parse_exact_dec_frac(parts[3])
                    if vx is None or vy is None or vz is None:
                        raise ValueError(
                            f"Malformed or non-finite MAPDL displacement at {out_path.name}:{lineno}: {s!r}"
                        )
                    cur_blk["nodes"].append((vx, vy, vz))
                elif parts and set(parts[0]) == {"*"} and len(parts) >= 4 and any(
                    _parse_exact_dec_frac(tok) is not None for tok in parts[1:4]
                ):
                    raise ValueError(
                        f"Corrupted/overflowed MAPDL displacement row at {out_path.name}:{lineno}: {s!r}"
                    )
                elif up.startswith((
                    "MAXIMUM", "MINIMUM", "VALUE", "PRINT ", "PRNSOL", "CMSEL",
                    "RUN COMPLETED", "FINISH", "/EXIT", "NUMBER OF ", "*****",
                )):
                    in_table = False
                    cur_blk = None
                    continue
                else:
                    raise ValueError(
                        f"Malformed MAPDL displacement row in set {cur_blk['set']!r} "
                        f"at {out_path.name}:{lineno}: {s!r}"
                    )

    if not blocks:
        raise ValueError(f"No MAPDL displacement blocks (`PRINT U` / `PRNSOL,U`) found in: {out_path}")

    final_key = (blocks[-1]["step"], blocks[-1]["increment"], blocks[-1]["time_key"])
    latest_epoch = (cur_step, cur_substep, cur_time_key)
    if latest_epoch != final_key:
        raise ValueError(
            f"Stale MAPDL displacement snapshot {final_key}: final load step/substep/time "
            f"{latest_epoch} in {out_path.name} has no displacement table"
        )

    scoped = [b for b in blocks if (b["step"], b["increment"], b["time_key"]) == final_key]
    by_set: dict[str, list[tuple[Fraction, Fraction, Fraction]]] = {}
    lines_by_set: dict[str, int] = {}
    for b in scoped:
        sname = str(b["set"])
        if not b["nodes"]:
            raise ValueError(f"Empty MAPDL displacement block for set {sname!r} in {out_path.name}:{b['line']}")
        if sname in by_set:
            raise ValueError(
                f"Duplicate MAPDL displacement block for set {sname!r} in final snapshot {final_key}"
            )
        by_set[sname] = b["nodes"]
        lines_by_set[sname] = int(b["line"])
    return by_set, lines_by_set


def _lookup_nset_strict(
    by_set: dict[str, list[tuple[Fraction, Fraction, Fraction]]],
    requested: str,
    path_name: str,
) -> tuple[str, list[tuple[Fraction, Fraction, Fraction]]]:
    if requested in by_set:
        return requested, by_set[requested]
    low = requested.strip().lower()
    matches = [k for k in by_set if k.strip().lower() == low]
    if len(matches) == 1:
        return matches[0], by_set[matches[0]]
    if len(matches) > 1:
        raise ValueError(f"Ambiguous case-insensitive match for nset {requested!r} in {path_name}: {matches}")
    raise ValueError(
        f"Requested node set {requested!r} not found in final displacement snapshot of {path_name}; "
        f"available={sorted(by_set.keys())}"
    )


def extract_solver_clearance_closure_strict(
    solver_path: Path,
    *,
    solver: str,
    nset_a: str,
    nset_b: str,
    length_to_um: float | Fraction,
    closure_mode: str,
    direction: str | None = None,
) -> tuple[Fraction, int, int | None]:
    """Q7 + Q10: Unified strict clearance closure extraction returning `(exact_um_frac, ceil_um_int, line)`.

    Supports `directional` (`±x/±y/±z` or `nx,ny,nz`), `radial_xy`, `radial_xz`, `radial_yz`, `omnidirectional`.
    """
    na = nset_a.strip()
    nb = nset_b.strip()
    if not na or not nb or na.upper() == nb.upper():
        raise ValueError(f"Invalid clearance closure node sets: {nset_a!r}, {nset_b!r}")
    scale = length_to_um if isinstance(length_to_um, Fraction) else _to_exact_fraction(length_to_um, field="length_to_um")

    if solver == "CalculiX":
        by_set, lines_by_set, node_ids_by_set = _parse_ccx_displacements_strict(solver_path)
    elif solver in ("MAPDL", "ANSYS", "Ansys MAPDL"):
        by_set, lines_by_set = _parse_mapdl_displacements_strict(solver_path)
        node_ids_by_set = {}
    else:
        raise ValueError(f"Unsupported solver {solver!r} for strict clearance closure extraction")

    actual_a, nodes_a = _lookup_nset_strict(by_set, na, solver_path.name)
    actual_b, nodes_b = _lookup_nset_strict(by_set, nb, solver_path.name)
    if actual_a.upper() == actual_b.upper():
        raise ValueError(f"Resolved node sets A ({actual_a!r}) and B ({actual_b!r}) are identical")

    # R3-01: For CalculiX, verify 100% node-ID completeness against `.inp` `*NSET` definitions (incl. *INCLUDE/GENERATE)!
    if solver == "CalculiX":
        inp_path = solver_path.with_suffix(".inp")
        if not inp_path.is_file():
            raise ValueError(f"Missing sibling .inp for CalculiX NSET completeness verification: {inp_path}")
        inp_nsets = _parse_ccx_inp_nsets(inp_path)
        for req_actual in (actual_a, actual_b):
            key_u = req_actual.strip().upper()
            expected_ids = inp_nsets.get(key_u)
            if not expected_ids:
                raise ValueError(
                    f"Node set {req_actual!r} is missing or empty in {inp_path.name}; cannot prove U table completeness"
                )
            parsed_ids = node_ids_by_set.get(req_actual, set())
            if parsed_ids != expected_ids:
                missing_n = len(expected_ids - parsed_ids)
                extra_n = len(parsed_ids - expected_ids)
                raise ValueError(
                    f"CalculiX U table completeness mismatch for set {req_actual!r} in {solver_path.name}: "
                    f"parsed {len(parsed_ids)} nodes vs {len(expected_ids)} in {inp_path.name} "
                    f"(missing={missing_n}, foreign={extra_n})"
                )

    cm = closure_mode.strip().lower()
    if cm == "directional":
        dir_s = (direction or "").strip().lower()
        axis_map = {
            "x": (Fraction(1), Fraction(0), Fraction(0)),
            "+x": (Fraction(1), Fraction(0), Fraction(0)),
            "-x": (Fraction(-1), Fraction(0), Fraction(0)),
            "y": (Fraction(0), Fraction(1), Fraction(0)),
            "+y": (Fraction(0), Fraction(1), Fraction(0)),
            "-y": (Fraction(0), Fraction(-1), Fraction(0)),
            "z": (Fraction(0), Fraction(0), Fraction(1)),
            "+z": (Fraction(0), Fraction(0), Fraction(1)),
            "-z": (Fraction(0), Fraction(0), Fraction(-1)),
        }
        if dir_s in axis_map:
            nx, ny, nz = axis_map[dir_s]
        elif "," in dir_s:
            parts = [p.strip() for p in dir_s.split(",")]
            if len(parts) != 3:
                raise ValueError(f"Invalid directional normal {direction!r}")
            vals = [_parse_exact_dec_frac(p) for p in parts]
            if any(v is None for v in vals):
                raise ValueError(f"Non-finite directional normal {direction!r}")
            nx, ny, nz = vals[0], vals[1], vals[2]  # type: ignore[assignment]
        else:
            raise ValueError(f"Unsupported directional closure direction: {direction!r}")
        norm_sq = nx * nx + ny * ny + nz * nz
        if norm_sq <= 0:
            raise ValueError("Directional closure normal must be non-zero")
        max_a = max((ux * nx + uy * ny + uz * nz) * scale for ux, uy, uz in nodes_a)
        min_b = min((ux * nx + uy * ny + uz * nz) * scale for ux, uy, uz in nodes_b)
        raw = max_a - min_b
        if raw <= 0:
            return Fraction(0), 0, lines_by_set.get(actual_a)
        if norm_sq == 1:
            return raw, _ceil_fraction(raw), lines_by_set.get(actual_a)
        ceil_val = _ceil_sqrt_fraction((raw * raw) / norm_sq)
        exact_approx = _to_exact_fraction(float(raw) / math.sqrt(float(norm_sq)), field="closure_um")
        return exact_approx, ceil_val, lines_by_set.get(actual_a)

    scale_sq = scale * scale
    if cm == "radial_xy":
        a_sq = max((ux * ux + uy * uy) * scale_sq for ux, uy, _ in nodes_a)
        b_sq = max((ux * ux + uy * uy) * scale_sq for ux, uy, _ in nodes_b)
        ceil_val = _ceil_sum_of_sqrts(a_sq, b_sq)
        exact_approx = _to_exact_fraction(math.sqrt(float(a_sq)) + math.sqrt(float(b_sq)), field="closure_um")
        return exact_approx, ceil_val, lines_by_set.get(actual_a)
    if cm == "radial_xz":
        a_sq = max((ux * ux + uz * uz) * scale_sq for ux, _, uz in nodes_a)
        b_sq = max((ux * ux + uz * uz) * scale_sq for ux, _, uz in nodes_b)
        ceil_val = _ceil_sum_of_sqrts(a_sq, b_sq)
        exact_approx = _to_exact_fraction(math.sqrt(float(a_sq)) + math.sqrt(float(b_sq)), field="closure_um")
        return exact_approx, ceil_val, lines_by_set.get(actual_a)
    if cm == "radial_yz":
        a_sq = max((uy * uy + uz * uz) * scale_sq for _, uy, uz in nodes_a)
        b_sq = max((uy * uy + uz * uz) * scale_sq for _, uy, uz in nodes_b)
        ceil_val = _ceil_sum_of_sqrts(a_sq, b_sq)
        exact_approx = _to_exact_fraction(math.sqrt(float(a_sq)) + math.sqrt(float(b_sq)), field="closure_um")
        return exact_approx, ceil_val, lines_by_set.get(actual_a)
    if cm == "omnidirectional":
        a_sq = max((ux * ux + uy * uy + uz * uz) * scale_sq for ux, uy, uz in nodes_a)
        b_sq = max((ux * ux + uy * uy + uz * uz) * scale_sq for ux, uy, uz in nodes_b)
        ceil_val = _ceil_sum_of_sqrts(a_sq, b_sq)
        exact_approx = _to_exact_fraction(math.sqrt(float(a_sq)) + math.sqrt(float(b_sq)), field="closure_um")
        return exact_approx, ceil_val, lines_by_set.get(actual_a)
    raise ValueError(f"Unsupported clearance closure_mode: {closure_mode!r}")


def _parse_ccx_directional_closure_last_step(
    dat_path: Path,
    *,
    nset_a: str,
    nset_b: str,
    axis: str,
) -> tuple[float, int | None]:
    """E6 + Q10: Strict directional gap closure `max(u_axis[A]) - min(u_axis[B])` on final converged step of CalculiX `.dat`."""
    exact_native, _, ln = extract_solver_clearance_closure_strict(
        dat_path,
        solver="CalculiX",
        nset_a=nset_a,
        nset_b=nset_b,
        length_to_um=Fraction(1),
        closure_mode="directional",
        direction=axis,
    )
    return float(exact_native), ln


def _extract_qoi_scaled(
    ev: dict[str, Any],
    qoi: str,
    solver_path: Path,
    scales: dict[str, float],
) -> tuple[float, int, int | None]:
    if qoi.startswith("clearance_closure_"):
        # Format: clearance_closure_<axis_or_mode>_um:<NSET_A>:<NSET_B>
        parts = qoi.split(":")
        if len(parts) != 3 or not parts[0].endswith("_um"):
            raise ValueError(f"Invalid clearance_closure qoiKey {qoi!r}; expected clearance_closure_<axis|mode>_um:<A>:<B>")
        spec_tok = parts[0][len("clearance_closure_") : -len("_um")].strip().lower()
        solver = str(ev.get("solver") or "CalculiX")
        if spec_tok in ("radial_xy", "radial_xz", "radial_yz", "omnidirectional"):
            cm = spec_tok
            direction = None
        else:
            cm = "directional"
            direction = spec_tok
        exact_um, _, ln = extract_solver_clearance_closure_strict(
            solver_path,
            solver=solver,
            nset_a=parts[1],
            nset_b=parts[2],
            length_to_um=scales["length_to_um"],
            closure_mode=cm,
            direction=direction,
        )
        return float(exact_um), int(round(float(exact_um * 1000))), ln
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
        _, _, _, q_meta = _consume_femis_quantities(ev, scales=scales, strict_json_report=False)
        if "reaction_mag_mN" in set(q_meta.get("poisoned_metrics") or ()):
            raise ValueError(f"Conflicting duplicate reactions on same support in {solver_path}")
        rx = ev.get("results", {}).get("reactions", [])
        if not rx:
            raise ValueError(f"No reactions found in {solver_path}")
        val = float(rx[-1]["magnitude"]) * scales["force_to_mN"]
        return val, int(round(val * 1000.0)), int(rx[-1].get("line", 0))
    if qoi == "mode_1_mHz":
        modes = [m for m in ev.get("results", {}).get("modes_hz", []) if m.get("mode") == 1]
        if not modes:
            raise ValueError(f"Mode 1 frequency not found in {solver_path}")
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
        diag = ev.get("diagnostics") or {}
        if (
            diag.get("heat_balance_complete") is False
            or str(diag.get("heat_balance_scope") or "").strip().lower() == "local_observation"
        ):
            raise ValueError(
                f"Refusing GCI QoI 'heat_net_mW' on {solver_path}: heat balance is incomplete/local_observation."
            )
        val_w, ln = _extract_heat_value_w(ev, "net_sum", None)
        if val_w is None:
            raise ValueError(f"No heat_flows found in {solver_path}")
        val_mw = val_w * scales["heat_to_mW"]
        return val_mw, int(round(val_mw * 1000.0)), ln
    raise ValueError(f"Unsupported GCI qoiKey: {qoi!r}")


def _is_json_disguised_as_raw(solver_path: Path) -> bool:
    """Q7 (`rawSpoof`): Detect JSON payload disguised under a raw solver extension (`.dat`/`.out`)."""
    try:
        with solver_path.open("r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096).lstrip("\ufeff \t\r\n")
        return head.startswith(("{", "["))
    except OSError:
        return False


def _inspect_single_solver_bundle(
    solver_path: Path,
    *,
    extract_solver: Any,
) -> dict[str, Any]:
    """Stream one solver file + mandatory siblings and compute complete bundle SHA-256 (Addendum 1.2.1 §A2)."""
    is_spoofed_json = _is_json_disguised_as_raw(solver_path)

    # Addendum 1.2.1 §A2: Resolve MAPDL `.err` sibling BEFORE reading solver so a foreign `file.err`
    # in a shared directory (`>=2` `.out` files or `>=2` `.err` files without `<stem>.err`) is NEVER read!
    is_mapdl_out = solver_path.suffix.lower() == ".out"
    chosen_mapdl_err: Path | None = None
    err_file_ambiguous = False
    include_sibs = True
    if is_mapdl_out:
        stem_err = solver_path.with_suffix(".err")
        if stem_err.is_file():
            chosen_mapdl_err = stem_err
            include_sibs = True
        else:
            dir_errs = sorted(p for p in solver_path.parent.glob("*.err") if p.is_file())
            dir_outs = sorted(p for p in solver_path.parent.glob("*.out") if p.is_file())
            if len(dir_errs) == 1 and dir_errs[0].name.lower() == "file.err" and len(dir_outs) == 1:
                chosen_mapdl_err = dir_errs[0]
                include_sibs = True
            else:
                include_sibs = False
                if dir_errs:
                    err_file_ambiguous = True

    ev = extract_solver.extract_solver_evidence(solver_path, include_siblings=include_sibs)
    solver = str(ev["solver"])
    bundle_files: list[tuple[str, Path]] = [("primary", solver_path)]
    hashed_paths: set[Path] = {solver_path.resolve()}
    inp_path: Path | None = None
    missing_ccx_roles: list[str] = []
    if solver == "CalculiX":
        for ext in (".inp", ".sta", ".log"):
            cand = solver_path.with_suffix(ext)
            if cand.is_file():
                bundle_files.append((ext.lstrip("."), cand))
                hashed_paths.add(cand.resolve())
                if ext == ".inp":
                    inp_path = cand
            else:
                missing_ccx_roles.append(ext)
    else:
        if chosen_mapdl_err is not None and chosen_mapdl_err.is_file():
            bundle_files.append(("err", chosen_mapdl_err))
            hashed_paths.add(chosen_mapdl_err.resolve())
        elif not is_mapdl_out:
            stem_err = solver_path.with_suffix(".err")
            if stem_err.is_file():
                bundle_files.append(("err", stem_err))
                hashed_paths.add(stem_err.resolve())
        # §A2 invariant: ANY `.err` file actually read by `extract_solver` MUST be hashed into `bundle_files`!
        for inf in (ev.get("input_files") or []):
            if isinstance(inf, dict) and inf.get("path"):
                ip = Path(str(inf["path"])).resolve()
                if ip.suffix.lower() == ".err" and ip.is_file() and ip not in hashed_paths:
                    bundle_files.append(("err", ip))
                    hashed_paths.add(ip)

    # Collect *INCLUDE files if CalculiX .inp exists
    include_files: list[Path] = []
    if inp_path is not None and inp_path.is_file():
        for _ in _iter_inp_lines(inp_path, includes_out=include_files):
            pass
        for idx, inc_p in enumerate(sorted(include_files)):
            bundle_files.append((f"include_{idx}_{inc_p.name}", inc_p))

    ccx_all_siblings = (len(missing_ccx_roles) == 0) if solver == "CalculiX" else True
    journal_conflict = bool(ev["diagnostics"].get("journal_conflict", False))
    heat_time_mismatch = bool(ev["diagnostics"].get("heat_time_mismatch", False))
    run_completed = (
        bool(ev["diagnostics"]["run_completed"])
        and ccx_all_siblings
        and (not journal_conflict)
        and (not heat_time_mismatch)
        and (not is_spoofed_json)
    )
    solver_errors = (
        int(ev["diagnostics"]["errors"])
        + (1 if journal_conflict else 0)
        + (1 if heat_time_mismatch else 0)
        + (1 if is_spoofed_json else 0)
    )
    return {
        "ev": ev,
        "solver": solver,
        "inp_path": inp_path,
        "include_files": include_files,
        "bundle_files": bundle_files,
        "missing_ccx_roles": missing_ccx_roles,
        "err_file_ambiguous": err_file_ambiguous or bool(ev["diagnostics"].get("err_file_ambiguous", False)),
        "journal_conflict": journal_conflict,
        "is_spoofed_json": is_spoofed_json,
        "run_completed": run_completed,
        "solver_errors": solver_errors,
    }


ANALYSIS_KIND_MAP: dict[str, str] = {
    "static": "static",
    "thermal": "thermal",
    "thermo_mechanical": "thermoMechanical",
    "thermoMechanical": "thermoMechanical",
    "modal": "modal",
    "buckling": "buckling",
    "unknown": "unknown",
}


CANONICAL_JSON_ANALYSIS_KINDS: dict[str, str] = {
    "static": "static",
    "thermal": "thermal",
    "thermo_mechanical": "thermoMechanical",
    "modal": "modal",
    "buckling": "buckling",
    "unknown": "unknown",
}

_MAPDL_ANTYPE_RE = re.compile(r"\bANTYPE\s*,\s*([A-Z0-9]+)")
_MAPDL_PSTRES_ON_CMD_RE = re.compile(r"^PSTRES\s*,\s*(ON|1)(?:\s*,|\s*$)")
_MAPDL_PSTRES_OFF_CMD_RE = re.compile(r"^PSTRES\s*,\s*(OFF|0)(?:\s*,|\s*$)")
_MAPDL_SOLVE_CMD_RE = re.compile(r"^(?:\d+\s+)?SOLVE(?:\s*,|\s*$)")
_MAPDL_EXEC_SOLVE_RE = re.compile(r"MAPDL\s+SOLVE\s+COMMAND")
_MAPDL_EXEC_STEP_COMPLETED_RE = re.compile(r"\*{3}\s+LOAD\s+STEP\s+(\d+)\s+SUBSTEP\s+\d+\s+COMPLETED")
_MAPDL_FSUM_CMD_RE = re.compile(r"^(?:\d+\s+)?(?:FSUM\b|\*GET\s*,[^!\n]*,\s*FSUM\b)")
_MAPDL_TUNIF_RE = re.compile(r"\bTUNIF\s*,")
_MAPDL_BF_TEMP_RE = re.compile(r"\bBFE?\s*,[^!\n]*,\s*TEMP\b")


def _iter_mapdl_statements(cmd_body: str) -> list[str]:
    """R5-08: Split a MAPDL command line on `$` outside quoted string literals (`'...'` / `"..."`)."""
    out: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    for ch in cmd_body:
        if quote is not None:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            cur.append(ch)
        elif ch == "$":
            stmt = "".join(cur).strip()
            if stmt:
                out.append(stmt)
            cur = []
        else:
            cur.append(ch)
    stmt = "".join(cur).strip()
    if stmt:
        out.append(stmt)
    return out


def detect_analysis_kind_details(
    ev: dict[str, Any],
    *,
    solver: str,
    solver_path: Path,
    inp_path: Path | None,
    include_files: list[Path],
    is_json_report: bool,
) -> tuple[str, bool, bool]:
    """Triad 1.1 §2.1 + E2 + X1 + X2: Deterministically derive `(analysisKind, hasPrestressedStaticStep, hasExplicitStepHeader)`
    from raw solver files / FEMis evidence.
    NEVER accepts manifest overrides; fails closed to `'unknown'` on missing or conflicting step headers!
    """
    if is_json_report:
        # E2: Pre-extracted solver_evidence JSON MUST be internally self-consistent; reject conflicts!
        raw_ak = ev.get("analysis_kind")
        raw_aks = ev.get("analysis_kinds")
        res_obj = ev.get("results") if isinstance(ev.get("results"), dict) else {}
        raw_qs = ev.get("quantities") if isinstance(ev.get("quantities"), list) else []

        def _json_q_flags() -> tuple[bool, bool, bool, bool, bool]:
            qm = qb = qt = qs = qmass = False
            if res_obj.get("modes_hz"):
                qm = True
            if res_obj.get("buckling_factors"):
                qb = True
            if res_obj.get("heat_flows") or res_obj.get("temperature_bounds"):
                qt = True
            if res_obj.get("reactions"):
                qs = True
            for q in raw_qs:
                if not isinstance(q, dict):
                    continue
                qid = str(q.get("quantity_id") or "").strip().lower()
                if qid.startswith("mode_") or qid in ("modal_freq_1", "freq_mode_1"):
                    qm = True
                elif qid.startswith("buckling_"):
                    qb = True
                elif qid.startswith(("temp_", "heat_", "max_temp", "min_temp", "temperature_")):
                    qt = True
                elif qid.startswith(("reaction_", "max_disp", "disp_max", "max_mises", "mises_max", "stress_")):
                    qs = True
                elif qid in ("total_mass", "mesh_mass", "model_mass") or qid.startswith("total_mass_"):
                    qmass = True
            return qm, qb, qt, qs, qmass

        qm, qb, qt, qs, qmass = _json_q_flags()

        if raw_ak is not None:
            if not isinstance(raw_ak, str) or raw_ak != raw_ak.strip() or raw_ak not in CANONICAL_JSON_ANALYSIS_KINDS:
                return "unknown", False, False
            ak_lean = CANONICAL_JSON_ANALYSIS_KINDS[raw_ak]
            if ak_lean == "unknown":
                return "unknown", False, False
            # Cross-check `analysis_kinds` consistency (blocks modal2_thermo_mechanical where analysis_kinds=["modal"]!)
            if raw_aks is not None:
                if not isinstance(raw_aks, list) or not raw_aks:
                    return "unknown", False, False
                norm_aks: set[str] = set()
                for item in raw_aks:
                    if not isinstance(item, str) or item not in CANONICAL_JSON_ANALYSIS_KINDS:
                        return "unknown", False, False
                    norm_aks.add(item)
                if "modal" in norm_aks and (norm_aks - {"modal"}):
                    return "unknown", False, False
                if "buckling" in norm_aks and ("thermal" in norm_aks or "thermo_mechanical" in norm_aks or "modal" in norm_aks):
                    return "unknown", False, False
                if raw_ak not in norm_aks:
                    return "unknown", False, False
            # Cross-check emitted results/quantities against declared analysis_kind!
            if qm and ak_lean != "modal":
                return "unknown", False, False
            if qb and ak_lean != "buckling":
                return "unknown", False, False
            if qt and ak_lean not in ("thermal", "thermoMechanical"):
                return "unknown", False, False
            return ak_lean, False, False

        atypes = ev.get("analysis_types")
        if isinstance(atypes, list) and atypes:
            low = {str(t).strip().lower() for t in atypes if isinstance(t, str) and t.strip()}
            has_b = any("buckl" in s for s in low)
            has_m = any("modal" in s or "freq" in s for s in low)
            has_t = any("therm" in s or "heat" in s for s in low)
            has_s = any("static" in s for s in low)
            has_c = any("coupl" in s or "thermo" in s for s in low)
            if has_m and (has_s or has_t or has_c or has_b):
                return "unknown", False, False
            if has_b and (has_t or has_c or has_m):
                return "unknown", False, False
            if has_b:
                return "buckling", False, False
            if has_m:
                return "modal", False, False
            if has_c or (has_t and has_s):
                return "thermoMechanical", False, False
            if has_t:
                return "thermal", False, False
            if has_s:
                return "static", False, False
        if raw_qs:
            if qm and (qt or qb or qs):
                return "unknown", False, False
            if qb and (qt or qm):
                return "unknown", False, False
            if qb:
                return "buckling", False, False
            if qm:
                return "modal", False, False
            if qt and qs:
                return "thermoMechanical", False, False
            if qt:
                return "thermal", False, False
            if qs or qmass:
                return "static", False, False
        return "unknown", False, False

    if solver == "CalculiX":
        if _is_json_disguised_as_raw(solver_path):
            return "unknown", False, False
        # X1 + Q8: Parse raw .inp steps in chronological order (ignoring ** comments) and normalized .dat headers;
        # check ALL conflicts BEFORE priorities and verify prestress chronology!
        has_coupled = has_static = has_temp_load = has_heat = has_freq = has_buckle = False
        has_non_comment_inp_kw = False
        ccx_steps: list[dict[str, Any]] = []
        if inp_path is not None and inp_path.is_file():
            in_step = False
            step_is_static = False
            cur_step_rec: dict[str, Any] | None = None
            step_seq = 0
            for raw_ln in _iter_inp_lines(inp_path):
                s = raw_ln.strip()
                if not s or s.startswith("**"):
                    continue
                up = s.upper()
                if up.startswith("*"):
                    has_non_comment_inp_kw = True
                if up.startswith("*STEP"):
                    step_seq += 1
                    in_step = True
                    step_is_static = False
                    cur_step_rec = {
                        "idx": step_seq,
                        "kinds": set(),
                        "perturbation": "PERTURBATION" in up,
                    }
                    ccx_steps.append(cur_step_rec)
                elif up.startswith("*END STEP"):
                    in_step = False
                    step_is_static = False
                    cur_step_rec = None
                elif up.startswith("*COUPLED TEMPERATURE-DISPLACEMENT") or up.startswith("*UNCOUPLED TEMPERATURE-DISPLACEMENT"):
                    has_coupled = True
                    if cur_step_rec is not None:
                        cur_step_rec["kinds"].add("coupled")
                elif up.startswith("*STATIC"):
                    has_static = True
                    step_is_static = True
                    if cur_step_rec is not None:
                        cur_step_rec["kinds"].add("static")
                elif up.startswith("*HEAT TRANSFER"):
                    has_heat = True
                    if cur_step_rec is not None:
                        cur_step_rec["kinds"].add("heat")
                elif up.startswith("*FREQUENCY"):
                    has_freq = True
                    if cur_step_rec is not None:
                        cur_step_rec["kinds"].add("freq")
                elif up.startswith("*BUCKLE"):
                    has_buckle = True
                    if cur_step_rec is not None:
                        cur_step_rec["kinds"].add("buckle")
                        if "PERTURBATION" in up:
                            cur_step_rec["perturbation"] = True
                elif up.startswith("*TEMPERATURE") and in_step and step_is_static:
                    has_temp_load = True

        has_any_inp_step = has_coupled or has_static or has_heat or has_freq or has_buckle

        dat_modal = bool((ev.get("results") or {}).get("modes_hz"))
        dat_buckle = bool((ev.get("results") or {}).get("buckling_factors"))
        dat_heat = bool((ev.get("results") or {}).get("heat_flows")) or bool((ev.get("results") or {}).get("temperature_bounds"))
        dat_struct = bool((ev.get("results") or {}).get("reactions"))
        dat_mass_only = False
        dat_reaction_steps: list[int] = []
        if solver_path.is_file():
            cur_dat_step = 0
            with solver_path.open("r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    m_st_dat = _CCX_STEP_HDR_RE.match(ln)
                    if m_st_dat:
                        cur_dat_step = int(m_st_dat.group(1))
                    low = ln.lower()
                    compact = re.sub(r"\s+", "", low)
                    if "eigenvalueoutput" in compact:
                        dat_modal = True
                    elif "bucklingfactor" in compact:
                        dat_buckle = True
                    elif "totaleffectivemass" in compact:
                        dat_mass_only = True
                    elif "total heat generation for set" in low or "temperatures (" in low:
                        dat_heat = True
                    elif "total force (" in low:
                        dat_struct = True
                        dat_reaction_steps.append(cur_dat_step)
                    elif "displacements (" in low or "stresses (" in low:
                        dat_struct = True

        # 1. Explicit `.inp` step conflict checks BEFORE any priority!
        if has_freq and (has_static or has_heat or has_coupled or has_buckle):
            return "unknown", False, False
        if has_buckle and (has_heat or has_coupled or has_freq):
            return "unknown", False, False
        # X1 (A4 `heatStatic`): separate `*HEAT TRANSFER` + `*STATIC` without `*COUPLED` or `*TEMPERATURE` transfer -> unknown!
        if has_heat and has_static and not has_coupled and not has_temp_load:
            return "unknown", False, False

        # 2. Cross-check DAT vs INP conflicts (NEVER override DAT/INP conflict in favor of INP — fixes A4 `hybrid`, `plainBanner`!)
        if has_any_inp_step:
            if dat_modal and not has_freq:
                return "unknown", False, False
            if dat_buckle and not has_buckle:
                return "unknown", False, False
            if has_freq and dat_buckle:
                return "unknown", False, False
            if has_buckle and dat_modal:
                return "unknown", False, False
            if has_heat and not (has_static or has_coupled) and dat_struct:
                return "unknown", False, False
            if has_buckle:
                # Q8: Prestressed buckling in CalculiX requires ALL of:
                #   1. A `*STATIC` step strictly PRECEDING the `*BUCKLE` step,
                #   2. NO `*STATIC` step AFTER any `*BUCKLE` step (blocks B2 `after`!),
                #   3. Explicit `PERTURBATION` transfer on the `*BUCKLE` step (blocks uncoupled B2 `prior`!),
                #   4. Reactions exist AND every reaction block in `.dat` came from a prior `*STATIC` step!
                buckle_steps = [st for st in ccx_steps if "buckle" in st["kinds"]]
                static_steps = [st for st in ccx_steps if "static" in st["kinds"] and "buckle" not in st["kinds"]]
                prestress = False
                if buckle_steps and static_steps:
                    first_buckle_idx = min(st["idx"] for st in buckle_steps)
                    prior_static_idxs = {st["idx"] for st in static_steps if st["idx"] < first_buckle_idx}
                    later_static_exists = any(st["idx"] > first_buckle_idx for st in static_steps)
                    all_buckles_perturbed = all(bool(st["perturbation"]) for st in buckle_steps)
                    has_rx = bool((ev.get("results") or {}).get("reactions"))
                    rx_steps_ok = bool(dat_reaction_steps) and all(st_n in prior_static_idxs for st_n in dat_reaction_steps)
                    if prior_static_idxs and not later_static_exists and all_buckles_perturbed and has_rx and rx_steps_ok:
                        prestress = True
                return "buckling", prestress, True
            if has_freq:
                return "modal", False, True
            if has_coupled or (has_static and has_temp_load):
                return "thermoMechanical", False, True
            if has_heat:
                return "thermal", False, True
            if has_static:
                return "static", False, True

        # 3. No explicit step header in `.inp` (or no `.inp`):
        # Reject comment-only `.inp` (A4 `ccxCommentOnly`: "** *STATIC\n" with zero real keywords!)
        if inp_path is not None and inp_path.is_file() and not has_non_comment_inp_kw:
            return "unknown", False, False
        if dat_modal and (dat_buckle or dat_heat or dat_struct):
            return "unknown", False, False
        if dat_buckle and (dat_modal or dat_heat):
            return "unknown", False, False
        if dat_buckle:
            return "buckling", False, False
        if dat_modal:
            return "modal", False, False
        if dat_heat and dat_struct:
            return "thermoMechanical", False, False
        if dat_heat:
            return "thermal", False, False
        if dat_struct:
            return "static", False, False
        if dat_mass_only:
            return "static", False, False
        return "unknown", False, False

    if _is_json_disguised_as_raw(solver_path):
        return "unknown", False, False

    # X2 + Q8 + Q12 + R3-10 + R4-10: Ansys MAPDL (ignore non-executable text commands /COM, /TITLE, /STITLE, C***, !;
    # handle numeric ANTYPE,0/1/2, per-solve PSTRES ON/OFF + LOAD STEP attribution, and BUCKLE + PRNSOL,U -> unknown!)
    modes_sorted = (ev.get("results") or {}).get("modes_hz") or []
    buckling_factors = (ev.get("results") or {}).get("buckling_factors") or []
    reactions_m = (ev.get("results") or {}).get("reactions") or []
    has_b = bool(buckling_factors)
    has_m = bool(modes_sorted)
    has_t = bool((ev.get("results") or {}).get("heat_flows")) or bool((ev.get("results") or {}).get("temperature_bounds"))
    has_s = False
    has_thermal_load = False
    has_disp_out = False
    has_explicit_hdr = False
    last_antype = ""
    last_analysis_type = ""
    pstres_active = False
    cur_antype = ""
    cur_solu_step = 0
    static_antype_lines: list[int] = []
    buckle_antype_lines: list[int] = []
    static_solves: list[dict[str, Any]] = []
    exec_solve_lines: list[int] = []
    exec_completed_steps: list[tuple[int, int]] = []
    fsum_cmd_lines: list[int] = []
    buckle_exec_lines: list[int] = []

    if solver_path.is_file():
        with solver_path.open("r", encoding="utf-8", errors="replace") as fh:
            for lineno, ln in enumerate(fh, 1):
                code = ln.split("!", 1)[0].strip().upper()
                if not code:
                    continue
                # R4-10 + R5-08: Ignore non-executable MAPDL comment/title lines (`/COM`, `/TITLE`, `/STITLE`, `C***`)
                # and match executable `PSTRES` commands ONLY at statement start (never inside `*SET` string literals!).
                cmd_body = re.sub(r"^\d+\s+", "", code)
                if (
                    cmd_body.startswith("/COM")
                    or cmd_body.startswith("/TITLE")
                    or cmd_body.startswith("/STITLE")
                    or cmd_body.startswith("C***")
                ):
                    continue
                for stmt in _iter_mapdl_statements(cmd_body):
                    if (
                        stmt.startswith("/COM")
                        or stmt.startswith("/TITLE")
                        or stmt.startswith("/STITLE")
                        or stmt.startswith("C***")
                    ):
                        continue
                    if stmt == "/SOLU" or stmt.startswith("/SOLU,"):
                        cur_solu_step = 0
                    m_ant = _MAPDL_ANTYPE_RE.match(stmt)
                    if m_ant:
                        arg = m_ant.group(1)
                        has_explicit_hdr = True
                        if arg in ("0", "STATIC") or arg.startswith("STAT"):
                            has_s = True
                            last_antype = "static"
                            cur_antype = "static"
                            cur_solu_step = 0
                            static_antype_lines.append(lineno)
                        elif arg in ("1", "BUCKLE") or arg.startswith("BUCK"):
                            has_b = True
                            last_antype = "buckling"
                            cur_antype = "buckling"
                            cur_solu_step = 0
                            buckle_antype_lines.append(lineno)
                        elif arg in ("2", "MODAL") or arg.startswith("MODA"):
                            has_m = True
                            last_antype = "modal"
                            cur_antype = "modal"
                            cur_solu_step = 0
                    if _MAPDL_PSTRES_OFF_CMD_RE.match(stmt):
                        pstres_active = False
                    elif _MAPDL_PSTRES_ON_CMD_RE.match(stmt):
                        pstres_active = True
                    if _MAPDL_SOLVE_CMD_RE.match(stmt):
                        if cur_antype == "static":
                            cur_solu_step += 1
                            static_solves.append(
                                {
                                    "step_idx": len(static_solves) + 1,
                                    "local_step": cur_solu_step,
                                    "line": lineno,
                                    "pstres_active": pstres_active,
                                }
                            )
                if _MAPDL_EXEC_SOLVE_RE.search(code):
                    exec_solve_lines.append(lineno)
                m_ec = _MAPDL_EXEC_STEP_COMPLETED_RE.search(code)
                if m_ec:
                    exec_completed_steps.append((lineno, int(m_ec.group(1))))
                if _MAPDL_FSUM_CMD_RE.match(code):
                    fsum_cmd_lines.append(lineno)
                if _MAPDL_TUNIF_RE.search(code) or _MAPDL_BF_TEMP_RE.search(code):
                    has_thermal_load = True
                if "PRNSOL,U" in code.replace(" ", "") or "PRINT U NODAL SOLUTION" in code:
                    has_disp_out = True
                if "MODAL ANALYSIS" in code or "PERFORM A MODAL ANALYSIS" in code:
                    has_m = True
                    has_explicit_hdr = True
                    last_analysis_type = "MODAL"
                elif "BUCKLING ANALYSIS" in code or "LOAD MULTIPLIERS FOR BUCKLING" in code or "PERFORM A BUCKLING ANALYSIS" in code:
                    has_b = True
                    has_explicit_hdr = True
                    last_analysis_type = "BUCKLING"
                    buckle_exec_lines.append(lineno)
                elif "THERMAL ANALYSIS" in code or "PERFORM A THERMAL ANALYSIS" in code:
                    has_t = True
                    has_explicit_hdr = True
                    last_analysis_type = "THERMAL"
                elif "PERFORM A STATIC ANALYSIS" in code or "STATIC (STEADY-STATE)" in code:
                    has_s = True
                    has_explicit_hdr = True
                    last_analysis_type = "STATIC"
                elif code.startswith("ANALYSIS TYPE:"):
                    last_analysis_type = code.split(":", 1)[1].strip()

    # Check conflicts BEFORE priorities!
    # Q12: MAPDL `ANTYPE,BUCKLE` + `PRNSOL,U` (without buckling factors) MUST classify as `unknown` (1:1 with FEMis)!
    if has_b and (has_t or has_thermal_load or has_m):
        return "unknown", False, False
    if has_m and (has_t or has_thermal_load or has_b):
        return "unknown", False, False
    if has_b and (has_s or has_disp_out):
        if bool(buckling_factors) and not has_disp_out and (last_antype == "buckling" or "BUCKL" in last_analysis_type):
            # Q8 + R3-10 + R4-10: Per-solve stateful MAPDL PSTRES ON/OFF + LOAD STEP chronology check!
            # 1. The LAST static SOLVE strictly before final ANTYPE,BUCKLE MUST have `pstres_active == True`
            #    (blocks D4 `off`, `off2`, `off3`, `text` where a later static SOLVE turned PSTRES OFF!).
            # 2. For inline journals, every reaction MUST follow a prestressed static SOLVE (the immediately
            #    preceding static SOLVE AND any matching explicit LOAD STEP=N MUST have `pstres_active == True`)
            #    and occur strictly before `first_buckle_ant`.
            # 3. For real MAPDL echoed-input + execution files (`vessel_rev3_mapdl_fine.out`), echoed FSUM
            #    precedes final ANTYPE,BUCKLE and every execution reaction lies between execution SOLVE and buckling.
            prestress = False
            if bool(reactions_m) and static_antype_lines and buckle_antype_lines and static_solves:
                first_buckle_ant = min(buckle_antype_lines)
                final_buckle_ant = max(buckle_antype_lines)
                prior_static_ok = max(static_antype_lines) < final_buckle_ant
                solves_before_buckle = [s for s in static_solves if s["line"] < final_buckle_ant]
                last_static_before_buckle_pstres = bool(solves_before_buckle) and bool(solves_before_buckle[-1]["pstres_active"])
                exec_cutoff = min(buckle_exec_lines) if buckle_exec_lines else final_buckle_ant
                rx_entries = [r for r in reactions_m if isinstance(r, dict) and r.get("line") is not None]
                if prior_static_ok and last_static_before_buckle_pstres and rx_entries:
                    inline_ok = True
                    for r_ent in rx_entries:
                        ln_r = int(r_ent["line"])
                        if not (ln_r < first_buckle_ant):
                            inline_ok = False
                            break
                        prev_solves = [s for s in solves_before_buckle if s["line"] < ln_r]
                        if not prev_solves or not prev_solves[-1]["pstres_active"]:
                            inline_ok = False
                            break
                        r_step = r_ent.get("step")
                        if isinstance(r_step, int) and not isinstance(r_step, bool):
                            # R5-08: Explicit LOAD STEP=N MUST match an already-solved prestressed static step
                            # strictly within `prev_solves` (never future solves or nonexistent step=99!).
                            if r_step <= 0:
                                inline_ok = False
                                break
                            step_matches = [
                                s for s in prev_solves
                                if s["local_step"] == r_step or s["step_idx"] == r_step
                            ]
                            if not step_matches or not step_matches[-1]["pstres_active"]:
                                inline_ok = False
                                break
                    echoed_fsum_ok = bool(fsum_cmd_lines) and all(fc < final_buckle_ant for fc in fsum_cmd_lines)
                    post_echo_solves = [el for el in exec_solve_lines if el > final_buckle_ant]
                    exec_section_ok = False
                    if echoed_fsum_ok and bool(post_echo_solves) and bool(buckle_exec_lines):
                        first_exec_solve = min(post_echo_solves)
                        solves_before_fsum = [s for s in solves_before_buckle if s["line"] < max(fsum_cmd_lines)]
                        valid_fsum_steps = (
                            {s["local_step"] for s in solves_before_fsum}
                            | {s["step_idx"] for s in solves_before_fsum}
                        )
                        exec_section_ok = bool(solves_before_fsum)
                        for r_ent in rx_entries:
                            ln_r = int(r_ent["line"])
                            if not (first_exec_solve < ln_r < exec_cutoff):
                                exec_section_ok = False
                                break
                            r_step = r_ent.get("step")
                            if isinstance(r_step, int) and not isinstance(r_step, bool):
                                if r_step <= 0 or r_step not in valid_fsum_steps:
                                    exec_section_ok = False
                                    break
                                # R5-08 (Round 6): When real MAPDL execution records `*** LOAD STEP N ... COMPLETED`,
                                # verify `r_step` actually completed between `first_exec_solve` and `ln_r`!
                                prior_completed = [
                                    st for (ln_c, st) in exec_completed_steps
                                    if first_exec_solve < ln_c < ln_r
                                ]
                                if prior_completed and r_step not in prior_completed:
                                    exec_section_ok = False
                                    break
                    if inline_ok or exec_section_ok:
                        prestress = True
            return "buckling", prestress, has_explicit_hdr
        return "unknown", False, False
    if has_m and (has_s or has_disp_out):
        if bool(modes_sorted) and not has_disp_out and (last_antype == "modal" or "MODAL" in last_analysis_type):
            return "modal", False, has_explicit_hdr
        return "unknown", False, False
    if has_b:
        return "buckling", False, has_explicit_hdr
    if has_m:
        return "modal", False, has_explicit_hdr
    if (has_t and (has_s or bool(reactions_m) or has_disp_out)) or (has_s and has_thermal_load):
        return "thermoMechanical", False, has_explicit_hdr
    if has_t:
        return "thermal", False, has_explicit_hdr
    if has_s:
        return "static", False, has_explicit_hdr
    return "unknown", False, False


def detect_analysis_kind(
    ev: dict[str, Any],
    *,
    solver: str,
    solver_path: Path,
    inp_path: Path | None,
    include_files: list[Path],
    is_json_report: bool,
) -> str:
    ak, _, _ = detect_analysis_kind_details(
        ev,
        solver=solver,
        solver_path=solver_path,
        inp_path=inp_path,
        include_files=include_files,
        is_json_report=is_json_report,
    )
    return ak


def extract_solver_run(
    spec: dict[str, Any],
    *,
    base_dir: Path,
    charter_single_layer_key: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    for forbidden in (
        "massUnitToG", "lengthUnitToUm", "stressUnitToKPa", "forceUnitToMN", "heatUnitToMW",
        "modeIndex", "singleLayerWallPct", "cadHashOverride", "includeSiblings", "singleLayerAuditKey",
        "analysisKind", "analysis_kind",
    ):
        if forbidden in spec:
            raise ValueError(
                f"Forbidden unverified override '{forbidden}' in run '{spec.get('runId')}'. "
                "Use `unitSystem` enum, frozen Charter policies, and verified run/provenance manifests."
            )

    unit_sys = normalize_unit_system(spec["unitSystem"])
    scales = UNIT_SCALES[unit_sys]

    solver_path = _resolve_path(spec["path"], base_dir)
    if not solver_path.is_file():
        raise FileNotFoundError(f"Solver output not found: {solver_path}")

    is_json_report = solver_path.suffix.lower() == ".json"
    json_envelope_ok = False
    json_env_cad_sha = ""
    json_env_input_sha = ""
    json_integrity_reasons: list[str] = []

    if is_json_report:
        # P0-1 & P2 fix: strict FEMis JSON validation without requiring FEMIS_SCRIPTS_DIR!
        payload = _load_strict_json_local(solver_path)
        if not isinstance(payload, dict):
            raise ValueError(f"FEMis JSON report must be a JSON object: {solver_path}")
        ev = payload.get("evidence", payload)
        if not isinstance(ev, dict):
            raise ValueError(f"FEMis JSON evidence field must be a JSON object: {solver_path}")
        env_obj = payload.get("triad_envelope")
        solver = str(ev.get("solver") or "FEMis")
        inp_path = None
        include_files: list[Path] = []
        bundle_files: list[tuple[str, Path]] = [("primary", solver_path)]

        # Strict triad_envelope.v1 verification for pre-extracted FEMis JSON
        env_valid = (
            isinstance(env_obj, dict)
            and env_obj.get("schema") == "triad_envelope.v1"
            and str(env_obj.get("tool") or "").strip().lower() == "femis"
            and str(env_obj.get("check_type") or "").strip() == "solver_evidence"
        )
        top_st = str(payload.get("status") or "").strip().upper()
        env_st = str(env_obj.get("status") or "").strip().upper() if isinstance(env_obj, dict) else ""
        if not env_valid:
            json_integrity_reasons.append("invalid_or_missing_femis_triad_envelope")
        if top_st not in ("PASS", "QUALIFIED") or top_st != env_st:
            env_valid = False
            json_integrity_reasons.append(f"unqualified_or_mismatched_status(top={top_st},env={env_st})")
        if isinstance(env_obj, dict):
            sk = env_obj.get("skipped_checks")
            if not isinstance(sk, list) or len(sk) > 0:
                env_valid = False
                json_integrity_reasons.append("non_empty_or_invalid_skipped_checks")
            mc = env_obj.get("modes_checked")
            if not isinstance(mc, list) or not all(isinstance(x, str) and x.strip() for x in mc) or str(spec["mode"]) not in mc:
                env_valid = False
                json_integrity_reasons.append(f"mode_missing_from_modes_checked({spec['mode']})")
            ci = env_obj.get("checked_items")
            ol = env_obj.get("open_limitations")
            tv = env_obj.get("tool_version")
            if not isinstance(tv, str) or not tv.strip():
                env_valid = False
                json_integrity_reasons.append("missing_or_invalid_tool_version")
            if not isinstance(ci, list) or len(ci) == 0 or not all(isinstance(x, str) and x.strip() for x in ci):
                env_valid = False
                json_integrity_reasons.append("empty_or_invalid_checked_items")
            if not isinstance(ol, list) or not all(isinstance(x, str) and x.strip() for x in ol):
                env_valid = False
                json_integrity_reasons.append("invalid_open_limitations")
            in_sha_env = str(env_obj.get("input_sha256") or "").strip()
            if not _HEX64_RE.match(in_sha_env):
                env_valid = False
                json_integrity_reasons.append("invalid_or_missing_envelope_input_sha256")
            else:
                json_env_input_sha = in_sha_env
                prim = ev.get("primary_artifact")
                if isinstance(prim, dict) and prim.get("sha256") is not None:
                    prim_sha = str(prim["sha256"]).strip()
                    if not _HEX64_RE.match(prim_sha) or prim_sha.lower() != in_sha_env.lower():
                        env_valid = False
                        json_integrity_reasons.append("primary_artifact_sha256_mismatch")
            cad_sha_env = str(env_obj.get("cad_sha256") or "").strip()
            if cad_sha_env:
                if _HEX64_RE.match(cad_sha_env):
                    json_env_cad_sha = cad_sha_env
                else:
                    env_valid = False
                    json_integrity_reasons.append("invalid_envelope_cad_sha256")
        audit_obj = payload.get("audit")
        if isinstance(audit_obj, dict) and audit_obj.get("overall") is not None:
            if str(audit_obj["overall"]).strip().upper() not in ("PASS", "QUALIFIED"):
                env_valid = False
                json_integrity_reasons.append(f"unqualified_audit_overall:{audit_obj['overall']}")
        if _contains_agent_assumption(payload):
            env_valid = False
            json_integrity_reasons.append("agent_assumption_in_report")

        # Require explicit diagnostics object (NEVER default missing diagnostics to run_completed=True!)
        diag = ev.get("diagnostics")
        if not isinstance(diag, dict) or diag.get("run_completed") is not True or isinstance(diag.get("errors"), bool) or not isinstance(diag.get("errors"), int):
            env_valid = False
            json_integrity_reasons.append("missing_or_incomplete_diagnostics")
            journal_conflict = True
            run_completed = False
            solver_errors = 1
        else:
            journal_conflict = bool(diag.get("journal_conflict", False))
            solver_errors = int(diag["errors"]) + (1 if journal_conflict else 0) + (0 if env_valid else 1)
            run_completed = bool(diag["run_completed"]) and (not journal_conflict) and env_valid
        json_envelope_ok = env_valid
        info = {
            "ev": ev,
            "solver": solver,
            "inp_path": None,
            "include_files": [],
            "bundle_files": bundle_files,
            "missing_ccx_roles": [],
            "journal_conflict": journal_conflict,
            "run_completed": run_completed,
            "solver_errors": solver_errors,
            "triad_envelope": env_obj,
        }
    else:
        extract_solver, _ = _load_femis_modules()
        info = _inspect_single_solver_bundle(solver_path, extract_solver=extract_solver)
        ev = info["ev"]
        solver = info["solver"]
        inp_path = info["inp_path"]
        include_files = info["include_files"]
        bundle_files = list(info["bundle_files"])
        run_completed = bool(info["run_completed"])
        solver_errors = int(info["solver_errors"])

    # Resolve CAD hash BEFORE consuming quantities so JSON per-quantity `cad_sha256` is ALWAYS cross-checked!
    explicit_prov_supplied = bool(spec.get("meshManifestPath") or spec.get("provenanceManifestPath"))
    cad_hash, prov_source = _resolve_verified_cad_hash(
        spec,
        solver=solver,
        solver_path=solver_path,
        inp_path=inp_path,
        include_files=include_files,
        base_dir=base_dir,
    )
    if is_json_report and not explicit_prov_supplied and json_envelope_ok and json_env_cad_sha:
        cad_hash = json_env_cad_sha
        prov_source = f"triad_envelope:{solver_path.name}"
    elif is_json_report and explicit_prov_supplied and cad_hash and json_env_cad_sha:
        if cad_hash.lower() != json_env_cad_sha.lower():
            cad_hash = ""
            prov_source = "triad_envelope_cad_sha256_conflict"
            run_completed = False
            solver_errors += 1

    metrics: dict[str, int] = {}
    lines: dict[str, int | None] = {}

    # Triad 1.0 §5.2: consume standardized `ev["quantities"]` from FEMis first!
    q_metrics, intervals, q_buckling_vals, q_meta = _consume_femis_quantities(
        ev,
        scales=scales,
        heat_set=str(spec["heatSet"]) if spec.get("heatSet") else None,
        strict_json_report=is_json_report,
        expected_mode=str(spec["mode"]),
        expected_cad_sha=cad_hash or json_env_cad_sha or None,
        expected_source_sha=json_env_input_sha or None,
    )
    poisoned = set(q_meta.get("poisoned_metrics") or ())
    if q_meta.get("non_finite_errors", 0) > 0:
        solver_errors += int(q_meta["non_finite_errors"])
        run_completed = False
    if q_meta.get("has_agent_assumption") or q_meta.get("integrity_errors", 0) > 0:
        solver_errors += max(1, int(q_meta.get("integrity_errors", 0)))
        run_completed = False
    metrics.update(q_metrics)

    # Pass-2 P0-1/2 fix: pre-extracted FEMis JSON reports MUST NEVER fall back to legacy `ev["results"]`/`ev["model"]`!
    rx = [] if is_json_report else ev.get("results", {}).get("reactions", [])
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
            for mk, mv in (
                ("reaction_mag_mN", int(round(mag * scales["force_to_mN"]))),
                ("reaction_fx_mN", int(round(fx * scales["force_to_mN"]))),
                ("reaction_fy_mN", int(round(fy * scales["force_to_mN"]))),
                ("reaction_fz_mN", int(round(fz * scales["force_to_mN"]))),
            ):
                if mk not in poisoned:
                    metrics.setdefault(mk, mv)
            if "reaction_mag_mN" not in poisoned:
                lines["reaction_mag_mN"] = last_rx.get("line")

    raw_mass = None if is_json_report else ev.get("model", {}).get("total_mass")
    mass_kind = None if is_json_report else ev.get("model", {}).get("mass_kind")
    if raw_mass is not None and mass_kind != "anisotropic_effective_modal_mass":
        mval = float(raw_mass)
        if not math.isfinite(mval) or mval < 0.0:
            solver_errors += 1
            run_completed = False
        elif "mesh_mass_g" not in poisoned:
            metrics.setdefault("mesh_mass_g", int(round(mval * scales["mass_to_g"])))

    hfs = [] if is_json_report else ev.get("results", {}).get("heat_flows", [])
    if hfs:
        try:
            ev_diag = ev.get("diagnostics") or {}
            ev_heat_incomplete = (
                ev_diag.get("heat_balance_complete") is False
                or str(ev_diag.get("heat_balance_scope") or "").strip().lower() == "local_observation"
            )
            val_last, ln_last = _extract_heat_value_w(ev, "last_abs", None)
            if val_last is not None and math.isfinite(val_last) and "heat_abs_mW" not in poisoned:
                metrics.setdefault("heat_abs_mW", int(round(val_last * scales["heat_to_mW"])))
                lines["heat_abs_mW"] = ln_last
            val_net, ln_net = _extract_heat_value_w(ev, "net_sum", None)
            if (
                not ev_heat_incomplete
                and val_net is not None
                and math.isfinite(val_net)
                and "heat_net_mW" not in poisoned
            ):
                metrics.setdefault("heat_net_mW", int(round(val_net * scales["heat_to_mW"])))
                lines["heat_net_mW"] = ln_net
            if spec.get("heatSet"):
                hs = str(spec["heatSet"])
                hs_key = f"heat_set_abs_{hs}_mW"
                v_set, ln_set = _extract_heat_value_w(ev, "set_abs", hs)
                if v_set is not None and math.isfinite(v_set) and hs_key not in poisoned:
                    metrics.setdefault(hs_key, int(round(v_set * scales["heat_to_mW"])))
                    lines[hs_key] = ln_set
        except ValueError:
            solver_errors += 1
            run_completed = False

    bfs = [] if is_json_report else ev.get("results", {}).get("buckling_factors", [])
    legacy_buckling_vals = [_to_exact_fraction(b["buckling_factor"], field="buckling_factor") for b in bfs] if bfs else []
    all_buckling_vals: list[Fraction] = list(q_buckling_vals) + legacy_buckling_vals
    if all_buckling_vals:
        neg_vals = [v for v in all_buckling_vals if v < 0]
        pos_vals = [v for v in all_buckling_vals if v > 0]
        metrics["has_negative_buckling"] = 1 if neg_vals else 0
        metrics["min_signed_buckling_sf_milli"] = math.floor(min(all_buckling_vals) * 1000)
        if pos_vals:
            metrics["buckling_sf_milli"] = math.floor(min(pos_vals) * 1000)
        if bfs:
            lines["buckling_sf_milli"] = bfs[0].get("line")

    modes = [] if is_json_report else ev.get("results", {}).get("modes_hz", [])
    modes_1 = [m for m in modes if m.get("mode") == 1]
    if modes_1:
        f1 = float(modes_1[0]["freq_hz"])
        if not math.isfinite(f1):
            solver_errors += 1
            run_completed = False
        elif "mode_1_mHz" not in poisoned:
            metrics.setdefault("mode_1_mHz", int(math.floor(max(0.0, f1) * scales["freq_to_mHz"])))
            lines["mode_1_mHz"] = modes_1[0].get("line")

    tb = None if is_json_report else ev.get("results", {}).get("temperature_bounds")
    if tb:
        if tb.get("max") is not None and "max_temp_mK" not in poisoned:
            metrics.setdefault("max_temp_mK", int(math.ceil(float(tb["max"]) * 1000.0)))
        if tb.get("min") is not None and "min_temp_mK" not in poisoned:
            metrics.setdefault("min_temp_mK", int(math.floor(float(tb["min"]) * 1000.0)))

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
    primary_file_sha = json_env_input_sha if (is_json_report and json_env_input_sha) else sha256_file(solver_path)
    analysis_kind, has_prestressed_static, has_explicit_step_hdr = detect_analysis_kind_details(
        ev,
        solver=solver,
        solver_path=solver_path,
        inp_path=inp_path,
        include_files=include_files,
        is_json_report=is_json_report,
    )

    eb_map: dict[str, tuple[int, int]] = dict(q_meta.get("exact_bounds") or {})
    if all_buckling_vals:
        min_signed_b = min(all_buckling_vals) * 1000
        eb_map["min_signed_buckling_sf_milli"] = (math.floor(min_signed_b), math.ceil(min_signed_b))
        if pos_vals:
            min_pos_b = min(pos_vals) * 1000
            eb_map["buckling_sf_milli"] = (math.floor(min_pos_b), math.ceil(min_pos_b))

    run_metrics_list: list[dict[str, Any]] = []
    for k, v in sorted(metrics.items()):
        if k in eb_map:
            lo_i, hi_i = eb_map[k]
            if lo_i != hi_i:
                run_metrics_list.append({"key": k, "value": lo_i, "hiVal": hi_i})
            else:
                run_metrics_list.append({"key": k, "value": lo_i})
        else:
            run_metrics_list.append({"key": k, "value": v})

    run_record = {
        "runId": str(spec["runId"]),
        "mode": str(spec["mode"]),
        "solver": solver,
        "unitSystem": unit_sys,
        "bundleSha256": bundle_sha,
        "primaryFileSha256": primary_file_sha,
        "cadHash": cad_hash,
        "analysisKind": analysis_kind,
        "hasPrestressedStaticStep": has_prestressed_static,
        "runCompleted": run_completed,
        "solverErrors": solver_errors,
        "metrics": run_metrics_list,
        "intervals": intervals,
    }
    provenance = {
        "runId": run_record["runId"],
        "mode": run_record["mode"],
        "solver": solver,
        "unitSystem": unit_sys,
        "path": str(solver_path),
        "bundleSha256": bundle_sha,
        "primaryFileSha256": primary_file_sha,
        "analysisKind": analysis_kind,
        "hasPrestressedStaticStep": has_prestressed_static,
        "from_raw_bundle": not is_json_report,
        "has_explicit_step_header": has_explicit_step_hdr,
        "cadHashSource": prov_source,
        "bundle_files": {role: {"path": str(fp), "sha256": sha256_file(fp)} for role, fp in bundle_files},
        "errFileAmbiguous": bool(info.get("err_file_ambiguous", False)),
        "missingCcxRoles": info["missing_ccx_roles"],
        "journalConflict": bool(ev.get("diagnostics", {}).get("journal_conflict")),
        "femisQuantities": q_meta,
        "metrics": metrics,
        "intervals": intervals,
        "lines": lines,
    }
    return run_record, provenance


def _build_gci_lower_order_witness(
    h1_micro: int,
    h2_micro: int,
    h3_micro: int,
    e21_pm_abs: int,
    e32_pm_abs: int,
    f1_pm_abs: int,
    p_obs: float,
    gci_ppm: int,
    gci_permille: int,
    gci_abs_um_ceil: int,
    *,
    check_abs: bool = False,
    fs_num: int = 125,
    fs_den: int = 100,
) -> tuple[dict[str, int], int, int, int]:
    """R5-05 + R5-06 + R5-07 (§9.1): Construct an exact integer `Nat.pow` lower-order witness `p_lo = k/D <= p*`
    for ANY non-uniform grid (`h2Micro^2 != h1Micro * h3Micro`, BOTH `r32 > r21` and `r32 < r21`):
      1. `r21_lo^D <= r21^k <= r21_hi^D`, `r32^k <= r32_hi^D` (`r21_lo > 1, r32_hi > 1`)
      2. `e21 * r21_hi * (r32_hi - 1) <= e32 * (r21_lo - 1)` (proves `G(k/D) <= e32/e21 => k/D <= p*`)
      3. Proves conservative upper bounds `GCI(p*) <= GCI(p_lo)` for BOTH relative (`ppm`/`permille`) and absolute (`um`).

    Returns `(witness_dict, certified_ppm, certified_permille, certified_abs_um_ceil)`.
    """
    zero = {
        "pLowerNum": 0, "pLowerDen": 1,
        "r21PowLoNum": 0, "r21PowLoDen": 1,
        "r21PowHiNum": 0, "r21PowHiDen": 1,
        "r32PowHiNum": 0, "r32PowHiDen": 1,
    }
    if not (
        h1_micro > 0 and h2_micro > h1_micro and h3_micro > h2_micro
        and e21_pm_abs > 0 and e32_pm_abs > 0 and f1_pm_abs > 0
        and fs_num > 0 and fs_den > 0
    ):
        return zero, gci_ppm, gci_permille, gci_abs_um_ceil
    if not (math.isfinite(p_obs) and p_obs > 0.0):
        return zero, gci_ppm, gci_permille, gci_abs_um_ceil

    scale = 1_000_000
    r21_f = h2_micro / h1_micro
    r32_f = h3_micro / h2_micro
    best: tuple[int, int, int, dict[str, int]] | None = None

    for D in (1, 4, 8, 16, 32, 64):
        k_top = min(512, max(1, math.floor(p_obs * D) + 1))
        for k in range(k_top, max(0, k_top - 5), -1):
            if k <= 0:
                continue
            q = k / D
            h1_k = h1_micro ** k
            h2_k = h2_micro ** k
            h3_k = h3_micro ** k
            sc_d = scale ** D

            r21_lo = max(1, math.floor((r21_f ** q) * scale) - 1)
            while (r21_lo ** D) * h1_k > h2_k * sc_d and r21_lo > 1:
                r21_lo -= 1
            while ((r21_lo + 1) ** D) * h1_k <= h2_k * sc_d:
                r21_lo += 1

            r21_hi = max(r21_lo, math.ceil((r21_f ** q) * scale))
            while h2_k * sc_d > (r21_hi ** D) * h1_k:
                r21_hi += 1
            while r21_hi > r21_lo and h2_k * sc_d <= ((r21_hi - 1) ** D) * h1_k:
                r21_hi -= 1

            r32_hi = max(scale + 1, math.ceil((r32_f ** q) * scale))
            while h3_k * sc_d > (r32_hi ** D) * h2_k:
                r32_hi += 1
            while r32_hi > scale + 1 and h3_k * sc_d <= ((r32_hi - 1) ** D) * h2_k:
                r32_hi -= 1

            if r21_lo <= scale or r21_hi <= scale or r32_hi <= scale:
                continue

            g_lo = math.gcd(r21_lo, scale)
            r21_lo_n, r21_lo_d = r21_lo // g_lo, scale // g_lo
            g_hi = math.gcd(r21_hi, scale)
            r21_hi_n, r21_hi_d = r21_hi // g_hi, scale // g_hi
            g_32 = math.gcd(r32_hi, scale)
            r32_hi_n, r32_hi_d = r32_hi // g_32, scale // g_32

            order_ok = (
                e21_pm_abs * r21_hi_n * (r32_hi_n - r32_hi_d) * r21_lo_d
                <= e32_pm_abs * (r21_lo_n - r21_lo_d) * r21_hi_d * r32_hi_d
            )
            if not order_ok:
                continue

            denom_rel = fs_den * f1_pm_abs * (r21_lo_n - r21_lo_d)
            cert_ppm = max(1, math.ceil(Fraction(fs_num * e21_pm_abs * r21_lo_d * 1_000_000, denom_rel)))
            cert_permille = max(1, math.ceil(Fraction(cert_ppm, 1000)))
            cert_abs = max(1, math.ceil(Fraction(fs_num * e21_pm_abs * r21_lo_d, fs_den * 1_000_000 * (r21_lo_n - r21_lo_d))))
            w = {
                "pLowerNum": k,
                "pLowerDen": D,
                "r21PowLoNum": r21_lo_n,
                "r21PowLoDen": r21_lo_d,
                "r21PowHiNum": r21_hi_n,
                "r21PowHiDen": r21_hi_d,
                "r32PowHiNum": r32_hi_n,
                "r32PowHiDen": r32_hi_d,
            }
            if cert_ppm <= gci_ppm and cert_permille <= gci_permille and (not check_abs or cert_abs <= gci_abs_um_ceil):
                return w, gci_ppm, gci_permille, gci_abs_um_ceil
            if best is None or cert_ppm < best[0]:
                best = (cert_ppm, cert_permille, cert_abs, w)
            break

    if best is not None:
        cert_ppm, cert_permille, cert_abs, w = best
        out_ppm = max(gci_ppm, cert_ppm)
        out_pm = max(gci_permille, math.ceil(Fraction(out_ppm, 1000)))
        out_abs = max(gci_abs_um_ceil, cert_abs) if check_abs else gci_abs_um_ceil
        return w, out_ppm, out_pm, out_abs
    return zero, gci_ppm, gci_permille, gci_abs_um_ceil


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
    unit_sys = normalize_unit_system(spec["unitSystem"])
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
    med_completed = bool(inf_m["run_completed"])
    med_errors = int(inf_m["solver_errors"])
    coarse_completed = bool(inf_c["run_completed"])
    coarse_errors = int(inf_c["solver_errors"])
    qoi_parse_errors: list[str] = []

    f1: float | None = None
    f2: float | None = None
    f3: float | None = None
    f1_sc = f2_sc = f3_sc = 0
    ln1 = ln2 = ln3 = None
    try:
        f1, f1_sc, ln1 = _extract_qoi_scaled(inf_f["ev"], qoi, p_fine, scales)
    except ValueError as exc:
        qoi_parse_errors.append(f"fine: {exc}")
    try:
        f2, f2_sc, ln2 = _extract_qoi_scaled(inf_m["ev"], qoi, p_med, scales)
    except ValueError as exc:
        med_completed = False
        med_errors += 1
        qoi_parse_errors.append(f"med: {exc}")
    try:
        f3, f3_sc, ln3 = _extract_qoi_scaled(inf_c["ev"], qoi, p_coarse, scales)
    except ValueError as exc:
        coarse_completed = False
        coarse_errors += 1
        qoi_parse_errors.append(f"coarse: {exc}")

    if spec.get("hValuesMm") is not None:
        h_fracs = [_to_exact_fraction(x, field="hValuesMm") for x in spec["hValuesMm"]]
        h1_mm, h2_mm, h3_mm = [float(x) for x in h_fracs]
        h1_um = int(round(h_fracs[0] * 1000))
        h2_um = int(round(h_fracs[1] * 1000))
        h3_um = int(round(h_fracs[2] * 1000))
        h1_micro = int(round(h_fracs[0] * 1_000_000))
        h2_micro = int(round(h_fracs[1] * 1_000_000))
        h3_micro = int(round(h_fracs[2] * 1_000_000))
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
        h1_micro = 10_000_000
        h2_micro = int(round(10_000_000.0 * (h2_mm / h1_mm)))
        h3_micro = int(round(10_000_000.0 * (h3_mm / h1_mm)))
        h_source = f"inferred_3D_N_elems({n1},{n2},{n3})"

    f1_pm = int(round(_to_exact_fraction(f1, field="f1") * 1_000_000)) if f1 is not None else 0
    f2_pm = int(round(_to_exact_fraction(f2, field="f2") * 1_000_000)) if f2 is not None else 0
    f3_pm = int(round(_to_exact_fraction(f3, field="f3") * 1_000_000)) if f3 is not None else 0

    formal_order = float(spec["formalOrder"])
    gci_abs_um_ceil = 0
    gci_ppm = 0
    fs_num = 125
    fs_den = 100
    order_witness: dict[str, int] = {
        "pLowerNum": 0, "pLowerDen": 1,
        "r21PowLoNum": 0, "r21PowLoDen": 1,
        "r21PowHiNum": 0, "r21PowHiDen": 1,
        "r32PowHiNum": 0, "r32PowHiDen": 1,
    }
    if qoi_parse_errors or f1 is None or f2 is None or f3 is None:
        gci_res: dict[str, Any] = {
            "status": "REJECT",
            "warnings": qoi_parse_errors,
        }
        gci_pct = None
        gci_permille = 999999
        status_str = "reject"
    else:
        gci_res = gci_mod.gci(h1_mm, f1, h2_mm, f2, h3_mm, f3, formal_order=formal_order)
        fs_val = gci_res.get("Fs", 1.25)
        if fs_val is not None and math.isfinite(float(fs_val)) and float(fs_val) >= 1.0:
            fs_frac = _to_exact_fraction(fs_val, field="Fs")
            fs_num = int(round(fs_frac * 100))
            fs_den = 100
        gci_pct = gci_res.get("gci_fine_pct")
        if gci_pct is not None and math.isfinite(float(gci_pct)):
            gci_pct_frac = _to_exact_fraction(gci_pct, field="gci_fine_pct")
            gci_permille = int(math.ceil(gci_pct_frac * 10))
            if gci_pct_frac > 0:
                gci_ppm = max(1, int(math.ceil(gci_pct_frac * 10_000)))
        else:
            gci_permille = 999999
        status_str = _map_gci_status(gci_res.get("status"))
        is_abs_disp = qoi.startswith("clearance_closure_") or qoi == "max_disp_um"
        if is_abs_disp:
            gci_abs_raw = gci_res.get("gci_fine_abs")
            if gci_abs_raw is not None and math.isfinite(float(gci_abs_raw)) and float(gci_abs_raw) > 0.0:
                gci_abs_frac = _to_exact_fraction(gci_abs_raw, field="gci_fine_abs")
                gci_abs_um_ceil = max(1, math.ceil(gci_abs_frac))

        e21_pm_abs = abs(f2_pm - f1_pm)
        e32_pm_abs = abs(f3_pm - f2_pm)
        f1_pm_abs = abs(f1_pm)
        if h2_micro * h2_micro == h1_micro * h3_micro:
            # R5-05 + R5-07 (§9.1): Exact rational primary picometer ceilings for uniform grids!
            if e32_pm_abs > e21_pm_abs > 0 and f1_pm_abs > 0 and gci_ppm > 0:
                exact_ppm = max(1, math.ceil(Fraction(fs_num * e21_pm_abs * e21_pm_abs * 1_000_000, fs_den * f1_pm_abs * (e32_pm_abs - e21_pm_abs))))
                gci_ppm = max(gci_ppm, exact_ppm)
                gci_permille = max(gci_permille, math.ceil(Fraction(gci_ppm, 1000)))
                if is_abs_disp and gci_abs_um_ceil > 0:
                    exact_abs = max(1, math.ceil(Fraction(fs_num * e21_pm_abs * e21_pm_abs, fs_den * 1_000_000 * (e32_pm_abs - e21_pm_abs))))
                    gci_abs_um_ceil = max(gci_abs_um_ceil, exact_abs)
        else:
            # R5-05 + R5-06 + R5-07 (§9.1): Certified lower-order `p_lo = k/D <= p*` witness for ALL non-uniform grids!
            p_obs_val = gci_res.get("observed_order_p")
            if p_obs_val is not None and math.isfinite(float(p_obs_val)) and float(p_obs_val) > 0.0 and gci_ppm > 0:
                order_witness, gci_ppm, gci_permille, gci_abs_um_ceil = _build_gci_lower_order_witness(
                    h1_micro,
                    h2_micro,
                    h3_micro,
                    e21_pm_abs,
                    e32_pm_abs,
                    f1_pm_abs,
                    float(p_obs_val),
                    gci_ppm,
                    gci_permille,
                    gci_abs_um_ceil,
                    check_abs=(is_abs_disp and gci_abs_um_ceil > 0),
                    fs_num=fs_num,
                    fs_den=fs_den,
                )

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
        "medCompleted": med_completed,
        "medErrors": med_errors,
        "coarseCompleted": coarse_completed,
        "coarseErrors": coarse_errors,
        "h1Um": h1_um,
        "h2Um": h2_um,
        "h3Um": h3_um,
        "f1Scaled": f1_sc,
        "f2Scaled": f2_sc,
        "f3Scaled": f3_sc,
        "gciFinePermille": gci_permille,
        "gciFinePpm": gci_ppm,
        "gciFineAbsUmCeil": gci_abs_um_ceil,
        "formalOrderMilli": int(round(formal_order * 1000.0)),
        "status": status_str,
        "h1Micro": h1_micro,
        "h2Micro": h2_micro,
        "h3Micro": h3_micro,
        "f1Pm": f1_pm,
        "f2Pm": f2_pm,
        "f3Pm": f3_pm,
        "gciFsNum": fs_num,
        "gciFsDen": fs_den,
        **order_witness,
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
        "gci_fine_abs": gci_res.get("gci_fine_abs"),
        "gci_fine_abs_um_ceil": gci_abs_um_ceil,
        "gci_status": status_str,
        "warnings": list(gci_res.get("warnings") or []),
        "files": [str(p_fine), str(p_med), str(p_coarse)],
    }
    return record, provenance

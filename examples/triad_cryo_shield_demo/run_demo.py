#!/usr/bin/env python3
"""Single-command public Triad 1.1 End-to-End Demo (CAD -> FEM -> Lean 4).

Runs live across all three sibling tools:
  1. MechDfX (`triad_contract.py working-clearance-cad --step ...`) directly on 3-solid OCCT STEP assemblies
     (Shield_S1, Vacuum_Vessel, Sensor_Bracket).
  2. FEMis (`gci.py` + `clearance_evidence.py --from-solver`) directly on real CalculiX C3D20
     thermo-mechanical (coarse/med/fine) and C3D8I modal `.dat`/`.inp` solver outputs.
  3. EngCert (`bin/eng-cert audit --expected-charter-sha256 ... --json`) Lean 4 kernel verification
     (0 sorryAx, 0 ofReduceBool, standard axioms only) + Python oracle cross-check.

Demonstrates 5 live scenarios:
  - Rev A (too-thin 1.5 mm nominal CAD gap) -> NO-GO / REFUTED
  - Rev A + Part-Pair Swap (`Sensor_Bracket` = 7.5 mm instead of `Vacuum_Vessel`) -> NO-GO / REFUTED (Hole #1)
  - Rev B + Modal Swap (`modal_shield.dat` instead of thermo-mechanical `thermo_fine.dat`) -> NO-GO / REFUTED (Hole #2)
  - Rev B + Failed Physical Hardware Test (`experimental_status="FAILED"`) -> NO-GO / REFUTED (Hole #3)
  - Rev B (3.0 mm nominal CAD gap + real CCX thermo-mechanical + converged GCI) -> GO / PROVED
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

DEMO_DIR = Path(__file__).resolve().parent
ENGCERT_ROOT = DEMO_DIR.parent.parent
if str(ENGCERT_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGCERT_ROOT))

from bridge.python_gate import check_package_outcome
from engcert.fem_extractor import _parse_ccx_directional_closure_last_step


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_sibling_scripts(env_var: str, candidates: list[Path], probe_file: str) -> Path:
    env_val = os.environ.get(env_var)
    if env_val:
        p = Path(env_val).resolve()
        if (p / probe_file).is_file():
            return p
    for cand in candidates:
        p = cand.resolve()
        if (p / probe_file).is_file():
            return p
    raise FileNotFoundError(
        f"Could not locate {probe_file}. Set {env_var} to the sibling scripts directory."
    )


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path,
    check: bool = True,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    elan_bin = str(Path.home() / ".elan" / "bin")
    if elan_bin not in env.get("PATH", ""):
        env["PATH"] = f"{elan_bin}:{env.get('PATH', '')}"
    env.setdefault("QT_QPA_PLATFORM", "offscreen")
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout[-1200:]}\nSTDERR:\n{proc.stderr[-1200:]}"
        )
    return proc


def main() -> int:
    femis_scripts = _resolve_sibling_scripts(
        "FEMIS_SCRIPTS_DIR",
        [
            ENGCERT_ROOT / "_deps" / "femis-skill" / "scripts",
            ENGCERT_ROOT.parent / "femis-skill" / "repo" / "scripts",
            ENGCERT_ROOT.parent / "femis-skill" / "scripts",
        ],
        "clearance_evidence.py",
    )
    mechdfx_scripts = _resolve_sibling_scripts(
        "MECHDFX_SCRIPTS_DIR",
        [
            ENGCERT_ROOT / "_deps" / "mechdfx-skill" / "scripts",
            ENGCERT_ROOT.parent / "mechdfx-skill" / "scripts",
        ],
        "triad_contract.py",
    )

    cad_rev_a = DEMO_DIR / "cad" / "cryo_shield_rev_a.step"
    cad_rev_b = DEMO_DIR / "cad" / "cryo_shield_rev_b.step"
    fem_dir = DEMO_DIR / "fem"
    charter_src = DEMO_DIR / "charter.json"
    base_charter = json.loads(charter_src.read_text(encoding="utf-8"))
    charter_sha = _sha256_file(charter_src)

    with tempfile.TemporaryDirectory(prefix="triad11_cryo_demo_") as td:
        work = Path(td)
        cache_dir = ENGCERT_ROOT / ".eng-cert-cache"
        # D1: Always propagate resolved sibling scripts directories to child processes (works with clean env!)
        child_env = {
            "FEMIS_SCRIPTS_DIR": str(femis_scripts),
            "MECHDFX_SCRIPTS_DIR": str(mechdfx_scripts),
        }

        # 1. E6: Live FEMis GCI directly on the EXACT gap-closure QoI `max(Ux_SHIELD_OUTER) - min(Ux_VESSEL_INNER)`
        # in SI-m (meters, matching --unit-system SI-m) across the 3 C3D20 *DLOAD meshes!
        f_coarse, _ = _parse_ccx_directional_closure_last_step(
            fem_dir / "thermo_coarse.dat", nset_a="SHIELD_OUTER", nset_b="VESSEL_INNER", axis="x"
        )
        f_med, _ = _parse_ccx_directional_closure_last_step(
            fem_dir / "thermo_med.dat", nset_a="SHIELD_OUTER", nset_b="VESSEL_INNER", axis="x"
        )
        f_fine, _ = _parse_ccx_directional_closure_last_step(
            fem_dir / "thermo_fine.dat", nset_a="SHIELD_OUTER", nset_b="VESSEL_INNER", axis="x"
        )

        def _run_gci(step_p: Path, rev: str, out_p: Path) -> dict[str, Any]:
            proc_gci = _run_cmd(
                [
                    sys.executable,
                    str(femis_scripts / "gci.py"),
                    "1.0", f"{f_fine:.12e}",
                    "2.0", f"{f_med:.12e}",
                    "4.0", f"{f_coarse:.12e}",
                    "--formal-order", "2.0",
                    "--mode", "cryo_4K_70K",
                    "--revision", rev,
                    "--cad-sha256", _sha256_file(step_p),
                    "--json",
                    "--canonical-status",
                ],
                cwd=ENGCERT_ROOT,
                extra_env=child_env,
            )
            payload = json.loads(proc_gci.stdout)
            out_p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            return payload

        gci_rev_a_out = work / "gci_report_rev_a.json"
        gci_rev_b_out = work / "gci_report_rev_b.json"
        _run_gci(cad_rev_a, "Rev A", gci_rev_a_out)
        gci_payload = _run_gci(cad_rev_b, "Rev B", gci_rev_b_out)

        def _mechdfx_cad_clearance(step_p: Path, group_a: str, group_b: str, rev: str, out_p: Path) -> dict[str, Any]:
            proc = _run_cmd(
                [
                    sys.executable,
                    str(mechdfx_scripts / "triad_contract.py"),
                    "working-clearance-cad",
                    "--clearance-id", "shield_s1_to_vessel_radial",
                    "--step", str(step_p),
                    "--group-a", group_a,
                    "--group-b", group_b,
                    "--dg-mfg-um", "350",
                    "--dg-asm-um", "250",
                    "--prov-cad", "measured_cad",
                    "--prov-mfg", "extracted_drawing",
                    "--prov-asm", "confirmed_engineer",
                    "--mode", "cryo_4K_70K",
                    "--revision", rev,
                    "--json",
                ],
                cwd=ENGCERT_ROOT,
                extra_env=child_env,
            )
            payload = json.loads(proc.stdout)
            out_p.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            return payload

        def _femis_fem_clearance(
            step_p: Path,
            solver_dat: Path,
            mesh_manifest: Path,
            gci_report_p: Path,
            group_a: str,
            group_b: str,
            rev: str,
            out_p: Path,
            *,
            expect_ok: bool = True,
        ) -> dict[str, Any]:
            proc = _run_cmd(
                [
                    sys.executable,
                    str(femis_scripts / "clearance_evidence.py"),
                    "--clearance-id", "shield_s1_to_vessel_radial",
                    "--mode", "cryo_4K_70K",
                    "--group-a", group_a,
                    "--group-b", group_b,
                    "--cad-file", str(step_p),
                    "--from-solver", str(solver_dat),
                    "--mesh-manifest", str(mesh_manifest),
                    "--nset-a", "SHIELD_OUTER",
                    "--nset-b", "VESSEL_INNER",
                    "--closure-mode", "directional",
                    "--axis", "x",
                    "--unit-system", "SI-m",
                    "--gci-report", str(gci_report_p),
                    "--revision", rev,
                    "--qualified",
                    "--out", str(out_p),
                ],
                cwd=ENGCERT_ROOT,
                check=expect_ok,
                extra_env=child_env,
            )
            if not out_p.is_file():
                raise RuntimeError(f"FEMis did not emit {out_p}: {proc.stderr}")
            return json.loads(out_p.read_text(encoding="utf-8"))

        # 2. Extract live MechDfX CAD clearances (Rev A, Rev A part-swap, Rev B)
        cad_a_p = work / "cad_rev_a.json"
        cad_a_swap_p = work / "cad_rev_a_swap.json"
        cad_b_p = work / "cad_rev_b.json"
        cad_a = _mechdfx_cad_clearance(cad_rev_a, "Shield_S1", "Vacuum_Vessel", "Rev A", cad_a_p)
        cad_a_swap = _mechdfx_cad_clearance(cad_rev_a, "Shield_S1", "Sensor_Bracket", "Rev A", cad_a_swap_p)
        cad_b = _mechdfx_cad_clearance(cad_rev_b, "Shield_S1", "Vacuum_Vessel", "Rev B", cad_b_p)

        # 3. Extract live FEMis clearances directly from real CalculiX .dat files
        fem_a_p = work / "fem_rev_a.json"
        fem_a_swap_p = work / "fem_rev_a_swap.json"
        fem_b_p = work / "fem_rev_b.json"
        fem_b_modal_p = work / "fem_rev_b_modal.json"

        fem_a = _femis_fem_clearance(
            cad_rev_a, fem_dir / "thermo_fine.dat", fem_dir / "thermo_fine_mesh_manifest_rev_a.json",
            gci_rev_a_out, "Shield_S1", "Vacuum_Vessel", "Rev A", fem_a_p,
        )
        fem_a_swap = _femis_fem_clearance(
            cad_rev_a, fem_dir / "thermo_fine.dat", fem_dir / "thermo_fine_mesh_manifest_rev_a.json",
            gci_rev_a_out, "Shield_S1", "Sensor_Bracket", "Rev A", fem_a_swap_p,
        )
        fem_b = _femis_fem_clearance(
            cad_rev_b, fem_dir / "thermo_fine.dat", fem_dir / "thermo_fine_mesh_manifest_rev_b.json",
            gci_rev_b_out, "Shield_S1", "Vacuum_Vessel", "Rev B", fem_b_p,
        )
        # Modal attack: FEMis rejects modal_shield.dat for QUALIFIED (emits DIAGNOSTIC or fails closed)
        _femis_fem_clearance(
            cad_rev_b, fem_dir / "modal_shield.dat", fem_dir / "modal_shield_mesh_manifest_rev_b.json",
            gci_rev_b_out, "Shield_S1", "Vacuum_Vessel", "Rev B", fem_b_modal_p,
            expect_ok=False,
        )
        # Even if an attacker forges a QUALIFIED wrapper pointing to modal_shield.dat, Lean blocks via SolverRun.analysisKind!
        fem_b_modal_forged_p = work / "fem_rev_b_modal_forged.json"
        fem_b_modal_forged = copy.deepcopy(fem_b)
        modal_dat_sha = _sha256_file(fem_dir / "modal_shield.dat")
        fem_b_modal_forged["solver_sha256"] = modal_dat_sha
        fem_b_modal_forged["triad_envelope"]["input_sha256"] = modal_dat_sha
        fem_b_modal_forged_p.write_text(json.dumps(fem_b_modal_forged, indent=2) + "\n", encoding="utf-8")

        def _make_manifest(
            tag: str,
            step_p: Path,
            cad_json: Path,
            fem_json: Path,
            *,
            rev: str,
            rev_slug: str,
            fine_dat: Path,
            fine_mm: Path,
            include_gci: bool = True,
        ) -> Path:
            gci_list = []
            if include_gci:
                gci_list.append(
                    {
                        "studyId": "cryo_disp_gci",
                        "mode": "cryo_4K_70K",
                        "qoiKey": "clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER",
                        "unitSystem": "SI_m_kg_s",
                        "formalOrder": 2.0,
                        "hValuesMm": [1.0, 2.0, 4.0],
                        "finePath": str(fem_dir / "thermo_fine.dat"),
                        "medPath": str(fem_dir / "thermo_med.dat"),
                        "coarsePath": str(fem_dir / "thermo_coarse.dat"),
                        "meshManifestPath": str(fem_dir / f"thermo_fine_mesh_manifest_{rev_slug}.json"),
                        "medMeshManifestPath": str(fem_dir / f"thermo_med_mesh_manifest_{rev_slug}.json"),
                        "coarseMeshManifestPath": str(fem_dir / f"thermo_coarse_mesh_manifest_{rev_slug}.json"),
                    }
                )
            mf = {
                "revision": rev,
                "geometry": {"stepPath": str(step_p)},
                "runs": [
                    {
                        "runId": "thermo_fine",
                        "mode": "cryo_4K_70K",
                        "unitSystem": "SI_m_kg_s",
                        "path": str(fine_dat),
                        "meshManifestPath": str(fine_mm),
                    }
                ],
                "gciStudies": gci_list,
                "rkdPackages": [],
                "artifacts": [],
                "externalChecks": [],
                "workingClearances": [
                    {
                        "clearanceId": "shield_s1_to_vessel_radial",
                        "cadReportPath": str(cad_json),
                        "femReportPath": str(fem_json),
                    }
                ],
            }
            mp = work / f"manifest_{tag}.json"
            mp.write_text(json.dumps(mf, indent=2) + "\n", encoding="utf-8")
            return mp

        # Prepare Rev B Charter variant with experimental_status == "FAILED" (Hole #3 demo)
        charter_hw_fail = copy.deepcopy(base_charter)
        charter_hw_fail["triadRequirements"][0]["experimental_status"] = "FAILED"
        charter_hw_fail_p = work / "charter_hw_fail.json"
        charter_hw_fail_p.write_text(json.dumps(charter_hw_fail, indent=2) + "\n", encoding="utf-8")
        charter_hw_fail_sha = _sha256_file(charter_hw_fail_p)

        scenarios = [
            (
                "1. Rev A (1.5 mm gap — too thin)",
                charter_src,
                charter_sha,
                _make_manifest(
                    "rev_a", cad_rev_a, cad_a_p, fem_a_p,
                    rev="Rev A", rev_slug="rev_a", fine_dat=fem_dir / "thermo_fine.dat",
                    fine_mm=fem_dir / "thermo_fine_mesh_manifest_rev_a.json", include_gci=True,
                ),
                "REFUTED",
                2,
                "verdict=EngCert.Core.IntervalVerdict.refuted",
            ),
            (
                "2. Rev A + Part-Pair Swap (Sensor_Bracket = 7.5 mm)",
                charter_src,
                charter_sha,
                _make_manifest(
                    "rev_a_swap", cad_rev_a, cad_a_swap_p, fem_a_swap_p,
                    rev="Rev A", rev_slug="rev_a", fine_dat=fem_dir / "thermo_fine.dat",
                    fine_mm=fem_dir / "thermo_fine_mesh_manifest_rev_a.json", include_gci=True,
                ),
                "REFUTED",
                2,
                "cadPair=([Shield_S1],[Sensor_Bracket])",
            ),
            (
                "3. Rev B + Modal Swap (modal_shield.dat)",
                charter_src,
                charter_sha,
                _make_manifest(
                    "rev_b_modal", cad_rev_b, cad_b_p, fem_b_modal_forged_p,
                    rev="Rev B", rev_slug="rev_b", fine_dat=fem_dir / "modal_shield.dat",
                    fine_mm=fem_dir / "modal_shield_mesh_manifest_rev_b.json", include_gci=False,
                ),
                "REFUTED",
                2,
                "run=thermo_fine(modal)",
            ),
            (
                "4. Rev B + Failed Hardware Test (experimental_status=FAILED)",
                charter_hw_fail_p,
                charter_hw_fail_sha,
                _make_manifest(
                    "rev_b_hw_fail", cad_rev_b, cad_b_p, fem_b_p,
                    rev="Rev B", rev_slug="rev_b", fine_dat=fem_dir / "thermo_fine.dat",
                    fine_mm=fem_dir / "thermo_fine_mesh_manifest_rev_b.json", include_gci=True,
                ),
                "REFUTED",
                2,
                "[CHARTER/HARDWARE] Failed physical hardware test(s): [CLR-001]",
            ),
            (
                "5. Rev B (3.0 mm gap + real CCX thermo-mech + GCI PASS)",
                charter_src,
                charter_sha,
                _make_manifest(
                    "rev_b_ok", cad_rev_b, cad_b_p, fem_b_p,
                    rev="Rev B", rev_slug="rev_b", fine_dat=fem_dir / "thermo_fine.dat",
                    fine_mm=fem_dir / "thermo_fine_mesh_manifest_rev_b.json", include_gci=True,
                ),
                "PROVED",
                0,
                None,
            ),
        ]

        print("================================================================================")
        print("Triad 1.1 Public End-to-End Demo: Cryo Shield Working Clearance (CAD->FEM->Lean4)")
        print("================================================================================")
        print(f"  MechDfX CAD gap (Rev A): Shield_S1 <-> Vacuum_Vessel = {cad_a['g_cad_min_um']} um "
              f"(spoofed Sensor_Bracket = {cad_a_swap['g_cad_min_um']} um)")
        print(f"  MechDfX CAD gap (Rev B): Shield_S1 <-> Vacuum_Vessel = {cad_b['g_cad_min_um']} um")
        print(f"  FEMis CCX C3D20 thermo-mechanical gap closure: dg_thermal={fem_b['dg_thermal_um']} um, "
              f"dg_mech={fem_b['dg_mech_um']} um, u_num={fem_b['u_num_um']} um "
              f"(gap GCI_fine={gci_payload['gci_fine_pct']:.3f}%, p={gci_payload['observed_order_p']:.2f}, {gci_payload['status']})")
        print("--------------------------------------------------------------------------------")

        for label, ch_p, ch_sha, mf_p, want_outcome, want_rc, want_ob_sub in scenarios:
            ev_p = work / f"ev_{mf_p.stem}.json"
            proc = _run_cmd(
                [
                    sys.executable,
                    str(ENGCERT_ROOT / "bin" / "eng-cert"),
                    "audit",
                    "--charter", str(ch_p),
                    "--expected-charter-sha256", ch_sha,
                    "--manifest", str(mf_p),
                    "--cache-dir", str(cache_dir),
                    "--out-evidence", str(ev_p),
                    "--json",
                ],
                cwd=ENGCERT_ROOT,
                check=False,
                extra_env=child_env,
            )
            try:
                rep = json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"{label}: eng-cert did not emit JSON (rc={proc.returncode}): {exc}\n"
                    f"STDOUT:\n{proc.stdout[-1200:]}\nSTDERR:\n{proc.stderr[-1200:]}"
                ) from exc
            ev_bundle = json.loads(ev_p.read_text(encoding="utf-8"))
            py_outcome, _ = check_package_outcome(json.loads(ch_p.read_text(encoding="utf-8")), ev_bundle["evidence"])
            assert proc.returncode == want_rc, f"{label}: rc={proc.returncode} != {want_rc}\n{proc.stdout}"
            assert rep["outcome"] == want_outcome, f"{label}: outcome={rep['outcome']} != {want_outcome}"
            assert rep["kernel_verified"] is True, f"{label}: kernel_verified={rep['kernel_verified']}"
            assert py_outcome == want_outcome, f"{label}: python mirror={py_outcome} != {want_outcome}"
            obs = rep["open_obligations"]
            if want_ob_sub is not None:
                matched = [ob for ob in obs if want_ob_sub in ob]
                assert matched, f"{label}: expected obligation containing {want_ob_sub!r}, got {obs}"
                shown_ob = matched[0]
            else:
                assert obs == [], f"{label}: expected 0 open obligations, got {obs}"
                shown_ob = "0 open obligations (standard axioms only)"
            print(f"  [{rep['verdict']:5s} / {rep['outcome']:7s}] {label}")
            print(f"      -> {shown_ob[:130]}")

        print("================================================================================")
        print("OK: All 5 live Triad 1.1 scenarios verified identically by Lean 4 kernel & Python.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())

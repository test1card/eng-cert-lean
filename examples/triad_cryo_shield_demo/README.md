# Triad 1.1 Public End-to-End Demo: Cryogenic Shield Working Clearance (`CAD -> FEM -> Lean 4`)

Self-contained, live 3-tool demonstration of the engineering verification triad (**MechDfX v0.6.0 + FEMis v1.5.0 + EngCert v4.4.0**):

- **Geometry (`cad/`):** Real 3-solid OpenCASCADE STEP assemblies (`Vacuum_Vessel`, `Shield_S1`, `Sensor_Bracket`):
  - `cryo_shield_rev_a.step`: 1.5 mm (`1500 um`) nominal radial gap between `Shield_S1` and `Vacuum_Vessel` (too thin).
  - `cryo_shield_rev_b.step`: 3.0 mm (`3000 um`) nominal radial gap (compliant).
- **Real CalculiX FEA (`fem/`, didactic 3D strip segment):**
  - 3-grid quadratic `C3D20` thermo-mechanical convergence series (`thermo_coarse` 1×1×4, `thermo_med` 2×2×8, `thermo_fine` 4×4×16 per wall) representing a didactic 20 mm × 100 mm × 6 mm plane-strain (`SYM_Y`) wall strip segment of the coaxial shield & vacuum vessel (not a full 3D pressure-vessel qualification model):
    - Vacuum Vessel outer face (`x = 0.015 m`, area `0.002 m^2`): uniform 1 bar (`1.0e5 Pa`) external vacuum pressure via `*DLOAD` (`P4`, total force `200 N`).
    - Shield S1 (Al 6061): smooth axial cooldown `293 K` (warm flange `z = 0`) → `70 K` (tip `z = 0.10 m`) via `*TEMPERATURE`, plus uniform `0.2 bar` (`2.0e4 Pa`) lateral bowing pressure via `*DLOAD` (`P6`, area `0.002 m^2`, total force `40 N`).
    - **Exact gap-closure GCI (`clearance_closure_x_um:SHIELD_OUTER:VESSEL_INNER`):** `455.30 → 478.98 → 484.39 um`, observed order `p = 2.13` (vs formal order `2.0`), `GCI_fine = 0.414%`, `PASS`, `u_num_um = 3 um`.
  - Separate real CalculiX modal run (`modal_shield`: `*FREQUENCY`) to demonstrate live anti-modal-swap enforcement.
- **Frozen Charter (`charter.json`):** Locks `CLR-001` (`g_work_min_um >= 1000 um`) to `solverRunId = "thermo_fine"` and exact concrete part pair `["Shield_S1"] <-> ["Vacuum_Vessel"]`, plus `GCI-001` on exact gap closure (`<= 5%`) and `U0_units` (`SI_m_kg_s`).

## One-Command Run

```bash
python examples/triad_cryo_shield_demo/run_demo.py
```

Expected live outcomes (all verified by the Lean 4 kernel with `0 sorryAx`, `0 ofReduceBool`, standard axioms only):

| Scenario | Verdict | Why |
|---|---|---|
| 1. Rev A (1.5 mm gap) | `NO-GO / REFUTED` | Guaranteed working clearance `< 1000 um` after tolerances + CCX thermo-mechanical closure + GCI bound |
| 2. Rev A + Part-Pair Swap (`Sensor_Bracket`) | `NO-GO / REFUTED` | Hole #1 blocked: CAD/FEM pair `["Shield_S1"] <-> ["Sensor_Bracket"]` rejected against Charter `["Shield_S1"] <-> ["Vacuum_Vessel"]` |
| 3. Rev B + Modal Swap (`modal_shield.dat`) | `NO-GO / REFUTED` | Hole #2 blocked: `SolverRun.analysisKind = .modal` rejected for working clearance |
| 4. Rev B + Failed Hardware Test (`FAILED`) | `NO-GO / REFUTED` | Hole #3 blocked: `Charter.failedExperimentalReqs` non-empty forces fail-closed `NO-GO` |
| 5. Rev B (3.0 mm gap + real CCX + GCI PASS) | `GO / PROVED` | Guaranteed working clearance `>= 1000 um`, `kernel_verified = true` |

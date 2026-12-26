# Triad 1.1 Public End-to-End Demo: Cryogenic Shield Working Clearance (`CAD -> FEM -> Lean 4`)

Self-contained, live 3-tool demonstration of the engineering verification triad (**MechDfX v0.6.0 + FEMis v1.5.0 + EngCert v4.4.0**):

- **Geometry (`cad/`):** Real 3-solid OpenCASCADE STEP assemblies (`Vacuum_Vessel`, `Shield_S1`, `Sensor_Bracket`):
  - `cryo_shield_rev_a.step`: 1.5 mm (`1500 um`) nominal radial gap between `Shield_S1` and `Vacuum_Vessel` (too thin).
  - `cryo_shield_rev_b.step`: 3.0 mm (`3000 um`) nominal radial gap (compliant).
- **Real CalculiX FEA (`fem/`):**
  - 3-grid C3D8I thermo-mechanical convergence series (`thermo_coarse`, `thermo_med`, `thermo_fine`: `*STATIC` + `*TEMPERATURE` 293 K -> 70 K + vacuum differential load, `GCI_fine = 0.457%`, `p = 1.50`, `PASS`).
  - Separate real CalculiX modal run (`modal_shield`: `*FREQUENCY`) to demonstrate live anti-modal-swap enforcement.
- **Frozen Charter (`charter.json`):** Locks `CLR-001` (`g_work_min_um >= 1000 um`) to `solverRunId = "thermo_fine"` and exact concrete part pair `["Shield_S1"] <-> ["Vacuum_Vessel"]`, plus `GCI-001` (`<= 5%`) and `U0_units` (`SI_m_kg_s`).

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

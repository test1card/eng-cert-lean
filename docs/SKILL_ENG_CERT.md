---
name: eng-cert
description: >-
  Formal Lean 4 engineering & RKD/ESKD qualification verifier (the 3rd pillar
  alongside `mechdfx` and `femis`). Freezes engineering acceptance criteria in
  a separate `charter.json`, extracts raw facts + SHA-256 provenance directly
  from 3D STEP files, raw CalculiX/MAPDL solver bundles, and raw-table RKD/ESKD
  SSOT packages (`ssot_package.json`), and issues a Lean 4 kernel-verified
  `GO (QUALIFIED)` or `NO-GO (WITHHELD)` verdict (`0` sorryAx, `0` ofReduceBool).
  Use when certifying or gating a mechanical/CAE/RKD package, freezing a TZ
  charter, auditing cross-artifact revision unity, or extending `EngCert/Core/`
  with new formal verification rules. Do NOT use to design CAD/DFM/tolerances
  (use `mechdfx`) or to set up/solve FEA/CFD models (use `femis`).
license: Apache-2.0
metadata:
  version: "4.0.1"
---

# `eng-cert` — Formal Lean 4 Engineering & RKD/ESKD Verifier

> **Third pillar of the engineering triad (`mechdfx` · `femis` · `eng-cert`):**
> - **`mechdfx`** owns hardware reality (CAD, DFA/kinematics, tool access, tolerances, DFM, COTS, BOM/drawings).
> - **`femis`** owns physics & simulation (meshing, BCs/materials, CalculiX/Ansys MAPDL, GCI, V&V).
> - **`eng-cert`** owns the **unforgeable final qualification verdict**: it does NOT design parts or validate Ansys internals — it takes the engineer's frozen `charter.json` + raw artifacts produced via `mechdfx` and `femis`, and proves inside the **Lean 4 kernel** that every artifact belongs to the same STEP revision and satisfies every numerical, relational, and RKD invariant with zero silent skips.

## Locating the `eng-cert` CLI (v4)

Resolve `ENGCERT_ROOT` in this order (confirm `check-spec` reports `EngCert v4` and 12 theorems):
1. `$ENGCERT_ROOT` if set,
2. `/home/vladimir/.bb/plugins/environment-git-worktree/host-data/worktrees/thr_py5hmj4kg6-1/eng-cert-lean` (active v4 checkout until merged to `main`),
3. `/home/vladimir/projects/eng-cert-lean`.

Always ensure `PATH="$HOME/.elan/bin:$PATH"` when invoking Lean / `eng-cert`.

```bash
export PATH="$HOME/.elan/bin:$PATH"
"$ENGCERT_ROOT/bin/eng-cert" check-spec
```

## Non-Negotiable Rules (Anti-Gaming Contract)

1. **Physical Separation of Goals vs Evidence:**
   - **`charter.json`** holds ALL targets, bounds, `UnitSystem`, `requiredModes`, `allowedDetachedParts`, `allowedCollisions` (with `maxVolumeMilliMm3`), and `rkdCharter`. Freeze it with the engineer **before** treating any run as `GO`. Its SHA-256 is embedded in every `.lean` certificate.
   - **`manifest.json`** holds ONLY paths to raw artifacts on disk (`stepPath`, solver `.dat/.out`, `meshManifestPath`/`provenanceManifestPath`, `ssotPackagePath`).
   - **NEVER** modify `charter.json` to make a failing design pass. Fix the CAD/mesh/solver/RKD or escalate the conflict to the engineer.
2. **Zero Auto-Stamped Provenance (`cadHash`):**
   - Every FEM run and GCI study MUST supply either:
     - `meshManifestPath`: JSON written by the mesher containing `{"step_sha256": "<64-hex>", "inp_sha256": "<64-hex>"}` (verified live against `.inp` on disk!), OR
     - `provenanceManifestPath`: JSON containing `{"step_sha256": "<64-hex>", "solver_sha256": "<64-hex>"}` (verified live against `.dat`/`.out` on disk!).
   - Every external JSON artifact MUST supply `cadStepShaKeys` or `provenanceManifestPath` (`artifact_sha256` + `step_sha256`).
   - Every RKD package links automatically via `source_artifacts.cad_step.sha256` re-hashed live against the STEP file.
3. **Hard-Rejected Backdoors (raise `ValueError` fail-closed):**
   - Never use `precomputedCad`, `allowedCollisionPairs`, `geometry.measurements`, `extraMetrics`, fileless `artifacts`, `cadHashOverride`, `includeSiblings=false`, `modeIndex`, `singleLayerWallPct`, or free-floating unit multipliers (`massUnitToG`, `stressUnitToKPa`, etc.).
   - Use ONLY the closed `UnitSystem` enum: `"SI_m_kg_s" | "MM_N_tonne_s" | "MM_N_kg_ms"`.
   - For CalculiX runs, sibling `.inp`, `.sta`, AND `.log` MUST exist beside `.dat` (missing `.log` forces `runCompleted=false`).
4. **Honest Status & Hardware Gate Discipline:**
   - `eng-cert audit` exit `0` (`GO / QUALIFIED`) proves mathematical & cross-artifact consistency against the frozen `charter.json` — aligned with `mechdfx`/`femis` `RELEASE-CANDIDATE`.
   - It **NEVER** closes physical shop-floor, OEM Gate 0, or hardware bench-test gates.

---

## Standard Workflow (Triad Execution)

### Step 1 — Freeze `charter.json` (with the engineer / TZ)
If starting from an existing project folder, scaffold 3 separated drafts first:
```bash
"$ENGCERT_ROOT/bin/eng-cert" init <project_dir> --out-dir <audit_dir>
# Writes: charter.draft.json (zero _observed numbers), manifest.draft.json, scan_report.json
```
Replace every `"__CONFIRM_FROM_TZ__"` with engineer-confirmed values and save as `charter.json`.

### Step 2 — Produce Raw Artifacts via `mechdfx` + `femis`
- **CAD (`mechdfx`):** export clean named 3D `.step` (every part has a unique `Label` in FreeCAD/OCCT; no unclosed `TopoDS_Shell`s).
- **FEA (`femis`):** mesh directly from that STEP and emit `<stem>_mesh_manifest.json`:
  ```json
  {
    "schema": "engcert.mesh_manifest.v1",
    "step_file": "assembly.step",
    "step_sha256": "<sha256 of assembly.step>",
    "inp_file": "run.inp",
    "inp_sha256": "<sha256 of run.inp>"
  }
  ```
  - **Minimal CalculiX `.inp` output cards (on the LAST `*STEP`, never `FREQUENCY=0`):**
    - Static run (`reaction_mag_mN`, `rf_boundary_coverage_permille`, `max_disp_um`, `max_mises_kPa`, `stress_elset_coverage_permille`):
      ```text
      *NODE PRINT, NSET=<FULL_BC_NSET>, TOTALS=ONLY
      RF
      *NODE PRINT, NSET=NALL
      U
      *EL PRINT, ELSET=E_GAUGE
      S
      ```
    - Modal run (`mode_1_mHz` AND `mesh_mass_g` from CalculiX `TOTAL EFFECTIVE MASS` — plain `*STATIC` does NOT emit mesh mass):
      ```text
      *STEP
      *FREQUENCY
      4
      *END STEP
      ```
  - **3-Mesh GCI grid sizing note:** When `hValuesMm` is omitted in `manifest.json`, `eng-cert` computes effective 3D spacing strictly as `h_i = N_elems^(-1/3)` from each `.inp` (`inferred_3D_N_elems`). On unstructured 3D meshes, target **≥ 2.3× element-count growth per refinement level** so `r21 = (N1/N2)^(1/3) >= 1.30` and `r32 = (N2/N3)^(1/3) >= 1.30`. Also ensure `manifest.json` float `formalOrder` matches `charter.json` integer `formalOrderMilli = round(formalOrder * 1000)` (`gci.py` flags `marginal` if `|p_obs - formalOrder| / formalOrder > 25%` or `r < 1.30`; exact reasons appear in `extraction.gci[].warnings`).
- **RKD/ESKD (`mechdfx`-compatible `ssot_package.json`):** A single `ssot_package.json` validates cleanly under BOTH `mechdfx/scripts/ssot_bom_check.py` (strict `additionalProperties: false`) AND `eng-cert audit`. Put standard codes in `bom_items[].standard_ref` (automatically harvested into Lean `citedStandards` when top-level `cited_standards` is absent) and use `cad_status` values `modeled | bulk_consumable | unmodeled_discrete` (non-`modeled` items map to Lean `.consumable`, `reference` maps to `.reference`).

### Step 3 — Run the Formal Lean 4 Gate
```bash
"$ENGCERT_ROOT/bin/eng-cert" audit \
  --charter charter.json \
  --manifest manifest.json \
  --out-cert Cert.lean \
  --out-evidence evidence_bundle.json \
  --cache-dir .eng-cert-cache \
  --json
```
- Exit `0` → **`GO (QUALIFIED)`**: Lean 4 kernel proved `QualifiedPackage charter evidence` (`0` `sorryAx`, `0` `ofReduceBool`, standard axioms only).
- Exit `2` → **`NO-GO (WITHHELD)`**: read `open_obligations` (formally complete via `diagnose_iff_qualified`) and `extraction.gci[].warnings`, fix the underlying CAD / FEA / RKD defect, and never relax `charter.json` without explicit engineer approval.

---

## Complete Schema Reference

### `charter.json` top-level skeleton
```json
{
  "projectName": "My_Assembly",
  "requiredModes": ["static", "modal", "rkd"],
  "allowedDetachedParts": [],
  "allowedCollisions": [
    {"partA": "Nut_M4", "partB": "Bolt_M4", "maxVolumeMilliMm3": 5000}
  ],
  "requirements": [ ... ]
}
```

### Supported `Requirement` types inside `charter.json.requirements`
- `runUnitSystem`: `{"reqId", "type": "runUnitSystem", "mode", "runId", "expectedUnits": "SI_m_kg_s"|"MM_N_tonne_s"|"MM_N_kg_ms"}`
- `runParity`: `{"reqId", "type": "runParity", "mode", "runId", "metric", "target", "absTol", "relTolPermille"}`
- `runLowerBound` / `runUpperBound`: `{"reqId", "type": "runLowerBound"|"runUpperBound", "mode", "runId", "metric", "minVal"|"maxVal"}`
  - Auto-extracted run metrics: `reaction_mag_mN`, `mesh_mass_g`, `max_disp_um`, `max_mises_kPa`, `mode_1_mHz`, `buckling_sf_milli`, `has_negative_buckling`, `min_signed_buckling_sf_milli`, `heat_abs_mW`, `heat_net_mW`, `max_temp_mK`, `min_temp_mK`, `stress_elset_coverage_permille`, `disp_nset_coverage_permille`, `rf_boundary_coverage_permille`, `single_layer_pct`.
- `submodelMassParity`: `{"reqId", "type": "submodelMassParity", "mode", "runId", "parts": [{"partName": "*"|"<STEP Label>", "densityKgM3": 7850}], "tolPermille": 15}` (resolves live OCCT part volumes!)
- `crossSolver`: `{"reqId", "type": "crossSolver", "mode", "runA", "runB", "metric", "absTol", "relTolPermille"}` (requires 2 distinct solvers + distinct `bundleSha256`)
- `gciConverged`: `{"reqId", "type": "gciConverged", "mode", "studyId", "targetRunId", "qoiKey", "formalOrderMilli", "maxGciPermille", "allowMarginal": false}`
  - Supported `qoiKey`: `max_disp_um`, `max_mises_kPa`, `reaction_mag_mN`, `mode_1_mHz`, `heat_net_mW`, `heat_set_abs:<SET>`.
- `cadLowerBound` / `cadUpperBound` (cannot cover `requiredModes`): `{"reqId", "type", "metric", "minVal"|"maxVal"}`
  - Auto-extracted OCCT metrics: `bbox_x_um`, `bbox_y_um`, `bbox_z_um`, `total_volume_mm3`, `min_solid_volume_mm3`, `max_solid_volume_mm3`.
- `rkdPackage`: `{"reqId", "type": "rkdPackage", "mode", "packageId", "rkdCharter": {"massRollupTolPermille": 5, "requireMaterialOnDraws": true, "requireE4Schematic": false, "allowedStandards": []}}`
- `artifactBound`: `{"reqId", "type": "artifactBound", "mode", "artifactId", "metric", "minVal", "maxVal"}`

### `manifest.json` top-level skeleton
```json
{
  "revision": "Rev 1",
  "geometry": {"stepPath": "cad/asm.step", "volTolMm3": 0.001, "contactTolMm": 0.20},
  "runs": [
    {"runId": "static_fine", "mode": "static", "unitSystem": "MM_N_tonne_s",
     "path": "fem/fine.dat", "meshManifestPath": "fem/fine_mesh_manifest.json"}
  ],
  "gciStudies": [
    {"studyId": "disp_gci", "mode": "static", "unitSystem": "MM_N_tonne_s",
     "qoiKey": "max_disp_um", "formalOrder": 2.0,
     "finePath": "fem/fine.dat", "medPath": "fem/med.dat", "coarsePath": "fem/coarse.dat",
     "meshManifestPath": "fem/fine_mesh_manifest.json"}
  ],
  "rkdPackages": [{"packageId": "rkd", "ssotPackagePath": "rkd/ssot_package.json"}],
  "artifacts": []
}
```

### `ssot_package.json` item-level skeleton (shared 1:1 with `mechdfx`)
```json
{
  "document_header": {"document_id": "ASM-001", "revision": "Rev 1"},
  "declared_total_mass_kg": 0.128363,
  "source_artifacts": {
    "cad_step": {"path": "../cad/asm.step", "sha256": "<64-hex>"},
    "bom_csv":  {"path": "bom.csv",         "sha256": "<64-hex>"}
  },
  "cad_parts": [
    {"part_number": "ASM-001-01", "qty": 1, "mass_each_kg": 0.120931, "material": "PETG"}
  ],
  "bom_items": [
    {"balloon": "1", "part_number": "ASM-001-01", "qty": 1, "mass_each_kg": 0.120931,
     "material": "PETG", "standard_ref": null, "cad_status": "modeled"},
    {"balloon": "2", "part_number": "ISO-4762-M4", "qty": 2, "mass_each_kg": 0.002664,
     "material": "Steel 8.8", "standard_ref": "ISO 4762", "cad_status": "modeled"}
  ],
  "drawing_callouts": [
    {"balloon": "1", "part_number": "ASM-001-01", "qty": 1, "material": "PETG"},
    {"balloon": "2", "part_number": "ISO-4762-M4", "qty": 2, "material": "Steel 8.8"}
  ],
  "schematic_designators": [],
  "bom_designators": []
}
```

## Extending `EngCert/Core/` for New Domains
Before adding any new Lean module (`EngCert/Core/<Domain>.lean`), read `$ENGCERT_ROOT/VERIFIER_AUTHORING_GUIDE.md`. Every extension must:
1. Keep zero Mathlib, zero `sorryAx`, zero `ofReduceBool`,
2. Prove a non-trivial domain invariant + preserve `diagnose_iff_qualified`,
3. Pass differential Lean-vs-Python fuzzing (`tests/test_logic_invariants.py`) and Red-Team sabotage tests (`tests/test_redteam_regressions.py`).

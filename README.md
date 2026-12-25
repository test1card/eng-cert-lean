# eng-cert-lean — Formal Engineering & RKD/ESKD Verifier (v4)

Hardened, domain-independent formal verification system in **Lean 4** (`0` Mathlib, `0` `sorryAx`, `0` `ofReduceBool`) that takes:
- a **physically separated, SHA-256 hashed frozen Charter** (`charter.json`),
- a **manifest** (`manifest.json`) pointing to real 3D geometry (`.step`/`.stp`), raw FEM solver bundles (CalculiX `.dat/.inp/.sta/.log`, Ansys MAPDL `.out`), and raw-table RKD/ESKD packages (`ssot_package*.json` + source PDFs/CSVs/STEP on disk),

and emits a Lean 4 kernel-verified **`GO (QUALIFIED)`** or **`NO-GO (WITHHELD)`** verdict with formally complete diagnostics (`diagnose_iff_qualified`).

## Architecture (`EngCert` v4 — Hardened Against Red-Team Exploits)

1. **Modular Lean 4 Core (`EngCert/Core/` + `EngCert/Spec.lean`, 12 Universal Theorems):**
   - [`EngCert/Core/Units.lean`](EngCert/Core/Units.lean): consistent `UnitSystem` enum (`SI_m_kg_s | MM_N_tonne_s | MM_N_kg_ms`) frozen in the Charter — zero free-floating JSON unit multipliers.
   - [`EngCert/Core/Physics.lean`](EngCert/Core/Physics.lean):
     - `absOrRelWithin` (safe at zero balance, e.g. `∑ Q = 0 ± 10 mW`),
     - `multiMaterialMassParity` (`∑ V_i(live STEP) · ρ_i(frozen Charter)` vs solver `mesh_mass_g` in exact integer µg),
     - `GciMathSound` proving `r21 ≥ 1.3`, `r32 ≥ 1.3`, `(f2-f1)(f3-f2) > 0`, `|f2-f1| < |f3-f2|` directly on raw `(h_i, f_i)` inside Lean, with `fineBundleSha256` bound to `targetRun.bundleSha256` and frozen `qoiKey` / `formalOrderMilli`.
   - [`EngCert/Core/RkdSsot.lean`](EngCert/Core/RkdSsot.lean): certified `O(n)` raw-table RKD/ESKD checker verifying CAD ↔ BOM (`modeled`/`consumable`/`reference`), BOM ↔ drawing callouts (balloon, PN, qty, material), E3/E4 schematic designator closure, exact mg mass rollups, live SHA-256 digests of every source PDF/CSV/STEP on disk, and optional GOST/DIN/ISO standard whitelist.
   - [`EngCert/Spec.lean`](EngCert/Spec.lean): master `QualifiedPackage`, `AllowedCollision` (explicit pair + volume cap), `cadLowerBound`/`cadUpperBound` barred from covering `requiredModes`, and `diagnose_iff_qualified : diagnosePackage c p = [] ↔ QualifiedPackage c p`.
2. **Hardened Fail-Closed Extractors (`engcert/`):**
   - [`engcert/step_extractor.py`](engcert/step_extractor.py): isolated `FREECAD_USER_HOME` / `XDG_*`, deterministic STEP import (`UseLinkGroup=False`, `ExpandCompound=True`, `App::Link` + `App::Part` global placements), counts unclosed `TopoDS_Shell`s as `invalid_solids`, exact `eps=0.0` broad-phase AABB, emits all collisions + live `part_volumes_mm3`.
   - [`engcert/fem_extractor.py`](engcert/fem_extractor.py): whole-bundle SHA-256 (`dat+inp+sta+log`), mandatory `.log` for CalculiX, **zero `default_cad_hash` auto-stamping** (requires verified `meshManifestPath` checking live `inp_sha256` or `provenanceManifestPath` checking live `solver_sha256`), recursive `*INCLUDE` + last-`*STEP` + `FREQUENCY=0` filtering + exact `target_rf_set` boundary coverage, preserves negative buckling eigenvalues (`has_negative_buckling`), strict `modes[0]`.
   - [`engcert/rkd_extractor.py`](engcert/rkd_extractor.py): live raw-table RKD extractor re-hashing every file in `source_artifacts` on disk.
   - [`engcert/init_scanner.py`](engcert/init_scanner.py): emits 3 physically separated files (`charter.draft.json` with zero `_observed` values, `manifest.draft.json`, `scan_report.json`).

## Quick Start

```bash
# 1. Compile EngCert v4 and audit all 12 universal theorems (0 sorryAx, 0 ofReduceBool)
./bin/eng-cert check-spec

# 2. Auto-scan any engineering project into 3 separated draft files (fails closed until TZ targets confirmed)
./bin/eng-cert init /path/to/project_dir --out-dir ./audit_draft

# 3. Domain 1 — Live gmsh + CalculiX Cantilever Beam (mesh_manifest provenance, GCI, live STEP mass parity)
./bin/eng-cert audit --charter cases/cantilever_beam/charter.json --manifest cases/cantilever_beam/manifest_ok.json
./bin/eng-cert audit --charter cases/cantilever_beam/charter.json --manifest cases/cantilever_beam/manifest_bad.json

# 4. Domain 2 — Live 12-solid HX-200 Bolted Flange (gmsh+ccx *DLOAD + Blind_Cover submodel mass + raw RKD SSOT)
./bin/eng-cert audit --charter cases/hx200_flange/charter.json --manifest cases/hx200_flange/manifest_ok.json
./bin/eng-cert audit --charter cases/hx200_flange/charter.json --manifest cases/hx200_flange/manifest_flawed.json

# 5. Domain 3 — Real KTI2.000.000 Rev 3.4 (805-solid STEP + CCX/MAPDL + 125-row raw RKD SSOT, 17 live digests)
./bin/eng-cert audit --charter cases/kti2_rev34/charter.json --manifest cases/kti2_rev34/manifest.json --cache-dir .eng-cert-cache

# 6. Run full verification suite (CLI 3-domain E2E + randomized Lean==Python fuzzer + 11 Red-Team regressions)
pytest -v
```

## Authoring New Verifiers

See [`VERIFIER_AUTHORING_GUIDE.md`](VERIFIER_AUTHORING_GUIDE.md) for the step-by-step playbook on building, structuring, and Red-Teaming formal verifiers for RKD/ESKD packages, cryostats, pressure vessels, and instrumentation systems without falling into proof theater.

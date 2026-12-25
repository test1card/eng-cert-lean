# eng-cert-lean — Domain-Independent Proof-Carrying Engineering Verifier (v3)

End-to-end engineering verifier that takes **Frozen Requirements (`Charter`) + Real 3D Geometry (`.step`/`.stp`) + Raw Solver Outputs (CalculiX `.dat/.sta/.log/.inp`, Ansys MAPDL `.out`) + Hashed Artifacts** and outputs a Lean 4 kernel-verified **`GO (QUALIFIED)`** or **`NO-GO (WITHHELD)`** verdict.

## Anti-Gaming Architecture (`EngCert/Spec.lean` v3)

1. **Strict Separation of Goals vs Evidence (no moving the goalposts):**
   - `Charter` owns **all** targets, tolerances, bounds, required operating modes, and explicit detached-part exceptions by **exact STEP `PRODUCT` name** (`allowedDetachedParts` — immune to OCCT solid-index drift, no wildcards).
   - `EvidencePackage` contains **only** raw extracted integer measurements and cryptographic hashes (`cadHash`, `artifactSha256`) — zero targets, zero `"passed": true` booleans, and **zero hand-typed `geometry.measurements`** (pipeline fails closed if any unhashed CAD measurements are supplied alongside `stepPath`).
   - CalculiX `.inp` coverage audit automatically extracts `stress_elset_coverage_permille`, `disp_nset_coverage_permille`, and `rf_boundary_coverage_permille` to block cherry-picked stress patches or partial boundary-reaction sets.
2. **Domain-Independent Requirements (`Requirement`):**
   Works identically for a steel cantilever beam, bolted pressure flange, or 4 K cryostat:
   - `runParity`, `runLowerBound`, `runUpperBound` (reactions, mass, heat balance, buckling SF, modal Hz, max displacement, max von Mises stress, peak temperature, single-layer mesh %),
   - `stepMassParity` (exact integer check of solver mesh mass against `STEP volume × density` — no manual mass transcription),
   - `crossSolver` (symmetric parity between **two distinct solvers** with **two distinct artifact SHA-256 hashes**),
   - `gciConverged` (ASME V&V 20 / Celik 3-mesh study on **three distinct artifact hashes**, honoring `FEMis/scripts/gci.py` status without silently swallowing `marginal`),
   - `cadLowerBound` / `cadUpperBound` & `artifactBound` (hashed external BOM/SSOT/COTS reports).
3. **6 Universal Theorems (`./bin/eng-cert check-spec`, 0 `sorryAx`):**
   - `qualified_modes_backed_by_satisfied_requirements`
   - `qualified_unifies_all_revisions`
   - `qualified_requires_distinct_gci_meshes`
   - `qualified_cross_solver_truly_independent`
   - `qualified_forbids_unauthorized_detached`
   - `diagnose_iff_qualified : ∀ c p, diagnosePackage c p = [] ↔ QualifiedPackage c p`

## Quick Start

```bash
# 1. Compile EngCert.Spec v3 and audit all 6 universal theorems
./bin/eng-cert check-spec

# 2. Auto-scan any engineering project directory into a fail-closed draft case.json
./bin/eng-cert init /path/to/project_dir --out case_draft.json
#    (Replace every "__CONFIRM_FROM_TZ__" target with your frozen TZ numbers, then run `audit`)

# 3. Domain 1 — Live gmsh + CalculiX Steel Cantilever Beam (with STEP volume*rho mass parity & P2 GCI)
./bin/eng-cert audit cases/cantilever_beam_ok.json     # GO (exit 0)
./bin/eng-cert audit cases/cantilever_beam_bad.json    # NO-GO (exit 2)

# 3. Domain 2 — Industrial HX-200 Bolted Pressure Flange (real 3D STEP + CCX/MAPDL CrossSolver + GCI)
./bin/eng-cert audit cases/hx200_rev_b.json            # GO (exit 0)
./bin/eng-cert audit cases/hx200_draft_a.json          # NO-GO (exit 2)

# 4. Domain 3 — Real Cryostats (requires local datasets)
./bin/eng-cert audit cases/open_cryostat_raw.json --cache-dir .eng-cert-cache
./bin/eng-cert audit cases/open_cryostat_smoothed.json --cache-dir .eng-cert-cache
./bin/eng-cert audit cases/kti2_rev34.json --cache-dir .eng-cert-cache

# 5. Run full test suite (3 domains + randomized logic fuzzer + 20 anti-gaming exploits)
pytest -v
```

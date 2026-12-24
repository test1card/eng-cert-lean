# eng-cert-lean — Proof-Carrying Engineering Certificates in Lean 4

Minimal, sub-second, zero-Mathlib **Lean 4** qualification kernel sitting on top of artifact-first CAD/FEM/SSOT extractors (`FEMis` `scripts/extract_solver.py`, STEP/BOM auditors).

## Core Idea

Instead of letting an AI agent hand-write `"status": "PASS"` in a summary report:
1. **Freeze the Charter (`charter.json`)** before running checks (required operating modes, load/mass/heat tolerances, buckling/modal margins, thread clearance).
2. **Extract facts directly from raw artifacts** (STEP SHA-256, CalculiX `.dat`/`.sta`/`.log`, Ansys MAPDL `.out`/`.err`, BOM/SSOT reports) with zero manual transcription.
3. **Verify inside the Lean 4 kernel (`bin/eng-cert verify`)** against the single immutable, human-audited criteria file [`EngCert/Spec.lean`](EngCert/Spec.lean) (~213 lines):
   - Returns **`QUALIFIED` (`exit 0`)** ONLY when Lean proves `QualifiedPackage charter evidence` with **0 axioms and 0 `sorry`**.
   - Returns **`WITHHELD` (`exit 2`)** with a kernel-proved refutation `¬ QualifiedPackage` and the exact list of open obligations.

## Quick Start

```bash
# 1. Verify the immutable specification & 3 universal meta-theorems
./bin/eng-cert check-spec

# 2. Verify a qualified package (e.g. KTI2 Rev 3.4 or unseen HX-200 Rev B)
./bin/eng-cert verify --charter evidence/kti2_charter.json --evidence evidence/kti2_rev34.json
./bin/eng-cert verify --charter examples/hx200_flange/hx200_charter.json --evidence examples/hx200_flange/hx200_rev_b.json

# 3. Verify a flawed package (exit 2, prints every open obligation)
./bin/eng-cert verify --charter evidence/kti2_charter.json --evidence evidence/kti2_rev2.json
./bin/eng-cert verify --charter examples/hx200_flange/hx200_charter.json --evidence examples/hx200_flange/hx200_draft_a.json
```

## Trust Boundary (Honest Scope)

Lean 4 proves that **no mode was dropped, no CAD/FEM/Drawing revision drifted out of sync, no washer overhang or load/mass/heat parity violation escaped, and no ad-hoc verification script cut corners**. Raw extraction from `.step`, `.dat`, `.out`, and `.pdf` remains outside the Lean kernel (mitigated by fail-closed deterministic extractors with SHA-256 + line provenance). See [`BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md).

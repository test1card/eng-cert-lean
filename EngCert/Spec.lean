/-
  EngCert.Spec (v3) — Domain-independent, anti-gaming engineering qualification kernel in Lean 4.

  Design principles (anti-overfitting, zero "trust-me" booleans):
    1. STRICT SEPARATION OF GOALS vs EVIDENCE:
       - `Charter` owns ALL targets, tolerances, bounds, required modes, and explicit exceptions.
       - `EvidencePackage` contains ONLY raw extracted measurements and cryptographic hashes
         (`cadHash`, `artifactSha256`). It CANNOT set its own targets or declare `passed := true`.
    2. DOMAIN-INDEPENDENT REQUIREMENTS:
       - Works identically for a cantilever beam, pressure flange, gearbox, or 4K cryostat.
       - Every requirement is one of:
         * `runParity`      — solver metric matches frozen target within permille tolerance
         * `runLowerBound`  — solver metric >= frozen lower bound (buckling SF, modal Hz, stress SF)
         * `runUpperBound`  — solver metric <= frozen upper bound (max Mises stress, disp, temp, single-layer %)
         * `stepMassParity` — solver mesh mass matches STEP volume * charter density (exact integer math)
         * `crossSolver`    — two DISTINCT solvers with DISTINCT artifact hashes agree within tolerance
         * `gciConverged`   — ASME V&V 20 / Celik 3-mesh study on 3 DISTINCT hashes, honoring gci.py status
         * `cadLowerBound` / `cadUpperBound` — geometric/tolerance measurements from CAD
         * `artifactBound`  — hashed external artifact metric within [min, max] (e.g. BOM/SSOT/COTS)
    3. NO DUPLICATE IDs, NO STALE REVISIONS, NO SILENT FAILURES:
       - Every solver run, GCI study, and artifact must share `cad.cadHash` and non-empty `artifactSha256`.
       - Duplicate run/study/artifact/metric IDs are rejected (prevents shadowing a bad run with a good one).
       - Every required operating mode must be backed by at least one requirement in the frozen Charter.
       - `diagnose_iff_qualified` proves mathematically: `diagnosePackage c p = [] ↔ QualifiedPackage c p`.
-/

namespace EngCert

/-- Named fixed-point integer measurement extracted from STEP, FEM solver, or external artifact. -/
structure MetricValue where
  key   : String
  value : Int
  deriving Repr, DecidableEq

/-- Exact ASME V&V 20 / Celik GCI status emitted by deterministic gci.py. -/
inductive GciStatus where
  | pass
  | marginal
  | warn
  | inconclusive
  | reject
  deriving Repr, DecidableEq

/-- Domain-independent engineering requirement frozen in the Charter BEFORE verification. -/
inductive Requirement where
  | runParity      (reqId mode runId metric : String) (target : Int) (tolPermille : Nat)
  | runLowerBound  (reqId mode runId metric : String) (minVal : Int)
  | runUpperBound  (reqId mode runId metric : String) (maxVal : Int)
  | stepMassParity (reqId mode runId : String) (densityKgM3 : Nat) (tolPermille : Nat)
  | crossSolver    (reqId mode runA runB metric : String) (tolPermille : Nat)
  | gciConverged   (reqId mode studyId : String) (maxGciPermille : Nat) (allowMarginal : Bool)
  | cadLowerBound  (reqId mode metric : String) (minVal : Int)
  | cadUpperBound  (reqId mode metric : String) (maxVal : Int)
  | artifactBound  (reqId mode artifactId metric : String) (minVal maxVal : Int)
  deriving Repr, DecidableEq

def Requirement.id : Requirement → String
  | .runParity id ..      => id
  | .runLowerBound id ..  => id
  | .runUpperBound id ..  => id
  | .stepMassParity id .. => id
  | .crossSolver id ..    => id
  | .gciConverged id ..   => id
  | .cadLowerBound id ..  => id
  | .cadUpperBound id ..  => id
  | .artifactBound id ..  => id

def Requirement.mode : Requirement → String
  | .runParity _ m ..      => m
  | .runLowerBound _ m ..  => m
  | .runUpperBound _ m ..  => m
  | .stepMassParity _ m .. => m
  | .crossSolver _ m ..    => m
  | .gciConverged _ m ..   => m
  | .cadLowerBound _ m ..  => m
  | .cadUpperBound _ m ..  => m
  | .artifactBound _ m ..  => m

/-- Stage 1: Frozen Charter — ALL targets, tolerances, modes, and explicit detached-part exceptions by STEP PRODUCT name. -/
structure Charter where
  projectName          : String
  requiredModes        : List String
  allowedDetachedParts : List String       -- empty by default; exact STEP PRODUCT names only (no wildcards, no index drift)
  requirements         : List Requirement
  deriving Repr, DecidableEq

/-- Stage 2: Raw CAD / STEP facts extracted directly via OpenCASCADE (no targets, no hand-typed measurements). -/
structure CadEvidence where
  cadHash        : String
  totalSolids    : Nat
  invalidSolids  : Nat
  collisions     : Nat
  detachedParts  : List String       -- exact STEP PRODUCT names of solids disconnected at strict contact tolerance
  totalVolumeMm3 : Nat               -- rounded total solid volume in mm^3
  measurements   : List MetricValue  -- raw OCCT-computed geometric metrics only (e.g. bbox_x_um, min_solid_vol_mm3)
  deriving Repr, DecidableEq

/-- Stage 3a: Raw FEM solver run extracted from CalculiX / Ansys MAPDL / etc. (zero targets). -/
structure SolverRun where
  runId          : String
  mode           : String
  solver         : String
  artifactSha256 : String
  cadHash        : String
  runCompleted   : Bool
  solverErrors   : Nat
  metrics        : List MetricValue
  deriving Repr, DecidableEq

/-- Stage 3b: Raw 3-mesh ASME V&V 20 / Celik GCI study extracted from 3 solver outputs. -/
structure GciStudy where
  studyId         : String
  mode            : String
  cadHash         : String
  fineSha256      : String
  medSha256       : String
  coarseSha256    : String
  r21Milli        : Nat
  r32Milli        : Nat
  monotonic       : Bool
  converging      : Bool
  gciFinePermille : Nat
  status          : GciStatus
  deriving Repr, DecidableEq

/-- Stage 4: Raw hashed external artifact (e.g. BOM/SSOT audit, COTS envelope check, lab test). -/
structure ArtifactRecord where
  artifactId     : String
  mode           : String
  kind           : String
  artifactSha256 : String
  cadHash        : String
  metrics        : List MetricValue
  deriving Repr, DecidableEq

/-- Complete extracted evidence bundle (pure measured facts + SHA-256 provenance). -/
structure EvidencePackage where
  cad       : CadEvidence
  runs      : List SolverRun
  gci       : List GciStudy
  artifacts : List ArtifactRecord
  deriving Repr, DecidableEq

/-! ### Deterministic lookups & anti-shadowing uniqueness predicates -/

def allDistinct {α : Type} [DecidableEq α] : List α → Prop
  | []      => True
  | x :: xs => (x ∉ xs) ∧ allDistinct xs

instance instDecidableAllDistinct {α : Type} [DecidableEq α] : (xs : List α) → Decidable (allDistinct xs)
  | []      => isTrue trivial
  | x :: xs =>
    letI : Decidable (allDistinct xs) := instDecidableAllDistinct xs
    inferInstanceAs (Decidable ((x ∉ xs) ∧ allDistinct xs))

def lookupMetric (ms : List MetricValue) (k : String) : Option Int :=
  match ms.find? (fun m => m.key == k) with
  | some m => some m.value
  | none   => none

def lookupRun (runs : List SolverRun) (id : String) : Option SolverRun :=
  runs.find? (fun r => r.runId == id)

def lookupGci (studies : List GciStudy) (id : String) : Option GciStudy :=
  studies.find? (fun g => g.studyId == id)

def lookupArtifact (arts : List ArtifactRecord) (id : String) : Option ArtifactRecord :=
  arts.find? (fun a => a.artifactId == id)

/-! ### Atomic engineering predicates (each decidable inside the Lean 4 kernel) -/

def relWithinPermille (measured target : Int) (tolPermille : Nat) : Prop :=
  Int.natAbs (measured - target) * 1000 ≤ tolPermille * Int.natAbs target

instance (m t : Int) (tol : Nat) : Decidable (relWithinPermille m t tol) := by
  unfold relWithinPermille; infer_instance

/-- Exact integer mass parity: mesh_mass_g vs (STEP totalVolumeMm3 * densityKgM3) / 1_000_000. -/
def stepMassWithinPermille (meshMassG : Int) (volMm3 densityKgM3 tolPermille : Nat) : Prop :=
  volMm3 > 0 ∧
  densityKgM3 > 0 ∧
  let expectedMicroG : Int := Int.ofNat (volMm3 * densityKgM3)
  let measuredMicroG : Int := meshMassG * 1000000
  Int.natAbs (measuredMicroG - expectedMicroG) * 1000 ≤ tolPermille * Int.natAbs expectedMicroG

instance (m : Int) (v d tol : Nat) : Decidable (stepMassWithinPermille m v d tol) := by
  unfold stepMassWithinPermille; infer_instance

def CadIntegrity (c : Charter) (cad : CadEvidence) : Prop :=
  cad.cadHash ≠ "" ∧
  cad.totalSolids > 0 ∧
  cad.invalidSolids = 0 ∧
  cad.collisions = 0 ∧
  (∀ name ∈ cad.detachedParts, name ∈ c.allowedDetachedParts) ∧
  allDistinct (cad.measurements.map (·.key))

instance (c : Charter) (cad : CadEvidence) : Decidable (CadIntegrity c cad) := by
  unfold CadIntegrity; infer_instance

def RunIntegrity (cadHash : String) (r : SolverRun) : Prop :=
  r.cadHash = cadHash ∧
  r.artifactSha256 ≠ "" ∧
  r.runCompleted = true ∧
  r.solverErrors = 0 ∧
  allDistinct (r.metrics.map (·.key))

instance (h : String) (r : SolverRun) : Decidable (RunIntegrity h r) := by
  unfold RunIntegrity; infer_instance

def GciIntegrity (cadHash : String) (g : GciStudy) : Prop :=
  g.cadHash = cadHash ∧
  g.fineSha256 ≠ "" ∧
  g.medSha256 ≠ "" ∧
  g.coarseSha256 ≠ "" ∧
  g.fineSha256 ≠ g.medSha256 ∧
  g.medSha256 ≠ g.coarseSha256 ∧
  g.fineSha256 ≠ g.coarseSha256

instance (h : String) (g : GciStudy) : Decidable (GciIntegrity h g) := by
  unfold GciIntegrity; infer_instance

def ArtifactIntegrity (cadHash : String) (a : ArtifactRecord) : Prop :=
  a.cadHash = cadHash ∧
  a.artifactSha256 ≠ "" ∧
  allDistinct (a.metrics.map (·.key))

instance (h : String) (a : ArtifactRecord) : Decidable (ArtifactIntegrity h a) := by
  unfold ArtifactIntegrity; infer_instance

def GciStatusAllowed (allowMarginal : Bool) (st : GciStatus) : Prop :=
  match st with
  | .pass     => True
  | .marginal => allowMarginal = true
  | _         => False

instance (am : Bool) (st : GciStatus) : Decidable (GciStatusAllowed am st) := by
  cases st <;> (unfold GciStatusAllowed; infer_instance)

/-- Evaluate one frozen Charter requirement against raw EvidencePackage. -/
def RequirementSatisfied (p : EvidencePackage) : Requirement → Prop
  | .runParity _ mode runId metric target tol =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          match lookupMetric r.metrics metric with
          | none     => False
          | some val => relWithinPermille val target tol
  | .runLowerBound _ mode runId metric minVal =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          match lookupMetric r.metrics metric with
          | none     => False
          | some val => val ≥ minVal
  | .runUpperBound _ mode runId metric maxVal =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          match lookupMetric r.metrics metric with
          | none     => False
          | some val => val ≤ maxVal
  | .stepMassParity _ mode runId densityKgM3 tol =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          match lookupMetric r.metrics "mesh_mass_g" with
          | none     => False
          | some val => stepMassWithinPermille val p.cad.totalVolumeMm3 densityKgM3 tol
  | .crossSolver _ mode runA runB metric tol =>
      runA ≠ runB ∧
      match lookupRun p.runs runA, lookupRun p.runs runB with
      | some rA, some rB =>
          rA.mode = mode ∧
          rB.mode = mode ∧
          rA.solver ≠ rB.solver ∧
          rA.artifactSha256 ≠ rB.artifactSha256 ∧
          match lookupMetric rA.metrics metric, lookupMetric rB.metrics metric with
          | some vA, some vB =>
              relWithinPermille vA vB tol ∧ relWithinPermille vB vA tol
          | _, _ => False
      | _, _ => False
  | .gciConverged _ mode studyId maxGciPermille allowMarginal =>
      match lookupGci p.gci studyId with
      | none   => False
      | some g =>
          g.mode = mode ∧
          g.r21Milli ≥ 1300 ∧
          g.r32Milli ≥ 1300 ∧
          g.monotonic = true ∧
          g.converging = true ∧
          g.gciFinePermille ≤ maxGciPermille ∧
          GciStatusAllowed allowMarginal g.status
  | .cadLowerBound _ _ metric minVal =>
      match lookupMetric p.cad.measurements metric with
      | none     => False
      | some val => val ≥ minVal
  | .cadUpperBound _ _ metric maxVal =>
      match lookupMetric p.cad.measurements metric with
      | none     => False
      | some val => val ≤ maxVal
  | .artifactBound _ mode artId metric minVal maxVal =>
      match lookupArtifact p.artifacts artId with
      | none   => False
      | some a =>
          a.mode = mode ∧
          match lookupMetric a.metrics metric with
          | none     => False
          | some val => minVal ≤ val ∧ val ≤ maxVal

instance (p : EvidencePackage) (req : Requirement) : Decidable (RequirementSatisfied p req) := by
  cases req with
  | runParity _ _ runId metric _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupMetric r.metrics metric <;> (dsimp only; infer_instance)
  | runLowerBound _ _ runId metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupMetric r.metrics metric <;> (dsimp only; infer_instance)
  | runUpperBound _ _ runId metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupMetric r.metrics metric <;> (dsimp only; infer_instance)
  | stepMassParity _ _ runId _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r => dsimp only; cases lookupMetric r.metrics "mesh_mass_g" <;> (dsimp only; infer_instance)
  | crossSolver _ _ runA runB metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runA with
      | none => dsimp only; infer_instance
      | some rA =>
          cases lookupRun p.runs runB with
          | none => dsimp only; infer_instance
          | some rB =>
              dsimp only
              cases lookupMetric rA.metrics metric with
              | none => dsimp only; infer_instance
              | some _ => cases lookupMetric rB.metrics metric <;> (dsimp only; infer_instance)
  | gciConverged _ _ studyId _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupGci p.gci studyId <;> (dsimp only; infer_instance)
  | cadLowerBound _ _ metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupMetric p.cad.measurements metric <;> (dsimp only; infer_instance)
  | cadUpperBound _ _ metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupMetric p.cad.measurements metric <;> (dsimp only; infer_instance)
  | artifactBound _ _ artId metric _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupArtifact p.artifacts artId with
      | none => dsimp only; infer_instance
      | some a => dsimp only; cases lookupMetric a.metrics metric <;> (dsimp only; infer_instance)

/-- Every required operating mode must have at least one requirement in the frozen Charter. -/
def ModeHasRequirement (reqs : List Requirement) (m : String) : Prop :=
  ∃ r ∈ reqs, r.mode = m

instance (reqs : List Requirement) (m : String) : Decidable (ModeHasRequirement reqs m) := by
  unfold ModeHasRequirement; infer_instance

/--
  MASTER QUALIFICATION PROPOSITION (v3):
  A package is QUALIFIED iff:
    1. Charter is non-vacuous (`requirements ≠ []`, distinct reqIds, every required mode has ≥1 requirement).
    2. CAD geometry is sound (non-empty SHA-256, >0 solids, 0 invalid, 0 collisions, no unauthorized detached solids).
    3. Every solver run, GCI study, and external artifact has unique ID, non-empty SHA-256, matching `cadHash`,
       clean completion (0 solver errors), and distinct GCI hashes.
    4. Every single requirement frozen in `Charter.requirements` is satisfied by the extracted evidence.
-/
def QualifiedPackage (c : Charter) (p : EvidencePackage) : Prop :=
  c.requirements ≠ [] ∧
  allDistinct (c.requirements.map Requirement.id) ∧
  (∀ m ∈ c.requiredModes, ModeHasRequirement c.requirements m) ∧
  CadIntegrity c p.cad ∧
  allDistinct (p.runs.map (·.runId)) ∧
  (∀ r ∈ p.runs, RunIntegrity p.cad.cadHash r) ∧
  allDistinct (p.gci.map (·.studyId)) ∧
  (∀ g ∈ p.gci, GciIntegrity p.cad.cadHash g) ∧
  allDistinct (p.artifacts.map (·.artifactId)) ∧
  (∀ a ∈ p.artifacts, ArtifactIntegrity p.cad.cadHash a) ∧
  (∀ req ∈ c.requirements, RequirementSatisfied p req)

instance (c : Charter) (p : EvidencePackage) : Decidable (QualifiedPackage c p) := by
  unfold QualifiedPackage; infer_instance

/-! ### Human-readable diagnostic report -/

private def checkObligation (P : Prop) [Decidable P] (msg : String) : List String :=
  if decide P then [] else [msg]

private def checkAll {α : Type} (xs : List α) (P : α → Prop) [∀ x, Decidable (P x)]
    (msg : α → String) : List String :=
  match xs with
  | []      => []
  | a :: as => if decide (P a) then checkAll as P msg else msg a :: checkAll as P msg

private def describeReqFailure (p : EvidencePackage) (req : Requirement) : String :=
  match req with
  | .runParity id mode runId metric target tol =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, val={lookupMetric r.metrics metric}"
      s!"[REQ/{id}] runParity({runId}.{metric} vs {target} ±{tol}‰, mode={mode}): {found}"
  | .runLowerBound id mode runId metric minVal =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, val={lookupMetric r.metrics metric}"
      s!"[REQ/{id}] runLowerBound({runId}.{metric} >= {minVal}, mode={mode}): {found}"
  | .runUpperBound id mode runId metric maxVal =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, val={lookupMetric r.metrics metric}"
      s!"[REQ/{id}] runUpperBound({runId}.{metric} <= {maxVal}, mode={mode}): {found}"
  | .stepMassParity id mode runId rho tol =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, mesh_mass_g={lookupMetric r.metrics "mesh_mass_g"}, step_vol_mm3={p.cad.totalVolumeMm3}"
      s!"[REQ/{id}] stepMassParity({runId}, rho={rho}kg/m3 ±{tol}‰, mode={mode}): {found}"
  | .crossSolver id mode runA runB metric tol =>
      let sA := match lookupRun p.runs runA with
        | none => "missing"
        | some r => s!"{r.solver}:{lookupMetric r.metrics metric}"
      let sB := match lookupRun p.runs runB with
        | none => "missing"
        | some r => s!"{r.solver}:{lookupMetric r.metrics metric}"
      s!"[REQ/{id}] crossSolver({runA} vs {runB} on {metric} ±{tol}‰, mode={mode}): A=({sA}), B=({sB})"
  | .gciConverged id mode studyId maxGci allowM =>
      let found := match lookupGci p.gci studyId with
        | none => "study_missing"
        | some g => s!"mode={g.mode}, r21={g.r21Milli}m, r32={g.r32Milli}m, mono={g.monotonic}, conv={g.converging}, gci={g.gciFinePermille}‰, status={repr g.status}"
      s!"[REQ/{id}] gciConverged({studyId} <= {maxGci}‰, allowMarginal={allowM}, mode={mode}): {found}"
  | .cadLowerBound id _ metric minVal =>
      s!"[REQ/{id}] cadLowerBound({metric} >= {minVal}): val={lookupMetric p.cad.measurements metric}"
  | .cadUpperBound id _ metric maxVal =>
      s!"[REQ/{id}] cadUpperBound({metric} <= {maxVal}): val={lookupMetric p.cad.measurements metric}"
  | .artifactBound id mode artId metric lo hi =>
      let found := match lookupArtifact p.artifacts artId with
        | none => "artifact_missing"
        | some a => s!"mode={a.mode}, val={lookupMetric a.metrics metric}"
      s!"[REQ/{id}] artifactBound({artId}.{metric} in [{lo},{hi}], mode={mode}): {found}"

def diagnosePackage (c : Charter) (p : EvidencePackage) : List String :=
  let charterErrs :=
    (checkObligation (c.requirements ≠ []) "[CHARTER] Empty requirements list (vacuous charter forbidden)") ++
    (checkObligation (allDistinct (c.requirements.map Requirement.id)) "[CHARTER] Duplicate requirement IDs") ++
    (checkAll c.requiredModes (ModeHasRequirement c.requirements) fun m =>
      s!"[CHARTER/MODE] Required operating mode has no frozen requirement: {m}")
  let cadErrs :=
    (checkObligation (p.cad.cadHash ≠ "") "[CAD] Missing STEP SHA-256 hash") ++
    (checkObligation (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)") ++
    (checkObligation (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids}") ++
    (checkObligation (p.cad.collisions = 0) s!"[CAD] staticCollisions={p.cad.collisions}") ++
    (checkAll p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
      s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)") ++
    (checkObligation (allDistinct (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  let runErrs :=
    (checkObligation (allDistinct (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs") ++
    (checkAll p.runs (RunIntegrity p.cad.cadHash) fun r =>
      s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaPresent={r.artifactSha256 != ""}, completed={r.runCompleted}, errs={r.solverErrors}")
  let gciErrs :=
    (checkObligation (allDistinct (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies") ++
    (checkAll p.gci (GciIntegrity p.cad.cadHash) fun g =>
      s!"[GCI/INTEGRITY] {g.studyId}: cadHashMatch={g.cadHash == p.cad.cadHash}, distinctHashes={g.fineSha256 != g.medSha256 && g.medSha256 != g.coarseSha256 && g.fineSha256 != g.coarseSha256}")
  let artErrs :=
    (checkObligation (allDistinct (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId") ++
    (checkAll p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
      s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaPresent={a.artifactSha256 != ""}")
  let reqErrs :=
    checkAll c.requirements (RequirementSatisfied p) (describeReqFailure p)
  charterErrs ++ cadErrs ++ runErrs ++ gciErrs ++ artErrs ++ reqErrs

/-! ### Universal anti-gaming meta-theorems (proved once for ALL charters & packages) -/

/-- Every required operating mode is backed by an actually satisfied requirement from the Charter. -/
theorem qualified_modes_backed_by_satisfied_requirements (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (m : String) (hm : m ∈ c.requiredModes) :
    ∃ req ∈ c.requirements, req.mode = m ∧ RequirementSatisfied p req := by
  have ⟨req, hreq, hmode⟩ := h.2.2.1 m hm
  exact ⟨req, hreq, hmode, h.2.2.2.2.2.2.2.2.2.2 req hreq⟩

/-- Every solver run and external artifact in a qualified package shares the exact STEP SHA-256. -/
theorem qualified_unifies_all_revisions (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (r : SolverRun) (hr : r ∈ p.runs)
    (a : ArtifactRecord) (ha : a ∈ p.artifacts) :
    r.cadHash = a.cadHash ∧ r.artifactSha256 ≠ "" ∧ a.artifactSha256 ≠ "" := by
  have hrI := h.2.2.2.2.2.1 r hr
  have haI := h.2.2.2.2.2.2.2.2.2.1 a ha
  exact ⟨hrI.1.trans haI.1.symm, hrI.2.1, haI.2.1⟩

/-- Every GCI study in a qualified package uses 3 pairwise distinct solver artifacts bound to the STEP hash. -/
theorem qualified_requires_distinct_gci_meshes (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (g : GciStudy) (hg : g ∈ p.gci) :
    g.cadHash = p.cad.cadHash ∧
    g.fineSha256 ≠ g.medSha256 ∧
    g.medSha256 ≠ g.coarseSha256 ∧
    g.fineSha256 ≠ g.coarseSha256 := by
  have hgI := h.2.2.2.2.2.2.2.1 g hg
  exact ⟨hgI.1, hgI.2.2.2.2.1, hgI.2.2.2.2.2.1, hgI.2.2.2.2.2.2⟩

/-- A cross-solver requirement can never be satisfied by comparing the same solver or same file against itself. -/
theorem qualified_cross_solver_truly_independent (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode runA runB metric : String) (tol : Nat)
    (hreq : Requirement.crossSolver reqId mode runA runB metric tol ∈ c.requirements) :
    runA ≠ runB ∧
    ∃ rA rB, lookupRun p.runs runA = some rA ∧ lookupRun p.runs runB = some rB ∧
      rA.solver ≠ rB.solver ∧ rA.artifactSha256 ≠ rB.artifactSha256 := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2 _ hreq
  unfold RequirementSatisfied at hsat
  rcases hsat with ⟨hne, hrest⟩
  cases hA : lookupRun p.runs runA with
  | none => rw [hA] at hrest; exact False.elim hrest
  | some rA =>
    cases hB : lookupRun p.runs runB with
    | none => rw [hA, hB] at hrest; exact False.elim hrest
    | some rB =>
      rw [hA, hB] at hrest
      exact ⟨hne, rA, rB, rfl, rfl, hrest.2.2.1, hrest.2.2.2.1⟩

/-- No unauthorized detached part can slip through a qualified package. -/
theorem qualified_forbids_unauthorized_detached (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (name : String) (hs : name ∈ p.cad.detachedParts) :
    name ∈ c.allowedDetachedParts :=
  h.2.2.2.1.2.2.2.2.1 name hs

/-! ### Exact diagnostic completeness & soundness theorem -/

private theorem checkObligation_nil_iff (P : Prop) [inst : Decidable P] (msg : String) :
    checkObligation P msg = [] ↔ P := by
  unfold checkObligation
  cases inst with
  | isTrue hp => exact Iff.intro (fun _ => hp) (fun _ => rfl)
  | isFalse hnp => exact Iff.intro (fun h => by cases h) (fun hp => absurd hp hnp)

private theorem checkAll_nil_iff {α : Type} (xs : List α) (P : α → Prop)
    [inst : ∀ x, Decidable (P x)] (msg : α → String) :
    checkAll xs P msg = [] ↔ ∀ x ∈ xs, P x := by
  induction xs with
  | nil => exact Iff.intro (fun _ _ hx => by cases hx) (fun _ => rfl)
  | cons a as ih =>
    unfold checkAll decide
    cases inst a with
    | isTrue ha =>
      exact Iff.intro
        (fun hnil x hx => by
          cases hx with
          | head => exact ha
          | tail _ hmem => exact ih.mp hnil x hmem)
        (fun hall => ih.mpr (fun x hx => hall x (List.Mem.tail a hx)))
    | isFalse hna =>
      exact Iff.intro
        (fun hnil => by cases hnil)
        (fun hall => absurd (hall a (List.Mem.head as)) hna)

private theorem append_nil_iff {α : Type} (a b : List α) :
    a ++ b = [] ↔ a = [] ∧ b = [] := by
  cases a with
  | nil => exact Iff.intro (fun hb => ⟨rfl, hb⟩) (fun ⟨_, hb⟩ => hb)
  | cons _ _ => exact Iff.intro (fun h => by cases h) (fun ⟨h, _⟩ => by cases h)

private theorem append_iff {α : Type} {a b : List α} {P Q : Prop}
    (ha : a = [] ↔ P) (hb : b = [] ↔ Q) :
    (a ++ b = []) ↔ (P ∧ Q) :=
  Iff.intro
    (fun h => let ⟨h1, h2⟩ := (append_nil_iff a b).mp h; ⟨ha.mp h1, hb.mp h2⟩)
    (fun ⟨hp, hq⟩ => (append_nil_iff a b).mpr ⟨ha.mpr hp, hb.mpr hq⟩)

/--
  COMPLETENESS & SOUNDNESS OF DIAGNOSTICS:
  `diagnosePackage c p = []` if and only if `QualifiedPackage c p` holds.
-/
theorem diagnose_iff_qualified (c : Charter) (p : EvidencePackage) :
    diagnosePackage c p = [] ↔ QualifiedPackage c p := by
  unfold diagnosePackage QualifiedPackage CadIntegrity
  have hcharter :=
    append_iff
      (append_iff
        (checkObligation_nil_iff (c.requirements ≠ []) "[CHARTER] Empty requirements list (vacuous charter forbidden)")
        (checkObligation_nil_iff (allDistinct (c.requirements.map Requirement.id)) "[CHARTER] Duplicate requirement IDs"))
      (checkAll_nil_iff c.requiredModes (ModeHasRequirement c.requirements) fun m =>
        s!"[CHARTER/MODE] Required operating mode has no frozen requirement: {m}")
  have hcad :=
    append_iff
      (append_iff
        (append_iff
          (append_iff
            (append_iff
              (checkObligation_nil_iff (p.cad.cadHash ≠ "") "[CAD] Missing STEP SHA-256 hash")
              (checkObligation_nil_iff (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)"))
            (checkObligation_nil_iff (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids}"))
          (checkObligation_nil_iff (p.cad.collisions = 0) s!"[CAD] staticCollisions={p.cad.collisions}"))
        (checkAll_nil_iff p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
          s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)"))
      (checkObligation_nil_iff (allDistinct (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  have hrun :=
    append_iff
      (checkObligation_nil_iff (allDistinct (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs")
      (checkAll_nil_iff p.runs (RunIntegrity p.cad.cadHash) fun r =>
        s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaPresent={r.artifactSha256 != ""}, completed={r.runCompleted}, errs={r.solverErrors}")
  have hgci :=
    append_iff
      (checkObligation_nil_iff (allDistinct (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies")
      (checkAll_nil_iff p.gci (GciIntegrity p.cad.cadHash) fun g =>
        s!"[GCI/INTEGRITY] {g.studyId}: cadHashMatch={g.cadHash == p.cad.cadHash}, distinctHashes={g.fineSha256 != g.medSha256 && g.medSha256 != g.coarseSha256 && g.fineSha256 != g.coarseSha256}")
  have hart :=
    append_iff
      (checkObligation_nil_iff (allDistinct (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId")
      (checkAll_nil_iff p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
        s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaPresent={a.artifactSha256 != ""}")
  have hreq := checkAll_nil_iff c.requirements (RequirementSatisfied p) (describeReqFailure p)
  have hall := append_iff (append_iff (append_iff (append_iff (append_iff hcharter hcad) hrun) hgci) hart) hreq
  exact Iff.intro
    (fun h =>
      let ⟨⟨⟨⟨⟨⟨⟨c1, c2⟩, c3⟩, ⟨⟨⟨⟨⟨d1, d2⟩, d3⟩, d4⟩, d5⟩, d6⟩⟩, ⟨r1, r2⟩⟩, ⟨g1, g2⟩⟩, ⟨a1, a2⟩⟩, q⟩ := hall.mp h
      ⟨c1, c2, c3, ⟨d1, d2, d3, d4, d5, d6⟩, r1, r2, g1, g2, a1, a2, q⟩)
    (fun ⟨c1, c2, c3, ⟨d1, d2, d3, d4, d5, d6⟩, r1, r2, g1, g2, a1, a2, q⟩ =>
      hall.mpr ⟨⟨⟨⟨⟨⟨⟨c1, c2⟩, c3⟩, ⟨⟨⟨⟨⟨d1, d2⟩, d3⟩, d4⟩, d5⟩, d6⟩⟩, ⟨r1, r2⟩⟩, ⟨g1, g2⟩⟩, ⟨a1, a2⟩⟩, q⟩)

end EngCert

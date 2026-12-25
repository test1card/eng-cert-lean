/-
  EngCert.Spec (v4.1) — Hardened, modular engineering & RKD qualification kernel in Lean 4.

  Closes all P0 & P1 kernel/spec gaps identified by independent GPT-6.3-Astra Red-Team audit:
    1. Typed `ModeSpec` (`physics | rkd | artifact`): `runUnitSystem` and `cad*Bound` cover `none`;
       a `physics` mode CANNOT be satisfied by an `rkdPackage` or `artifactBound` table!
    2. Geometry tolerance bounds (`maxVolTolMilliMm3`, `maxContactTolUm`) frozen in `Charter`,
       `booleanErrors = 0`, and `collisions.length = reportedCollisionCount` (forbids `collisions[:100]` truncation!).
    3. Strict 64-hex SHA-256 validation (`isValidSha256Hex`) across CAD, SolverRun, GCI, RKD, and Artifact records.
    4. Full 3-mesh `GciIntegrity` (`med`/`coarse` CAD hash + completion + 0 errors) and `g.unitSystem = tr.unitSystem`.
    5. Non-overlapping `submodelMassParity` (unique part names, positive densities, `"*"` cannot mix with named parts).
    6. Formal diagnostic completeness: `diagnose_iff_qualified : diagnosePackage c p = [] ↔ QualifiedPackage c p`.
-/
import EngCert.Core.Units
import EngCert.Core.Physics
import EngCert.Core.RkdSsot

namespace EngCert

open EngCert.Core

structure MetricValue where
  key   : String
  value : Int
  deriving Repr, DecidableEq

/-- Category of a required operating/verification mode frozen in the Charter. -/
inductive ModeKind where
  | physics   -- MUST be backed by a physical FEM solver requirement (NOT runUnitSystem / rkd / artifact!)
  | rkd       -- MUST be backed by an `rkdPackage` requirement
  | artifact  -- MUST be backed by an `artifactBound` or `rkdPackage` requirement
  deriving Repr, DecidableEq

structure ModeSpec where
  name : String
  kind : ModeKind
  deriving Repr, DecidableEq

/-- Explicit Charter authorization for an expected geometric interference (e.g. thread / O-ring squeeze). -/
structure AllowedCollision where
  partA             : String
  partB             : String
  maxVolumeMilliMm3 : Nat   -- conservative upper bound in 0.001 mm^3 (e.g. 5000 = 5.000 mm^3)
  deriving Repr, DecidableEq

/-- Raw collision reported by OpenCASCADE (`volumeMilliMm3` = ceil(volume_mm3 * 1000)). -/
structure CollisionRecord where
  partA          : String
  partB          : String
  volumeMilliMm3 : Nat
  deriving Repr, DecidableEq

/-- Status emitted by an external deterministic domain checker (e.g. MechDfX 0.4.0 / FEMis). -/
inductive CheckStatus where
  | pass
  | warn
  | fail
  | inconclusive
  | usageError
  deriving Repr, DecidableEq

/-- P0-A: Explicit record of a mandatory external check (MechDfX / FEMis) bound to STEP revision. -/
structure ExternalCheckRecord where
  checkId      : String
  ownerTool    : String    -- e.g. "mechdfx", "femis"
  toolVersion  : String    -- e.g. "0.4.0", "1.3.0"
  scope        : String    -- e.g. "ergonomics", "cots", "ssot_bom", "tolerance_bearing"
  inputSha256  : String    -- valid 64-hex SHA-256 of the checked input artifact
  reportSha256 : String    -- valid 64-hex SHA-256 of the tool's raw JSON report on disk
  cadHash      : String    -- verified STEP SHA-256
  status       : CheckStatus
  deriving Repr, DecidableEq

/-- Domain-independent engineering & RKD requirement frozen in the Charter. -/
inductive Requirement where
  | runParity           (reqId mode runId metric : String) (target : Int) (absTol : Nat) (relTolPermille : Nat)
  | runLowerBound       (reqId mode runId metric : String) (minVal : Int)
  | runUpperBound       (reqId mode runId metric : String) (maxVal : Int)
  | runUnitSystem       (reqId mode runId : String) (expectedUnits : UnitSystem)
  | submodelMassParity  (reqId mode runId : String) (parts : List PartMaterial) (tolPermille : Nat)
  | crossSolver         (reqId mode runA runB metric : String) (absTol : Nat) (relTolPermille : Nat)
  | gciConverged        (reqId mode studyId targetRunId qoiKey : String) (formalOrderMilli maxGciPermille : Nat) (allowMarginal : Bool)
  | cadLowerBound       (reqId metric : String) (minVal : Int)
  | cadUpperBound       (reqId metric : String) (maxVal : Int)
  | rkdPackage          (reqId mode packageId : String) (rkdCharter : RkdCharter)
  | artifactBound       (reqId mode artifactId metric : String) (minVal maxVal : Int)
  | externalCheckPassed (reqId mode checkId expectedOwner expectedScope : String) (allowWarn : Bool)
  deriving Repr, DecidableEq

def Requirement.id : Requirement → String
  | .runParity id ..           => id
  | .runLowerBound id ..       => id
  | .runUpperBound id ..       => id
  | .runUnitSystem id ..       => id
  | .submodelMassParity id ..  => id
  | .crossSolver id ..         => id
  | .gciConverged id ..        => id
  | .cadLowerBound id ..       => id
  | .cadUpperBound id ..       => id
  | .rkdPackage id ..          => id
  | .artifactBound id ..       => id
  | .externalCheckPassed id .. => id

/-- Check whether requirement `r` is allowed to cover a required `ModeSpec`.
    CRITICAL (P0-8): `runUnitSystem` and `cad*Bound` cover NOTHING; a `.physics` mode
    can ONLY be covered by a physical FEM requirement (`runParity`, `runLowerBound`,
    `runUpperBound`, `submodelMassParity`, `crossSolver`, `gciConverged`)! -/
def Requirement.coversMode (ms : ModeSpec) : Requirement → Prop
  | .runParity _ m ..           => ms.name = m ∧ ms.kind = .physics
  | .runLowerBound _ m ..       => ms.name = m ∧ ms.kind = .physics
  | .runUpperBound _ m ..       => ms.name = m ∧ ms.kind = .physics
  | .submodelMassParity _ m ..  => ms.name = m ∧ ms.kind = .physics
  | .crossSolver _ m ..         => ms.name = m ∧ ms.kind = .physics
  | .gciConverged _ m ..        => ms.name = m ∧ ms.kind = .physics
  | .runUnitSystem ..           => False
  | .cadLowerBound ..           => False
  | .cadUpperBound ..           => False
  | .rkdPackage _ m ..          => ms.name = m ∧ (ms.kind = .rkd ∨ ms.kind = .artifact)
  | .artifactBound _ m ..       => ms.name = m ∧ ms.kind = .artifact
  | .externalCheckPassed _ m .. => ms.name = m ∧ ms.kind = .artifact

instance (ms : ModeSpec) (r : Requirement) : Decidable (r.coversMode ms) := by
  cases r <;> (unfold Requirement.coversMode; infer_instance)

/-- Stage 1: Frozen Charter (stored & hashed separately from evidence/extraction manifests). -/
structure Charter where
  projectName          : String
  maxVolTolMilliMm3    : Nat     -- max allowed STEP collision threshold (e.g. 1 = 0.001 mm^3)
  maxContactTolUm      : Nat     -- max allowed STEP contact graph tolerance (e.g. 200 = 0.20 mm)
  requiredModes        : List ModeSpec
  allowedDetachedParts : List String
  allowedCollisions    : List AllowedCollision
  requirements         : List Requirement
  deriving Repr, DecidableEq

/-- Stage 2: Raw STEP geometry evidence extracted via isolated FreeCAD/OpenCASCADE. -/
structure CadEvidence where
  cadHash                : String
  volTolMilliMm3         : Nat     -- actual vol_tol used by OCCT (must be <= Charter.maxVolTolMilliMm3)
  contactTolUm           : Nat     -- actual contact_tol used by OCCT (must be <= Charter.maxContactTolUm)
  totalSolids            : Nat
  invalidSolids          : Nat     -- includes unclosed TopoDS_Shells & mixed stray shells/faces
  booleanErrors          : Nat     -- count of OCCT boolean common() failures (must be 0!)
  reportedCollisionCount : Nat     -- raw count before serialization (must equal collisions.length!)
  collisions             : List CollisionRecord
  detachedParts          : List String
  totalVolumeMm3         : Nat
  measurements           : List MetricValue
  deriving Repr, DecidableEq

/-- Stage 3a: Raw FEM solver run extracted from a complete hashed solver bundle. -/
structure SolverRun where
  runId          : String
  mode           : String
  solver         : String
  unitSystem     : UnitSystem
  bundleSha256   : String          -- valid 64-hex SHA-256 of complete solver bundle (including *INCLUDEs)
  cadHash        : String          -- verified STEP SHA-256 from run/mesh provenance manifest
  runCompleted   : Bool
  solverErrors   : Nat
  metrics        : List MetricValue
  deriving Repr, DecidableEq

/-- Stage 4: Raw hashed external JSON artifact with verified CAD revision provenance. -/
structure ArtifactRecord where
  artifactId     : String
  mode           : String
  kind           : String
  artifactSha256 : String
  cadHash        : String
  metrics        : List MetricValue
  deriving Repr, DecidableEq

/-- Complete extracted evidence package (pure raw measurements + cryptographic digests). -/
structure EvidencePackage where
  cad            : CadEvidence
  runs           : List SolverRun
  gci            : List GciRawStudy
  rkdPackages    : List RkdEvidence
  artifacts      : List ArtifactRecord
  externalChecks : List ExternalCheckRecord := []
  deriving Repr, DecidableEq

/-! ### Deterministic lookups & uniqueness -/

def allDistinctList {α : Type} [DecidableEq α] : List α → Prop
  | []      => True
  | x :: xs => (x ∉ xs) ∧ allDistinctList xs

instance instDecAllDistinctList {α : Type} [DecidableEq α] : (xs : List α) → Decidable (allDistinctList xs)
  | []      => isTrue trivial
  | x :: xs =>
    letI : Decidable (allDistinctList xs) := instDecAllDistinctList xs
    inferInstanceAs (Decidable ((x ∉ xs) ∧ allDistinctList xs))

def lookupMetric (ms : List MetricValue) (k : String) : Option Int :=
  match ms.find? (fun m => m.key == k) with
  | some m => some m.value
  | none   => none

def lookupRun (runs : List SolverRun) (id : String) : Option SolverRun :=
  runs.find? (fun r => r.runId == id)

def lookupGci (studies : List GciRawStudy) (id : String) : Option GciRawStudy :=
  studies.find? (fun g => g.studyId == id)

def lookupRkd (pkgs : List RkdEvidence) (id : String) : Option RkdEvidence :=
  pkgs.find? (fun r => r.packageId == id)

def lookupArtifact (arts : List ArtifactRecord) (id : String) : Option ArtifactRecord :=
  arts.find? (fun a => a.artifactId == id)

def lookupExternalCheck (checks : List ExternalCheckRecord) (id : String) : Option ExternalCheckRecord :=
  checks.find? (fun c => c.checkId == id)

/-! ### Integrity predicates -/

def CollisionAuthorized (allowed : List AllowedCollision) (col : CollisionRecord) : Prop :=
  ∃ a ∈ allowed,
    ((a.partA = col.partA ∧ a.partB = col.partB) ∨ (a.partA = col.partB ∧ a.partB = col.partA)) ∧
    col.volumeMilliMm3 ≤ a.maxVolumeMilliMm3

instance (allowed : List AllowedCollision) (col : CollisionRecord) :
    Decidable (CollisionAuthorized allowed col) := by
  unfold CollisionAuthorized; infer_instance

def CadIntegrity (c : Charter) (cad : CadEvidence) : Prop :=
  isValidSha256Hex cad.cadHash = true ∧
  cad.volTolMilliMm3 ≤ c.maxVolTolMilliMm3 ∧
  cad.contactTolUm ≤ c.maxContactTolUm ∧
  cad.totalSolids > 0 ∧
  cad.invalidSolids = 0 ∧
  cad.booleanErrors = 0 ∧
  cad.collisions.length = cad.reportedCollisionCount ∧
  (∀ col ∈ cad.collisions, CollisionAuthorized c.allowedCollisions col) ∧
  (∀ name ∈ cad.detachedParts, name ∈ c.allowedDetachedParts) ∧
  allDistinctList (cad.measurements.map (·.key))

instance (c : Charter) (cad : CadEvidence) : Decidable (CadIntegrity c cad) := by
  unfold CadIntegrity; infer_instance

def RunIntegrity (cadHash : String) (r : SolverRun) : Prop :=
  r.cadHash = cadHash ∧
  isValidSha256Hex r.bundleSha256 = true ∧
  r.runCompleted = true ∧
  r.solverErrors = 0 ∧
  allDistinctList (r.metrics.map (·.key))

instance (h : String) (r : SolverRun) : Decidable (RunIntegrity h r) := by
  unfold RunIntegrity; infer_instance

def GciIntegrity (cadHash : String) (g : GciRawStudy) : Prop :=
  g.cadHash = cadHash ∧
  g.medCadHash = cadHash ∧
  g.coarseCadHash = cadHash ∧
  g.medCompleted = true ∧
  g.medErrors = 0 ∧
  g.coarseCompleted = true ∧
  g.coarseErrors = 0 ∧
  isValidSha256Hex g.fineBundleSha256 = true ∧
  isValidSha256Hex g.medBundleSha256 = true ∧
  isValidSha256Hex g.coarseBundleSha256 = true ∧
  g.fineBundleSha256 ≠ g.medBundleSha256 ∧
  g.medBundleSha256 ≠ g.coarseBundleSha256 ∧
  g.fineBundleSha256 ≠ g.coarseBundleSha256

instance (h : String) (g : GciRawStudy) : Decidable (GciIntegrity h g) := by
  unfold GciIntegrity; infer_instance

def ArtifactIntegrity (cadHash : String) (a : ArtifactRecord) : Prop :=
  a.cadHash = cadHash ∧
  isValidSha256Hex a.artifactSha256 = true ∧
  allDistinctList (a.metrics.map (·.key))

instance (h : String) (a : ArtifactRecord) : Decidable (ArtifactIntegrity h a) := by
  unfold ArtifactIntegrity; infer_instance

def ExternalCheckIntegrity (cadHash : String) (ec : ExternalCheckRecord) : Prop :=
  ec.cadHash = cadHash ∧
  ec.ownerTool ≠ "" ∧
  ec.toolVersion ≠ "" ∧
  isValidSha256Hex ec.inputSha256 = true ∧
  isValidSha256Hex ec.reportSha256 = true

instance (h : String) (ec : ExternalCheckRecord) : Decidable (ExternalCheckIntegrity h ec) := by
  unfold ExternalCheckIntegrity; infer_instance

def CheckStatusAllowed (allowWarn : Bool) (st : CheckStatus) : Prop :=
  match st with
  | .pass => True
  | .warn => allowWarn = true
  | _     => False

instance (aw : Bool) (st : CheckStatus) : Decidable (CheckStatusAllowed aw st) := by
  cases st <;> (unfold CheckStatusAllowed; infer_instance)

def resolvePartVolumes (cad : CadEvidence) : List PartMaterial → Option (List MaterialVolume)
  | [] => some []
  | pm :: rest =>
      match resolvePartVolumes cad rest with
      | none => none
      | some tail =>
          if pm.partName == "*" then
            some ({ partName := "*", volumeMm3 := cad.totalVolumeMm3, densityKgM3 := pm.densityKgM3 } :: tail)
          else
            match lookupMetric cad.measurements ("part_vol_mm3:" ++ pm.partName) with
            | some v =>
                if v ≥ 0 then
                  some ({ partName := pm.partName, volumeMm3 := v.toNat, densityKgM3 := pm.densityKgM3 } :: tail)
                else none
            | none => none

/-- Non-overlapping part-material domain invariant (no duplicate parts, positive densities, no `*` + named mix). -/
def SubmodelDomainValid (parts : List PartMaterial) : Prop :=
  parts ≠ [] ∧
  allDistinctList (parts.map (·.partName)) ∧
  (∀ pm ∈ parts, pm.densityKgM3 > 0) ∧
  ("*" ∈ parts.map (·.partName) → parts.length = 1)

instance (parts : List PartMaterial) : Decidable (SubmodelDomainValid parts) := by
  unfold SubmodelDomainValid; infer_instance

/-- Evaluate one frozen Charter requirement against raw EvidencePackage. -/
def RequirementSatisfied (p : EvidencePackage) : Requirement → Prop
  | .runParity _ mode runId metric target absTol relTol =>
      match lookupRun p.runs runId with
      | none   => False
      | some r =>
          r.mode = mode ∧
          match lookupMetric r.metrics metric with
          | none     => False
          | some val => absOrRelWithin val target absTol relTol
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
  | .runUnitSystem _ mode runId expectedUnits =>
      match lookupRun p.runs runId with
      | none   => False
      | some r => r.mode = mode ∧ r.unitSystem = expectedUnits
  | .submodelMassParity _ mode runId parts tol =>
      SubmodelDomainValid parts ∧
      match lookupRun p.runs runId, resolvePartVolumes p.cad parts with
      | some r, some resolved =>
          r.mode = mode ∧
          match lookupMetric r.metrics "mesh_mass_g" with
          | none     => False
          | some val => multiMaterialMassParity val resolved tol
      | _, _ => False
  | .crossSolver _ mode runA runB metric absTol relTol =>
      runA ≠ runB ∧
      match lookupRun p.runs runA, lookupRun p.runs runB with
      | some rA, some rB =>
          rA.mode = mode ∧
          rB.mode = mode ∧
          rA.solver ≠ rB.solver ∧
          rA.bundleSha256 ≠ rB.bundleSha256 ∧
          match lookupMetric rA.metrics metric, lookupMetric rB.metrics metric with
          | some vA, some vB =>
              absOrRelWithin vA vB absTol relTol ∧ absOrRelWithin vB vA absTol relTol
          | _, _ => False
      | _, _ => False
  | .gciConverged _ mode studyId targetRunId qoiKey formalOrderMilli maxGci allowMarginal =>
      match lookupGci p.gci studyId, lookupRun p.runs targetRunId with
      | some g, some tr =>
          g.mode = mode ∧
          tr.mode = mode ∧
          g.unitSystem = tr.unitSystem ∧
          g.fineBundleSha256 = tr.bundleSha256 ∧
          GciMathSound g qoiKey formalOrderMilli maxGci allowMarginal
      | _, _ => False
  | .cadLowerBound _ metric minVal =>
      match lookupMetric p.cad.measurements metric with
      | none     => False
      | some val => val ≥ minVal
  | .cadUpperBound _ metric maxVal =>
      match lookupMetric p.cad.measurements metric with
      | none     => False
      | some val => val ≤ maxVal
  | .rkdPackage _ _ pkgId rc =>
      match lookupRkd p.rkdPackages pkgId with
      | none     => False
      | some pkg => RkdPackageSound rc p.cad.cadHash pkg
  | .artifactBound _ mode artId metric minVal maxVal =>
      match lookupArtifact p.artifacts artId with
      | none   => False
      | some a =>
          a.mode = mode ∧
          match lookupMetric a.metrics metric with
          | none     => False
          | some val => minVal ≤ val ∧ val ≤ maxVal
  | .externalCheckPassed _ _ checkId expectedOwner expectedScope allowWarn =>
      match lookupExternalCheck p.externalChecks checkId with
      | none    => False
      | some ec =>
          ec.ownerTool = expectedOwner ∧
          ec.scope = expectedScope ∧
          CheckStatusAllowed allowWarn ec.status

instance (p : EvidencePackage) (req : Requirement) : Decidable (RequirementSatisfied p req) := by
  cases req with
  | runParity _ _ runId metric _ _ _ =>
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
  | runUnitSystem _ _ runId _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId <;> (dsimp only; infer_instance)
  | submodelMassParity _ _ runId parts _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRun p.runs runId with
      | none => dsimp only; infer_instance
      | some r =>
          cases resolvePartVolumes p.cad parts with
          | none => dsimp only; infer_instance
          | some _ => dsimp only; cases lookupMetric r.metrics "mesh_mass_g" <;> (dsimp only; infer_instance)
  | crossSolver _ _ runA runB metric _ _ =>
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
  | gciConverged _ _ studyId targetRunId _ _ _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupGci p.gci studyId with
      | none => dsimp only; infer_instance
      | some _ => cases lookupRun p.runs targetRunId <;> (dsimp only; infer_instance)
  | cadLowerBound _ metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupMetric p.cad.measurements metric <;> (dsimp only; infer_instance)
  | cadUpperBound _ metric _ =>
      dsimp only [RequirementSatisfied]
      cases lookupMetric p.cad.measurements metric <;> (dsimp only; infer_instance)
  | rkdPackage _ _ pkgId _ =>
      dsimp only [RequirementSatisfied]
      cases lookupRkd p.rkdPackages pkgId <;> (dsimp only; infer_instance)
  | artifactBound _ _ artId metric _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupArtifact p.artifacts artId with
      | none => dsimp only; infer_instance
      | some a => dsimp only; cases lookupMetric a.metrics metric <;> (dsimp only; infer_instance)
  | externalCheckPassed _ _ checkId _ _ _ =>
      dsimp only [RequirementSatisfied]
      cases lookupExternalCheck p.externalChecks checkId <;> (dsimp only; infer_instance)

/-- Every required mode must be covered by a requirement matching its `ModeKind`. -/
def ModeHasRequirement (reqs : List Requirement) (ms : ModeSpec) : Prop :=
  ∃ r ∈ reqs, r.coversMode ms

instance (reqs : List Requirement) (ms : ModeSpec) : Decidable (ModeHasRequirement reqs ms) := by
  unfold ModeHasRequirement; infer_instance

/-- MASTER QUALIFICATION PROPOSITION (v4.2). -/
def QualifiedPackage (c : Charter) (p : EvidencePackage) : Prop :=
  c.requirements ≠ [] ∧
  allDistinctList (c.requirements.map Requirement.id) ∧
  (∀ ms ∈ c.requiredModes, ModeHasRequirement c.requirements ms) ∧
  CadIntegrity c p.cad ∧
  allDistinctList (p.runs.map (·.runId)) ∧
  (∀ r ∈ p.runs, RunIntegrity p.cad.cadHash r) ∧
  allDistinctList (p.gci.map (·.studyId)) ∧
  (∀ g ∈ p.gci, GciIntegrity p.cad.cadHash g) ∧
  allDistinctList (p.rkdPackages.map (·.packageId)) ∧
  allDistinctList (p.artifacts.map (·.artifactId)) ∧
  (∀ a ∈ p.artifacts, ArtifactIntegrity p.cad.cadHash a) ∧
  allDistinctList (p.externalChecks.map (·.checkId)) ∧
  (∀ ec ∈ p.externalChecks, ExternalCheckIntegrity p.cad.cadHash ec) ∧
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
  | .runParity id mode runId metric target absTol relTol =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, val={lookupMetric r.metrics metric}"
      s!"[REQ/{id}] runParity({runId}.{metric} vs {target} ±{absTol}/{relTol}‰, mode={mode}): {found}"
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
  | .runUnitSystem id mode runId expectedUnits =>
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, units={r.unitSystem.label}"
      s!"[REQ/{id}] runUnitSystem({runId} == {expectedUnits.label}, mode={mode}): {found}"
  | .submodelMassParity id mode runId parts tol =>
      let expStr := match resolvePartVolumes p.cad parts with
        | none => "missing_step_part_volume"
        | some res => s!"expected_ug={totalMassMicroG res}"
      let found := match lookupRun p.runs runId with
        | none => "run_missing"
        | some r => s!"mode={r.mode}, mesh_mass_g={lookupMetric r.metrics "mesh_mass_g"}, {expStr}"
      s!"[REQ/{id}] submodelMassParity({runId} ±{tol}‰, mode={mode}): {found}"
  | .crossSolver id mode runA runB metric absTol relTol =>
      let sA := match lookupRun p.runs runA with
        | none => "missing"
        | some r => s!"{r.solver}:{lookupMetric r.metrics metric}"
      let sB := match lookupRun p.runs runB with
        | none => "missing"
        | some r => s!"{r.solver}:{lookupMetric r.metrics metric}"
      s!"[REQ/{id}] crossSolver({runA} vs {runB} on {metric} ±{absTol}/{relTol}‰, mode={mode}): A=({sA}), B=({sB})"
  | .gciConverged id mode studyId targetRunId qoi fo maxGci allowM =>
      let found := match lookupGci p.gci studyId, lookupRun p.runs targetRunId with
        | some g, some tr =>
            s!"mode={g.mode}, unitsMatch={g.unitSystem == tr.unitSystem}, fineBound={g.fineBundleSha256 == tr.bundleSha256}, qoi={g.qoiKey}/{qoi}, fo={g.formalOrderMilli}/{fo}, h=[{g.h1Um},{g.h2Um},{g.h3Um}], f=[{g.f1Scaled},{g.f2Scaled},{g.f3Scaled}], gci={g.gciFinePermille}‰, status={repr g.status}"
        | none, _ => "study_missing"
        | _, none => s!"target_run_missing({targetRunId})"
      s!"[REQ/{id}] gciConverged({studyId} -> {targetRunId}, <= {maxGci}‰, allowMarginal={allowM}, mode={mode}): {found}"
  | .cadLowerBound id metric minVal =>
      s!"[REQ/{id}] cadLowerBound({metric} >= {minVal}): val={lookupMetric p.cad.measurements metric}"
  | .cadUpperBound id metric maxVal =>
      s!"[REQ/{id}] cadUpperBound({metric} <= {maxVal}): val={lookupMetric p.cad.measurements metric}"
  | .rkdPackage id _ pkgId rc =>
      match lookupRkd p.rkdPackages pkgId with
      | none => s!"[REQ/{id}] rkdPackage({pkgId}): package_missing"
      | some pkg =>
          let sub := diagnoseRkd rc p.cad.cadHash pkg
          s!"[REQ/{id}] rkdPackage({pkgId}) failed ({sub.length} issues): {String.intercalate "; " (sub.take 10)}"
  | .artifactBound id mode artId metric lo hi =>
      let found := match lookupArtifact p.artifacts artId with
        | none => "artifact_missing"
        | some a => s!"mode={a.mode}, val={lookupMetric a.metrics metric}"
      s!"[REQ/{id}] artifactBound({artId}.{metric} in [{lo},{hi}], mode={mode}): {found}"
  | .externalCheckPassed id mode checkId expOwner expScope allowWarn =>
      let found := match lookupExternalCheck p.externalChecks checkId with
        | none => "external_check_missing"
        | some ec => s!"owner={ec.ownerTool}/{expOwner}, scope={ec.scope}/{expScope}, ver={ec.toolVersion}, status={repr ec.status}"
      s!"[REQ/{id}] externalCheckPassed({checkId}, allowWarn={allowWarn}, mode={mode}): {found}"

def diagnosePackage (c : Charter) (p : EvidencePackage) : List String :=
  let charterErrs :=
    (checkObligation (c.requirements ≠ []) "[CHARTER] Empty requirements list (vacuous charter forbidden)") ++
    (checkObligation (allDistinctList (c.requirements.map Requirement.id)) "[CHARTER] Duplicate requirement IDs") ++
    (checkAll c.requiredModes (ModeHasRequirement c.requirements) fun ms =>
      s!"[CHARTER/MODE] Required {repr ms.kind} mode '{ms.name}' has no matching verification requirement")
  let cadErrs :=
    (checkObligation (isValidSha256Hex p.cad.cadHash = true) "[CAD] Invalid or missing STEP SHA-256 hash") ++
    (checkObligation (p.cad.volTolMilliMm3 ≤ c.maxVolTolMilliMm3)
      s!"[CAD] volTolMilliMm3={p.cad.volTolMilliMm3} exceeds Charter.maxVolTolMilliMm3={c.maxVolTolMilliMm3}") ++
    (checkObligation (p.cad.contactTolUm ≤ c.maxContactTolUm)
      s!"[CAD] contactTolUm={p.cad.contactTolUm} exceeds Charter.maxContactTolUm={c.maxContactTolUm}") ++
    (checkObligation (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)") ++
    (checkObligation (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids} (includes unclosed/stray shells)") ++
    (checkObligation (p.cad.booleanErrors = 0) s!"[CAD] booleanErrors={p.cad.booleanErrors} (OCCT common() failure)") ++
    (checkObligation (p.cad.collisions.length = p.cad.reportedCollisionCount)
      s!"[CAD] Truncated collision list: {p.cad.collisions.length} passed vs {p.cad.reportedCollisionCount} reported") ++
    (checkAll p.cad.collisions (CollisionAuthorized c.allowedCollisions) fun col =>
      s!"[CAD] Unauthorized collision ({col.partA}, {col.partB}) vol={col.volumeMilliMm3}e-3 mm^3") ++
    (checkAll p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
      s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)") ++
    (checkObligation (allDistinctList (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  let runErrs :=
    (checkObligation (allDistinctList (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs") ++
    (checkAll p.runs (RunIntegrity p.cad.cadHash) fun r =>
      s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex r.bundleSha256}, completed={r.runCompleted}, errs={r.solverErrors}")
  let gciErrs :=
    (checkObligation (allDistinctList (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies") ++
    (checkAll p.gci (GciIntegrity p.cad.cadHash) fun g =>
      s!"[GCI/INTEGRITY] {g.studyId}: fineCad={g.cadHash == p.cad.cadHash}, medCad={g.medCadHash == p.cad.cadHash}, coarseCad={g.coarseCadHash == p.cad.cadHash}, medOk={g.medCompleted && g.medErrors == 0}, coarseOk={g.coarseCompleted && g.coarseErrors == 0}, distinctValidHashes={isValidSha256Hex g.fineBundleSha256 && isValidSha256Hex g.medBundleSha256 && isValidSha256Hex g.coarseBundleSha256 && g.fineBundleSha256 != g.medBundleSha256 && g.medBundleSha256 != g.coarseBundleSha256 && g.fineBundleSha256 != g.coarseBundleSha256}")
  let rkdErrs :=
    checkObligation (allDistinctList (p.rkdPackages.map (·.packageId))) "[RKD] Duplicate packageId"
  let artErrs :=
    (checkObligation (allDistinctList (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId") ++
    (checkAll p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
      s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex a.artifactSha256}")
  let extErrs :=
    (checkObligation (allDistinctList (p.externalChecks.map (·.checkId))) "[EXTCHECK] Duplicate checkId") ++
    (checkAll p.externalChecks (ExternalCheckIntegrity p.cad.cadHash) fun ec =>
      s!"[EXTCHECK/INTEGRITY] {ec.checkId} ({ec.ownerTool} {ec.toolVersion}): cadHashMatch={ec.cadHash == p.cad.cadHash}, inShaValid={isValidSha256Hex ec.inputSha256}, repShaValid={isValidSha256Hex ec.reportSha256}")
  let reqErrs :=
    checkAll c.requirements (RequirementSatisfied p) (describeReqFailure p)
  charterErrs ++ cadErrs ++ runErrs ++ gciErrs ++ rkdErrs ++ artErrs ++ extErrs ++ reqErrs

/-! ### Universal anti-gaming meta-theorems -/

/-- Every required `.physics` mode MUST be backed by an actually satisfied physical FEM requirement (never RKD/unit/CAD!). -/
theorem qualified_physics_modes_backed_by_solver_physics (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (m : String) (hm : ModeSpec.mk m .physics ∈ c.requiredModes) :
    ∃ req ∈ c.requirements, req.coversMode ⟨m, .physics⟩ ∧ RequirementSatisfied p req := by
  have ⟨req, hreq, hcov⟩ := h.2.2.1 ⟨m, .physics⟩ hm
  exact ⟨req, hreq, hcov, h.2.2.2.2.2.2.2.2.2.2.2.2.2 req hreq⟩

/-- Every solver run and external artifact shares the exact live STEP SHA-256 and valid 64-hex digests. -/
theorem qualified_unifies_all_revisions (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (r : SolverRun) (hr : r ∈ p.runs)
    (a : ArtifactRecord) (ha : a ∈ p.artifacts) :
    r.cadHash = a.cadHash ∧ isValidSha256Hex r.bundleSha256 = true ∧ isValidSha256Hex a.artifactSha256 = true := by
  have hrI := h.2.2.2.2.2.1 r hr
  have haI := h.2.2.2.2.2.2.2.2.2.2.1 a ha
  exact ⟨hrI.1.trans haI.1.symm, hrI.2.1, haI.2.1⟩

/-- Every GCI requirement binds fine mesh & unitSystem to targetRun and proves non-zero fine QoI & non-tied grids. -/
theorem qualified_gci_bound_to_run_and_monotone (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (id mode studyId targetRunId qoi : String) (fo mg : Nat) (am : Bool)
    (hreq : Requirement.gciConverged id mode studyId targetRunId qoi fo mg am ∈ c.requirements) :
    ∃ g tr,
      lookupGci p.gci studyId = some g ∧
      lookupRun p.runs targetRunId = some tr ∧
      g.unitSystem = tr.unitSystem ∧
      g.fineBundleSha256 = tr.bundleSha256 ∧
      g.f1Scaled ≠ 0 ∧
      g.f2Scaled ≠ g.f1Scaled := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hg : lookupGci p.gci studyId with
  | none => rw [hg] at hsat; exact False.elim hsat
  | some g =>
    cases hr : lookupRun p.runs targetRunId with
    | none => rw [hg, hr] at hsat; exact False.elim hsat
    | some tr =>
      rw [hg, hr] at hsat
      have ⟨hf1, hne, _⟩ := gci_sound_forbids_tied_or_divergent g qoi fo mg am hsat.2.2.2.2
      exact ⟨g, tr, rfl, rfl, hsat.2.2.1, hsat.2.2.2.1, hf1, hne⟩

/-- A cross-solver requirement can never be satisfied by comparing the same solver or same bundle against itself. -/
theorem qualified_cross_solver_truly_independent (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode runA runB metric : String) (absTol relTol : Nat)
    (hreq : Requirement.crossSolver reqId mode runA runB metric absTol relTol ∈ c.requirements) :
    runA ≠ runB ∧
    ∃ rA rB, lookupRun p.runs runA = some rA ∧ lookupRun p.runs runB = some rB ∧
      rA.solver ≠ rB.solver ∧ rA.bundleSha256 ≠ rB.bundleSha256 := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  rcases hsat with ⟨hne, hrest⟩
  cases hA : lookupRun p.runs runA with
  | none => rw [hA] at hrest; exact False.elim hrest
  | some rA =>
    cases hB : lookupRun p.runs runB with
    | none => rw [hA, hB] at hrest; exact False.elim hrest
    | some rB =>
      rw [hA, hB] at hrest
      exact ⟨hne, rA, rB, rfl, rfl, hrest.2.2.1, hrest.2.2.2.1⟩

/-- No truncated collision list, boolean failure, or unauthorized CAD defect can slip through a qualified package. -/
theorem qualified_forbids_unauthorized_cad_defects (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) :
    p.cad.booleanErrors = 0 ∧
    p.cad.collisions.length = p.cad.reportedCollisionCount ∧
    (∀ col ∈ p.cad.collisions, CollisionAuthorized c.allowedCollisions col) ∧
    (∀ name ∈ p.cad.detachedParts, name ∈ c.allowedDetachedParts) :=
  let hc := h.2.2.2.1
  ⟨hc.2.2.2.2.2.1, hc.2.2.2.2.2.2.1, hc.2.2.2.2.2.2.2.1, hc.2.2.2.2.2.2.2.2.1⟩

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

/-- COMPLETENESS & SOUNDNESS OF DIAGNOSTICS: `diagnosePackage c p = [] ↔ QualifiedPackage c p`. -/
theorem diagnose_iff_qualified (c : Charter) (p : EvidencePackage) :
    diagnosePackage c p = [] ↔ QualifiedPackage c p := by
  unfold diagnosePackage QualifiedPackage CadIntegrity
  have hcharter :=
    append_iff
      (append_iff
        (checkObligation_nil_iff (c.requirements ≠ []) "[CHARTER] Empty requirements list (vacuous charter forbidden)")
        (checkObligation_nil_iff (allDistinctList (c.requirements.map Requirement.id)) "[CHARTER] Duplicate requirement IDs"))
      (checkAll_nil_iff c.requiredModes (ModeHasRequirement c.requirements) fun ms =>
        s!"[CHARTER/MODE] Required {repr ms.kind} mode '{ms.name}' has no matching verification requirement")
  have hcad :=
    append_iff
      (append_iff
        (append_iff
          (append_iff
            (append_iff
              (append_iff
                (append_iff
                  (append_iff
                    (append_iff
                      (checkObligation_nil_iff (isValidSha256Hex p.cad.cadHash = true) "[CAD] Invalid or missing STEP SHA-256 hash")
                      (checkObligation_nil_iff (p.cad.volTolMilliMm3 ≤ c.maxVolTolMilliMm3)
                        s!"[CAD] volTolMilliMm3={p.cad.volTolMilliMm3} exceeds Charter.maxVolTolMilliMm3={c.maxVolTolMilliMm3}"))
                    (checkObligation_nil_iff (p.cad.contactTolUm ≤ c.maxContactTolUm)
                      s!"[CAD] contactTolUm={p.cad.contactTolUm} exceeds Charter.maxContactTolUm={c.maxContactTolUm}"))
                  (checkObligation_nil_iff (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)"))
                (checkObligation_nil_iff (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids} (includes unclosed/stray shells)"))
              (checkObligation_nil_iff (p.cad.booleanErrors = 0) s!"[CAD] booleanErrors={p.cad.booleanErrors} (OCCT common() failure)"))
            (checkObligation_nil_iff (p.cad.collisions.length = p.cad.reportedCollisionCount)
              s!"[CAD] Truncated collision list: {p.cad.collisions.length} passed vs {p.cad.reportedCollisionCount} reported"))
          (checkAll_nil_iff p.cad.collisions (CollisionAuthorized c.allowedCollisions) fun col =>
            s!"[CAD] Unauthorized collision ({col.partA}, {col.partB}) vol={col.volumeMilliMm3}e-3 mm^3"))
        (checkAll_nil_iff p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
          s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)"))
      (checkObligation_nil_iff (allDistinctList (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  have hrun :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs")
      (checkAll_nil_iff p.runs (RunIntegrity p.cad.cadHash) fun r =>
        s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex r.bundleSha256}, completed={r.runCompleted}, errs={r.solverErrors}")
  have hgci :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies")
      (checkAll_nil_iff p.gci (GciIntegrity p.cad.cadHash) fun g =>
        s!"[GCI/INTEGRITY] {g.studyId}: fineCad={g.cadHash == p.cad.cadHash}, medCad={g.medCadHash == p.cad.cadHash}, coarseCad={g.coarseCadHash == p.cad.cadHash}, medOk={g.medCompleted && g.medErrors == 0}, coarseOk={g.coarseCompleted && g.coarseErrors == 0}, distinctValidHashes={isValidSha256Hex g.fineBundleSha256 && isValidSha256Hex g.medBundleSha256 && isValidSha256Hex g.coarseBundleSha256 && g.fineBundleSha256 != g.medBundleSha256 && g.medBundleSha256 != g.coarseBundleSha256 && g.fineBundleSha256 != g.coarseBundleSha256}")
  have hrkd :=
    checkObligation_nil_iff (allDistinctList (p.rkdPackages.map (·.packageId))) "[RKD] Duplicate packageId"
  have hart :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId")
      (checkAll_nil_iff p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
        s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaValid={isValidSha256Hex a.artifactSha256}")
  have hext :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.externalChecks.map (·.checkId))) "[EXTCHECK] Duplicate checkId")
      (checkAll_nil_iff p.externalChecks (ExternalCheckIntegrity p.cad.cadHash) fun ec =>
        s!"[EXTCHECK/INTEGRITY] {ec.checkId} ({ec.ownerTool} {ec.toolVersion}): cadHashMatch={ec.cadHash == p.cad.cadHash}, inShaValid={isValidSha256Hex ec.inputSha256}, repShaValid={isValidSha256Hex ec.reportSha256}")
  have hreq :=
    checkAll_nil_iff c.requirements (RequirementSatisfied p) (describeReqFailure p)
  have hall :=
    append_iff
      (append_iff
        (append_iff
          (append_iff
            (append_iff
              (append_iff
                (append_iff hcharter hcad)
                hrun)
              hgci)
            hrkd)
          hart)
        hext)
      hreq
  refine Iff.intro (fun h => ?_) (fun h => ?_)
  · rcases hall.mp h with
      ⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, ⟨⟨⟨⟨⟨⟨⟨⟨⟨hc1, hc2⟩, hc3⟩, hc4⟩, hc5⟩, hc6⟩, hc7⟩, hc8⟩, hc9⟩, hc10⟩⟩,
          ⟨h5, h6⟩⟩, ⟨h7, h8⟩⟩, h9⟩, ⟨h10, h11⟩⟩, ⟨he1, he2⟩⟩, h12⟩
    exact ⟨h1, h2, h3, ⟨hc1, hc2, hc3, hc4, hc5, hc6, hc7, hc8, hc9, hc10⟩, h5, h6, h7, h8, h9, h10, h11, he1, he2, h12⟩
  · rcases h with
      ⟨h1, h2, h3, ⟨hc1, hc2, hc3, hc4, hc5, hc6, hc7, hc8, hc9, hc10⟩, h5, h6, h7, h8, h9, h10, h11, he1, he2, h12⟩
    exact hall.mpr
      ⟨⟨⟨⟨⟨⟨⟨⟨⟨h1, h2⟩, h3⟩, ⟨⟨⟨⟨⟨⟨⟨⟨⟨hc1, hc2⟩, hc3⟩, hc4⟩, hc5⟩, hc6⟩, hc7⟩, hc8⟩, hc9⟩, hc10⟩⟩,
          ⟨h5, h6⟩⟩, ⟨h7, h8⟩⟩, h9⟩, ⟨h10, h11⟩⟩, ⟨he1, he2⟩⟩, h12⟩

end EngCert

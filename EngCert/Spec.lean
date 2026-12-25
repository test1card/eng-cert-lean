/-
  EngCert.Spec (v4) — Hardened, modular engineering & RKD qualification kernel in Lean 4.

  Closes every Red-Team vulnerability identified in v3.1:
    1. Separate `Charter` (frozen before audit) vs `EvidencePackage` (pure raw extracted facts).
    2. Real formal math inside Lean via `EngCert.Core.{Units, Physics, RkdSsot}`:
       - `UnitSystem` enum frozen in Charter (no free-floating JSON unit multipliers),
       - Multi-material `submodelMassParity` (`∑ V_i * rho_i`),
       - Combined `absOrRelWithin` tolerance (safe at zero balance `sum Q = 0 ± absTol`),
       - Raw-data `GciMathSound` on `(h1..h3, f1..f3)` bound to `targetRun.bundleSha256` & frozen `qoiKey`,
       - Full raw-table `RkdPackageSound` (CAD <-> BOM <-> Drawing Callouts <-> E4 Schematic <-> Mass Rollup <-> Source SHA-256).
    3. No hidden collision suppression: every OCCT collision `(partA, partB, volumeUm3)` enters Lean
       and must be explicitly authorized in `Charter.allowedCollisions` with a volume cap.
    4. `cadLowerBound` / `cadUpperBound` CANNOT cover physical operating modes in `Charter.requiredModes`.
    5. Every `SolverRun` carries a whole-bundle SHA-256 (`dat + inp + sta + log`), non-empty `cadHash`
       sourced from verified mesh/artifact provenance (never auto-stamped), and explicit `unitSystem`.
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

/-- Domain-independent engineering & RKD requirement frozen in the Charter. -/
inductive Requirement where
  | runParity          (reqId mode runId metric : String) (target : Int) (absTol : Nat) (relTolPermille : Nat)
  | runLowerBound      (reqId mode runId metric : String) (minVal : Int)
  | runUpperBound      (reqId mode runId metric : String) (maxVal : Int)
  | runUnitSystem      (reqId mode runId : String) (expectedUnits : UnitSystem)
  | submodelMassParity (reqId mode runId : String) (parts : List PartMaterial) (tolPermille : Nat)
  | crossSolver        (reqId mode runA runB metric : String) (absTol : Nat) (relTolPermille : Nat)
  | gciConverged       (reqId mode studyId targetRunId qoiKey : String) (formalOrderMilli maxGciPermille : Nat) (allowMarginal : Bool)
  | cadLowerBound      (reqId metric : String) (minVal : Int)
  | cadUpperBound      (reqId metric : String) (maxVal : Int)
  | rkdPackage         (reqId mode packageId : String) (rkdCharter : RkdCharter)
  | artifactBound      (reqId mode artifactId metric : String) (minVal maxVal : Int)
  deriving Repr, DecidableEq

def Requirement.id : Requirement → String
  | .runParity id ..          => id
  | .runLowerBound id ..      => id
  | .runUpperBound id ..      => id
  | .runUnitSystem id ..      => id
  | .submodelMassParity id .. => id
  | .crossSolver id ..        => id
  | .gciConverged id ..       => id
  | .cadLowerBound id ..      => id
  | .cadUpperBound id ..      => id
  | .rkdPackage id ..         => id
  | .artifactBound id ..      => id

/-- Physical / verification operating mode covered by this requirement (none for static CAD bounds). -/
def Requirement.coveredMode : Requirement → Option String
  | .runParity _ m ..          => some m
  | .runLowerBound _ m ..      => some m
  | .runUpperBound _ m ..      => some m
  | .runUnitSystem _ m ..      => some m
  | .submodelMassParity _ m .. => some m
  | .crossSolver _ m ..        => some m
  | .gciConverged _ m ..       => some m
  | .cadLowerBound ..          => none
  | .cadUpperBound ..          => none
  | .rkdPackage _ m ..         => some m
  | .artifactBound _ m ..      => some m

/-- Stage 1: Frozen Charter (stored & hashed separately from evidence/extraction manifests). -/
structure Charter where
  projectName          : String
  requiredModes        : List String
  allowedDetachedParts : List String
  allowedCollisions    : List AllowedCollision
  requirements         : List Requirement
  deriving Repr, DecidableEq

/-- Stage 2: Raw STEP geometry evidence extracted via isolated FreeCAD/OpenCASCADE. -/
structure CadEvidence where
  cadHash        : String
  totalSolids    : Nat
  invalidSolids  : Nat                -- includes unclosed TopoDS_Shells!
  collisions     : List CollisionRecord
  detachedParts  : List String
  totalVolumeMm3 : Nat
  measurements   : List MetricValue   -- OCCT-computed metrics ONLY (bbox, volumes)
  deriving Repr, DecidableEq

/-- Stage 3a: Raw FEM solver run extracted from a complete hashed solver bundle (`dat+inp+sta+log` or `out`). -/
structure SolverRun where
  runId          : String
  mode           : String
  solver         : String
  unitSystem     : UnitSystem
  bundleSha256   : String             -- SHA-256 of the entire solver artifact bundle
  cadHash        : String             -- sourced from verified mesh_manifest or embedded artifact digest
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
  cad         : CadEvidence
  runs        : List SolverRun
  gci         : List GciRawStudy
  rkdPackages : List RkdEvidence
  artifacts   : List ArtifactRecord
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

/-! ### Integrity predicates -/

def CollisionAuthorized (allowed : List AllowedCollision) (col : CollisionRecord) : Prop :=
  ∃ a ∈ allowed,
    ((a.partA = col.partA ∧ a.partB = col.partB) ∨ (a.partA = col.partB ∧ a.partB = col.partA)) ∧
    col.volumeMilliMm3 ≤ a.maxVolumeMilliMm3

instance (allowed : List AllowedCollision) (col : CollisionRecord) :
    Decidable (CollisionAuthorized allowed col) := by
  unfold CollisionAuthorized; infer_instance

def CadIntegrity (c : Charter) (cad : CadEvidence) : Prop :=
  cad.cadHash ≠ "" ∧
  cad.totalSolids > 0 ∧
  cad.invalidSolids = 0 ∧
  (∀ col ∈ cad.collisions, CollisionAuthorized c.allowedCollisions col) ∧
  (∀ name ∈ cad.detachedParts, name ∈ c.allowedDetachedParts) ∧
  allDistinctList (cad.measurements.map (·.key))

instance (c : Charter) (cad : CadEvidence) : Decidable (CadIntegrity c cad) := by
  unfold CadIntegrity; infer_instance

def RunIntegrity (cadHash : String) (r : SolverRun) : Prop :=
  r.cadHash = cadHash ∧
  r.bundleSha256 ≠ "" ∧
  r.runCompleted = true ∧
  r.solverErrors = 0 ∧
  allDistinctList (r.metrics.map (·.key))

instance (h : String) (r : SolverRun) : Decidable (RunIntegrity h r) := by
  unfold RunIntegrity; infer_instance

def GciIntegrity (cadHash : String) (g : GciRawStudy) : Prop :=
  g.cadHash = cadHash ∧
  g.fineBundleSha256 ≠ "" ∧
  g.medBundleSha256 ≠ "" ∧
  g.coarseBundleSha256 ≠ "" ∧
  g.fineBundleSha256 ≠ g.medBundleSha256 ∧
  g.medBundleSha256 ≠ g.coarseBundleSha256 ∧
  g.fineBundleSha256 ≠ g.coarseBundleSha256

instance (h : String) (g : GciRawStudy) : Decidable (GciIntegrity h g) := by
  unfold GciIntegrity; infer_instance

def ArtifactIntegrity (cadHash : String) (a : ArtifactRecord) : Prop :=
  a.cadHash = cadHash ∧
  a.artifactSha256 ≠ "" ∧
  allDistinctList (a.metrics.map (·.key))

instance (h : String) (a : ArtifactRecord) : Decidable (ArtifactIntegrity h a) := by
  unfold ArtifactIntegrity; infer_instance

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

/-- Every required operating mode must be covered by a NON-CAD verification requirement. -/
def ModeHasRequirement (reqs : List Requirement) (m : String) : Prop :=
  ∃ r ∈ reqs, r.coveredMode = some m

instance (reqs : List Requirement) (m : String) : Decidable (ModeHasRequirement reqs m) := by
  unfold ModeHasRequirement; infer_instance

/-- MASTER QUALIFICATION PROPOSITION (v4). -/
def QualifiedPackage (c : Charter) (p : EvidencePackage) : Prop :=
  c.requirements ≠ [] ∧
  allDistinctList (c.requirements.map Requirement.id) ∧
  (∀ m ∈ c.requiredModes, ModeHasRequirement c.requirements m) ∧
  CadIntegrity c p.cad ∧
  allDistinctList (p.runs.map (·.runId)) ∧
  (∀ r ∈ p.runs, RunIntegrity p.cad.cadHash r) ∧
  allDistinctList (p.gci.map (·.studyId)) ∧
  (∀ g ∈ p.gci, GciIntegrity p.cad.cadHash g) ∧
  allDistinctList (p.rkdPackages.map (·.packageId)) ∧
  allDistinctList (p.artifacts.map (·.artifactId)) ∧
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
            s!"mode={g.mode}, fineBound={g.fineBundleSha256 == tr.bundleSha256}, qoi={g.qoiKey}/{qoi}, fo={g.formalOrderMilli}/{fo}, h=[{g.h1Um},{g.h2Um},{g.h3Um}], f=[{g.f1Scaled},{g.f2Scaled},{g.f3Scaled}], gci={g.gciFinePermille}‰, status={repr g.status}"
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
          s!"[REQ/{id}] rkdPackage({pkgId}) failed ({sub.length} issues): {String.intercalate "; " (sub.take 5)}"
  | .artifactBound id mode artId metric lo hi =>
      let found := match lookupArtifact p.artifacts artId with
        | none => "artifact_missing"
        | some a => s!"mode={a.mode}, val={lookupMetric a.metrics metric}"
      s!"[REQ/{id}] artifactBound({artId}.{metric} in [{lo},{hi}], mode={mode}): {found}"

def diagnosePackage (c : Charter) (p : EvidencePackage) : List String :=
  let charterErrs :=
    (checkObligation (c.requirements ≠ []) "[CHARTER] Empty requirements list (vacuous charter forbidden)") ++
    (checkObligation (allDistinctList (c.requirements.map Requirement.id)) "[CHARTER] Duplicate requirement IDs") ++
    (checkAll c.requiredModes (ModeHasRequirement c.requirements) fun m =>
      s!"[CHARTER/MODE] Required operating mode has no non-CAD verification requirement: {m}")
  let cadErrs :=
    (checkObligation (p.cad.cadHash ≠ "") "[CAD] Missing STEP SHA-256 hash") ++
    (checkObligation (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)") ++
    (checkObligation (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids} (includes unclosed shells)") ++
    (checkAll p.cad.collisions (CollisionAuthorized c.allowedCollisions) fun col =>
      s!"[CAD] Unauthorized collision ({col.partA}, {col.partB}) vol={col.volumeMilliMm3}e-3 mm^3") ++
    (checkAll p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
      s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)") ++
    (checkObligation (allDistinctList (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  let runErrs :=
    (checkObligation (allDistinctList (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs") ++
    (checkAll p.runs (RunIntegrity p.cad.cadHash) fun r =>
      s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaPresent={r.bundleSha256 != ""}, completed={r.runCompleted}, errs={r.solverErrors}")
  let gciErrs :=
    (checkObligation (allDistinctList (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies") ++
    (checkAll p.gci (GciIntegrity p.cad.cadHash) fun g =>
      s!"[GCI/INTEGRITY] {g.studyId}: cadHashMatch={g.cadHash == p.cad.cadHash}, distinctHashes={g.fineBundleSha256 != g.medBundleSha256 && g.medBundleSha256 != g.coarseBundleSha256 && g.fineBundleSha256 != g.coarseBundleSha256}")
  let rkdErrs :=
    checkObligation (allDistinctList (p.rkdPackages.map (·.packageId))) "[RKD] Duplicate packageId"
  let artErrs :=
    (checkObligation (allDistinctList (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId") ++
    (checkAll p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
      s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaPresent={a.artifactSha256 != ""}")
  let reqErrs :=
    checkAll c.requirements (RequirementSatisfied p) (describeReqFailure p)
  charterErrs ++ cadErrs ++ runErrs ++ gciErrs ++ rkdErrs ++ artErrs ++ reqErrs

/-! ### Universal anti-gaming meta-theorems -/

/-- Every required operating mode is backed by an actually satisfied NON-CAD verification requirement. -/
theorem qualified_modes_backed_by_non_cad_requirements (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) (m : String) (hm : m ∈ c.requiredModes) :
    ∃ req ∈ c.requirements, req.coveredMode = some m ∧ RequirementSatisfied p req := by
  have ⟨req, hreq, hmode⟩ := h.2.2.1 m hm
  exact ⟨req, hreq, hmode, h.2.2.2.2.2.2.2.2.2.2.2 req hreq⟩

/-- Every solver run and external artifact shares the exact STEP SHA-256 and non-empty bundle/artifact SHA-256. -/
theorem qualified_unifies_all_revisions (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (r : SolverRun) (hr : r ∈ p.runs)
    (a : ArtifactRecord) (ha : a ∈ p.artifacts) :
    r.cadHash = a.cadHash ∧ r.bundleSha256 ≠ "" ∧ a.artifactSha256 ≠ "" := by
  have hrI := h.2.2.2.2.2.1 r hr
  have haI := h.2.2.2.2.2.2.2.2.2.2.1 a ha
  exact ⟨hrI.1.trans haI.1.symm, hrI.2.1, haI.2.1⟩

/-- Every GCI requirement proves raw monotonic convergence on 3 distinct bundles and binds fine mesh to targetRun. -/
theorem qualified_gci_bound_to_run_and_monotone (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (id mode studyId targetRunId qoi : String) (fo mg : Nat) (am : Bool)
    (hreq : Requirement.gciConverged id mode studyId targetRunId qoi fo mg am ∈ c.requirements) :
    ∃ g tr,
      lookupGci p.gci studyId = some g ∧
      lookupRun p.runs targetRunId = some tr ∧
      g.fineBundleSha256 = tr.bundleSha256 ∧
      g.f2Scaled ≠ g.f1Scaled ∧
      Int.natAbs (g.f2Scaled - g.f1Scaled) < Int.natAbs (g.f3Scaled - g.f2Scaled) := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2 _ hreq
  dsimp only [RequirementSatisfied] at hsat
  cases hg : lookupGci p.gci studyId with
  | none => rw [hg] at hsat; exact False.elim hsat
  | some g =>
    cases hr : lookupRun p.runs targetRunId with
    | none => rw [hg, hr] at hsat; exact False.elim hsat
    | some tr =>
      rw [hg, hr] at hsat
      have ⟨hne, hlt⟩ := gci_sound_forbids_tied_or_divergent g qoi fo mg am hsat.2.2.2
      exact ⟨g, tr, rfl, rfl, hsat.2.2.1, hne, hlt⟩

/-- A cross-solver requirement can never be satisfied by comparing the same solver or same bundle against itself. -/
theorem qualified_cross_solver_truly_independent (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p)
    (reqId mode runA runB metric : String) (absTol relTol : Nat)
    (hreq : Requirement.crossSolver reqId mode runA runB metric absTol relTol ∈ c.requirements) :
    runA ≠ runB ∧
    ∃ rA rB, lookupRun p.runs runA = some rA ∧ lookupRun p.runs runB = some rB ∧
      rA.solver ≠ rB.solver ∧ rA.bundleSha256 ≠ rB.bundleSha256 := by
  have hsat := h.2.2.2.2.2.2.2.2.2.2.2 _ hreq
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

/-- No unauthorized collision or detached part can slip through a qualified package. -/
theorem qualified_forbids_unauthorized_cad_defects (c : Charter) (p : EvidencePackage)
    (h : QualifiedPackage c p) :
    (∀ col ∈ p.cad.collisions, CollisionAuthorized c.allowedCollisions col) ∧
    (∀ name ∈ p.cad.detachedParts, name ∈ c.allowedDetachedParts) :=
  ⟨h.2.2.2.1.2.2.2.1, h.2.2.2.1.2.2.2.2.1⟩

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
      (checkAll_nil_iff c.requiredModes (ModeHasRequirement c.requirements) fun m =>
        s!"[CHARTER/MODE] Required operating mode has no non-CAD verification requirement: {m}")
  have hcad :=
    append_iff
      (append_iff
        (append_iff
          (append_iff
            (append_iff
              (checkObligation_nil_iff (p.cad.cadHash ≠ "") "[CAD] Missing STEP SHA-256 hash")
              (checkObligation_nil_iff (p.cad.totalSolids > 0) s!"[CAD] totalSolids={p.cad.totalSolids} (must be > 0)"))
            (checkObligation_nil_iff (p.cad.invalidSolids = 0) s!"[CAD] invalidSolids={p.cad.invalidSolids} (includes unclosed shells)"))
          (checkAll_nil_iff p.cad.collisions (CollisionAuthorized c.allowedCollisions) fun col =>
            s!"[CAD] Unauthorized collision ({col.partA}, {col.partB}) vol={col.volumeMilliMm3}e-3 mm^3"))
        (checkAll_nil_iff p.cad.detachedParts (fun name => name ∈ c.allowedDetachedParts) fun name =>
          s!"[CAD] Unauthorized detached part '{name}' (not in Charter.allowedDetachedParts)"))
      (checkObligation_nil_iff (allDistinctList (p.cad.measurements.map (·.key))) "[CAD] Duplicate CAD measurement keys")
  have hrun :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.runs.map (·.runId))) "[FEM] Duplicate runId in solver runs")
      (checkAll_nil_iff p.runs (RunIntegrity p.cad.cadHash) fun r =>
        s!"[FEM/INTEGRITY] {r.runId} ({r.solver}): cadHashMatch={r.cadHash == p.cad.cadHash}, shaPresent={r.bundleSha256 != ""}, completed={r.runCompleted}, errs={r.solverErrors}")
  have hgci :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.gci.map (·.studyId))) "[GCI] Duplicate studyId in GCI studies")
      (checkAll_nil_iff p.gci (GciIntegrity p.cad.cadHash) fun g =>
        s!"[GCI/INTEGRITY] {g.studyId}: cadHashMatch={g.cadHash == p.cad.cadHash}, distinctHashes={g.fineBundleSha256 != g.medBundleSha256 && g.medBundleSha256 != g.coarseBundleSha256 && g.fineBundleSha256 != g.coarseBundleSha256}")
  have hrkd := checkObligation_nil_iff (allDistinctList (p.rkdPackages.map (·.packageId))) "[RKD] Duplicate packageId"
  have hart :=
    append_iff
      (checkObligation_nil_iff (allDistinctList (p.artifacts.map (·.artifactId))) "[ARTIFACT] Duplicate artifactId")
      (checkAll_nil_iff p.artifacts (ArtifactIntegrity p.cad.cadHash) fun a =>
        s!"[ARTIFACT/INTEGRITY] {a.artifactId} ({a.kind}): cadHashMatch={a.cadHash == p.cad.cadHash}, shaPresent={a.artifactSha256 != ""}")
  have hreq := checkAll_nil_iff c.requirements (RequirementSatisfied p) (describeReqFailure p)
  have hall := append_iff (append_iff (append_iff (append_iff (append_iff (append_iff hcharter hcad) hrun) hgci) hrkd) hart) hreq
  exact Iff.intro
    (fun h =>
      let ⟨⟨⟨⟨⟨⟨⟨⟨c1, c2⟩, c3⟩, ⟨⟨⟨⟨⟨d1, d2⟩, d3⟩, d4⟩, d5⟩, d6⟩⟩, ⟨r1, r2⟩⟩, ⟨g1, g2⟩⟩, k1⟩, ⟨a1, a2⟩⟩, q⟩ := hall.mp h
      ⟨c1, c2, c3, ⟨d1, d2, d3, d4, d5, d6⟩, r1, r2, g1, g2, k1, a1, a2, q⟩)
    (fun ⟨c1, c2, c3, ⟨d1, d2, d3, d4, d5, d6⟩, r1, r2, g1, g2, k1, a1, a2, q⟩ =>
      hall.mpr ⟨⟨⟨⟨⟨⟨⟨⟨c1, c2⟩, c3⟩, ⟨⟨⟨⟨⟨d1, d2⟩, d3⟩, d4⟩, d5⟩, d6⟩⟩, ⟨r1, r2⟩⟩, ⟨g1, g2⟩⟩, k1⟩, ⟨a1, a2⟩⟩, q⟩)

end EngCert

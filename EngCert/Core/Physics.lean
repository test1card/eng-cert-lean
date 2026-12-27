/-
  EngCert.Core.Physics — Physical & numerical verification predicates + strict digest validation in Lean 4.

  Includes:
    1. Strict 64-hex SHA-256 format validation (`isValidSha256Hex`) — blocks sentinel strings like "FILE_MISSING".
    2. Combined absolute + relative parity (`absOrRelWithin`) — safe for zero-balance equations (sum Q = 0).
    3. Multi-material submodel mass rollup (`∑ V_i * rho_i` in exact integer micro-grams vs solver mesh mass).
    4. Raw-data ASME V&V 20 / Roache-Celik GCI verification on `(h1, h2, h3, f1, f2, f3)` with
       full 3-grid health (`med`/`coarse` completion, errors, CAD hash) and `unitSystem` lock.
-/
import EngCert.Core.Units

namespace EngCert.Core

/-- Deterministic uniqueness predicate on lists (shared across `Core` and `Spec`). -/
def allDistinctList {α : Type} [DecidableEq α] : List α → Prop
  | []      => True
  | x :: xs => (x ∉ xs) ∧ allDistinctList xs

instance instDecAllDistinctList {α : Type} [DecidableEq α] : (xs : List α) → Decidable (allDistinctList xs)
  | []      => isTrue trivial
  | x :: xs =>
    letI : Decidable (allDistinctList xs) := instDecAllDistinctList xs
    inferInstanceAs (Decidable ((x ∉ xs) ∧ allDistinctList xs))

/-- Canonical solver analysis kind derived deterministically from raw solver headers (Triad 1.1 §2.1). -/
inductive AnalysisKind where
  | static
  | thermal
  | thermoMechanical
  | modal
  | buckling
  | unknown
  deriving Repr, DecidableEq

def AnalysisKind.label : AnalysisKind → String
  | .static           => "static"
  | .thermal          => "thermal"
  | .thermoMechanical => "thermo_mechanical"
  | .modal            => "modal"
  | .buckling         => "buckling"
  | .unknown          => "unknown"

/-- Pure kernel-reducible string prefix check (reduces cleanly inside Lean 4 `decide` with 0 `ofReduceBool`). -/
def strStartsWith (s pre : String) : Bool :=
  List.isPrefixOf pre.toList s.toList

/-- Metric-to-analysis-kind admissibility check (Triad 1.1 §2.2 + Triad 1.2 §2, Fail-Closed Anti-Modal-Swap):
    - General mesh metrics (`mesh_mass_g`, `single_layer_pct`) require any known non-`.unknown` kind.
    - Thermal metrics (`max_temp_mK`, `min_temp_mK`, `temp_*`, `heat_*`, `energy_*`, `thermal_*`, `delta_temp_*`)
      require `.thermal` or `.thermoMechanical`.
    - Modal metrics (`mode_*`) require `.modal`.
    - Buckling metrics (`buckling_*`, `has_negative_buckling`, `min_signed_buckling*`) require `.buckling`.
    - Reaction forces (`reaction_*`) and structural response (`max_disp_um`, `max_mises_kPa`,
      `stress_elset_coverage_permille`, `rf_boundary_coverage_permille`, `applied_pressure_kPa*`,
      `contact_area_*`) strictly require `.static` or `.thermoMechanical`.
    - Unregistered metric names FAIL CLOSED (`false`, no catch-all `_ => true`!). -/
def metricAllowedForAnalysisKind (metric : String) (ak : AnalysisKind) : Bool :=
  if ak == .unknown then false
  else if metric == "mesh_mass_g" || metric == "single_layer_pct" then true
  else if metric == "max_temp_mK" || metric == "min_temp_mK" ||
          strStartsWith metric "temp_" || strStartsWith metric "heat_" ||
          strStartsWith metric "energy_" || strStartsWith metric "thermal_" ||
          strStartsWith metric "delta_temp_" then
    ak == .thermal || ak == .thermoMechanical
  else if strStartsWith metric "mode_" then
    ak == .modal
  else if strStartsWith metric "buckling_" || metric == "has_negative_buckling" ||
          strStartsWith metric "min_signed_buckling" then
    ak == .buckling
  else if strStartsWith metric "reaction_" then
    ak == .static || ak == .thermoMechanical
  else if metric == "max_disp_um" || metric == "max_mises_kPa" ||
          metric == "stress_elset_coverage_permille" ||
          metric == "rf_boundary_coverage_permille" ||
          strStartsWith metric "applied_pressure_kPa" ||
          strStartsWith metric "contact_area_" then
    ak == .static || ak == .thermoMechanical
  else
    false

/-- Triad 1.2 §7.2: Pure-integer rational 3D direction vector `(nx/den, ny/den, nz/den)`.
    Python validates §8.1 decimal syntax and passes exact integers `(nx, ny, nz, den)`;
    Lean verifies pure integer norm-squared bounds `(1 ± 10^-6)^2`, rational equivalence,
    and simultaneous negation with ZERO decimal-string parsing in the kernel!
    `den = 0` denotes an unset, non-directional, or syntactically invalid direction. -/
structure RatVec3 where
  nx  : Int := 0
  ny  : Int := 0
  nz  : Int := 0
  den : Nat := 0
  deriving Repr, DecidableEq

/-- Exact pure-integer check: `(1 - 10^-6)^2 <= (nx^2 + ny^2 + nz^2)/den^2 <= (1 + 10^-6)^2`. -/
def RatVec3.isUnit (v : RatVec3) : Bool :=
  let normSq : Nat := Int.natAbs (v.nx * v.nx + v.ny * v.ny + v.nz * v.nz)
  let dSq : Nat := v.den * v.den
  v.den > 0 &&
    999998000001 * dSq ≤ normSq * 1000000000000 &&
    normSq * 1000000000000 ≤ 1000002000001 * dSq

/-- Exact rational equality `u == v` in `Q^3` (`0.60,0.80,-0.00 == 0.6,0.8,0` automatically!). -/
def RatVec3.sameDir (u v : RatVec3) : Bool :=
  u.den > 0 && v.den > 0 &&
    u.nx * Int.ofNat v.den == v.nx * Int.ofNat u.den &&
    u.ny * Int.ofNat v.den == v.ny * Int.ofNat u.den &&
    u.nz * Int.ofNat v.den == v.nz * Int.ofNat u.den

/-- Exact rational negation `u == -v` in `Q^3`. -/
def RatVec3.oppositeDir (u v : RatVec3) : Bool :=
  u.den > 0 && v.den > 0 &&
    u.nx * Int.ofNat v.den == -(v.nx * Int.ofNat u.den) &&
    u.ny * Int.ofNat v.den == -(v.ny * Int.ofNat u.den) &&
    u.nz * Int.ofNat v.den == -(v.nz * Int.ofNat u.den)

/-- Check whether a single character is an ASCII hexadecimal digit. -/
def isHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')

/-- Strict 64-character hexadecimal SHA-256 validator (rejects empty strings and sentinels like "FILE_MISSING"). -/
def isValidSha256Hex (s : String) : Bool :=
  s.length == 64 && s.toList.all isHexChar

/-- Exact integer relative tolerance: |measured - target| / |target| <= tolPermille / 1000. -/
def relWithinPermille (measured target : Int) (tolPermille : Nat) : Prop :=
  Int.natAbs (measured - target) * 1000 ≤ tolPermille * Int.natAbs target

instance (m t : Int) (tol : Nat) : Decidable (relWithinPermille m t tol) := by
  unfold relWithinPermille; infer_instance

/-- Combined absolute-OR-relative tolerance. Handles near-zero balances (e.g. sum Q = 0 ± 10 mW). -/
def absOrRelWithin (measured target : Int) (absTol : Nat) (relTolPermille : Nat) : Prop :=
  Int.natAbs (measured - target) ≤ absTol ∨ relWithinPermille measured target relTolPermille

instance (m t : Int) (a r : Nat) : Decidable (absOrRelWithin m t a r) := by
  unfold absOrRelWithin; infer_instance

/-- Charter specification of a material assignment for one STEP solid (or `"*"` for the full STEP assembly). -/
structure PartMaterial where
  partName    : String
  densityKgM3 : Nat
  deriving Repr, DecidableEq

/-- Resolved homogeneous volume component in a multi-material STEP submodel
    with exact conservative integer bounds in milli-mm^3 (`0.001 mm^3`, `volumeMilliMm3Lo ≤ volumeMilliMm3Hi`). -/
structure MaterialVolume where
  partName         : String
  volumeMilliMm3Lo : Nat
  volumeMilliMm3Hi : Nat := volumeMilliMm3Lo
  densityKgM3      : Nat
  deriving Repr, DecidableEq

/-- Exact lower/upper total mass in nano-grams:
    1 milli-mm^3 * 1 kg/m^3 = 1e-12 m^3 * 1e3 g/m^3 = 1e-9 g = 1 ng. -/
def totalMassNanoGLo (parts : List MaterialVolume) : Nat :=
  parts.foldl (fun acc mv => acc + mv.volumeMilliMm3Lo * mv.densityKgM3) 0

def totalMassNanoGHi (parts : List MaterialVolume) : Nat :=
  parts.foldl (fun acc mv => acc + mv.volumeMilliMm3Hi * mv.densityKgM3) 0

/-- Multi-material submodel mass parity across ALL 4 conservative extreme combinations
    `[meshLoG, meshHiG] × [totalMassNanoGLo, totalMassNanoGHi]` within `tolPermille` (W2). -/
def multiMaterialMassParityBounds (meshLoG meshHiG : Int) (parts : List MaterialVolume) (tolPermille : Nat) : Prop :=
  let expLo : Nat := totalMassNanoGLo parts
  let expHi : Nat := totalMassNanoGHi parts
  (∀ mv ∈ parts, mv.volumeMilliMm3Lo ≤ mv.volumeMilliMm3Hi) ∧
  expLo > 0 ∧ expLo ≤ expHi ∧
  relWithinPermille (meshLoG * 1000000000) (Int.ofNat expLo) tolPermille ∧
  relWithinPermille (meshLoG * 1000000000) (Int.ofNat expHi) tolPermille ∧
  relWithinPermille (meshHiG * 1000000000) (Int.ofNat expLo) tolPermille ∧
  relWithinPermille (meshHiG * 1000000000) (Int.ofNat expHi) tolPermille

instance (mlo mhi : Int) (ps : List MaterialVolume) (tol : Nat) :
    Decidable (multiMaterialMassParityBounds mlo mhi ps tol) := by
  unfold multiMaterialMassParityBounds; infer_instance

/-- GCI status emitted by Celik order-of-accuracy solver (`FEMis/scripts/gci.py`). -/
inductive GciStatus where
  | pass
  | marginal
  | warn
  | inconclusive
  | reject
  deriving Repr, DecidableEq

/-- Raw 3-mesh GCI data extracted from 3 distinct, independently verified solver run bundles. -/
structure GciRawStudy where
  studyId            : String
  mode               : String
  qoiKey             : String
  unitSystem         : UnitSystem
  cadHash            : String    -- fine mesh verified STEP SHA-256
  medCadHash         : String    -- medium mesh verified STEP SHA-256
  coarseCadHash      : String    -- coarse mesh verified STEP SHA-256
  fineBundleSha256   : String
  medBundleSha256    : String
  coarseBundleSha256 : String
  medCompleted       : Bool
  medErrors          : Nat
  coarseCompleted    : Bool
  coarseErrors       : Nat
  h1Um               : Nat       -- finest mesh characteristic size (um, > 0)
  h2Um               : Nat       -- medium mesh characteristic size (um, >= 1.3 * h1)
  h3Um               : Nat       -- coarse mesh characteristic size (um, >= 1.3 * h2)
  f1Scaled           : Int       -- finest QoI in fixed-point integer units
  f2Scaled           : Int       -- medium QoI in same units
  f3Scaled           : Int       -- coarse QoI in same units
  gciFinePermille    : Nat       -- conservative ceiling of GCI_fine in permille (10 = 1.0%)
  gciFinePpm         : Nat := 0  -- R3-08: conservative ceiling of GCI_fine in ppm (10000 = 1.0%)
  gciFineAbsUmCeil   : Nat := 0  -- Q2/R3-08/R4-09: conservative integer ceiling of GCI_fine_abs in um
  formalOrderMilli   : Nat       -- formal order used for corroboration (e.g. 2000 = 2.0, 3000 = 3.0)
  status             : GciStatus
  -- R4-09 + R5-05..07: High-precision primary grid values (`10^-6 mm` & `pm = 10^-6 um`) + certified lower-order witness `p_lo = k/D <= p*`
  h1Micro            : Nat := 0
  h2Micro            : Nat := 0
  h3Micro            : Nat := 0
  f1Pm               : Int := 0
  f2Pm               : Int := 0
  f3Pm               : Int := 0
  gciFsNum           : Nat := 125
  gciFsDen           : Nat := 100
  pLowerNum          : Nat := 0
  pLowerDen          : Nat := 1
  r21PowLoNum        : Nat := 0
  r21PowLoDen        : Nat := 1
  r21PowHiNum        : Nat := 0
  r21PowHiDen        : Nat := 1
  r32PowHiNum        : Nat := 0
  r32PowHiDen        : Nat := 1
  -- Triad 1.2 §7.2: Parsed clearance QoI orientation (pure integer RatVec3, zero decimal parsing in Lean!)
  qoiMethod          : String := ""
  qoiNsetA           : String := ""
  qoiNsetB           : String := ""
  qoiDirVec          : RatVec3 := {}
  deriving Repr, DecidableEq

def GciStatusAllowed (allowMarginal : Bool) (st : GciStatus) : Prop :=
  match st with
  | .pass     => True
  | .marginal => allowMarginal = true
  | _         => False

instance (am : Bool) (st : GciStatus) : Decidable (GciStatusAllowed am st) := by
  cases st <;> (unfold GciStatusAllowed; infer_instance)

/-- R5-05 + R5-06 + R5-07 (§9.1): Certified one-sided upper-bound GCI check directly on primary
    `(h1Micro..h3Micro, f1Pm..f3Pm, gciFsNum/gciFsDen)` inside the Lean 4 kernel (`0 ofReduceBool`):
    - Uniform refinement (`h2Micro^2 = h1Micro * h3Micro`): exact rational identity `r21^{p*} = e32 / e21`
      with ZERO downward slack, bounding both relative (`gciFinePpm`, `gciFinePermille`, `maxGciPermille`)
      and (when `checkAbs = true`) absolute (`gciFineAbsUmCeil`) GCI directly from picometer `(f1Pm..f3Pm)`.
    - Non-uniform refinement (`h2Micro^2 ≠ h1Micro * h3Micro`, BOTH `r32 > r21` and `r32 < r21`):
      certifies a lower bound `p_lo = k/D <= p*` via exact integer `Nat.pow` brackets
      (`r21_lo <= r21^(k/D) <= r21_hi`, `r32^(k/D) <= r32_hi`, `G(k/D) <= e32/e21`), proving
      `GCI(p*) <= GCI(p_lo) <= Fs * e21 / (r21_lo - 1)` for both relative and absolute bounds! -/
def GciPrimaryCertSound (g : GciRawStudy) (checkAbs : Bool) (maxGciPermille : Nat) : Prop :=
  let e21Pm : Int := g.f2Pm - g.f1Pm
  let e32Pm : Int := g.f3Pm - g.f2Pm
  let e21PmAbs : Nat := Int.natAbs e21Pm
  let e32PmAbs : Nat := Int.natAbs e32Pm
  let f1PmAbs : Nat := Int.natAbs g.f1Pm
  g.h1Micro > 0 ∧
  g.h2Micro * 1000 ≥ 1300 * g.h1Micro ∧
  g.h3Micro * 1000 ≥ 1300 * g.h2Micro ∧
  Int.natAbs (Int.ofNat g.h1Micro - Int.ofNat (g.h1Um * 1000)) ≤ 1000 ∧
  Int.natAbs (Int.ofNat g.h2Micro - Int.ofNat (g.h2Um * 1000)) ≤ 1000 ∧
  Int.natAbs (Int.ofNat g.h3Micro - Int.ofNat (g.h3Um * 1000)) ≤ 1000 ∧
  f1PmAbs > 0 ∧
  e21Pm * e32Pm > 0 ∧
  Int.natAbs (g.f1Pm - g.f1Scaled * 1000) ≤ 1000 ∧
  Int.natAbs (g.f2Pm - g.f2Scaled * 1000) ≤ 1000 ∧
  Int.natAbs (g.f3Pm - g.f3Scaled * 1000) ≤ 1000 ∧
  g.gciFinePpm > 0 ∧
  g.gciFinePpm ≤ g.gciFinePermille * 1000 ∧
  (g.gciFinePermille - 1) * 1000 < g.gciFinePpm ∧
  g.gciFsDen > 0 ∧
  g.gciFsNum * 100 ≥ 125 * g.gciFsDen ∧
  (if g.h2Micro * g.h2Micro = g.h1Micro * g.h3Micro then
    e32PmAbs > e21PmAbs ∧
    g.gciFsNum * e21PmAbs * e21PmAbs * 1000000 ≤
      g.gciFinePpm * g.gciFsDen * f1PmAbs * (e32PmAbs - e21PmAbs) ∧
    g.gciFsNum * e21PmAbs * e21PmAbs * 1000 ≤
      g.gciFinePermille * g.gciFsDen * f1PmAbs * (e32PmAbs - e21PmAbs) ∧
    g.gciFsNum * e21PmAbs * e21PmAbs * 1000 ≤
      maxGciPermille * g.gciFsDen * f1PmAbs * (e32PmAbs - e21PmAbs) ∧
    (checkAbs = false ∨
      (g.gciFineAbsUmCeil > 0 ∧
       g.gciFsNum * e21PmAbs * e21PmAbs ≤
         g.gciFineAbsUmCeil * g.gciFsDen * 1000000 * (e32PmAbs - e21PmAbs)))
  else
    let k := g.pLowerNum
    let D := g.pLowerDen
    k > 0 ∧ k ≤ 512 ∧ D > 0 ∧ D ≤ 64 ∧
    g.r21PowLoDen > 0 ∧ g.r21PowHiDen > 0 ∧ g.r32PowHiDen > 0 ∧
    g.r21PowLoNum > g.r21PowLoDen ∧ g.r21PowHiNum > g.r21PowHiDen ∧ g.r32PowHiNum > g.r32PowHiDen ∧
    g.r21PowLoNum ^ D * g.h1Micro ^ k ≤ g.h2Micro ^ k * g.r21PowLoDen ^ D ∧
    g.h2Micro ^ k * g.r21PowHiDen ^ D ≤ g.r21PowHiNum ^ D * g.h1Micro ^ k ∧
    g.h3Micro ^ k * g.r32PowHiDen ^ D ≤ g.r32PowHiNum ^ D * g.h2Micro ^ k ∧
    e21PmAbs * g.r21PowHiNum * (g.r32PowHiNum - g.r32PowHiDen) * g.r21PowLoDen ≤
      e32PmAbs * (g.r21PowLoNum - g.r21PowLoDen) * g.r21PowHiDen * g.r32PowHiDen ∧
    g.gciFsNum * e21PmAbs * g.r21PowLoDen * 1000000 ≤
      g.gciFinePpm * g.gciFsDen * f1PmAbs * (g.r21PowLoNum - g.r21PowLoDen) ∧
    g.gciFsNum * e21PmAbs * g.r21PowLoDen * 1000 ≤
      g.gciFinePermille * g.gciFsDen * f1PmAbs * (g.r21PowLoNum - g.r21PowLoDen) ∧
    g.gciFsNum * e21PmAbs * g.r21PowLoDen * 1000 ≤
      maxGciPermille * g.gciFsDen * f1PmAbs * (g.r21PowLoNum - g.r21PowLoDen) ∧
    (checkAbs = false ∨
      (g.gciFineAbsUmCeil > 0 ∧
       g.gciFsNum * e21PmAbs * g.r21PowLoDen ≤
         g.gciFineAbsUmCeil * g.gciFsDen * 1000000 * (g.r21PowLoNum - g.r21PowLoDen))))

instance (g : GciRawStudy) (ca : Bool) (mg : Nat) : Decidable (GciPrimaryCertSound g ca mg) := by
  unfold GciPrimaryCertSound; infer_instance

/-- Mathematical GCI convergence checked directly on raw `(h_i, f_i)` inside the Lean 4 kernel.
    P1-3 + R5-07: forbids `f1Scaled = 0`, enforces exact monotonicity `e21 * e32 > 0`,
    and certifies `gciFinePermille <= maxGciPermille` directly from primary `(hMicro, fPm, Fs)`! -/
def GciMathSound (g : GciRawStudy) (reqQoi : String) (reqFormalOrderMilli : Nat)
    (maxGciPermille : Nat) (allowMarginal : Bool) : Prop :=
  g.qoiKey = reqQoi ∧
  g.formalOrderMilli = reqFormalOrderMilli ∧
  g.h1Um > 0 ∧
  g.h2Um * 1000 ≥ 1300 * g.h1Um ∧
  g.h3Um * 1000 ≥ 1300 * g.h2Um ∧
  g.f1Scaled ≠ 0 ∧
  let e21 : Int := g.f2Scaled - g.f1Scaled
  let e32 : Int := g.f3Scaled - g.f2Scaled
  (e21 * e32 > 0) ∧
  (g.h2Um * g.h2Um ≤ g.h1Um * g.h3Um → Int.natAbs e21 < Int.natAbs e32) ∧
  g.gciFinePermille ≤ maxGciPermille ∧
  GciPrimaryCertSound g false maxGciPermille ∧
  GciStatusAllowed allowMarginal g.status

instance (g : GciRawStudy) (q : String) (fo mg : Nat) (am : Bool) :
    Decidable (GciMathSound g q fo mg am) := by
  unfold GciMathSound; infer_instance

/-- Meta-theorem: no GCI study with zero fine QoI, tied fine pair (f1 = f2), or diverging equal-r grids
    can satisfy `GciMathSound`. -/
theorem gci_sound_forbids_tied_or_divergent (g : GciRawStudy) (q : String) (fo mg : Nat) (am : Bool)
    (h : GciMathSound g q fo mg am) :
    g.f1Scaled ≠ 0 ∧ g.f2Scaled ≠ g.f1Scaled ∧
    (g.h2Um * g.h2Um ≤ g.h1Um * g.h3Um → Int.natAbs (g.f2Scaled - g.f1Scaled) < Int.natAbs (g.f3Scaled - g.f2Scaled)) := by
  have hf1 : g.f1Scaled ≠ 0 := h.2.2.2.2.2.1
  have hprod : (g.f2Scaled - g.f1Scaled) * (g.f3Scaled - g.f2Scaled) > 0 := h.2.2.2.2.2.2.1
  have hlt : g.h2Um * g.h2Um ≤ g.h1Um * g.h3Um →
      Int.natAbs (g.f2Scaled - g.f1Scaled) < Int.natAbs (g.f3Scaled - g.f2Scaled) := h.2.2.2.2.2.2.2.1
  refine ⟨hf1, ?_, hlt⟩
  intro heq
  rw [heq, Int.sub_self, Int.zero_mul] at hprod
  exact absurd hprod (by decide)

end EngCert.Core

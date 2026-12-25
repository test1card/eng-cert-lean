/-
  EngCert.Core.Units — Coherent solver unit systems with formal dimensional consistency.

  Every FEM solver run declares ONE consistent `UnitSystem` frozen in the Charter.
  All physical scaling factors are derived deterministically from this enum and proved
  dimensionally consistent (`F * L * f = P`) inside the Lean 4 kernel — preventing 1000x
  power/frequency unit mistakes.
-/

namespace EngCert.Core

inductive UnitSystem where
  | SI_m_kg_s       -- m, kg, s  -> N, Pa, W, Hz
  | MM_N_tonne_s    -- mm, t, s  -> N, MPa, mW (N*mm/s), Hz
  | MM_N_kg_ms      -- mm, kg, ms -> kN, GPa, kW (kN*mm/ms), kHz (cycles/ms)
  deriving Repr, DecidableEq

def UnitSystem.label : UnitSystem → String
  | .SI_m_kg_s    => "SI_m_kg_s"
  | .MM_N_tonne_s => "MM_N_tonne_s"
  | .MM_N_kg_ms   => "MM_N_kg_ms"

/-- Exact integer conversion factor from solver length unit to micrometers (um). -/
def UnitSystem.lengthToUm : UnitSystem → Nat
  | .SI_m_kg_s    => 1000000
  | .MM_N_tonne_s => 1000
  | .MM_N_kg_ms   => 1000

/-- Exact integer conversion factor from solver mass unit to grams (g). -/
def UnitSystem.massToGrams : UnitSystem → Nat
  | .SI_m_kg_s    => 1000
  | .MM_N_tonne_s => 1000000
  | .MM_N_kg_ms   => 1000

/-- Exact integer conversion factor from solver force unit to milli-Newtons (mN). -/
def UnitSystem.forceToMN : UnitSystem → Nat
  | .SI_m_kg_s    => 1000
  | .MM_N_tonne_s => 1000
  | .MM_N_kg_ms   => 1000000

/-- Exact integer conversion factor from solver stress unit to kPa (num / den). -/
def UnitSystem.stressToKPaNum : UnitSystem → Nat
  | .SI_m_kg_s    => 1
  | .MM_N_tonne_s => 1000
  | .MM_N_kg_ms   => 1000000

def UnitSystem.stressToKPaDen : UnitSystem → Nat
  | .SI_m_kg_s    => 1000
  | .MM_N_tonne_s => 1
  | .MM_N_kg_ms   => 1

/-- Exact integer conversion factor from coherent solver power (F * L / T) to milli-Watts (mW). -/
def UnitSystem.heatToMW : UnitSystem → Nat
  | .SI_m_kg_s    => 1000      -- 1 W = 1000 mW
  | .MM_N_tonne_s => 1         -- 1 N*mm/s = 1 mW
  | .MM_N_kg_ms   => 1000000   -- 1 kN*mm/ms = 1 kW = 1,000,000 mW

/-- Exact integer conversion factor from coherent solver frequency (cycles / T) to milli-Hertz (mHz). -/
def UnitSystem.freqToMHz : UnitSystem → Nat
  | .SI_m_kg_s    => 1000      -- 1 cycles/s = 1000 mHz
  | .MM_N_tonne_s => 1000      -- 1 cycles/s = 1000 mHz
  | .MM_N_kg_ms   => 1000000   -- 1 cycles/ms = 1 kHz = 1,000,000 mHz

theorem unit_system_scales_positive (u : UnitSystem) :
    u.lengthToUm > 0 ∧ u.massToGrams > 0 ∧ u.forceToMN > 0 ∧
    u.stressToKPaNum > 0 ∧ u.stressToKPaDen > 0 ∧ u.heatToMW > 0 ∧ u.freqToMHz > 0 := by
  cases u <;> decide

/-- Dimensional consistency theorem: `(mN) * (um) * (mHz) = (mW) * 10^9` for every coherent UnitSystem. -/
theorem unit_system_power_consistent (u : UnitSystem) :
    u.forceToMN * u.lengthToUm * u.freqToMHz = u.heatToMW * 1000000000 := by
  cases u <;> decide

end EngCert.Core

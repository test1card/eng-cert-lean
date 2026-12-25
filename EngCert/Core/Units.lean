/-
  EngCert.Core.Units — Consistent solver unit systems (eliminates arbitrary float multipliers).

  Every FEM solver run declares ONE consistent `UnitSystem` frozen in the Charter.
  All physical scaling factors (length -> um, force -> mN, mass -> g, stress -> kPa, heat -> mW)
  are derived deterministically from this enum — never free-floating JSON multipliers.
-/

namespace EngCert.Core

inductive UnitSystem where
  | SI_m_kg_s       -- m, kg, s, N, Pa, W
  | MM_N_tonne_s    -- mm, tonne (1e3 kg), s, N, MPa, mW (standard CalculiX/Abaqus mm system)
  | MM_N_kg_ms      -- mm, kg, ms, kN, GPa, W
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

/-- Exact integer conversion factor from solver heat-flow unit to mW. -/
def UnitSystem.heatToMW : UnitSystem → Nat
  | .SI_m_kg_s    => 1000
  | .MM_N_tonne_s => 1000    -- Note: thermal CalculiX models typically use W; SI_m_kg_s preferred for thermal
  | .MM_N_kg_ms   => 1000

theorem unit_system_scales_positive (u : UnitSystem) :
    u.lengthToUm > 0 ∧ u.massToGrams > 0 ∧ u.forceToMN > 0 ∧
    u.stressToKPaNum > 0 ∧ u.stressToKPaDen > 0 ∧ u.heatToMW > 0 := by
  cases u <;> decide

end EngCert.Core

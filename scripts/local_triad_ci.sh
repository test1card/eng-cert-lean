#!/usr/bin/env bash
# Local full-Triad CI runner (mirrors GitHub Actions CI for FEMis + MechDfX + EngCert 1:1).
# Usage:
#   triad-ci                 # run all 3 repos + live 3-repo Triad E2E
#   triad-ci femis           # run only FEMis CI
#   triad-ci mechdfx         # run only MechDfX CI
#   triad-ci engcert         # run only EngCert CI (Lean 4 + full pytest + live Triad E2E)
#   triad-ci --fast          # skip multi-Python matrix in FEMis (uses 3.12 only)
set -euo pipefail

FEMIS_REPO="${FEMIS_REPO:-/home/vladimir/projects/femis-skill/repo}"
MECHDFX_REPO="${MECHDFX_REPO:-/home/vladimir/projects/mechdfx-skill}"
ENGCERT_REPO="${ENGCERT_REPO:-/home/vladimir/projects/eng-cert-lean}"

FAST=0
TARGETS=()
for arg in "$@"; do
  case "$arg" in
    --fast) FAST=1 ;;
    femis|mechdfx|engcert|all) TARGETS+=("$arg") ;;
    -h|--help)
      sed -n '2,8p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg (expected: femis | mechdfx | engcert | all | --fast)" >&2
      exit 2
      ;;
  esac
done

if [ "${#TARGETS[@]}" -eq 0 ] || [[ " ${TARGETS[*]} " == *" all "* ]]; then
  TARGETS=(femis mechdfx engcert)
fi

export PATH="$HOME/.elan/bin:$HOME/.local/bin:$PATH"
export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-offscreen}"

T_START=$(date +%s)
banner() {
  printf '\n====================================================================\n'
  printf '[triad-ci] %s\n' "$1"
  printf '====================================================================\n'
}

run_femis() {
  banner "1/3 FEMis CI ($FEMIS_REPO)"
  cd "$FEMIS_REPO"
  if [ "$FAST" -eq 1 ]; then
    PY_VERSIONS=("3.12")
  else
    PY_VERSIONS=("3.10" "3.11" "3.12" "3.13")
  fi
  for py in "${PY_VERSIONS[@]}"; do
    echo "--- FEMis pytest (Python $py) ---"
    uv run --python "$py" --with pytest --with pyyaml pytest tests/ -q
  done
  echo "--- FEMis script self-tests + evals + provenance + hygiene ---"
  uv run --python 3.12 python scripts/units_check.py >/dev/null
  uv run --python 3.12 python scripts/gci.py 1.0 100.1 2.0 100.4 4.0 101.6 --formal-order 2.0 --abs-tol 0.2 --json >/dev/null
  uv run --python 3.12 python scripts/extract_solver.py >/dev/null
  uv run --python 3.12 python scripts/clearance_evidence.py >/dev/null
  uv run --python 3.12 python scripts/provenance_coverage.py --check
  uv run --python 3.12 python scripts/run_skill_evals.py
  uv run --python 3.12 --with pyyaml python - <<'PY'
import json, pathlib, re, yaml
root = pathlib.Path(".")
skill = (root / "SKILL.md").read_text(encoding="utf-8")
assert len(skill.splitlines()) <= 230, f"SKILL.md too long: {len(skill.splitlines())}"
p = json.loads((root / ".claude-plugin/plugin.json").read_text(encoding="utf-8"))
s_idx = json.loads((root / "skills_index.json").read_text(encoding="utf-8"))
m = re.search(r'^\s*version:\s*"?([0-9]+\.[0-9]+\.[0-9]+)"?', skill, re.M)
assert m and m.group(1) == p["version"] == s_idx["version"], "Version mismatch across FEMis manifests"
print(f"FEMis manifest & version hygiene OK (v{p['version']}, SKILL.md={len(skill.splitlines())} lines)")
PY
}

run_mechdfx() {
  banner "2/3 MechDfX CI ($MECHDFX_REPO)"
  cd "$MECHDFX_REPO"
  echo "--- MechDfX stdlib + live OCCT/build123d pytest ---"
  MECHDFX_REQUIRE_OCCT=1 uv run --python 3.12 --with pytest --with pyyaml --with jsonschema --with build123d \
    pytest tests/ -q
  echo "--- MechDfX script self-tests & evals ---"
  for s in tolerance_bearing_check ergonomics_check dfm_inspection_check cots_envelope_check ssot_bom_check cad_dfa_audit triad_contract run_skill_evals; do
    uv run --python 3.12 --with pyyaml --with jsonschema python "scripts/${s}.py" >/dev/null
    echo "  PASS scripts/${s}.py"
  done
}

run_engcert() {
  banner "3/3 EngCert CI ($ENGCERT_REPO)"
  cd "$ENGCERT_REPO"
  echo "--- Triad 1.2 Shared quantity_catalog.json Byte-Identical Parity ---"
  CAT_E="$ENGCERT_REPO/engcert/quantity_catalog.json"
  CAT_F="$FEMIS_REPO/scripts/quantity_catalog.json"
  CAT_M="$MECHDFX_REPO/schemas/quantity_catalog.json"
  if [ -f "$CAT_F" ] && [ -f "$CAT_M" ]; then
    cmp -s "$CAT_E" "$CAT_F" || { echo "ERROR: quantity_catalog.json mismatch between EngCert and FEMis!" >&2; exit 1; }
    cmp -s "$CAT_E" "$CAT_M" || { echo "ERROR: quantity_catalog.json mismatch between EngCert and MechDfX!" >&2; exit 1; }
    echo "  PASS quantity_catalog.json byte-identical across FEMis, MechDfX, and EngCert"
  else
    echo "  NOTE: skipping cross-repo catalog cmp (waiting for sibling catalogs: FEMis=$(test -f "$CAT_F" && echo yes || echo no), MechDfX=$(test -f "$CAT_M" && echo yes || echo no))"
  fi
  echo "--- Lean 4 build & universal theorems (check-spec) ---"
  lake build
  ./bin/eng-cert check-spec
  echo "--- Full EngCert pytest suite (live OCCT STEP + live 3-repo Triad E2E) ---"
  TRIAD_INTEGRATION_CI=1 \
  FEMIS_SCRIPTS_DIR="$FEMIS_REPO/scripts" \
  MECHDFX_SCRIPTS_DIR="$MECHDFX_REPO/scripts" \
    uv run --python 3.12 --with pytest --with pyyaml --with jsonschema --with build123d \
    pytest tests/ -rs -v
  if [ -f "examples/triad_cryo_shield_demo/run_demo.py" ]; then
    echo "--- Public Triad End-to-End Demo ---"
    FEMIS_SCRIPTS_DIR="$FEMIS_REPO/scripts" \
    MECHDFX_SCRIPTS_DIR="$MECHDFX_REPO/scripts" \
      uv run --python 3.12 --with pyyaml --with jsonschema --with build123d \
      python examples/triad_cryo_shield_demo/run_demo.py
  fi
}

for t in "${TARGETS[@]}"; do
  case "$t" in
    femis)   run_femis ;;
    mechdfx) run_mechdfx ;;
    engcert) run_engcert ;;
  esac
done

T_END=$(date +%s)
banner "ALL REQUESTED TRIAD CI GATES PASSED (${TARGETS[*]}) in $((T_END - T_START))s"

#!/usr/bin/env bash
# Ubuntu VM all-in-one system-Python bootstrap, validation, preflight, and experiment runner.
set -Eeuo pipefail
IFS=$'\n\t'

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

MODE="check"
CONFIRM_PAID=0
INSTALL_SYSTEM_DEPS=0
REPAIR_DEPS=0
SYSTEM_WIDE=0
PREFLIGHT_LIMIT=3
PREFLIGHT_PROVIDERS_CSV="openai,anthropic,gemini"
SKIP_LIVE_PREFLIGHT=0
SKIP_STABILITY=0
INCLUDE_RAW_OUTPUTS=0
ALLOW_PREFLIGHT_NON_SUCCESS=0
PYTHON_OVERRIDE=""

usage() {
  cat <<'USAGE'
Usage:
  ./ALL_IN_ONE_UBUNTU.sh [mode] [options]

Ubuntu VM execution model:
  - No project virtual environment is created or activated.
  - The script uses the VM system Python directly.
  - Pinned packages are installed into the current user's Python site by default.
  - On PEP 668 Ubuntu systems, --break-system-packages is added automatically.

Modes (default: --check-only):
  --check-only       Install/repair pinned packages for system Python, validate source/data,
                     run unit tests and three provider dry-runs. No API call.
  --preflight        Run all no-cost checks, then make a small live API test for all
                     three providers (default: 3 events/provider).
  --full             Run all checks, live preflight, and the complete resumable paid
                     experiment (4,800 events/provider plus stability experiment).

Paid-call safety:
  --confirm-paid     Required with --preflight or --full.
  --skip-live-preflight
                     With --full, skip the live preflight. Use only when resuming a run
                     whose provider access was already verified.
  --preflight-limit N
                     Events per provider in live preflight (default: 3).
  --preflight-providers LIST
                     Comma-separated providers to test. Default: openai,anthropic,gemini.
                     Example after a Gemini-only fix: --preflight-providers gemini

System-Python setup:
  --python PATH      Use this non-venv Python interpreter instead of auto-detection.
                     The SYSTEM_PYTHON environment variable is also supported.
  --repair-deps      Force reinstall all pinned packages for the selected system Python.
  --system-wide      Install packages into the global system site. sudo is used when
                     the current user is not root. Default is per-user site installation.
  --install-system-deps
                     Run sudo apt-get for Ubuntu prerequisites if Python/pip is missing.

Full-run options:
  --skip-stability   Skip the OpenAI 480-event repeated stability experiment.
  --include-raw-outputs
                     Include llm_outputs.jsonl in the final upload ZIP.
  --allow-preflight-non-success
                     Accept terminal refusal/block/parse statuses during live preflight.
                     Default requires every preflight event to be a structured success.

Examples:
  ./ALL_IN_ONE_UBUNTU.sh
  ./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid
  ./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid --preflight-providers gemini
  ./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid
  ./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid --skip-live-preflight
  ./ALL_IN_ONE_UBUNTU.sh --repair-deps
  ./ALL_IN_ONE_UBUNTU.sh --python /usr/bin/python3
USAGE
}

while (($#)); do
  case "$1" in
    --check-only) MODE="check" ;;
    --preflight) MODE="preflight" ;;
    --full) MODE="full" ;;
    --confirm-paid) CONFIRM_PAID=1 ;;
    --install-system-deps) INSTALL_SYSTEM_DEPS=1 ;;
    --repair-deps) REPAIR_DEPS=1 ;;
    --system-wide) SYSTEM_WIDE=1 ;;
    --skip-live-preflight) SKIP_LIVE_PREFLIGHT=1 ;;
    --skip-stability) SKIP_STABILITY=1 ;;
    --include-raw-outputs) INCLUDE_RAW_OUTPUTS=1 ;;
    --allow-preflight-non-success) ALLOW_PREFLIGHT_NON_SUCCESS=1 ;;
    --preflight-limit)
      shift
      [[ $# -gt 0 ]] || { echo "ERROR: --preflight-limit requires an integer" >&2; exit 2; }
      PREFLIGHT_LIMIT="$1"
      ;;
    --preflight-providers)
      shift
      [[ $# -gt 0 ]] || { echo "ERROR: --preflight-providers requires a comma-separated list" >&2; exit 2; }
      PREFLIGHT_PROVIDERS_CSV="$1"
      ;;
    --python)
      shift
      [[ $# -gt 0 ]] || { echo "ERROR: --python requires an executable path" >&2; exit 2; }
      PYTHON_OVERRIDE="$1"
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

[[ "$PREFLIGHT_LIMIT" =~ ^[1-9][0-9]*$ ]] || {
  echo "ERROR: --preflight-limit must be a positive integer" >&2
  exit 2
}

PREFLIGHT_PROVIDERS=()
declare -A _PREFLIGHT_SEEN=()
IFS=',' read -r -a _PREFLIGHT_RAW <<< "$PREFLIGHT_PROVIDERS_CSV"
for _provider in "${_PREFLIGHT_RAW[@]}"; do
  _provider="${_provider//[[:space:]]/}"
  case "$_provider" in
    openai|anthropic|gemini) ;;
    *) echo "ERROR: unsupported --preflight-providers value: $_provider" >&2; exit 2 ;;
  esac
  if [[ -z "${_PREFLIGHT_SEEN[$_provider]:-}" ]]; then
    PREFLIGHT_PROVIDERS+=("$_provider")
    _PREFLIGHT_SEEN[$_provider]=1
  fi
done
((${#PREFLIGHT_PROVIDERS[@]} > 0)) || {
  echo "ERROR: --preflight-providers produced an empty provider list" >&2
  exit 2
}
unset _PREFLIGHT_RAW _PREFLIGHT_SEEN _provider
if [[ "$MODE" != "full" && "$SKIP_LIVE_PREFLIGHT" -eq 1 ]]; then
  echo "ERROR: --skip-live-preflight is valid only with --full" >&2
  exit 2
fi
if [[ "$MODE" == "check" && "$CONFIRM_PAID" -eq 1 ]]; then
  echo "WARNING: --confirm-paid has no effect in --check-only mode."
fi
if [[ "$MODE" != "check" && "$CONFIRM_PAID" -ne 1 ]]; then
  echo "ERROR: $MODE mode makes paid API calls. Add --confirm-paid after reviewing .env." >&2
  exit 2
fi

mkdir -p "$ROOT/logs"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOG_FILE="$ROOT/logs/all_in_one_${MODE}_${STAMP}.log"
if command -v tee >/dev/null 2>&1; then
  exec > >(tee -a "$LOG_FILE") 2>&1
fi

CURRENT_STAGE="initialization"
on_error() {
  local code=$?
  local line=${BASH_LINENO[0]:-unknown}
  echo
  echo "============================================================"
  echo "FAILED: stage='$CURRENT_STAGE', line=$line, exit_code=$code"
  echo "Log: $LOG_FILE"
  echo "Do not use --overwrite while diagnosing or resuming an API run."
  echo "============================================================"
  exit "$code"
}
trap on_error ERR

stage() {
  CURRENT_STAGE="$1"
  echo
  echo "============================================================"
  echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $CURRENT_STAGE"
  echo "============================================================"
}

install_system_deps() {
  stage "Install Ubuntu system prerequisites"
  command -v sudo >/dev/null 2>&1 || {
    echo "ERROR: sudo is unavailable. Install python3 python3-pip ca-certificates unzip manually." >&2
    return 1
  }
  sudo apt-get update
  sudo apt-get install -y python3 python3-pip ca-certificates unzip
}

python_is_usable_system_interpreter() {
  local candidate="$1"
  [[ -x "$candidate" ]] || return 1
  "$candidate" - <<'PY' >/dev/null 2>&1
import sys
if sys.version_info < (3, 10):
    raise SystemExit(1)
if sys.prefix != getattr(sys, "base_prefix", sys.prefix):
    raise SystemExit(2)
PY
}

resolve_system_python() {
  local -a candidates=()
  if [[ -n "$PYTHON_OVERRIDE" ]]; then
    candidates+=("$PYTHON_OVERRIDE")
  elif [[ -n "${SYSTEM_PYTHON:-}" ]]; then
    candidates+=("$SYSTEM_PYTHON")
  else
    [[ -x /usr/bin/python3 ]] && candidates+=(/usr/bin/python3)
    [[ -x /usr/local/bin/python3 ]] && candidates+=(/usr/local/bin/python3)
    if command -v python3 >/dev/null 2>&1; then
      candidates+=("$(command -v python3)")
    fi
  fi

  local candidate
  for candidate in "${candidates[@]}"; do
    if python_is_usable_system_interpreter "$candidate"; then
      readlink -f "$candidate" 2>/dev/null || printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

stage "Host, VM, and system-Python checks"
echo "Project root: $ROOT"
echo "Mode: $MODE"
echo "Log: $LOG_FILE"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  echo "OS: ${PRETTY_NAME:-unknown}"
  if [[ "${ID:-}" != "ubuntu" ]]; then
    echo "WARNING: This wrapper is tested for Ubuntu; continuing on ${ID:-unknown}."
  fi
fi

# A previously activated venv must not control this VM-system-Python workflow.
if [[ -n "${VIRTUAL_ENV:-}" ]]; then
  echo "NOTICE: active virtual environment detected and ignored: $VIRTUAL_ENV"
  unset VIRTUAL_ENV
fi
unset PYTHONHOME PYTHONPATH PYTHONNOUSERSITE 2>/dev/null || true
export PYTHONUNBUFFERED=1

if ! PY="$(resolve_system_python)"; then
  if [[ "$INSTALL_SYSTEM_DEPS" -eq 1 ]]; then
    install_system_deps
    PY="$(resolve_system_python)" || {
      echo "ERROR: no non-venv Python 3.10+ interpreter is available after installation." >&2
      exit 1
    }
  else
    echo "ERROR: no non-venv Python 3.10+ interpreter was found." >&2
    echo "Run: sudo apt update && sudo apt install -y python3 python3-pip ca-certificates unzip" >&2
    echo "Or specify one: ./ALL_IN_ONE_UBUNTU.sh --python /path/to/python3" >&2
    exit 1
  fi
fi

echo "Selected system Python: $PY"
"$PY" - <<'PY'
import site
import sys
print("Python executable:", sys.executable)
print("Python version:", sys.version.split()[0])
print("sys.prefix:", sys.prefix)
print("sys.base_prefix:", getattr(sys, "base_prefix", sys.prefix))
print("User site enabled:", site.ENABLE_USER_SITE)
print("User site:", site.getusersitepackages())
if sys.version_info < (3, 10):
    raise SystemExit("Python 3.10+ is required")
if sys.prefix != getattr(sys, "base_prefix", sys.prefix):
    raise SystemExit("A virtual-environment Python was selected; use /usr/bin/python3 or --python PATH")
PY

if ! "$PY" -m pip --version >/dev/null 2>&1; then
  if [[ "$INSTALL_SYSTEM_DEPS" -eq 1 ]]; then
    install_system_deps
  else
    echo "ERROR: pip is unavailable for $PY." >&2
    echo "Run: sudo apt update && sudo apt install -y python3-pip" >&2
    exit 1
  fi
fi

PIP_PREFIX=()
PIP_SCOPE=()
if [[ "$SYSTEM_WIDE" -eq 1 ]]; then
  if [[ "$EUID" -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || {
      echo "ERROR: --system-wide requires root or sudo." >&2
      exit 1
    }
    PIP_PREFIX=(sudo)
  fi
  echo "Dependency installation scope: global system site"
else
  "$PY" - <<'PY'
import site
if not site.ENABLE_USER_SITE:
    raise SystemExit("Python user site is disabled; rerun with --system-wide")
PY
  PIP_SCOPE=(--user)
  echo "Dependency installation scope: current-user site (no venv)"
fi

PIP_BREAK=()
if "$PY" -m pip install --help 2>/dev/null | grep -q -- '--break-system-packages'; then
  PIP_BREAK=(--break-system-packages)
fi

pip_install() {
  "${PIP_PREFIX[@]}" "$PY" -m pip install \
    --disable-pip-version-check \
    --no-input \
    "${PIP_SCOPE[@]}" \
    "${PIP_BREAK[@]}" \
    "$@"
}

install_locked_dependencies() {
  local force="$1"
  stage "Install exact pinned Python dependencies into VM system-Python site"
  local -a args=(--no-cache-dir --upgrade)
  if [[ "$force" -eq 1 ]]; then
    args+=(--force-reinstall --ignore-installed)
  fi
  args+=(-r "$ROOT/requirements-lock.txt")
  pip_install "${args[@]}"
}

if [[ "$REPAIR_DEPS" -eq 1 ]]; then
  install_locked_dependencies 1
elif ! "$PY" scripts/check_runtime.py --dependencies-only --require-system-python --quiet; then
  install_locked_dependencies 0
fi

# A partially installed or shadowed package can survive an ordinary resolver pass.
if ! "$PY" scripts/check_runtime.py --dependencies-only --require-system-python --quiet; then
  echo "Pinned dependency check still failed; forcing a clean user/system-site reinstall."
  install_locked_dependencies 1
fi

stage "Dependency consistency and Pydantic v2 API check"
if ! "${PIP_PREFIX[@]}" "$PY" -m pip check; then
  echo "WARNING: pip check reported a conflict in the shared VM Python environment."
  echo "The experiment's exact pinned packages will still be validated independently below."
fi
"$PY" scripts/check_runtime.py --dependencies-only --require-system-python

if [[ ! -e "$ROOT/.env" ]]; then
  stage "Initialize local .env template"
  cp "$ROOT/.env.example" "$ROOT/.env"
  chmod 600 "$ROOT/.env"
  echo "Created: $ROOT/.env"
  echo "API keys are blank. Edit this file before --preflight or --full."
else
  chmod 600 "$ROOT/.env" || true
fi

stage "Shell and Python source validation"
bash -n "$ROOT/ALL_IN_ONE_UBUNTU.sh"
bash -n "$ROOT/RUN_ALL_LINUX_MAC.sh"
"$PY" scripts/check_runtime.py --require-system-python

stage "Package/data/checksum validation"
"$PY" scripts/validate_package.py

stage "Offline unit tests"
"$PY" -m unittest discover -s tests -v

stage "Provider dry-runs (no API call)"
for provider in openai anthropic gemini; do
  preview="$ROOT/logs/dry_run_${provider}_${STAMP}.log"
  "$PY" scripts/run_llm_inference.py \
    --provider "$provider" \
    --dry-run \
    --ids data/smoke_subset_ids.txt \
    --limit 1 >"$preview"
  grep -q "No API call was made" "$preview"
  echo "PASS: $provider dry-run ($preview)"
done

echo
printf '%s\n' "No-cost system-Python setup/validation/test stages PASSED."

run_live_preflight() {
  stage "Redacted .env and API-key readiness check"
  "$PY" scripts/check_runtime.py --require-system-python --require-api-keys

  local provider_list
  provider_list="$(IFS=,; echo "${PREFLIGHT_PROVIDERS[*]}")"
  stage "Live provider API preflight (${PREFLIGHT_LIMIT} events/provider; providers=${provider_list})"
  echo "Sampling compatibility: OpenAI/Gemini use requested temperature and top_p; Anthropic retains temperature and omits top_p automatically."
  echo "Gemini structured output: response_json_schema with numeric intrusion enum, followed by local Pydantic validation."
  local preflight_stamp
  preflight_stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  local -a failed_providers=()
  local -a run_dirs=()

  run_one_preflight() {
    local provider="$1"
    local run_id="preflight_${provider}_${preflight_stamp}"
    if "$PY" scripts/run_llm_inference.py \
      --provider "$provider" \
      --run-id "$run_id" \
      --ids data/smoke_subset_ids.txt \
      --limit "$PREFLIGHT_LIMIT" \
      --concurrency 1; then
      echo "PASS: live preflight request completed for $provider"
      run_dirs+=("$ROOT/results/$run_id")
    else
      local rc=$?
      failed_providers+=("${provider}(exit=${rc})")
      echo "FAIL: live preflight request failed for $provider (exit=$rc)" >&2
      echo "Continuing with remaining selected providers so configurations are diagnosed." >&2
    fi
  }

  local provider
  for provider in "${PREFLIGHT_PROVIDERS[@]}"; do
    run_one_preflight "$provider"
  done

  if ((${#failed_providers[@]} > 0)); then
    echo "Live preflight failed for: ${failed_providers[*]}" >&2
    echo "No full 4,800-event experiment was started." >&2
    return 3
  fi

  local verify_args=(
    scripts/verify_preflight.py
    --run-dirs
    "${run_dirs[@]}"
    --expected-events "$PREFLIGHT_LIMIT"
    --expected-providers
    "${PREFLIGHT_PROVIDERS[@]}"
    --out-dir "$ROOT/results/preflight_summary/$preflight_stamp"
  )
  if [[ "$ALLOW_PREFLIGHT_NON_SUCCESS" -eq 1 ]]; then
    verify_args+=(--allow-non-success)
  fi
  "$PY" "${verify_args[@]}"
}

if [[ "$MODE" == "preflight" ]]; then
  run_live_preflight
  echo
  echo "=== ALL-IN-ONE PREFLIGHT COMPLETE ==="
  echo "No full 4,800-event experiment was started."
  echo "System Python: $PY"
  echo "Log: $LOG_FILE"
  exit 0
fi

if [[ "$MODE" == "full" ]]; then
  if [[ "$SKIP_LIVE_PREFLIGHT" -eq 0 ]]; then
    run_live_preflight
  else
    stage "Skip live preflight by explicit request"
    "$PY" scripts/check_runtime.py --require-system-python --require-api-keys
  fi

  stage "Complete resumable paid experiment"
  full_args=(scripts/run_workflow.py all-providers --confirm)
  if [[ "$SKIP_STABILITY" -eq 1 ]]; then
    full_args+=(--skip-stability)
  fi
  if [[ "$INCLUDE_RAW_OUTPUTS" -eq 1 ]]; then
    full_args+=(--include-raw-outputs)
  fi
  "$PY" "${full_args[@]}"

  stage "Final result-artifact checks"
  test -s "$ROOT/results/results_upload_bundle.zip"
  test -s "$ROOT/results/final_results_upload.csv"
  test -s "$ROOT/results/all_experiments_manifest.json"
  if command -v unzip >/dev/null 2>&1; then
    unzip -t "$ROOT/results/results_upload_bundle.zip" >/dev/null
  fi
  sha256sum "$ROOT/results/results_upload_bundle.zip" \
    > "$ROOT/results/results_upload_bundle.zip.sha256"

  echo
  echo "=== ALL-IN-ONE FULL EXPERIMENT COMPLETE ==="
  echo "System Python: $PY"
  echo "Upload: $ROOT/results/results_upload_bundle.zip"
  echo "CSV:    $ROOT/results/final_results_upload.csv"
  echo "SHA256: $ROOT/results/results_upload_bundle.zip.sha256"
  echo "Log:    $LOG_FILE"
  exit 0
fi

echo
echo "=== ALL-IN-ONE CHECK COMPLETE ==="
echo "All no-cost system-Python, dependency, source, package, data, unit, adapter, and dry-run checks passed."
echo "To test real API access: ./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid"
echo "To run everything:      ./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid"
echo "System Python: $PY"
echo "Log: $LOG_FILE"

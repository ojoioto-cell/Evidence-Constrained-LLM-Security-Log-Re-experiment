# Evidence-Constrained LLM Security-Log Re-experiment

[![Version](https://img.shields.io/badge/version-3.2.2-blue.svg)](VERSION)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](requirements.txt)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dataset](https://img.shields.io/badge/dataset-synthetic%20%26%20anonymized-orange.svg)](data/dataset_manifest.json)

This repository provides a reproducible experiment package that submits the same **4,800 synthetic security-log events** to LLMs from OpenAI, Anthropic, and Google, then compares their outputs using the same Validator, Sanity-Check rules, strict evidence-matching logic, and evaluation code.

The repository does not hard-code numerical results from the original paper. Instead, it collects live API responses and recomputes binary intrusion classification, MITRE ATT&CK Technique mapping, obfuscation-condition performance, cross-model comparisons, and repeated-run stability metrics.

> **Cost warning:** Both `--preflight` and `--full` make real, billable API calls. The default complete workflow, including live preflight, may schedule up to **15,369 new model calls**. Check provider pricing, account limits, and model-access permissions before running it.

## Key Features

- Compares the same 4,800 events across OpenAI, Anthropic, and Google models
- Physically separates model inputs from labels and experimental-condition metadata
- Revalidates provider-specific Structured Outputs against a common Pydantic schema
- Implements five evaluation methods, from Rule-only to the strict Full Pipeline
- Reports results by overall performance, obfuscation level, Technique, ambiguous event, and benign subtype
- Resumes interrupted runs at the `event_id` level
- Records the resolved model ID, SDK version, decoding settings, timestamps, and errors in run manifests
- Automatically generates paper-ready CSV files and a results-only upload ZIP
- Includes package validation, checksum verification, and unit tests that require no API calls

## Experimental Scope

| Item | Configuration |
|---|---:|
| Total events | 4,800 |
| Attack / benign | 3,600 / 1,200 |
| Log sources | EDR 2,400 / Proxy 1,200 / WAF 1,200 |
| Attack Techniques | T1047, T1059, T1071, T1190 — 900 each |
| Obfuscation levels | None 1,033 / Easy 1,209 / Medium 648 / Hard 710 |
| Attack-template split | seen 2,520 / unseen 1,080 |
| Ambiguous attack events | 360 |
| Benign subtypes | routine 600 / near-miss 600 |
| Primary experiment | Full 4,800-event OpenAI run |
| Model comparison | Full 4,800-event Anthropic and Gemini runs |
| Stability analysis | Three OpenAI runs on a fixed 480-event subset |

All events are deterministically generated **synthetic and de-identified examples**. The dataset contains no real operational security logs.

## Evaluation Pipeline

```mermaid
flowchart LR
    A[events_public.jsonl] --> B{LLM Provider}
    B --> B1[OpenAI]
    B --> B2[Anthropic]
    B --> B3[Gemini]
    B1 --> C[Common structured output]
    B2 --> C
    B3 --> C
    C --> D[Structural Validator]
    A --> E[Sanity-Check rules]
    C --> F[Strict evidence matching]
    D --> G[Five evaluation methods]
    E --> G
    F --> G
    H[labels_private.csv] --> G
    G --> I[Paper-ready CSVs and manifests]
```

### Evaluation Methods

| Method | Decision rule |
|---|---|
| `Rule-only` | Classifies an event as an attack when a Sanity-Check rule matches |
| `LLM-only` | Uses the LLM's structured decision without additional gates |
| `LLM+Validator` | Requires both an LLM attack decision and successful structural and semantic validation |
| `LLM+Sanity-Check` | Requires both an LLM attack decision and a matching Sanity-Check rule |
| `Full Pipeline` | A strict variant requiring an LLM attack decision, Validator approval, Sanity-Check match, Technique agreement, and exact evidence match |

`Full Pipeline` is the most restrictive comparison condition. This repository does not present any single method as the definitive recommendation for production use. Its purpose is to reproduce and analyze how each gate affects Precision and Recall.

## Changes in v3.2.2

This release fixes a Gemini compatibility issue in which the numeric enum for `intrusion: Literal[0, 1]` was converted into a string enum by the legacy `response_schema` path, causing the request to fail before network transmission.

- Sends standards-compliant JSON Schema to Gemini through `response_json_schema`
- Preserves the numeric enum `[0, 1]`
- Revalidates received JSON against the common `SecurityLogAnalysis` Pydantic model
- Verifies `responseJsonSchema` serialization and local revalidation through offline tests

The Anthropic compatibility fix introduced in v3.2.1 is also retained. For Claude Haiku 4.5 requests, `top_p` is omitted to avoid sending `temperature` and `top_p` together. Requested and effective decoding settings are recorded separately in the run manifest.

The data, labels, prompts, Validator, Sanity-Check rules, and evaluation policies are unchanged in v3.2.2.

## Repository Structure

```text
.
├── ALL_IN_ONE_UBUNTU.sh       # Ubuntu installation, validation, preflight, and full run
├── RUN_ALL_LINUX_MAC.sh       # Linux/macOS workflow launcher
├── RUN_ALL_WINDOWS.ps1        # Windows PowerShell launcher
├── RUN_ALL_WINDOWS.bat        # Windows CMD launcher
├── config/                    # ATT&CK mapping, Validator, and Sanity policies
├── data/
│   ├── events_public.jsonl    # Public inputs permitted to be sent to LLMs
│   ├── labels_private.csv     # Ground truth and condition metadata for evaluation only
│   ├── dataset_manifest.json  # Dataset version, distribution, and SHA-256 values
│   └── table_*.csv            # Static methodology and dataset tables for the paper
├── docs/                      # Korean execution, experiment, and results documentation
├── prompts/                   # Evidence-first system and user prompts
├── results/                   # Runtime results; excluded from Git by default
├── scripts/
│   ├── providers/             # OpenAI, Anthropic, and Gemini adapters
│   ├── run_llm_inference.py   # Provider-specific inference runner
│   ├── evaluate_pipeline.py   # Five-method evaluation and CSV generation
│   ├── run_workflow.py        # End-to-end orchestration
│   └── validate_package.py    # Integrity, leakage, and configuration validation
├── templates/                 # Final-results upload schemas
├── tests/                     # Offline unit tests
├── .env.example               # Example API-key and runtime settings
├── requirements-lock.txt      # Fully pinned dependencies
└── checksums.sha256           # SHA-256 list for distributed files
```

The word `private` in `labels_private.csv` does not indicate personal or confidential information. It means that the file contains **evaluation ground truth isolated from model inputs**.

## Requirements

- Python 3.10 or later
- OpenAI, Anthropic, and Google API accounts with access to the configured models
- Sufficient API credit and storage capacity for the complete experiment
- Non-venv system Python is recommended on Ubuntu

The default pinned dependencies are defined in [`requirements-lock.txt`](requirements-lock.txt).

## Quick Start — Ubuntu VM Recommended

### 1. Prepare the Repository

```bash
git clone <YOUR_REPOSITORY_URL>
cd evidence_constrained_llm_reexperiment_v3_2_2
chmod +x ALL_IN_ONE_UBUNTU.sh RUN_ALL_LINUX_MAC.sh
```

For a ZIP distribution, extract the archive and move to the project root directory.

### 2. Run Cost-Free Installation, Validation, and Tests

```bash
./ALL_IN_ONE_UBUNTU.sh
```

The default `--check-only` mode performs the following tasks without calling any model API:

1. Checks Ubuntu, Python 3.10+, and pip
2. Selects a non-venv system Python interpreter
3. Installs or repairs pinned dependencies
4. Checks Pydantic v2 and the required SDK surfaces for all three providers
5. Performs Python and Bash syntax checks
6. Validates data, checksums, and label-leakage controls
7. Runs offline unit tests
8. Performs dry runs for all three providers

Additional options are available when needed:

```bash
# Install Ubuntu system dependencies such as Python and pip
./ALL_IN_ONE_UBUNTU.sh --install-system-deps

# Select a specific system Python interpreter
./ALL_IN_ONE_UBUNTU.sh --python /usr/bin/python3

# Force reinstallation of pinned dependencies
./ALL_IN_ONE_UBUNTU.sh --repair-deps

# Install to the global system site instead of the user site
./ALL_IN_ONE_UBUNTU.sh --system-wide
```

In Ubuntu environments governed by PEP 668, the script checks support and automatically applies `--break-system-packages` when necessary. By default, packages are installed to the current user's Python user site, and the script does not directly invoke `sudo pip`.

### 3. Configure API Keys

```bash
cp .env.example .env
nano .env
chmod 600 .env
```

Enter your own API keys in `.env`:

```dotenv
OPENAI_API_KEY=
ANTHROPIC_API_KEY=
GEMINI_API_KEY=
```

Default models and decoding settings can also be changed in `.env`. The effective values used during execution are recorded in the result manifests.

> Never include `.env` or API keys in commits, issues, release assets, or result ZIP files.

### 4. Run Live Preflight for Each Provider

The default preflight sends three requests to each provider to verify API keys, billing status, model access, and Structured Output behavior.

```bash
./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid
```

To retest only one provider:

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --preflight \
  --confirm-paid \
  --preflight-providers gemini
```

To change the number of calls:

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --preflight \
  --confirm-paid \
  --preflight-limit 1
```

### 5. Run the Complete Re-experiment

The following command performs validation, live preflight, full runs for all three providers, model comparison, stability analysis, and result packaging:

```bash
./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid
```

To resume an interrupted full run after live preflight has already succeeded:

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --full \
  --confirm-paid \
  --skip-live-preflight
```

To omit stability analysis:

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --full \
  --confirm-paid \
  --skip-stability
```

For long-running jobs, use `tmux` or an equivalent session-management tool:

```bash
tmux new -s evidence-llm
./ALL_IN_ONE_UBUNTU.sh \
  --full \
  --confirm-paid \
  --skip-live-preflight 2>&1 | tee run_all.log
```

## Direct Execution

### Complete Three-Provider Workflow

```bash
python3 scripts/run_workflow.py all-providers --confirm
```

### Full 4,800-Event Run for One Provider

```bash
python3 scripts/run_workflow.py full \
  --provider openai \
  --model gpt-4.1-mini-2025-04-14 \
  --run-id openai_full_4800
```

### Dry Run Without API Calls

```bash
python3 scripts/run_llm_inference.py \
  --provider gemini \
  --dry-run \
  --ids data/smoke_subset_ids.txt \
  --limit 1
```

### Individual Validation Commands

```bash
python3 scripts/check_runtime.py --require-system-python
python3 scripts/validate_package.py
python3 -m unittest discover -s tests -v
sha256sum -c checksums.sha256
```

## Windows and macOS

On Windows, use either of the following launchers:

```powershell
.\RUN_ALL_WINDOWS.ps1
```

or:

```cmd
RUN_ALL_WINDOWS.bat
```

On Linux or macOS:

```bash
./RUN_ALL_LINUX_MAC.sh
```

Unlike the Ubuntu-specific `ALL_IN_ONE_UBUNTU.sh`, the Windows launchers may use a project-specific Python environment. See [`docs/MULTI_PROVIDER_RUN_KO.md`](docs/MULTI_PROVIDER_RUN_KO.md) for detailed instructions.

## API Call Volume

The default complete workflow plans the following new calls:

| Category | Calls |
|---|---:|
| Full experiments for three providers | 4,800 × 3 = 14,400 |
| Additional OpenAI stability repetitions | 480 × 2 = 960 |
| Live preflight | 3 × 3 = 9 |
| Total | **15,369** |

The actual number of requests and total charges may vary because of retries, rate limits, or provider errors. Pricing cannot be fixed in this repository, so consult each provider's current pricing and your account limits at execution time.

## Resume, Retry, and Error Handling

- Every inference run checks completion at the `event_id` level and resumes from unfinished events.
- Only network errors, rate limits, and transient server errors are retried automatically.
- Refusals, safety blocks, max-token incomplete responses, and parse errors are recorded as terminal outcomes and are not regenerated arbitrarily.
- `--overwrite` may delete existing results and invoke every request again.
- When resuming an interrupted paid run, do not use `--overwrite` unless there is a specific reason to discard all previous outputs.

## Generated Results

Provider-specific run directory:

```text
results/<run-id>/
├── llm_outputs.jsonl
├── inference_errors.jsonl
├── run_manifest.json
├── inference_summary.json
└── evaluation/
    ├── table_1_overall_metrics.csv
    ├── table_2_confusion_matrix.csv
    ├── table_3_obfuscation_metrics.csv
    ├── table_4_full_pipeline_error_types.csv
    ├── table_4c_technique_tactic_label_distribution.csv
    ├── table_4d_log_source_tactic_obfuscation_cross_distribution.csv
    ├── table_5a_per_technique_metrics.csv
    ├── table_4f_api_decoding_settings.csv
    ├── method_predictions.csv
    ├── evaluation_manifest.json
    └── final_results.csv
```

Integrated results:

```text
results/model_comparison_full_4800/
results/stability_summary/
results/final_results_upload.csv
results/results_upload_bundle.zip
results/all_experiments_manifest.json
```

Recommended file for final sharing:

```text
results/results_upload_bundle.zip
```

By default, the packaging process excludes the large raw `llm_outputs.jsonl` files. Use `--include-raw-outputs` only when raw responses are required for audit purposes.

## Reproducibility and Label-Leakage Prevention

- Model input is restricted to `data/events_public.jsonl`.
- Ground truth, obfuscation level, template split, ambiguity status, and candidate Techniques are isolated in `data/labels_private.csv`.
- The inference runner aborts if prohibited evaluation fields are detected, including inside nested objects.
- Checksums for the data, prompts, ATT&CK mapping, Validator, Sanity-Check rules, and evaluation policies are recorded in the distribution.
- Provider API syntax differs, but all outputs are converted to the same internal schema and evaluated by the same code.
- End-to-end ATT&CK macro F1 excludes T0000 from the averaged classes while counting incorrect attack-Technique predictions on benign events as false positives.
- Obfuscation-specific mapping metrics are calculated only on attack events.

For detailed evaluation definitions, see [`docs/EXPERIMENT_PROTOCOL_KO.md`](docs/EXPERIMENT_PROTOCOL_KO.md) and [`data/table_4e_evaluation_policy.csv`](data/table_4e_evaluation_policy.csv).

## Security and Pre-Publication Checklist

Before publishing the repository on GitHub, verify the following:

- [ ] Confirm that `.env` is not tracked
- [ ] Confirm that no real API keys appear in code, logs, or shell history
- [ ] Check `results/` for raw responses that must not be made public
- [ ] Review excluded files with `git status --ignored`
- [ ] Pass `python3 scripts/validate_package.py`
- [ ] Pass `python3 -m unittest discover -s tests -v`
- [ ] Pass `sha256sum -c checksums.sha256`
- [ ] Confirm that the copyright holder in `LICENSE` matches the intended public attribution

The dataset may contain attack commands, web-attack strings, and obfuscation examples. These are research text samples only and must not be executed on real systems.

## Documentation

- [Ubuntu all-in-one guide — Korean](docs/ALL_IN_ONE_UBUNTU_KO.md)
- [Multi-provider execution guide — Korean](docs/MULTI_PROVIDER_RUN_KO.md)
- [Re-experiment protocol — Korean](docs/EXPERIMENT_PROTOCOL_KO.md)
- [Data dictionary — Korean](docs/DATA_DICTIONARY_KO.md)
- [Results upload guide — Korean](docs/RESULTS_UPLOAD_GUIDE_KO.md)
- [Paper table and paragraph update map — Korean](docs/PAPER_UPDATE_MAP_KO.md)
- [Reviewer-comment implementation map — Korean](docs/REVIEWER_COMMENT_IMPLEMENTATION_MAP_KO.md)

## Limitations

- The dataset consists of synthetic logs and therefore cannot fully represent the device configurations, user behavior, or attack distributions of real organizations.
- Results may change under the same model name if a provider modifies server-side behavior or updates a model alias.
- Successful Structured Output generation does not guarantee factual correctness in security analysis.
- Strict evidence matching is a conservative gate; it is not a substitute for alternatives based on normalization, fuzzy matching, or soft validation.
- This code is intended for research reproducibility and is not designed for automated blocking or unsupervised decision-making in a production SOC.

## Citation

After the related paper is formally published, cite the official authors, title, venue, year, and DOI as listed in the publication. Before publication, do not add unverified DOI or bibliographic information to the repository.

## License

This project is distributed under the [MIT License](LICENSE). Use of the dataset and external model APIs may also be subject to provider terms and organizational policies.

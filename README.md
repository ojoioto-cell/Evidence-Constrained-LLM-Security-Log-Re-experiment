# Evidence-Constrained LLM Security-Log Re-experiment

[![Version](https://img.shields.io/badge/version-3.2.2-blue.svg)](VERSION)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](requirements.txt)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Dataset](https://img.shields.io/badge/dataset-synthetic%20%26%20anonymized-orange.svg)](data/dataset_manifest.json)

동일한 합성 보안 로그 **4,800건**을 OpenAI, Anthropic, Google의 LLM에 입력하고, 동일한 Validator, Sanity-Check, strict evidence matching 및 평가 코드로 결과를 비교하는 재현 실험 패키지입니다.

이 저장소는 기존 논문의 수치를 하드코딩하지 않습니다. 실제 API 응답을 수집한 뒤 이진 침해 판정, MITRE ATT&CK Technique 매핑, 난독화 조건, 모델 간 비교 및 반복 안정성 결과를 다시 계산합니다.

> **비용 주의:** `--preflight`와 `--full`은 실제 유료 API를 호출합니다. 전체 기본 workflow는 live preflight를 포함하여 최대 **15,369회**의 신규 모델 호출을 계획합니다. 공급자 요금, 계정 한도 및 모델 접근 권한을 먼저 확인하십시오.

## 주요 특징

- OpenAI, Anthropic, Google의 동일 4,800개 이벤트 비교
- 모델 입력과 정답·실험조건 메타데이터의 물리적 파일 분리
- 공급자별 Structured Output을 공통 Pydantic schema로 재검증
- Rule-only부터 strict Full Pipeline까지 5개 평가 방법 제공
- 전체 이벤트, 난독화, Technique, ambiguous event, benign subtype별 분석
- 중단된 실행을 `event_id` 단위로 재개
- 실행 모델 ID, SDK 버전, decoding 설정, 시각 및 오류를 manifest에 기록
- 논문 표 갱신용 CSV와 결과 전용 업로드 ZIP 자동 생성
- API 호출 없는 package validation, checksum 검사 및 단위 테스트 제공

## 실험 범위

| 항목 | 구성 |
|---|---:|
| 전체 이벤트 | 4,800 |
| 공격 / 정상 | 3,600 / 1,200 |
| 로그 소스 | EDR 2,400 / Proxy 1,200 / WAF 1,200 |
| 공격 Technique | T1047, T1059, T1071, T1190 — 각 900 |
| 난독화 조건 | None 1,033 / Easy 1,209 / Medium 648 / Hard 710 |
| 공격 template split | seen 2,520 / unseen 1,080 |
| ambiguous 공격 이벤트 | 360 |
| benign subtype | routine 600 / near-miss 600 |
| 주 실험 | OpenAI 전체 4,800건 |
| 모델 비교 | Anthropic·Gemini 각각 전체 4,800건 |
| 안정성 분석 | 고정 480건에 대한 OpenAI 3회 실행 |

모든 이벤트는 결정론적으로 생성된 **합성·비식별 예시**이며 실제 운영 보안 로그를 포함하지 않습니다.

## 평가 파이프라인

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

### 평가 방법

| 방법 | 판정 조건 |
|---|---|
| `Rule-only` | Sanity-Check rule이 일치하면 공격으로 판정 |
| `LLM-only` | LLM의 구조화된 판정을 그대로 사용 |
| `LLM+Validator` | LLM 공격 판정과 구조·의미 Validator 통과를 모두 요구 |
| `LLM+Sanity-Check` | LLM 공격 판정과 Sanity-Check rule 일치를 모두 요구 |
| `Full Pipeline` | LLM 공격 판정, Validator, Sanity-Check, Technique 일치 및 exact evidence match를 모두 요구하는 strict variant |

`Full Pipeline`은 가장 엄격한 비교 조건입니다. 이 저장소는 특정 방법을 운영환경의 최종 권고안으로 단정하지 않으며, 각 gate가 Precision과 Recall에 미치는 영향을 재현·분석하는 데 목적이 있습니다.

## v3.2.2 변경 사항

Gemini에서 `intrusion: Literal[0, 1]`의 숫자 enum이 legacy `response_schema` 변환 과정에서 문자열 enum으로 처리되어 네트워크 요청 전에 실패하던 문제를 수정했습니다.

- Gemini에 표준 JSON Schema를 `response_json_schema`로 전달
- 숫자 enum `[0, 1]` 보존
- 수신 JSON을 공통 `SecurityLogAnalysis` Pydantic 모델로 재검증
- 오프라인 테스트에서 `responseJsonSchema` serialization과 로컬 재검증 확인

v3.2.1의 Anthropic 호환성 수정도 유지됩니다. Claude Haiku 4.5 요청에서는 `temperature`와 `top_p`의 동시 전송을 피하기 위해 `top_p`를 생략하며, requested/effective 설정을 run manifest에 각각 기록합니다.

데이터, 라벨, 프롬프트, Validator, Sanity-Check 및 평가 정책은 v3.2.2에서 변경하지 않았습니다.

## 저장소 구조

```text
.
├── ALL_IN_ONE_UBUNTU.sh       # Ubuntu 설치·검증·사전시험·전체 실행
├── RUN_ALL_LINUX_MAC.sh       # Linux/macOS workflow 실행
├── RUN_ALL_WINDOWS.ps1        # Windows PowerShell 실행
├── RUN_ALL_WINDOWS.bat        # Windows CMD 실행
├── config/                    # ATT&CK mapping, Validator, Sanity 정책
├── data/
│   ├── events_public.jsonl    # LLM에 전달 가능한 공개 입력
│   ├── labels_private.csv     # 평가 전용 정답·조건 메타데이터
│   ├── dataset_manifest.json  # 데이터셋 버전, 분포, SHA-256
│   └── table_*.csv            # 논문 방법론·데이터 정적 표
├── docs/                      # 한국어 실행·실험·결과 문서
├── prompts/                   # evidence-first system/user prompt
├── results/                   # 실행 결과; 기본적으로 Git에서 제외
├── scripts/
│   ├── providers/             # OpenAI, Anthropic, Gemini adapter
│   ├── run_llm_inference.py   # 공급자별 inference runner
│   ├── evaluate_pipeline.py   # 5개 방법 평가 및 CSV 생성
│   ├── run_workflow.py        # 전체 orchestration
│   └── validate_package.py    # 무결성·누출·구성 검증
├── templates/                 # 최종 결과 업로드 schema
├── tests/                     # 오프라인 단위 테스트
├── .env.example               # API 키 및 실행 설정 예시
├── requirements-lock.txt      # 정확히 고정된 의존성
└── checksums.sha256           # 배포 파일 SHA-256 목록
```

`labels_private.csv`의 `private`는 개인정보나 비밀정보라는 뜻이 아니라, **모델 입력에서 격리된 평가용 ground truth**라는 의미입니다.

## 요구사항

- Python 3.10 이상
- OpenAI, Anthropic, Google API 계정과 사용 가능한 모델 접근 권한
- 전체 실험을 실행할 충분한 API 크레딧과 저장공간
- Ubuntu에서는 non-venv system Python 사용을 권장

기본 고정 의존성은 [`requirements-lock.txt`](requirements-lock.txt)에 정의되어 있습니다.

## 빠른 시작 — Ubuntu VM 권장

### 1. 저장소 준비

```bash
git clone <YOUR_REPOSITORY_URL>
cd evidence_constrained_llm_reexperiment_v3_2_2
chmod +x ALL_IN_ONE_UBUNTU.sh RUN_ALL_LINUX_MAC.sh
```

ZIP으로 받은 경우 압축을 해제한 뒤 프로젝트 루트로 이동하십시오.

### 2. 비용 없는 설치·검증·테스트

```bash
./ALL_IN_ONE_UBUNTU.sh
```

기본 `--check-only` 모드는 다음 작업만 수행하며 모델 API를 호출하지 않습니다.

1. Ubuntu, Python 3.10+, pip 확인
2. non-venv system Python 선택
3. 고정 의존성 설치 또는 복구
4. Pydantic v2 및 세 공급자 SDK surface 검사
5. Python·Bash 구문 검사
6. 데이터·체크섬·label leakage 검증
7. 오프라인 단위 테스트
8. 세 공급자 dry-run

필요한 경우 다음 옵션을 사용할 수 있습니다.

```bash
# Python과 pip 등 Ubuntu system dependency 설치
./ALL_IN_ONE_UBUNTU.sh --install-system-deps

# 특정 system Python 지정
./ALL_IN_ONE_UBUNTU.sh --python /usr/bin/python3

# 고정 의존성 강제 재설치
./ALL_IN_ONE_UBUNTU.sh --repair-deps

# 사용자 site가 아닌 전역 system site에 설치
./ALL_IN_ONE_UBUNTU.sh --system-wide
```

Ubuntu의 PEP 668 환경에서는 지원 여부를 확인한 뒤 `--break-system-packages`가 자동 적용됩니다. 기본 설치 범위는 현재 사용자의 Python user site이며 `sudo pip`를 직접 사용하지 않습니다.

### 3. API 키 설정

```bash
cp .env.example .env
nano .env
chmod 600 .env
```

`.env`에 본인의 키를 입력하십시오.

```dotenv
OPENAI_API_KEY=
ANTHROPIC_API_KEY=
GEMINI_API_KEY=
```

기본 모델과 decoding 설정도 `.env`에서 변경할 수 있습니다. 실제 사용된 값은 결과 manifest에 기록됩니다.

> `.env`와 API 키를 commit, issue, release asset 또는 결과 ZIP에 포함하지 마십시오.

### 4. 공급자별 live preflight

기본 3건씩 호출하여 키, 결제, 모델 접근 및 Structured Output 동작을 확인합니다.

```bash
./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid
```

특정 공급자만 다시 확인할 수 있습니다.

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --preflight \
  --confirm-paid \
  --preflight-providers gemini
```

호출 수를 바꾸려면 다음과 같이 실행합니다.

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --preflight \
  --confirm-paid \
  --preflight-limit 1
```

### 5. 전체 재실험

검증, live preflight, 세 공급자 전체 실행, 모델 비교, 안정성 분석 및 결과 패키징을 한 번에 수행합니다.

```bash
./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid
```

live preflight가 이미 성공한 상태에서 중단된 전체 실행을 재개할 때:

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --full \
  --confirm-paid \
  --skip-live-preflight
```

안정성 분석을 생략할 때:

```bash
./ALL_IN_ONE_UBUNTU.sh \
  --full \
  --confirm-paid \
  --skip-stability
```

장시간 실행은 `tmux` 또는 동등한 세션 관리 도구 사용을 권장합니다.

```bash
tmux new -s evidence-llm
./ALL_IN_ONE_UBUNTU.sh \
  --full \
  --confirm-paid \
  --skip-live-preflight 2>&1 | tee run_all.log
```

## 직접 실행

### 전체 세 공급자 workflow

```bash
python3 scripts/run_workflow.py all-providers --confirm
```

### 단일 공급자 전체 4,800건

```bash
python3 scripts/run_workflow.py full \
  --provider openai \
  --model gpt-4.1-mini-2025-04-14 \
  --run-id openai_full_4800
```

### API 호출 없는 dry-run

```bash
python3 scripts/run_llm_inference.py \
  --provider gemini \
  --dry-run \
  --ids data/smoke_subset_ids.txt \
  --limit 1
```

### 개별 검증

```bash
python3 scripts/check_runtime.py --require-system-python
python3 scripts/validate_package.py
python3 -m unittest discover -s tests -v
sha256sum -c checksums.sha256
```

## Windows 및 macOS

Windows에서는 다음 launcher를 사용할 수 있습니다.

```powershell
.\RUN_ALL_WINDOWS.ps1
```

또는:

```cmd
RUN_ALL_WINDOWS.bat
```

Linux/macOS에서는:

```bash
./RUN_ALL_LINUX_MAC.sh
```

Ubuntu용 `ALL_IN_ONE_UBUNTU.sh`와 달리 Windows launcher는 프로젝트별 Python 환경을 사용할 수 있습니다. 세부 실행 절차는 [`docs/MULTI_PROVIDER_RUN_KO.md`](docs/MULTI_PROVIDER_RUN_KO.md)를 참고하십시오.

## API 호출 규모

기본 전체 workflow의 신규 호출 계획은 다음과 같습니다.

| 구분 | 호출 수 |
|---|---:|
| 세 공급자 전체 실험 | 4,800 × 3 = 14,400 |
| OpenAI 안정성 추가 반복 | 480 × 2 = 960 |
| live preflight | 3 × 3 = 9 |
| 합계 | **15,369** |

재시도, rate limit, 공급자 오류에 따라 실제 요청 횟수나 과금량이 달라질 수 있습니다. 비용은 저장소에 고정할 수 없으므로 각 공급자의 실행 시점 가격표와 계정 한도를 직접 확인하십시오.

## 재개, 재시도 및 오류 처리

- 모든 inference run은 `event_id` 단위로 완료 여부를 확인하여 재개됩니다.
- 네트워크, rate limit 및 일시적 서버 오류만 자동 재시도합니다.
- refusal, safety block, max-token incomplete, parse error는 terminal 결과로 기록하며 임의 재생성하지 않습니다.
- `--overwrite`는 기존 결과를 삭제하고 전부 다시 호출할 수 있습니다.
- 중단된 유료 실행을 재개할 때는 특별한 이유가 없는 한 `--overwrite`를 사용하지 마십시오.

## 생성 결과

공급자별 run 디렉터리:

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

통합 결과:

```text
results/model_comparison_full_4800/
results/stability_summary/
results/final_results_upload.csv
results/results_upload_bundle.zip
results/all_experiments_manifest.json
```

최종 공유 권장 파일:

```text
results/results_upload_bundle.zip
```

기본 패키징은 대용량 원시 `llm_outputs.jsonl`을 제외합니다. 감사 목적으로 포함해야 할 때만 `--include-raw-outputs`를 사용하십시오.

## 재현성과 데이터 누출 방지

- 모델 입력은 `data/events_public.jsonl`로 제한됩니다.
- 정답, 난독화 수준, template split, ambiguous 여부 및 후보 Technique는 `data/labels_private.csv`에 격리됩니다.
- 추론기는 중첩 객체를 포함하여 금지된 평가 필드를 발견하면 실행을 중단합니다.
- 데이터, 프롬프트, ATT&CK mapping, Validator, Sanity-Check 및 평가 정책의 checksum을 배포 파일에 기록합니다.
- 공급자별 API 문법은 다르지만 최종 내부 schema와 평가 코드는 동일합니다.
- ATT&CK end-to-end macro F1은 T0000을 평균 대상 class에서 제외하면서 정상 이벤트의 공격 Technique 오예측을 FP에 반영합니다.
- 난독화별 mapping 지표는 공격 이벤트만 대상으로 계산합니다.

자세한 평가 정의는 [`docs/EXPERIMENT_PROTOCOL_KO.md`](docs/EXPERIMENT_PROTOCOL_KO.md)와 [`data/table_4e_evaluation_policy.csv`](data/table_4e_evaluation_policy.csv)를 참고하십시오.

## 보안 및 공개 전 점검

GitHub에 공개하기 전에 다음 항목을 확인하십시오.

- [ ] `.env`가 추적되지 않는지 확인
- [ ] 코드, 로그, shell history에 실제 API 키가 없는지 확인
- [ ] `results/`에 공개하면 안 되는 원시 응답이 없는지 확인
- [ ] `git status --ignored`로 제외 파일 확인
- [ ] `python3 scripts/validate_package.py` 통과
- [ ] `python3 -m unittest discover -s tests -v` 통과
- [ ] `sha256sum -c checksums.sha256` 통과
- [ ] `LICENSE`의 저작권자 표기가 실제 공개 정보와 일치하는지 확인

이 데이터에는 공격 명령, 웹 공격 문자열 및 난독화 예시가 포함될 수 있습니다. 모두 연구용 텍스트 데이터이며 실제 시스템에서 실행하지 마십시오.

## 문서

- [Ubuntu all-in-one 가이드](docs/ALL_IN_ONE_UBUNTU_KO.md)
- [다중 공급자 실행 가이드](docs/MULTI_PROVIDER_RUN_KO.md)
- [재실험 프로토콜](docs/EXPERIMENT_PROTOCOL_KO.md)
- [데이터 사전](docs/DATA_DICTIONARY_KO.md)
- [결과 업로드 가이드](docs/RESULTS_UPLOAD_GUIDE_KO.md)
- [논문 표·문단 갱신 맵](docs/PAPER_UPDATE_MAP_KO.md)
- [심사의견 구현 대응표](docs/REVIEWER_COMMENT_IMPLEMENTATION_MAP_KO.md)

## 제한사항

- 데이터셋은 합성 로그이므로 실제 조직의 장비 구성, 사용자 행위 및 공격 분포를 완전히 대표하지 않습니다.
- 모델 제공자가 서버 측 동작이나 모델 alias를 변경하면 동일 모델명에서도 결과가 달라질 수 있습니다.
- Structured Output 성공은 보안 분석의 사실 정확성을 보장하지 않습니다.
- strict evidence matching은 보수적 gate이며 normalization, fuzzy matching 또는 soft validation을 구현한 대체 방식이 아닙니다.
- 이 코드는 연구 재현용이며 운영 SOC의 자동 차단 또는 단독 의사결정 시스템으로 사용하도록 설계되지 않았습니다.

## 연구 인용

관련 논문이 정식 출판된 경우 논문에 기재된 공식 저자, 제목, 학술지, 연도 및 DOI를 사용하십시오. 출판 전 저장소에는 확인되지 않은 DOI나 서지정보를 임의로 기재하지 않습니다.

## License

이 프로젝트는 [MIT License](LICENSE)로 배포됩니다. 데이터와 외부 모델 API의 사용에는 각 공급자 약관과 조직 정책이 추가로 적용될 수 있습니다.

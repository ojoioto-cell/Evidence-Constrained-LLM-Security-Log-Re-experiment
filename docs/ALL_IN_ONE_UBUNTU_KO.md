# Ubuntu VM All-in-one system-Python 설치·검증·테스트·재실험 지침

## v3.2.2 Gemini Structured Output 조치

Gemini는 `SecurityLogAnalysis` Pydantic 모델을 legacy `response_schema`로 직접 전달하지 않는다. 해당 SDK 경로는 `intrusion`의 숫자 enum `[0, 1]`을 문자열 enum으로 강제 검증하여 요청 전 `ValidationError`를 발생시킬 수 있다. v3.2.2는 `response_json_schema`를 사용하고, Gemini 응답을 동일 Pydantic 모델로 로컬 재검증한다. 비용 없는 runtime 단계에서 실제 SDK request serialization을 네트워크 없이 모의 실행하므로 같은 오류는 live preflight 전에 차단된다.

OpenAI와 Claude가 이미 success 3/3이고 Gemini만 수정 후 재확인할 때는 다음 명령을 사용한다.

```bash
./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid --preflight-providers gemini
```

Gemini 3/3까지 통과한 뒤 전체 실험은 사전시험을 중복 호출하지 않도록 다음과 같이 실행한다.

```bash
./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid --skip-live-preflight
```

## 1. 실행 원칙

v3.2.2는 Ubuntu VM에서 프로젝트 가상환경을 생성하거나 활성화하지 않는다. `ALL_IN_ONE_UBUNTU.sh`는 비가상환경 system Python을 선택하고, 기본적으로 현재 사용자의 Python user site에 고정 의존성을 설치한다.

현재 셸에 과거 `.venv`가 활성화되어 있어도 스크립트는 이를 무시하고 `/usr/bin/python3`를 우선 사용한다. PEP 668이 적용된 Ubuntu에서는 현재 pip가 지원하는 경우 `--break-system-packages`를 자동 추가한다.

## 2. 비용 없는 기본 검사

```bash
chmod +x ALL_IN_ONE_UBUNTU.sh
./ALL_IN_ONE_UBUNTU.sh
```

기본 모드는 API를 호출하지 않는다. 다음을 순차 실행한다.

1. Ubuntu·Python 3.10+·pip 검사
2. non-venv system Python 선택
3. `requirements-lock.txt`의 정확한 버전 설치 또는 복구
4. Pydantic v2 API와 공급자 SDK method surface 검사
5. Python·Bash 구문 검사
6. 패키지·데이터·체크섬·label leakage 검사
7. 단위 테스트
8. 공급자별 dry-run

생성 보고서:

```text
runtime_validation_report.json
package_validation_report.json
logs/all_in_one_check_<UTC>.log
logs/dry_run_openai_<UTC>.log
logs/dry_run_anthropic_<UTC>.log
logs/dry_run_gemini_<UTC>.log
```

## 3. Python 설치 범위

기본은 현재 사용자 site 설치다.

```bash
./ALL_IN_ONE_UBUNTU.sh
```

VM의 global system site에 설치하려면:

```bash
./ALL_IN_ONE_UBUNTU.sh --system-wide
```

일반 사용자가 `--system-wide`를 지정하면 pip 설치 단계에서 `sudo`를 사용한다.

특정 system Python 지정:

```bash
./ALL_IN_ONE_UBUNTU.sh --python /usr/bin/python3
```

또는 환경변수:

```bash
SYSTEM_PYTHON=/usr/bin/python3 ./ALL_IN_ONE_UBUNTU.sh
```

Python 또는 pip가 없는 Ubuntu VM:

```bash
./ALL_IN_ONE_UBUNTU.sh --install-system-deps
```

이 옵션은 다음 패키지를 `sudo apt-get`으로 설치한다.

```text
python3
python3-pip
ca-certificates
unzip
```

## 4. 의존성 복구

Pydantic 1.x, 누락된 SDK, 손상된 user site를 강제로 복구한다.

```bash
./ALL_IN_ONE_UBUNTU.sh --repair-deps
```

Global system site를 복구하려면:

```bash
./ALL_IN_ONE_UBUNTU.sh --repair-deps --system-wide
```

`--repair-deps`는 고정 버전을 다시 설치한 뒤 Pydantic `ConfigDict`, schema 생성, OpenAI·Anthropic·Gemini adapter를 재검증한다.

## 5. 실제 API 사전시험

`.env`에 세 API 키를 입력한 뒤 실행한다.

```bash
./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid
```

기본적으로 동일한 smoke subset에서 공급자별 3건을 실제 호출한다. 모든 이벤트가 structured success여야 통과한다.

이벤트 수 변경:

```bash
./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid --preflight-limit 5
```

특정 공급자만 다시 확인하려면 쉼표로 구분하여 지정한다. 예를 들어 OpenAI와 Claude가 이미 통과한 뒤 Gemini 수정만 확인할 때는 다음과 같다.

```bash
./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid --preflight-providers gemini
```

복수 선택 예시:

```bash
./ALL_IN_ONE_UBUNTU.sh --preflight --confirm-paid --preflight-providers anthropic,gemini
```

사전시험 결과:

```text
results/preflight_summary/<UTC>/preflight_summary.csv
results/preflight_summary/<UTC>/preflight_summary.json
```

## 6. 검증부터 전체 실험까지 한 번 실행

```bash
./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid
```

순서:

1. system Python과 의존성 검사·복구
2. 소스·데이터·체크섬·단위 테스트
3. 세 공급자 dry-run
4. 세 공급자 live preflight
5. OpenAI·Claude·Gemini 각각 4,800건
6. 모델 비교
7. OpenAI 안정성 분석
8. 논문용 CSV와 upload bundle 생성

## 7. 중단 후 재개

완료된 event ID는 저장되므로 동일 run ID에서 다시 호출하지 않는다. 전체 실행이 중단된 뒤에는 live preflight 과금을 생략하고 재개할 수 있다.

```bash
./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid --skip-live-preflight
```

`--overwrite`는 기존 결과를 삭제하므로 사용하지 않는다.

## 8. 직접 실행

All-in-one 검사를 통과한 뒤 workflow만 실행하려면:

```bash
./RUN_ALL_LINUX_MAC.sh
```

또는:

```bash
/usr/bin/python3 scripts/run_workflow.py all-providers --confirm
```

## 9. 보안

- `.env`는 자동으로 `chmod 600`을 적용한다.
- runtime/preflight 보고서에는 키 값이 아니라 설정 여부만 기록한다.
- upload bundle에는 `.env`가 포함되지 않는다.
- 오류 공유 시 `.env`, shell history의 키, 원시 인증 헤더를 포함하지 않는다.

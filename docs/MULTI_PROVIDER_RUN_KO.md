# GPT·Claude·Gemini 전체 4,800건 비교 실행 지침

## 1. 목적

동일한 4,800개 이벤트와 동일한 Evidence-first prompt, 출력 schema, Validator, Sanity-Check, strict evidence matching, 평가 코드를 세 공급자에 적용한다. 공급자별 전용 prompt tuning이나 별도 규칙은 사용하지 않는다.

## 2. 주 결과와 비교 결과의 역할

- OpenAI GPT-4.1-mini 전체 4,800건: 논문 표 1·2·3, 오류 분석, Technique별 성능, 초록·결론의 주 결과
- Anthropic Claude 전체 4,800건: 모델 강건성 비교
- Google Gemini 전체 4,800건: 모델 강건성 비교
- OpenAI 480건 × 3회: 출력 안정성

세 공급자의 4,800건 결과는 `table_9_model_comparison.csv`에서 동일 평가 모집단으로 비교된다. 주 결과와 모델 비교 결과를 하나의 성능값처럼 혼합하지 않는다.

## 3. 공통 조건

- 이벤트 ID와 입력 로그: 동일
- system/user prompt: 동일
- Pydantic schema: 동일
- temperature: 0.1
- top_p: 공통 요청값 1.0; Anthropic 요청에서만 API 호환성을 위해 생략
- max output tokens: 512
- 도구 호출, 웹 검색, RAG: 사용하지 않음
- 모델에 도달한 첫 번째 응답만 사용
- 네트워크, rate limit, 서버 오류만 재시도
- refusal, safety block, max-token incomplete, parse error는 재생성하지 않고 실패 출력으로 기록

API별로 파라미터의 정확한 구현이 다를 수 있으므로 `run_manifest.json`과 `table_4f_api_decoding_settings.csv`에 실제 적용값을 저장한다.

## 4. Ubuntu에서 검증부터 한 번 실행

권장 명령은 다음과 같다. 이 명령은 Ubuntu VM의 system Python과 고정 의존성을 점검·복구하고, 소스·데이터·단위 테스트·dry-run·live preflight를 통과한 뒤 전체 실험을 시작한다.

```bash
./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid
```

이미 live preflight를 통과했고 중단된 전체 실험을 재개하는 경우:

```bash
./ALL_IN_ONE_UBUNTU.sh --full --confirm-paid --skip-live-preflight
```

낮은 수준의 직접 실행은 다음과 같다.

```bash
/usr/bin/python3 scripts/run_workflow.py all-providers --confirm
```

중단 시 동일 명령을 다시 실행한다. 결과 파일을 삭제하지 않는 한 완료 event_id는 재호출되지 않는다.

## 5. 호출 수와 비용 통제

기본 호출 수는 15,360회다.

- 4,800 × 3 provider = 14,400
- 안정성 반복 추가 480 × 2 = 960

실행 전에 각 공급자의 현재 가격, rate limit, 월 예산을 사용자 계정에서 확인한다. 비용은 이 패키지가 계산하거나 보장하지 않는다.

## 6. 결과 검증

workflow는 각 전체 run에 대해 다음을 확인한다.

- 선택 이벤트 4,800개 모두에 terminal output 존재
- 중복 event_id 없음
- 출력 status별 count
- Validator valid rate
- exact/normalized evidence rate
- Full Pipeline FN stage 합과 FN 총수 일치
- Technique별 support 고정
- 전체/난독화/조건별 지표 산출

## 7. 논문 기재

모델 비교는 절대적 공급자 순위가 아니라 기반 모델 의존성을 확인하는 강건성 분석으로 기술한다. 각 모델의 정확한 ID, 공급자 API, SDK 버전, 실행 날짜, decoding 설정을 표 4f 또는 모델 비교 실험 설정에 기록한다.


## 공급자별 sampling 호환성

Claude Haiku 4.5는 `temperature`와 `top_p`를 동시에 지정하면 HTTP 400 오류를 반환한다. 본 패키지는 공통 요청값 `temperature=0.1`, `top_p=1.0`을 유지하되 Anthropic 요청에서만 temperature를 유지하고 top_p를 자동 생략한다. OpenAI와 Gemini에는 두 값을 그대로 전달하며, 요청값과 실제 적용값을 `run_manifest.json`에 각각 기록한다.

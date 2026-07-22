# 재실험 프로토콜 v3.2.2

## 실험 설계

동일한 합성·비식별 보안 로그 4,800건을 OpenAI, Anthropic, Google의 세 모델에 각각 입력한다. 정답·조건 메타데이터는 공개 입력 파일과 분리되어 API에 전달되지 않는다.

### 데이터

- 전체 4,800건
- 공격 3,600건, 정상 1,200건
- T1059/T1190/T1047/T1071 각 900건
- None/Easy/Medium/Hard: 1,033/1,209/648/710건(공격 이벤트)
- seen/unseen: 2,520/1,080건(공격 이벤트)
- ambiguous 공격: 360건
- benign near-miss/routine: 600/600건

### 모델 실행

- OpenAI 주 실험: 전체 4,800건
- Anthropic 비교: 전체 4,800건
- Gemini 비교: 전체 4,800건
- OpenAI 안정성: 동일 480건 3회

모델별 응답은 공통 내부 schema로 저장한다. 공급자별 structured-output 기능을 사용하되, 후처리·평가 규칙은 동일하다.

## 재시도와 첫 응답 원칙

네트워크, rate limit, 일시적 서버 오류만 재시도한다. 모델이 실제로 응답한 refusal, safety block, incomplete, parse error는 첫 결과로 기록하고 재생성하지 않는다. 따라서 “첫 번째 성공 응답”이 아니라 “모델에 도달한 첫 번째 terminal response”가 분석 대상이다.

## 평가

각 공급자 응답에서 다음 다섯 방법을 계산한다.

1. Rule-only
2. LLM-only
3. LLM+Validator
4. LLM+Sanity-Check
5. Full Pipeline(strict variant)

이진 지표는 전체 4,800건을 대상으로 한다. ATT&CK end-to-end macro F1은 T0000을 평균 대상 class에서 제외하되, 정상 이벤트의 공격 Technique 오예측은 해당 class FP로 반영한다. 난독화별 mapping F1은 공격 이벤트만 대상으로 한다. ambiguous primary macro F1은 단일 primary label exact Top-1이며 candidate Hit@1/2를 별도로 산출한다.

## 결과 파일

`results/results_upload_bundle.zip`에 주/비교/안정성 평가표, 실행 manifest, 통합 CSV가 포함된다. 원시 응답은 기본적으로 제외된다. `.env`와 API 키는 어떠한 경우에도 포함되지 않는다.


## 공통 디코딩 설정 보완

세 공급자의 공통 요청값은 `temperature=0.1`, `top_p=1.0`이다. Claude Haiku 4.5가 두 sampling parameter의 동시 지정을 허용하지 않으므로 Anthropic 요청에서는 `temperature=0.1`만 전송하고 `top_p`는 생략한다. OpenAI와 Gemini에는 두 값을 모두 전송하며, 각 run manifest에는 requested/effective sampling setting과 적용 정책을 기록한다.

## 공급자별 Structured Output 전송 방식

- OpenAI: Responses API `responses.parse`와 공통 Pydantic 모델
- Anthropic: Messages API `messages.parse`와 공통 Pydantic 모델
- Gemini: `response_json_schema`로 숫자 enum을 포함한 JSON Schema를 전송하고, 수신 JSON을 공통 Pydantic 모델로 재검증

세 방식은 API 문법만 다르며 최종 내부 필드, 허용 Technique/Tactic, Validator 및 평가 코드는 동일하다. Gemini의 legacy `response_schema`는 숫자 enum `[0, 1]`을 SDK 내부에서 거부하므로 사용하지 않는다.

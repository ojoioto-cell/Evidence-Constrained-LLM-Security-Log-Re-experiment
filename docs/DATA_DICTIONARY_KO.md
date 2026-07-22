# 데이터 사전

## 1. `data/events_public.jsonl`

LLM에 전달할 수 있는 유일한 입력 파일이다.

| 필드 | 형식 | 설명 |
|---|---|---|
| `event_id` | string | 고유 이벤트 ID |
| `timestamp` | ISO-8601 string | 합성 이벤트 시각 |
| `log_source` | WAF/EDR/Proxy | 장비·관찰 계층 |
| `source_subtype` | string | WAF HTTP, EDR process, proxy HTTP 등 공개 관찰 유형 |
| `message` | string | 모델이 evidence를 인용해야 하는 원문 로그 |
| `normalized` | object | 원문에서 파싱한 공개 필드 |

금지 정보: 정답, Technique, Tactic, 난독화 수준, seen/unseen, ambiguous, benign subtype, gold evidence.

## 2. `data/labels_private.csv`

평가 단계에서만 사용한다. API 추론 스크립트는 이 파일을 읽지 않는다.

| 필드 | 설명 |
|---|---|
| `event_id` | public event와 조인하는 키 |
| `intrusion` | 1=공격, 0=정상 |
| `primary_technique` | 주 정답 Technique 또는 T0000 |
| `technique_name` | Technique 명칭 |
| `primary_tactic` | 주 정답 Tactic 또는 TA0000 |
| `tactic_name` | Tactic 명칭 |
| `candidate_techniques_json` | primary를 첫 번째로 포함한 후보 목록 |
| `log_source` | WAF/EDR/Proxy |
| `source_subtype` | 공개 이벤트와 일치하는 관찰 유형 |
| `obfuscation_level` | 공격: None/Easy/Medium/Hard, 정상: NA |
| `template_split` | 공격: seen/unseen, 정상: NA |
| `is_ambiguous` | 후보 Technique이 둘 이상인 공격 여부 |
| `benign_subtype` | near_miss/routine/NA |
| `template_id` | 구체 템플릿 ID |
| `template_family` | 템플릿 계열 |
| `primary_label_basis` | primary label 선정 근거 |
| `gold_evidence_json` | 생성 무결성 검증용 exact substring 목록. 모델 입력에는 사용하지 않음 |
| `attack_version` | ATT&CK 버전 |
| `label_source` | 라벨 생성 방식 |

## 3. `data/template_catalog.csv`

각 템플릿 ID의 계열, 소스, Technique, split, 예시 메시지를 제공한다. 논문 부록에서 조건 생성 예시를 제시할 때 사용할 수 있다.

## 4. subset ID 파일

| 파일 | 건수 | 목적 |
|---|---:|---|
| `smoke_subset_ids.txt` | 80 | API·schema·저장 동작 점검 |
| `stability_subset_ids.txt` | 480 | 동일 subset 반복 안정성 |
| `model_comparison_subset_ids.txt` | 1,200 | 동일 subset 모델 비교 |

각 subset은 공격 75%, 정상 25% 비율을 유지하며 공격 Technique, 로그 소스, 난독화, split, ambiguous 여부를 가능한 범위에서 층화한다.

## 5. LLM 결과 `llm_outputs.jsonl`

| 필드 | 설명 |
|---|---|
| `run_id` | 실행 ID |
| `event_id` | 이벤트 ID |
| `status` | success/refusal/incomplete/parse_error/failed |
| `model_requested` | 요청 모델 ID |
| `model_returned` | API가 반환한 모델 ID |
| `response_id` | API 응답 ID |
| `response_status` | Responses API 완료·불완전 상태 |
| `incomplete_details` | 불완전 응답 사유(있는 경우) |
| `received_at_utc` | 응답 수신 시각 |
| `attempt_count` | 성공 전 시도 수 |
| `latency_seconds` | 요청 지연 시간 |
| `parsed` | Pydantic structured output |
| `raw_output_text` | SDK가 제공하는 원문 텍스트 |
| `refusal` | refusal 내용 |
| `usage` | input/output/total/reasoning tokens |
| `event_payload_sha256` | 입력 이벤트 해시 |
| `rendered_user_prompt_sha256` | 렌더링된 사용자 프롬프트 해시 |
| `request_settings` | decoding 설정과 `store` 설정 |

## 6. 최종 통합 CSV

`results/final_results_upload.csv`의 공통 열:

| 열 | 설명 |
|---|---|
| `Section` | 결과 종류 |
| `Source_file` | 원본 결과 파일 |
| `Table_ID` | 논문 표 또는 메타데이터 식별자 |
| `Table_title` | 표 제목 |
| `Model` | 모델 |
| `Run_ID` | 실행 ID |
| `Scope` | full/subset 구분 |
| `Method` | 파이프라인 설정 |
| `Dimension_1`, `Dimension_2` | 난독화·Technique 등 층화 차원 |
| `Metric` | 지표명 |
| `Value` | 값 |
| `N_or_support` | 모집단 크기 또는 support |
| `Notes` | 평가 정의·주의사항 |

## 7. 결과 업로드 ZIP

`results/results_upload_bundle.zip`은 최종 통합 CSV, 표별 CSV, run/evaluation manifest, 진단 결과와 해석용 정적 메타데이터를 포함한다. 기본 설정에서는 `.env`와 `llm_outputs.jsonl`을 포함하지 않는다. 이벤트 단위 원본 응답까지 필요할 때만 bundle 명령에 `--include-raw-outputs`를 추가한다.

## 8. 논문용 paper-aligned 결과 파일

| 파일 | 용도 |
|---|---|
| `table_1_overall_metrics.csv` | 다섯 방법의 전체 성능 |
| `table_2_confusion_matrix.csv` | TP/FP/TN/FN |
| `table_3_obfuscation_metrics.csv` | 공격 이벤트의 난독화 수준별 성능 |
| `table_4c_technique_tactic_label_distribution.csv` | Technique/Tactic support 및 로그 소스 분포 |
| `table_4d_log_source_tactic_obfuscation_cross_distribution.csv` | 로그 소스·Technique·Tactic·난독화 교차 분포 |
| `table_4f_api_decoding_settings.csv` | 실제 API 호출·decoding·실행 환경 |
| `table_4_full_pipeline_error_types.csv` | Full Pipeline FN의 상호 배타적 실패 단계 |
| `table_5a_per_technique_metrics.csv` | Technique별 P/R/F1/support |
| `table_5b_obfuscation_label_source_distribution.csv` | 난독화 집단 구성 해석 |
| `abstract_conclusion_update_values.csv` | 초록·결론 교체용 핵심 값 |

정적 방법·데이터 표 3a~3c, 4a~4e, 5c는 주 평가 디렉터리에도 복사되어 결과 ZIP에 포함된다.

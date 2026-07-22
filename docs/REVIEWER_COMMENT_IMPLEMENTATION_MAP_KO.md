# 심사의견 1~30 구현 대응 맵

| 번호 | 코드·데이터 대응 | 논문 반영 포인트 |
|---:|---|---|
| 1, 9, 17 | 다섯 설정을 분리 평가, Full Pipeline을 strict diagnostic variant로 명시 | 제목·초록·결론을 trade-off 분석 중심으로 갱신 |
| 2, 25 | soft validation 미구현 | 향후 연구로만 표현 |
| 3 | 결과 CSV가 대시보드·리포트용 정형 콘텐츠 형태 | 서론에서 SOC 대시보드·CTI·교육 콘텐츠 연계 보강 |
| 4, 27 | 코드 범위 밖 | 최신 문헌을 별도 추가 |
| 5 | `data/method_configuration_table.csv` | 선행 방식과 구성요소 비교표에 활용 |
| 6 | `prompts/`와 `table_3a_structured_output_schema.csv` | Evidence-first prompt 전문 또는 부록 제시 |
| 7 | `table_3b_validator_rules.csv`, ATT&CK v19.1 mapping | Validator 규칙·sub-technique·deprecated 정책 명시 |
| 8 | `table_3c_sanity_check_rules.csv`, `sanity_rule_coverage.csv` | 전체 rule 수와 rule별 coverage 보고 |
| 10, 18 | `table_4c_technique_tactic_label_distribution.csv`, `table_5a_per_technique_metrics.csv` | K, support, per-class P/R/F1 제시 |
| 11 | 합성 생성 코드와 manifest | 실제 로그가 아닌 합성 데이터임을 명확히 기술 |
| 12 | `table_4a_log_source_distribution.csv`, `table_4c_technique_tactic_label_distribution.csv`, `table_4d_log_source_tactic_obfuscation_cross_distribution.csv` | 소스·Technique·Tactic·난독화 분포 제시 |
| 13 | 실제 held-out 템플릿과 난독화 변형, template catalog | 조건 정의와 예시 제시 |
| 14 | run manifest | 모델 snapshot, 실행일, SDK, decoding, retry 기록 |
| 15 | GPT·Claude·Gemini 전체 4,800건 동일 평가 workflow | 세 모델 계열의 full-set 강건성 비교 |
| 16 | 480건×3 반복 workflow | 평균±SD 및 agreement 보고 |
| 19 | `table_4_full_pipeline_error_types.csv` | FN을 hard-gate 실패로 해석 |
| 20, 21 | `table_3_obfuscation_metrics.csv`, `table_4d_log_source_tactic_obfuscation_cross_distribution.csv`, `table_5b_obfuscation_label_source_distribution.csv` | 난독화별 분포와 공격 전용 N 명시 |
| 22, 23 | 상호 배타 stage + 비배타 condition 분리 | 우선순위, 자동 분류, count 합 검증 명시 |
| 24 | synthetic disclosure | 실제 SOC 분포 일반화 한계 명시 |
| 26 | `abstract_conclusion_update_values.csv` | 결론을 핵심 발견·한계·후속 연구로 압축 |
| 28 | 전체 소스·데이터·규칙·평가 스크립트 제공 | 공개 범위와 API 키 제외 사실 명시 |
| 29 | `intrusion` 이진 정의 고정 | 논문 용어를 ‘공격 이벤트/정상 이벤트/이진 침해판단’으로 통일 |
| 30 | 코드 경로는 순차 단계로 구현 | 그림에서 Validator→Sanity→Technique agreement→strict evidence gate를 구분 |

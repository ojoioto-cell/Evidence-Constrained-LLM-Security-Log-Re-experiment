# 논문 최소 수정 위치와 결과 파일 대응표

원본 논문을 고정 베이스로 사용한다. 수정 대상이 아닌 기존 검은색 본문, JDCS 구조, 문체와 절 순서는 유지한다. 새 실험 수치와 심사의견에 직접 연결된 위치만 수정·추가한다.

| 논문 위치 | 기준 결과 | 파일 |
|---|---|---|
| 국문 초록·영문 Abstract | OpenAI primary 4,800 | `abstract_conclusion_update_values.csv` |
| 표 1 전체 성능 | OpenAI primary 4,800 | `table_1_overall_metrics.csv` |
| 표 2 혼동행렬 | OpenAI primary 4,800 | `table_2_confusion_matrix.csv` |
| 표 3 난독화 성능 | OpenAI primary 4,800 | `table_3_obfuscation_metrics.csv` |
| 표 4c 라벨 분포 | 공통 데이터 | `table_4c_technique_tactic_label_distribution.csv` |
| 표 4d 교차 분포 | 공통 데이터 | `table_4d_log_source_tactic_obfuscation_cross_distribution.csv` |
| Full Pipeline 오류표 | OpenAI primary 4,800 | `table_4_full_pipeline_error_types.csv` |
| Technique별 P/R/F1/support | OpenAI primary 4,800 | `table_5a_per_technique_metrics.csv` |
| 반복 안정성 | OpenAI 480 × 3 | `table_8_stability_summary.csv` |
| GPT·Claude·Gemini 비교 | 각 4,800 | `table_9_model_comparison.csv` |
| 4-3 모델·API 설정 | 세 provider | 각 `table_4f_api_decoding_settings.csv` 및 run manifest |
| 결론 | OpenAI primary + 모델 비교 한 문장 | `final_results_upload.csv` |

모델 비교표는 주 표를 대체하지 않고 추가한다. 초록에 세 모델의 모든 수치를 나열하지 않는다. 결론에는 모델 계열에 따라 절대 성능 또는 제약 모듈 효과가 유지되었는지 한 문장으로만 보완한다.

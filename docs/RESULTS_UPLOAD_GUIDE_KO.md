# 결과 업로드 가이드

## 권장 업로드 파일

```text
results/results_upload_bundle.zip
```

이 ZIP은 다음을 포함한다.

- OpenAI 전체 4,800건 평가표와 manifest
- Claude 전체 4,800건 평가표와 manifest
- Gemini 전체 4,800건 평가표와 manifest
- 동일 전체 평가셋의 `table_9_model_comparison.csv`
- OpenAI 반복 안정성 결과
- `final_results_upload.csv`
- 데이터·규칙·평가 정책을 해석하기 위한 정적 표

기본 설정에서는 대용량 원시 `llm_outputs.jsonl`을 제외한다. 추가 감사가 필요하면 원시 파일을 별도로 보관하되 API 키와 `.env`는 절대 업로드하지 않는다.

## 단일 파일만 업로드할 때

```text
results/final_results_upload.csv
```

이 CSV는 `Provider` 열을 포함하며 OpenAI primary, Claude/Gemini full-set 결과, 모델 비교, 안정성, 데이터·평가 정책을 구분한다.

## 업로드 전 확인

1. `results/all_experiments_manifest.json`의 status가 `complete`인지 확인
2. 세 full run의 `inference_summary.json`에서 selected events가 4,800인지 확인
3. 세 evaluation manifest의 event_count가 4,800인지 확인
4. `table_9_model_comparison.csv`의 세 provider가 동일 scope `full_4800`인지 확인
5. `.env`, API 키, 개인 결제 정보가 ZIP에 없는지 확인

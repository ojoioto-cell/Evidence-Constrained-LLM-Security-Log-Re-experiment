# Offline tests

```bash
python -m unittest discover -s tests -v
```

테스트는 OpenAI·Anthropic·Gemini API를 호출하지 않으며 실험 성능을 생성하지 않는다. 다음 무결성만 확인한다.

- 데이터 수·분포·고유성
- 공개 입력의 재귀적 label leakage 차단
- 데이터 manifest 해시
- 세 provider adapter와 일괄 실행 entrypoint의 존재
- Anthropic `temperature`/`top_p` 호환성 정책
- Gemini `response_json_schema` 직렬화, 숫자 enum `[0, 1]` 보존, 로컬 Pydantic 재검증
- Validator, Sanity-Check, strict evidence matching
- 지표 계산과 오류 우선순위
- 결과 통합 CSV의 Provider 열

Gemini transport 테스트는 Google Gen AI SDK의 내부 요청 함수를 로컬 가짜 응답으로 대체하므로 네트워크와 API 키를 사용하지 않는다.

$ErrorActionPreference = "Stop"

Write-Host "[1/2] 패키지 검증 및 세 공급자 전체 재실험을 시작합니다."
Write-Host "완료된 이벤트는 자동으로 건너뛰므로 중단 후 동일 스크립트를 다시 실행할 수 있습니다."

python scripts/run_workflow.py all-providers --confirm

Write-Host "[2/2] 완료"
Write-Host "업로드 파일: results/results_upload_bundle.zip"
Write-Host "단일 CSV: results/final_results_upload.csv"

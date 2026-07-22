@echo off
setlocal
python scripts\run_workflow.py all-providers --confirm
if errorlevel 1 (
  echo.
  echo Experiment stopped with an error. Fix the issue and run this file again; completed events are resumed.
  exit /b 1
)
echo.
echo Complete: results\results_upload_bundle.zip
echo Complete: results\final_results_upload.csv
endlocal

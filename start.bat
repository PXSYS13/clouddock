@echo off
setlocal
cd /d "%~dp0"

if not exist "clouddock.exe" (
  echo [CloudDock] Building clouddock.exe...
  set CGO_ENABLED=0
  go build -trimpath -ldflags="-s -w" -o clouddock.exe ./cmd/clouddock
  if errorlevel 1 (
    echo [CloudDock] Build failed. Make sure Go 1.24+ is installed.
    pause
    exit /b 1
  )
)

echo [CloudDock] Starting Backup Control Center on http://127.0.0.1:8090
clouddock.exe %*
endlocal

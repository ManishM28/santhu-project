Set-Location "$PSScriptRoot/.."
$server=Start-Process .venv/Scripts/python.exe -WindowStyle Hidden -ArgumentList '-m uvicorn app.main:app --app-dir backend --port 18082 --no-access-log' -PassThru
try {npm.cmd --prefix frontend run dev} finally {Stop-Process -Id $server.Id -ErrorAction SilentlyContinue}

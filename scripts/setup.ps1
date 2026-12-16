Set-Location "$PSScriptRoot/.."
python -m venv .venv
.venv/Scripts/python -m pip install -r backend/requirements.txt
npm.cmd --prefix frontend ci

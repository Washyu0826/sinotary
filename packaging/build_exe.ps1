# 在 Windows 上打包 sinotary.exe（單一執行檔，不需要另外裝 Python）
# 用法：在 repo 根目錄執行 powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1
$ErrorActionPreference = "Stop"
python -m pip install --upgrade pip pyinstaller
python -m pip install .
pyinstaller --noconfirm --onefile --name sinotary `
  --add-data "sinotary\viewer.html;sinotary" `
  --add-data "sinotary\zk_verify.html;sinotary" `
  --add-data "sinotary\zkdata;sinotary\zkdata" `
  --add-data "demo\run_demo.py;demo" `
  --add-data "demo\mock_anthropic.py;demo" `
  --add-data "demo\fake_claude_session.py;demo" `
  --add-data "demo\collector.py;demo" `
  --add-data "demo\local_tsa.py;demo" `
  --add-data "demo\hackrf-amp;demo\hackrf-amp" `
  --hidden-import etw --hidden-import asn1crypto `
  --collect-submodules sinotary `
  --collect-submodules cryptography `
  --hidden-import shlex --hidden-import secrets --hidden-import uuid --hidden-import webbrowser `
  --hidden-import http.server --hidden-import urllib.error `
  packaging\sinotary_entry.py
.\dist\sinotary.exe --help
Write-Host "完成：dist\sinotary.exe"

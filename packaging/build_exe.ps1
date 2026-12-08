# 在 Windows 上打包 sinotary.exe（單一執行檔，不需要另外裝 Python）
# 用法：在 repo 根目錄執行 powershell -ExecutionPolicy Bypass -File packaging\build_exe.ps1
$ErrorActionPreference = "Stop"
python -m pip install --upgrade pip pyinstaller
python -m pip install .
pyinstaller --noconfirm --onefile --name sinotary `
  --add-data "sinotary\viewer.html;sinotary" `
  --add-data "sinotary\zk_verify.html;sinotary" `
  --add-data "sinotary\zkdata;sinotary\zkdata" `
  --hidden-import etw --hidden-import asn1crypto `
  --collect-submodules sinotary `
  packaging\sinotary_entry.py
.\dist\sinotary.exe --help
Write-Host "完成：dist\sinotary.exe"

# 在 AMD AUP Learning Cloud 架設「公司地端模型」

目標：在 AUP 的 GPU 環境跑開源模型（Qwen3-Coder-30B-A3B），前面放 SiNotary 地端閘道；
工程師筆電上的 SiNotary 代理把機密請求轉到這裡。

> 帳密只由操作的組員輸入，不要寫進任何檔案或 repo。用完一定要 **Stop my server**（平台按使用時間扣配額）。

## 0. 開環境
登入 `https://tpe.aupcloud.io/` → 選 **Code Server GPU Environment** → 選最長時長 → **Launch Server**。
開終端機（`Ctrl + ``）。所有檔案放在 `/home/jovyan`（會保留），不要放 `/ryzers/notebooks`。

## 1. 四項檢查（結果貼給開發者，記得遮掉 token）
```bash
rocm-smi; rocminfo | grep -i "marketing name"
curl -sI https://huggingface.co | head -1
curl -sI https://ollama.com | head -1
sudo -n true && echo "有 sudo" || echo "沒有 sudo"
df -h /home/jovyan
```

## 2. 推論伺服器（擇一）

### A. Ollama（不需要 sudo，推薦先試）
```bash
cd /home/jovyan && mkdir -p ollama ollama-models
curl -L https://ollama.com/download/ollama-linux-amd64.tgz -o ollama.tgz && tar -C ollama -xzf ollama.tgz
curl -L https://ollama.com/download/ollama-linux-amd64-rocm.tgz -o ollama-rocm.tgz && tar -C ollama -xzf ollama-rocm.tgz
export OLLAMA_MODELS=/home/jovyan/ollama-models
nohup ./ollama/bin/ollama serve > ollama.log 2>&1 &
./ollama/bin/ollama pull qwen3-coder:30b        # 約 19 GB，先讓它在背景下載
./ollama/bin/ollama run qwen3-coder:30b "用一句話介紹你自己"   # 確認 GPU 有在跑：另開終端機看 rocm-smi
```
Ollama 預設在 `127.0.0.1:11434`，原生支援 Anthropic Messages API（`/v1/messages`）。
GPU 沒被用到時（rocm-smi 看不到記憶體占用），貼 `ollama.log` 給開發者。

### B. AMD Lemonade（有 sudo 時）
照 Lemonade 官方 Ubuntu 安裝說明安裝後：
```bash
lemonade backends                 # 看支援 ROCm 還是 Vulkan
lemonade list | grep -i coder     # 找 Qwen3-Coder 的模型名稱
lemonade pull <模型名稱>
lemonade serve &                  # 預設埠 13305，支援 Anthropic API
```

## 3. SiNotary 地端閘道
```bash
pip install --user "git+https://github.com/<帳號>/sinotary"
~/.local/bin/sinotary onprem-gateway --backend http://127.0.0.1:11434 --port 8001 --model qwen3-coder:30b
#                                        ↑ Lemonade 用 http://127.0.0.1:13305
```
啟動時會印出 **閘道公鑰**，抄下來。它也會印出偵測到的 GPU 型號與 ROCm 版本。

## 4. 從筆電連過去
在 Code Server 的 **PORTS** 面板加入 8001，轉發網址是：
`https://tpe.aupcloud.io/user/<AUP 帳號>/proxy/8001/`

取得 token：平台隱藏了 `/hub/token` 頁面，改在 **AMD 伺服器的終端機** 執行 `echo $JUPYTERHUB_API_TOKEN`（32 字元）。
這個 token **伺服器重開就會換**，重開後要重新讀、重新設定。然後在 **筆電** 上：
```powershell
curl.exe -A "SiNotary/0.5.0" -H "Authorization: token <token>" https://tpe.aupcloud.io/user/<AUP帳號>/proxy/8001/sinotary/attest
```
（AUP 前面的 Cloudflare WAF 會擋 Python 預設 User-Agent；SiNotary 0.5.0 起所有地端請求都帶 `SiNotary/<版本>`，見 `SYSTEM_BOUNDARY.md` 第 8 節。）
看到 JSON（裡面有 `gpu`）就代表通了。接著設定環境變數並跑自我檢查：
```powershell
$env:SINOTARY_ONPREM_URL    = "https://tpe.aupcloud.io/user/<AUP帳號>/proxy/8001"
$env:SINOTARY_ONPREM_TOKEN  = "<token>"
$env:SINOTARY_ONPREM_PUBKEY = "<閘道公鑰>"
$env:SINOTARY_ONPREM_MODEL  = "qwen3-coder:30b"
sinotary doctor
```
`地端模型端點（AMD）` 那一項顯示 ✔ 就可以用真的 AMD 錄影了。

## 5. 收尾
回 JupyterHub 控制頁按 **Stop my server**。模型檔在 `/home/jovyan/ollama-models`，下次不用重新下載。

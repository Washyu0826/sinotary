# 在 AMD AUP Learning Cloud 架設「公司地端模型」

目標：在 AUP 的 GPU 環境跑開源模型（Qwen3-Coder-30B-A3B），前面放 SiNotary 地端閘道；
工程師筆電上的 SiNotary 代理把機密請求轉到這裡。

> 帳密只由操作的組員輸入，不要寫進任何檔案或 repo。用完一定要 **Stop my server**（平台按使用時間扣配額）。

**2026-12-10 實測可用的組合**：
- GPU：AMD Radeon AI PRO R9700（gfx1201，RDNA 4，32 GB），1 張。
- 推論：AMD Lemonade 建置的 **llama.cpp ROCm 版**（`lemonade-sdk/llamacpp-rocm` b1403，gfx120X），讀 Ollama 下載好的 GGUF（`qwen3-coder:30b`，Q4_K_M）。
- 實測數字：生成約 113 tokens/s，短句（13 個 token 輸入、22 個輸出）總耗時 0.32 秒；context 131072（KV 快取 q8_0）時，VRAM 用 25.5／34.2 GB。
- **Ollama 0.40.21 內建的 ROCm 在這張卡上不能用**：載入任何模型都 segfault（連 0.6B 也是），所以下面先講 llama.cpp。

## 0. 開環境
登入 AUP 平台 → 選 **Code Server GPU Environment** → 選最長時長 → **Launch Server**。
開終端機（`Ctrl + ``）。所有檔案放在 `/home/jovyan`（會保留），不要放 `/ryzers/notebooks`。

## 1. 檢查（結果貼給開發者，記得遮掉 token）
```bash
rocm-smi; rocminfo | grep -i "marketing name"
rocm-smi --showmeminfo vram
curl -sI https://huggingface.co | head -1
curl -sI https://github.com | head -1
sudo -n true && echo "有 sudo" || echo "沒有 sudo"
df -h /home/jovyan          # 模型約 19 GB，加上推論引擎，至少留 30 GB
```

## 2. 下載模型（用 Ollama 下載 GGUF）
Ollama 在 R9700 上跑不起來，但拿來**下載模型**沒問題。Ollama 的下載檔已經從 `.tgz` 改成 `.tar.zst`，舊網址會 404：
```bash
cd ~ && mkdir -p ollama ollama-models
curl -fL https://ollama.com/download/ollama-linux-amd64.tar.zst -o ollama.tar.zst
tar --zstd -C ollama -xf ollama.tar.zst          # 沒有 zstd：pip install --user zstandard，再用 Python 解壓
export OLLAMA_MODELS=~/ollama-models
nohup ./ollama/bin/ollama serve > ~/ollama.log 2>&1 &
./ollama/bin/ollama pull qwen3-coder:30b          # 約 19 GB
ls -lhS ~/ollama-models/blobs | head -3           # 最大的那個 sha256-… 檔就是模型權重（GGUF）
```
下載完可以停掉 `ollama serve`，後面不需要它。

## 3. 推論伺服器：llama.cpp ROCm 版（不需要 sudo）
1. 到 <https://github.com/lemonade-sdk/llamacpp-rocm/releases> 下載 b1403 的 Ubuntu、gfx120X 版本，解壓到 `~/llamacpp-rocm`。
   叢集的對外 IP 是很多人共用的，**GitHub API 很容易被限流**；遇到時直接從 releases **網頁**下載檔案，不要用 API 或腳本查最新版。
2. 寫一個啟動腳本 `~/start-llama.sh`。下面是**範例**，路徑和參數依實際情況調整；實測用的是 AUP 上的 `~/start-llama.sh`，以那份為準：
   ```bash
   #!/bin/bash
   MODEL=$(ls -S ~/ollama-models/blobs/sha256-* | head -1)   # Ollama 下載的 GGUF
   cd ~/llamacpp-rocm
   # KV 快取量化（q8_0）需要 flash attention；參數寫法依 llama.cpp 版本而定，見 ./llama-server --help
   nohup ./llama-server -m "$MODEL" --host 127.0.0.1 --port 11434 -c 131072 -ngl 99 \
     --cache-type-k q8_0 --cache-type-v q8_0 --jinja > ~/llama.log 2>&1 &
   ```
3. 啟動與確認：
   ```bash
   bash ~/start-llama.sh
   tail -f ~/llama.log                 # 等到開始監聽 11434
   rocm-smi --showmeminfo vram         # VRAM 有上來，才代表模型在 GPU 上
   ```
   llama-server 支援 Anthropic Messages API（`/v1/messages`），SiNotary 閘道直接轉給它。

**context 不要開太小。** Claude Code 的系統提示加工具說明就有好幾萬個 token，機密對話鎖定後又是整段送地端。
2026-12-10 錄影時開 `-c 65536`，Claude Code 讀完整張電路圖就顯示「Context limit reached」，連壓縮請求也送不進去；改成 131072（q8_0 KV 快取）後 VRAM 仍放得下。

### 其他選擇
- **Ollama**（別的 GPU 上可能可用）：照第 2 步裝好後 `OLLAMA_CONTEXT_LENGTH=131072 ollama serve`，預設也在 `127.0.0.1:11434`。
  在 R9700 上 0.40.21 版載入模型會 segfault；同一個容器裡 PyTorch（2.9.1+rocm7.13）能正常用 GPU，所以判斷是 Ollama 內建的 ROCm 和主機不合。
- **Lemonade Server**（有 sudo 時）：照官方 Ubuntu 安裝說明裝好後 `lemonade serve`，再把閘道的 `--backend` 指向它的埠。

## 4. SiNotary 地端閘道
```bash
pip install --user "git+https://github.com/Washyu0826/sinotary"
nohup ~/.local/bin/sinotary onprem-gateway --backend http://127.0.0.1:11434 --port 8001 \
  --runtime "llama.cpp ROCm b1403" > ~/gateway.log 2>&1 &
head ~/gateway.log
```
- 啟動時會印出**閘道公鑰**、偵測到的 GPU 與 VRAM。公鑰一律**複製貼上**，不要手抄（實測抄錯過一個字：數字 `0` 抄成字母 `O`，驗章全部失敗）。
- 容器裡通常沒有 `/opt/rocm/.info/version`，ROCm 版本會顯示「偵測不到」；`--runtime` 用來寫明推論引擎。兩者都只是**伺服器自己的聲明**，不是硬體證明。
- 金鑰存在 `~/.sinotary-gateway/gateway_key.pem`，閘道重開公鑰不變；這個檔案不要外流。

> **安全提醒：AUP 的埠轉發不會檢查 token。** 2026-12-10 實測不帶 token 也打得到閘道和模型，知道網址的人都能用這台地端模型
> （見 `SYSTEM_BOUNDARY.md` 第 5 節第 14 項）。網址不要公開，用完就停掉閘道。

## 5. 從筆電連過去
在 Code Server 的 **PORTS** 面板加入 8001，轉發網址是：
`https://<AUP 主機>/user/<AUP 帳號>/proxy/8001/`

取得 token：平台隱藏了 `/hub/token` 頁面，改在 **AMD 伺服器的終端機** 執行 `echo $JUPYTERHUB_API_TOKEN`（32 字元）。
這個 token **伺服器重開就會換**，重開後要重新讀、重新設定。然後在 **筆電** 上：
```powershell
curl.exe -A "SiNotary/0.5.0" -H "Authorization: token <token>" https://<AUP 主機>/user/<AUP 帳號>/proxy/8001/sinotary/attest
```
（AUP 前面的 Cloudflare WAF 會擋 Python 預設 User-Agent；SiNotary 0.5.0 起所有地端請求都帶 `SiNotary/<版本>`，見 `SYSTEM_BOUNDARY.md` 第 8 節。）
看到 JSON（裡面有 `gpu`）就代表通了。接著設定環境變數並跑自我檢查。token 只放環境變數，不要寫進檔案：
```powershell
$env:SINOTARY_ONPREM_URL    = "https://<AUP 主機>/user/<AUP 帳號>/proxy/8001"
$env:SINOTARY_ONPREM_TOKEN  = "<token>"
$env:SINOTARY_ONPREM_PUBKEY = "<閘道公鑰>"
$env:SINOTARY_ONPREM_MODEL  = "qwen3-coder:30b"
$env:SINOTARY_ONPREM_CTX    = "131072"      # 選用：地端的 context 大小，預設 131072
sinotary doctor
```
- `地端模型端點（AMD）` 那一項要顯示 ✔，而且要寫「閘道公鑰與釘選一致」。公鑰不同時 doctor 會列出兩把的指紋。
- 設好環境變數後，在**新的專案資料夾**執行 `sinotary init`（或 `sinotary up`）。設了 `SINOTARY_ONPREM_URL` 時，init 會在
  `.claude/settings.json` 寫入 `CLAUDE_CODE_AUTO_COMPACT_WINDOW`（= `SINOTARY_ONPREM_CTX`）與 `CLAUDE_AUTOCOMPACT_PCT_OVERRIDE=60`，
  讓 Claude Code 提早壓縮對話，壓縮請求本身才放得進地端。這兩個變數名稱是從 Claude Code 執行檔裡找到的，**效果還沒在真機錄影確認**。
- `sinotary demo`、`demo\run_demo.py` 和 `sinotary up` 不要同時跑：它們用同一組本機埠（新版示範遇到埠被占用會直接停下）。

## 6. 收尾
```bash
pkill -f onprem-gateway; pkill -f llama-server
```
回 JupyterHub 控制頁按 **Stop my server**。模型檔在 `~/ollama-models`，下次不用重新下載。

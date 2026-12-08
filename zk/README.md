# zk/：零知識證明的金鑰與電路產物

| 檔案 | 用途 |
|---|---|
| `eco_scope.wasm` | 見證產生器（由 `sinotary/zkdata/eco_scope.circom` 編譯） |
| `eco_scope.zkey` | Groth16 證明金鑰（約 67 MB） |
| `verification_key.json` | 驗證金鑰（和 `sinotary/zkdata/verification_key.json` 相同） |

SiNotary 依序在這些地方找金鑰：環境變數 `SINOTARY_ZK_DIR` → repo 的 `zk/` → `~/.sinotary/zk`。
用 `sinotary.exe` 時，把 release 附的三個檔案放到 `%USERPROFILE%\.sinotary\zk`。

## 這是示範用的 trusted setup

這組金鑰由**單一參與者在開發機上**產生（Powers of Tau 2^16＋一次 phase 2 貢獻）。
Groth16 的安全性要求至少一位參與者誠實地丟掉隨機數；只有一位參與者時，產生者理論上可以偽造證明。
黑客松示範可以用，**正式使用前必須重做**：用公開的 Perpetual Powers of Tau，並讓驗證方（客戶）參與 phase 2。

## 重新產生

```bash
npm install circom2 snarkjs circomlib
npx circom2 sinotary/zkdata/eco_scope.circom --r1cs --wasm --O2 -l node_modules -o build
npx snarkjs powersoftau new bn128 16 pot_0.ptau
npx snarkjs powersoftau contribute pot_0.ptau pot_1.ptau --name="you"
npx snarkjs powersoftau prepare phase2 pot_1.ptau pot_final.ptau        # 兩核心約 25 分鐘
npx snarkjs groth16 setup build/eco_scope.r1cs pot_final.ptau eco_0.zkey
npx snarkjs zkey contribute eco_0.zkey eco_scope.zkey --name="you"
npx snarkjs zkey export verificationkey eco_scope.zkey verification_key.json
# 把 eco_scope.zkey、build/eco_scope_js/eco_scope.wasm、verification_key.json 放回 zk/，
# verification_key.json 另外複製一份到 sinotary/zkdata/
```

## 授權（請注意）

SiNotary 本體是 Apache-2.0，但零知識證明這一塊用到 GPL-3.0 的元件：

- [snarkjs](https://github.com/iden3/snarkjs) 0.7.6（GPL-3.0）：`sinotary/zkdata/snarkjs.min.js`（原樣）、
  `sinotary/zkdata/zk_runner.cjs`（我們的小程式＋snarkjs 打包成單檔）。
- [circomlib](https://github.com/iden3/circomlib) 2.0.5（GPL-3.0）：`eco_scope.circom` 引用它的 Poseidon 與 Num2Bits，
  編譯出的 `eco_scope.wasm` 含有它的程式；`poseidon_constants.json` 取自 circomlibjs。

因此 `sinotary/zkdata/` 與 `zk/` 裡的這些檔案以 GPL-3.0 散布；內嵌了驗證器的報告 HTML 與客戶驗證頁也含有 GPL-3.0 程式。
Python 端只透過子程序呼叫 `zk_runner.cjs`。如果你的散布方式不能接受 GPL-3.0，可以移除這兩個資料夾（其他功能不受影響），
或改用其他授權的證明系統重寫這一塊。這不是法律意見，商用前請找律師確認。

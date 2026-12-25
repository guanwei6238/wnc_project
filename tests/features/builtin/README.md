# tests/features/builtin — 內建特徵和範例程式的輸出相同

> 2026-12-13：這裡量的內建特徵（`builtin_features`）和 feature spec 的直譯程式（B）已從 wnc-gw 移除（DECISIONS.md §25、§26），要重跑請用 commit `0425683`。

`builtin_features`（`security_gateway/DECISIONS.md` §25）的每個輸出，和它來源的範例程式（`../examples`，當成 `[[features]]` 掛在 tc-ingress）用 `wnc-gw features test` 跑同一個 pcap，逐筆比較。

標記：〔已驗證〕在 Docker 跑過、有數字；〔推論〕沒有驗證。

## 怎麼比

- 內建特徵沒有 pcap 時間的路徑（DECISIONS §25），兩邊都讀 `bpf_ktime_get_ns()`，所以時間相關的欄位每次跑都不同。`compare3.py` 把**範例跑兩次**之間值的分布（不看順序，hash map 的讀出順序每次可能不同）不同的欄位當成跟時間有關、不比；其他欄位和筆數要完全相同（multiset）。`ts_ms`、`feature` 不比。
- timewindow 的 kind 5（到上一個封包的間隔落在哪個 bucket）連筆數都跟時間有關（範例自己兩次跑是 35,495 和 35,498 筆），`--drop-kind5` 不比這種記錄，和 `../incore/align_docker.sh` 相同。
- 被當成跟時間有關、沒比的欄位，這次程式只拿掉了讀 pcap 時間的分支，算法本身沒有改〔推論〕；它們和官方 CSV／conn.log 的對齊是範例做的（`../examples/README.md`，用 pcap 時間）。

```sh
cd docker && bash up.sh                                  # routed testbed，wnc-gw 是 security_gateway 的 debug 版
bash tests/features/builtin/align_docker.sh [feature...] # 預設 7 種；輸出 ~/datasets/feature_align/builtin/
```

前提：`../examples` 的四個程式都編好（各自 README 的編法；window 在 main 上 2026-12-12 第一次編）、`~/datasets/throughput/pcaps_cic/`、IoT-23 的 CTU-IoT-Malware-Capture-8-1。

## 結果（2026-12-12，筆電 kernel 7.0）〔已驗證〕

每個 feature 的設定只開它自己的輸出：

| 輸出 | pcap | 筆數（範例＝內建） | 沒比的欄位 | 結果 |
|---|---|---|---|---|
| perpacket | C17_Benign | 198,361 | `ts_ns`、`ipd_ns`、`ipd_s` | 相同 |
| firstn | C17_Benign | 48,799 | — | 相同 |
| ladder | C17_Benign | 31,693 | `ipd_min_ns`、`ipd_min_us` | 相同 |
| timewindow | C17_Portscan | 33,667（kind ≠ 5） | — | 相同 |
| window／window_partial | C17_Benign | 19,932／1 | iat、時間範圍、rate 等 9／6 個 | 相同 |
| flowend_ended／open／lost | C17_Benign | 8,392／11,185／0 | 時間戳記、IAT、duration、速率等 30 個 | 相同 |
| flowend_ended／open／lost | IoT-23 8-1 | 0／2,064／0 | 同上 | 相同 |
| connend_ended／conns／stats | C17_Benign | 4,848／11,287／4 | 時間戳記、duration、deadline 等 7／10 個 | 相同 |
| connend_ended／conns／stats | IoT-23 8-1 | 0／2,064／2 | 同上 7 個 | 相同 |

12 個輸出全開（共用 map 的路徑：perpacket 把間隔交給 timewindow、firstn 用 ladder 的封包數）再跑一次 perpacket、firstn、ladder、timewindow：筆數和不跟時間有關的欄位都和範例相同。

原始資料 `~/datasets/feature_align/builtin/`（`summary.txt`，sha256 在 `SHA256SUMS`）。

## Pi 真的流量：內建對分開掛（batch W，2026-12-12）

`pi/feat_run.sh`（branch 的 batch X harness 改的：工作負載換成下面幾種、wnc-gw 是 main 的 release、內建的設定經 `pi/wnc-gw-builtin` 把 `builtin_features` 插到 planb 的 setting.toml 最前面），`pi/summary.py`（同上）。Pi 4 Model B 4 GB、鎖 1000 MHz、ids、bridge／routed × C17_Benign／S_m60 × 2 輪，每點同一輪減 T。08:09–10:45 UTC，332 點，全部 throttled 0x0、沒有 swap、tmpfs 一層、沒有 G 系列的錯誤〔已驗證〕。原始資料 `~/datasets/throughput/builtin/`（`batchW.{kvl,log}`、`batchW_stats.kvl`、`run_w.sh`，sha256 在 `SHA256SUMS`）。

- T：沒有特徵。S9／B9：同樣 9 個輸出（perpacket、firstn、ladder、timewindow、window、flowend ended＋open、connend ended＋conns），S9 是分開的程式掛 tc-egress、每個特徵一個 ELF（分開掛做到最好的情況，`../incore` E7 補），B9 是 `builtin_features`。SFL／BFL：firstn＋ladder。SPT／BPT：perpacket＋timewindow。定義檔兩邊都用 `../examples` 現在的版本。

**內建 − 分開（µs／封包，括號是兩輪）**〔已量〕

| | bridge C17 | bridge S_m60 | routed C17 | routed S_m60 |
|---|---|---|---|---|
| 9 個輸出 @50k | −0.96（−0.92／−0.99） | −1.45（−1.49／−1.41） | −1.21（−1.03／−1.40） | −2.36（−3.06／−1.67） |
| 9 個輸出 @20k | −1.65（−2.87／−0.44） | −1.26（−1.56／−0.97） | −2.91（−2.80／−3.02） | −2.36（−2.43／−2.28） |
| firstn＋ladder @50k | −0.46（−0.56／−0.37） | −0.33（−0.32／−0.33） | −0.20（−0.14／−0.26） | −0.43（−0.43／−0.43） |
| perpacket＋timewindow @50k | −0.20（−0.25／−0.15） | −0.74（−0.63／−0.85） | −1.33（−0.63／−2.03） | −0.97（−0.46／−1.49） |

- 9 個輸出：每一格、每一輪都是內建比較省，50 kpps 少 0.96–2.36 µs，是 9 個輸出本身成本（S9 − T：+22.5…+29.5）的 3–10%。容量 B9 ≥ S9：routed S_m60 80 對 50 kpps（兩輪），其他相同。
- firstn＋ladder：8 輪全部是內建比較省（−0.14…−0.56），是這兩個特徵成本（+1.1…+2.7）的 10–40%。E9 的 test_run 是 eBPF 每封包少 0.12 µs，整台少得比 eBPF 本身多，多的部分在哪裡沒查。
- perpacket＋timewindow：50 kpps 8 輪都是內建比較省；20 kpps 的 bridge S_m60 兩輪都是內建比較貴（+0.63），其他 20 kpps 是省。
- 和 batch X（branch 的 in-core 對分開，量不出差別）不同的地方：兩邊掛在 tc-egress 的程式一樣是 7 支（batch X 時四種特徵同一個 ELF，但也是各載入一次）。這次的差別是內建有共用 map、connend 換成拆開的版本、核心用 v3 編，分開那邊改成每個特徵一個 ELF，定義檔也換成現在的版本（connend 的 conns 有 expire）。差異各來自哪一項這次沒有拆，下一節（batch Y）拆了。S_m60 時 wnc-gw 本身的 CPU 也是內建比較少（bridge 15.43 對 14.57、routed 16.71 對 15.33 µs），兩邊讀的 map 和定義檔一樣，原因沒查。
- 輸出筆數：C17 兩邊跑的速率相同，每千個封包的 firstn、window 筆數差 1–3%，ring 都沒有滿（`last_drops` 0）。perpacket、timewindow 的筆數不能比（64 MiB 輪替、harness 每點刪 `.jsonl.1`，只數到最後一段）；S_m60 有幾輪兩邊跑的速率不同（routed 時 B9 多一個 120 kpps 的點）。B9 在 routed C17 的 perpacket 有 0.25–0.4% 的 seq 缺漏（S9 0），沒查。

## Pi 真的流量：差別從哪裡來、其他條件（batch Y／Ys／Zu／Zt／V／Zn／Zns／Zi，2026-12-12～13）

harness 同 batch W（`pi/feat_run.sh`），分析用 `pi/night.py`（`python3 -I night.py [--rates 5000,10000,20000] <kvl> <stats kvl>`，輸出存在原始資料的 `analysis/`）。排程 `run_night.sh`（Y→Ys→Zu→Zt→V，12/12 11:12–21:27 UTC）、`run_night2.sh`（Zn→Zns，21:27–22:48 UTC）、`run_night3.sh`（Zi，22:50–23:30 UTC）。每批 2 輪、每點同一輪減 T；全部的點 throttled 0x0、沒有 swap、tmpfs 一層，log 沒有 `start failed`、G 系列的代碼〔已驗證〕。原始資料 `~/datasets/throughput/builtin/`（`batch<名稱>.{kvl,log}`、`batch<名稱>_stats.kvl`，sha256 在 `SHA256SUMS`）。

多出來的工作負載：
- **N9**：和 B9 一樣編在核心程式裡、同樣 9 個輸出，但**不共用 map**（`pi/noshare.patch`：perpacket、timewindow 各自查 `LAST`，firstn 自己數封包）。S9→N9 只差「放進核心程式」，N9→B9 只差「共用 map」。NFL、NPT 是兩組小的。
- **S9I**（batch Zi）：S9 的 7 支程式改掛 `tc-ingress`（排在核心程式後面）。只有沒有信任時它才看得到每個封包（信任的封包已經被核心程式 redirect）。S9→S9I 只差掛點，S9I→N9 只差「放進核心程式」。
- **S\<f\>／B\<f\>**（batch V）：7 種特徵各自單獨開（pp perpacket、fn firstn、ld ladder、tw timewindow、wn window、fl flowend 的 ended＋open、ce connend 的 ended＋conns）。

| batch | 工作負載 | 條件 | 點數 |
|---|---|---|---|
| Y | T S9 B9 N9 SFL BFL NFL SPT BPT NPT | bridge／routed × C17_Benign／S_m60，全部信任 | 469 |
| Ys | T S9 B9 N9 | 同 Y，`BPFSTATS=1`（kernel 記每支 eBPF 程式的執行時間和次數） | 162 |
| Zt | T S9 B9 | bridge／routed × C17_FTP-Patator／I23_Benign_Final，全部信任 | 137 |
| Zu | T S9 B9 | bridge／routed × C17_Benign／C17_FTP-Patator，**沒有信任**（完整流量含 SYN／FIN，全部送 Suricata），5／10／20 kpps | 72 |
| V | T ＋ 7 種特徵各 S／B | bridge × C17_Benign／S_m60，全部信任 | 409 |
| Zn | T S9 N9 B9 | bridge／routed × C17_Benign，沒有信任，5／10／20 kpps | 48 |
| Zns | T S9 N9 B9 | 同 Zn，`BPFSTATS=1` | 48 |
| Zi | S9 S9I N9 B9 | 同 Zn | 48 |

### 9 個輸出：內建 − 分開（有信任，batch Y、Zt）〔已量〕

µs／封包，括號是兩輪。

| | bridge C17_Benign | bridge S_m60 | routed C17_Benign | routed S_m60 |
|---|---|---|---|---|
| @20k | −0.73（−0.59／−0.88） | −1.95（−1.97／−1.92） | −1.22（−1.91／−0.52） | −2.55（−2.67／−2.43） |
| @50k | −1.88（−2.54／−1.22） | −1.70（−1.29／−2.10） | −0.59（−0.89／−0.29） | −1.91（−1.03／−2.80） |

| | bridge C17_FTP-Patator | bridge I23_Benign_Final | routed C17_FTP-Patator | routed I23_Benign_Final |
|---|---|---|---|---|
| @20k | −1.26（−1.90／−0.61） | −0.16（−3.92／+3.61） | −2.21（−2.85／−1.56） | −4.72（−7.63／−1.81） |
| @50k | −0.91（−0.99／−0.82） | −1.34（−2.38／−0.30） | −0.82（−0.88／−0.75） | S9 在 50k 丟超過 0.1%，沒有值 |

- batch Y 重現 batch W：16 個單輪值都是內建比較省（−0.29…−2.80），是 9 個輸出本身成本（S9 − T：20k +25.4…+54.3、50k +22.6…+30.2）的 1–10%（20k 的 bridge C17_Benign 是 1.3%）。
- 其他切片（Zt）：C17_FTP-Patator 8 個單輪值都是負的；I23_Benign_Final 6 個裡 5 個負、bridge 20k 兩輪正負相反（−3.92／+3.61），這個切片的雜訊比差距大（routed 時 T 的容量兩輪是 50／100 kpps）。
- 容量（kpps，兩輪）：內建不比分開低。Y：bridge S_m60 S9 50／80、B9 80／80；routed S_m60 S9 50／50、B9 80／80；C17_Benign 都是 50／50。Zt：routed C17_FTP-Patator S9 50／50、B9 80／80；routed I23_Benign_Final S9 20／20、B9 20／50；bridge 相同。速率點間隔大（20、50、80…），只有 2 輪。
- 9 個輸出的成本大部分在 user space：batch Ys 的 bridge C17_Benign 20k：S9 比 T 多 56.9 µs，其中 wnc-gw 程序自己多 36.0 µs（讀 map、寫 JSONL），eBPF 多 13.3 µs。

### 拆開：放進核心程式、共用 map（batch Y）〔已量〕

| 9 個輸出 | bridge C17_Benign | bridge S_m60 | routed C17_Benign | routed S_m60 |
|---|---|---|---|---|
| N9 − S9（放進核心程式）@20k | −0.30（+0.07／−0.66） | −1.14（−1.66／−0.61） | +0.81（−0.44／+2.06） | −0.58（−1.01／−0.15） |
| N9 − S9 @50k | −0.96（−1.84／−0.08） | −0.99（−1.06／−0.93） | +0.22（+0.07／+0.37） | −1.39（−1.44／−1.34） |
| B9 − N9（共用 map）@20k | −0.44（−0.66／−0.22） | −0.81（−0.31／−1.31） | −2.02（−1.47／−2.58） | −1.97（−1.66／−2.28） |
| B9 − N9 @50k | −0.92（−0.70／−1.14） | −0.70（−0.23／−1.17） | −0.81（−0.96／−0.66） | −0.53（+0.41／−1.46） |

- **共用 map**：16 個單輪值 15 個是負的（−0.22…−2.58）。**只放進核心程式**：16 個裡 12 個負，routed C17_Benign 4 個裡 3 個是正的（−0.44…+2.06）。有信任時穩定的那一部分來自共用 map，和 12/05 batch X（沒有共用 map 的原型對分開，量不出差別）一致。
- 兩組小的：firstn＋ladder B − S 兩輪平均 +0.04…−0.73（16 個單輪值 15 個負，+0.14…−0.77），其中共用（B − N）0.00…−0.46；perpacket＋timewindow B − S 兩輪平均 +0.15…−1.67，單輪正負都有（+0.68…−3.13）（20k bridge 兩輪 −2.52／+0.59），量不準。
- map 的記憶體（memlock，MB）：T 5.8；C17_Benign 時 S9 198.4、N9 198.0、B9 186.9（共用少 11.1）；S_m60 195.9、195.5、184.5；firstn＋ladder 30.6／30.8／25.0；perpacket＋timewindow 40.7／40.8／35.6。
- 筆數：firstn 每個工作負載相同（C17_Benign 25,395–25,400，S_m60 295–300）。各工作負載整次 sweep 的封包總數不同（容量搜尋停的點不同），其他輸出的總筆數不能直接比。routed C17_Benign 時 S9 的 perpacket 筆數比核心程式的封包數少約 0.1%（1,914,495 對 1,916,344），B9、N9 相等；tc-egress 看不到沒被轉送的封包〔推論，沒有驗證〕。

### eBPF 的執行時間（batch Ys）〔已量〕

kernel 的 `bpf_stats`：每支程式的 `run_time_ns` 總和 ÷ 封包數（µs／封包，兩輪平均；20k／50k）。開著計時本身有成本，這一批的整台 CPU 不能和 batch Y 比。

| | bridge C17_Benign | bridge S_m60 | routed C17_Benign | routed S_m60 |
|---|---|---|---|---|
| T | 1.01／1.05 | 0.65／0.65 | 1.40／1.40 | 0.86／0.85 |
| S9 | 14.28／12.56 | 7.65／7.54 | 14.67／12.83 | 8.29／8.10 |
| N9 | 12.94／11.51 | 6.61／6.46 | 13.61／12.07 | 7.22／6.99 |
| B9 | 12.27／10.84 | 6.30／6.10 | 12.96／11.46 | 6.82／6.67 |
| B9 − N9 | −0.67／−0.67 | −0.31／−0.36 | −0.65／−0.61 | −0.40／−0.32 |
| N9 − S9 | −1.34／−1.05 | −1.05／−1.08 | −1.07／−0.75 | −1.07／−1.11 |

- 每個封包執行幾次程式：S9 7.99 次（核心程式 1 次＋tc-egress 7 支），N9、B9、T 1.00 次。
- **共用 map（B9 − N9）**：16 個單輪值都是負的（−0.21…−0.77）。兩邊執行次數相同，這個差是乾淨的。C17_Benign（5,079 條 connection）省 0.6–0.7 µs，S_m60（59 條）省 0.3–0.4 µs。
- **放進核心程式（N9 − S9）**：eBPF 時間少 0.75–1.34 µs，但 S9 每個封包多被計時 7 次，計時本身算在 `run_time_ns` 裡。S_m60 時 T 的核心程式每次 0.65（bridge）、0.86 µs（routed），test_run 量同一支、信任的封包是 0.48、0.59 µs（DECISIONS §25），差 0.17–0.27 µs 當成每次計時的成本，7 次約 1.2–1.9 µs，和這個差同一個大小：**這一批分不出「放進核心程式」本身省多少**〔推論〕。真正的差看沒開計時的 batch Y（上一節）。
- 開計時時整台的差（B9 − S9 −0.61…−5.91）被放大，不能引用。

### 每種特徵單獨（batch V）〔已量〕

內建 − 分開，µs／封包，兩輪平均（20k／50k）。括號是那種特徵本身的成本（S − T，20k）。

| 特徵 | bridge C17_Benign | bridge S_m60 |
|---|---|---|
| perpacket | −0.62／−0.17（+32.4） | −0.53／−1.06（+12.1） |
| firstn | −0.30／−0.11（+0.9） | −0.28／−0.24（+0.3） |
| ladder | −0.36／−0.08（+2.9） | −0.26／−0.01（+0.5） |
| timewindow | −0.18／−0.04（+3.6） | −0.10／−0.10（+0.9） |
| window | −0.59／−0.35（+9.4） | +0.21／−0.99（+6.9） |
| flowend（ended＋open） | −0.81／−0.65（+15.9） | −0.33／−0.22（+1.3） |
| connend（ended＋conns） | −0.04／−0.20（+3.1） | −0.28／−0.26（+0.9） |

- 28 個平均值 27 個是負的，56 個單輪值 47 個負、6 個正、3 個 0（−2.13…+0.81）。每種特徵單獨開時，內建沒有比分開貴；差都在 1.1 µs 以內，C17_Benign 的 timewindow、flowend 和 50k 的 ladder 單輪正負都有。單獨開沒有 map 可以共用，這裡的差只來自「放進核心程式」（少進一次 tc-egress 的程式；兩邊 parse header 的次數相同，內建的每種特徵各自 parse）〔推論〕。
- 記憶體：單獨開時內建多 0.1–0.5 MB（例如 perpacket 15.6 對 15.3、timewindow 31.4 對 31.3）：沒開的特徵的 map 縮到最小之後還在（ring buffer 每個 64 KiB）。
- 容量相同或內建高一格（S_m60 window 120／120 對 150／150、firstn 180／150 對 180／180；C17_Benign timewindow 50／50 對 50／80）。

### 沒有信任（batch Zu、Zn、Zns、Zi）〔已量〕

`KIND=gw`（切片的完整流量，含 SYN／FIN／RST）、`NOTRUST=1`（不信任任何 connection：每個封包都交回 kernel、複本送 Suricata）、5／10／20 kpps。T 本身是 79–114 µs／封包（有信任時 10–41）；9 個輸出的成本（S9 − T）是 +61…+121 µs，速率越低越貴（wnc-gw 每秒固定要讀 map，分攤的封包少）。

routed C17_Benign 的每一點、每種工作負載（含 T）都少收 372–377 個封包（0.235%），超過 `night.py` 的 0.1% 條件所以不列；下面的值用 `pi/nopass.py`（不看這個條件）算，輸出在 `analysis/*_nopass.txt`。少收的原因還沒查（wnc-gw 的 log 在 routed 時有 conntrack `insert_failed` 的警告 M002，可能相關〔沒有驗證〕）。20 kpps 有 17 個點 Suricata 漏收 0.5–2.6% 的複本（S022；各工作負載都有），其他點是 0。

**內建 − 分開（B9 − S9）**，µs／封包，括號是兩輪：

| | batch | @5k | @10k | @20k |
|---|---|---|---|---|
| bridge C17_Benign | Zu | −9.73（−8.69／−10.77） | −4.94（−6.36／−3.53） | −3.02（−3.08／−2.96） |
| | Zn | −6.66（−6.47／−6.85） | −5.75（−5.53／−5.96） | −2.80（−2.39／−3.21） |
| | Zi | −5.76（−3.88／−7.63） | −3.17（−2.76／−3.59） | −1.28（−0.43／−2.14） |
| bridge C17_FTP-Patator | Zu | −4.47（−4.98／−3.97） | −5.97（−5.65／−6.29） | −2.42（−1.88／−2.97） |
| routed C17_Benign | Zu | −15.55（−15.52／−15.59） | −11.80（−12.05／−11.55） | −8.87（−8.21／−9.53） |
| | Zn | −15.15（−15.91／−14.39） | −11.23（−11.43／−11.04） | −8.11（−8.52／−7.70） |
| | Zi | −14.23（−14.32／−14.14） | −9.75（−10.73／−8.78） | −7.48（−8.89／−6.06） |
| routed C17_FTP-Patator | Zu | −16.00（−16.00／−16.00） | −10.47（−10.74／−10.20） | −6.56（−6.42／−6.69） |

- 三批、48 個單輪值都是內建比較省（−0.43…−16.00）。佔 9 個輸出成本的比例（Zu）：bridge 4–8%，routed 11–18%。比有信任時（0.3–3 µs）大，routed 尤其大。

**拆開**（C17_Benign；Zn、Zi 沒有開計時）：

| | batch | bridge @5k／10k／20k | routed @5k／10k／20k |
|---|---|---|---|
| S9I − S9（掛點：tc-ingress − tc-egress） | Zi | −5.75／+2.17／+1.01 | −12.84／−8.78／−5.23 |
| N9 − S9I（放進核心程式，掛點相同） | Zi | +0.62／−3.74／−1.28 | +1.83／−1.29／−1.05 |
| N9 − S9（上面兩項合計） | Zn | −4.01／−2.95／−0.72 | −13.35／−9.16／−6.75 |
| | Zi | −5.13／−1.56／−0.28 | −11.02／−10.07／−6.28 |
| B9 − N9（共用 map） | Zn | −2.65／−2.80／−2.08 | −1.80／−2.08／−1.36 |
| | Zi | −0.63／−1.61／−1.00 | −3.22／+0.31／−1.20 |

- **掛點**：routed 時，分開的程式從 tc-egress 改掛 tc-ingress 就少 5.2–12.8 µs（6 個單輪值都是負的，−4.73…−13.26），接近 routed 時內建對分開的全部差距。bridge 時不一致（5k 兩輪 −6.30／−5.19，10k 兩輪 +1.96／+2.39，20k +2.20／−0.19），分不出來。沒被信任的封包為什麼在 tc-egress 算比較貴，還沒查。
- **放進核心程式**（掛點相同，N9 − S9I）：12 個單輪值 9 負 3 正（−4.34…+2.89），和有信任時一樣沒有穩定的差。
- **共用 map**：Zn 12 個單輪值都是負的（−1.13…−3.52），Zi 12 個裡 10 個負（−4.79…+1.07）；和有信任時（batch Y：+0.4…−2.6）同一個大小。
- 所以沒有信任時內建省得比較多，主要不是「在同一支程式裡」造成的，而是**內建在 ingress 算、分開的程式為了看得到信任的封包只能掛 tc-egress**（掛 tc-ingress 排在核心程式後面看不到信任的封包、排前面能繞過核心程式）。有信任時封包由核心程式直接 redirect 到另一個 port 的 egress，兩個位置的差別就沒有了〔推論：和 batch Y 的 N9 − S9 沒有穩定的差一致；沒有另外做實驗〕。
- eBPF 執行時間（Zns，µs／封包，5k／10k／20k）：bridge T 0.89／0.86／0.87、S9 19.27／17.86／17.62、N9 18.53／17.25／17.10、B9 17.55／16.56／16.33；routed T 0.82／0.79／0.78、S9 18.47／17.10／16.79、N9 16.51／15.36／15.16、B9 15.91／14.73／14.48。共用 map（B9 − N9）兩輪平均 −0.60…−0.97，12 個單輪值都是負的（−0.29…−1.03）。N9 − S9 是 bridge −0.53…−0.75、routed −1.63…−1.96，同樣含 S9 多 7 次計時的成本（上一節），不能當成放進核心程式省的量。開計時那一批整台的 B9 − N9 被蓋過（bridge +0.79／−0.53／−0.50），不引用。
- gw、Suricata worker 的執行時間（`nopass.py` 的 gw、sur_w）在 Pi 的 kernel（沒有 `CONFIG_IRQ_TIME_ACCOUNTING`）會包含打斷它們的 softirq 時間，所以差值落在哪一欄不能當成「誰省的」；只有整台的值（經過時間 − idle）是乾淨的。
- 記憶體同有信任時：S9 198.2、S9I 198.2、N9 197.8、B9 186.8 MB。
- 筆數：S9I 的 perpacket 筆數和核心程式的封包數相同（routed 673,963 對 673,964）；S9（tc-egress）在 routed 少約 0.2%（671,073 對 672,497），看不到轉送前被丟的封包。

## Pi 真的流量：feature spec（batch SPa／SPu／SGa／SGu，2026-12-13）〔已量〕

同樣三種特徵（perpacket＋firstn＋timewindow）：T 沒有特徵、B3 手寫內建、P3 同樣三種寫成 feature spec（`builtin_features/*/spec.json`）。SPa／SPu 的 P3 由直譯程式（B）跑，SGa／SGu 的 P3 由 wnc-gw 產生的指令（A）跑；兩批都各自重跑 T、B3 當同一天的對照。跑法 `~/datasets/throughput/builtin/run_spec.sh`、`run_spec_gen.sh`（a：每條 flow 都信任，bridge／routed × C17_Benign／S_m60，2 輪；u：都不信任，C17_Benign，5／10／20 kpps，2 輪），分析 `pi/spec_batch.py <kvl> [--all]`。整台 Pi 每個封包 µs，P3 − B3（各點 2 輪平均）：

| | 有信任（a） | 沒有信任（u） | 能撐的流量（≤ 0.1%，kpps） |
|---|---|---|---|
| B（SPa／SPu） | +7.1…+20.4 | +11.3…+17.4 | 四種情境都是 50（手寫 50–100） |
| A（SGa／SGu） | −2.7…+2.2（多數 +0.4…+1.8） | +0.3…+2.0 | bridge C17 50／50（手寫 80／50）、bridge S_m60 120／100（手寫 120／120），routed 兩份和手寫相同 |

- A 的單輪從 −2.9 到 +2.8，同一點兩輪常差 1 µs 以上，所以只能說和手寫差在 ±2 µs 內；B 的差距是 A 的 5–10 倍。
- SPa／SPu 的 B 是 compile 加上「相同的 state 只算一次」之前的版本（SGa／SGu 的 A 有這個改動）。
- `routed` 沒有信任時每點都少收超過 0.1%（固定約 375 個封包，上面「沒有信任」一節同一件事），照樣列出（`--all`）。
- `BPF_PROG_TEST_RUN`（Pi 1000 MHz，兩輪）：手寫 2.26–2.43 µs、A 2.20–2.33、B 11.6–11.7（DECISIONS §26 步驟 3）。

## Pi 真的流量：三種做法同一批（batch TRa／TRu，2026-12-15）〔已量〕

之前「分開的程式對內建」（9 個輸出）和「內建對 feature spec」（3 種特徵）是兩批、特徵不同，不能直接比「分開的程式對 feature spec」。這批用同樣三種特徵（perpacket＋firstn＋timewindow）、同一個執行檔（commit `0425683`，最後一個三種都有的版本）：T 沒有特徵、S3 分開的程式掛 tc-egress、B3 手寫內建、P3 feature spec（產生的指令）。跑法 `~/datasets/throughput/builtin/run_three.sh`（`SG=<0425683 的 security_gateway> bash feat_run.sh deploy`），14:53–17:03 UTC，243 個點，throttled 0x0、沒有 swap、1000 MHz〔已驗證〕。分析 `pi/spec_batch.py`，輸出 `analysis/TRa.md`、`TRu.md`。

特徵的成本（減 T，20 kpps，兩輪平均，µs／封包）：

| | S3 | B3 | P3 | P3 − S3（兩輪） |
|---|---|---|---|---|
| 有信任 bridge C17 | 35.05 | 33.70 | 34.94 | −0.12（−0.59／+0.36） |
| 有信任 bridge S_m60 | 15.94 | 13.29 | 13.69 | −2.25（−3.89／−0.60） |
| 有信任 routed C17 | 34.69 | 33.99 | 34.92 | +0.23（+0.30／+0.15） |
| 有信任 routed S_m60 | 16.49 | 15.54 | 16.47 | −0.02（0.00／−0.05） |
| 沒有信任 bridge C17 | 48.83 | 48.53 | 49.55 | +0.72（+1.76／−0.31） |
| 沒有信任 routed C17 | 47.14 | 40.83 | 42.61 | −4.54（−3.91／−5.17） |

- P3 − S3 其他速率：有信任 50 kpps 0.0／−0.6／+0.5／−2.3；沒有信任 5／10 kpps bridge −4.1／−0.2、routed −8.5／−6.3。feature spec 沒有比分開的程式貴，routed 沒有信任時穩定省。
- P3 − B3：有信任 −0.9…+2.8、沒有信任 −0.3…+3.9。和 SGa／SGu 同一個大小。test_run 兩者相同，整台多的部分在哪裡沒有拆。
- 能撐的流量（兩輪，S3／B3／P3）：bridge C17 50·50／50·50／50·50、bridge S_m60 100·100／120·120／100·100、routed C17 50·80／80·80／50·80、routed S_m60 都是 100·100。

## Pi 真的流量：record 和 connection 的 spec 對手寫程式（batch RCa，2026-12-24）〔已量〕

一次只開一種特徵。bridge、每條 flow 都信任、C17_Benign、20k 和 50k pps、2 輪，1000 MHz、throttled 0x0、沒有 swap，每點都沒有掉封包。跑法 `~/datasets/throughput/builtin/run_records.sh`。手寫的 flowend 只開 `ended`（spec 也只有這個輸出）；手寫的 connend 是 `ended`＋`conns`。

特徵的成本（減掉沒有特徵的 T：20k 是 40.6 µs、50k 是 28.6 µs），µs／封包，兩輪：

| 特徵 | 手寫 20k | spec 20k | spec − 手寫 20k | 手寫 50k | spec 50k | spec − 手寫 50k |
|---|---|---|---|---|---|---|
| ladder | 3.02／2.88 | 3.16／3.39 | +0.14／+0.51 | 1.74／1.77 | 2.18／2.03 | +0.44／+0.26 |
| window | 8.76／8.84 | 10.45／11.12 | +1.69／+2.28 | 7.63／7.40 | 8.84／9.24 | +1.21／+1.84 |
| flowend | 1.32／1.77 | 4.64／3.98 | +3.32／+2.21 | 1.29／1.18 | 3.21／3.28 | +1.92／+2.10 |
| connend | 3.97／3.69 | 3.97／3.75 | 0.00／+0.06 | 2.58／2.25 | 2.36／2.39 | −0.22／+0.14 |

- 手寫的 window 有 1,056／1,016 筆重複的窗編號（多顆 CPU 競爭），spec 是 0。兩邊都有約 2,000 筆因為 ring（256 KiB）滿而沒送出。
- flowend 兩邊都沒有輸出：這份 pcap 的 `.fp` 沒有 FIN，量到的只有每個封包更新的成本。
- 只量 bridge、有信任、一份流量；routed、沒有信任、能撐的最大流量都沒量。

## 筆電：只給 CAP_BPF 時產生的指令比手寫慢的原因（2026-12-16）〔已量〕

`cost_per_packet`（commit `0425683`，容器，各 2 輪；`~/datasets/throughput/builtin/analysis/laptop_perfmon.txt`），三種特徵一起，ns／封包：

| 權限 | 只有 core | 手寫 | 產生的指令 | 直譯 |
|---|---|---|---|---|
| CAP_BPF＋CAP_NET_ADMIN | 148／148 | 527／544 | 847／899 | 2,993／2,953 |
| 再加 CAP_PERFMON | 30／30 | 248／262 | 239／254 | 933／932 |

給了 CAP_PERFMON 之後兩者一樣快，所以差距來自沒有這個權限時 verifier 加的防護（x86 的 LFENCE），不是 DECISIONS §26 推測的間接跳躍（交接只多 13 ns）。產生的指令受影響比較大，推測是寫 stack 的次數比較多〔推論，沒有逐條數〕。

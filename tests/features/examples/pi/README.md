# tests/features/examples/pi — 範例 feature program 在 Pi 上每個 packet 多多少 CPU

問題：`../` 的六種範例（第 6 頁的六種粒度，flow 結束時一筆有 CICFlowMeter、Zeek 兩個）掛到 wnc-gw 上，比只有 trust 轉送（T）每個 packet 多多少 CPU。

## 做法（2026-11-21）

- 和 `tests/cpu_alloc/` 實驗 13–15 相同的 harness（`feat_run.sh` 從 `trust_run.sh` 複製）：Pi 4、鎖 1000 MHz、eth0 PAUSE 關、`ids`、`[trust] backend = "tc"`，slice 的 `.fp` pcap 每條 connection 都 trusted（暖身後 `trust_flows`）。
- CPU：整台 Pi 的 `/proc/schedstat` rq_cpu_time ÷ packet 數（µs／packet）；每個速率點至少 5 秒（同一段 pcap 重複送）。另外記 wnc-gw 程序本身的 CPU（`gw_ns`，從 bridge S_m60 開始才有）。
- 工作負載（每輪隨機順序），全部 `hook = "tc-egress"`（`tc-ingress` 排在 core eBPF program 後面，看不到 trusted packet）：

| 工作負載 | `[[features]]` |
|---|---|
| T | 沒有 |
| Pp | `perpacket`（每個 packet 一筆 56 bytes ring buffer） |
| Fn | `firstn`（N＝5） |
| Ld | `ladder`（第 2^k 個送快照） |
| Tw | `timewindow`（`interval = 10`） |
| Wn | `window`（`window10_tc`，CICIoT2023 N＝10） |
| Fl | `flowend` 兩份：ring buffer（結束的 flow）＋hash map（還沒結束的，`interval = 1`）；同一個 ELF 載入兩次，每個 packet 跑兩個程式（11-21 時；2026-11-30 起 wnc-gw 讓它們共用一份，DECISIONS.md §23） |
| Ce | `connend` 兩份，同上 |

- 切片：C17_Benign（CIC-IDS2017，5,079 條 connection）、S_m60（IoT-23 60-1 Gafgyt，59 條，一條 UDP 為主）；`bridge`、`routed` 各 2 輪；`bash feat_run.sh deploy` 之後 `bash feat_run.sh all`（筆電上用 `systemd-run --user` 跑，約 5 小時）。
- 彙整：`python3 -I summary.py ~/datasets/throughput/cpu_alloc/feat_examples.kvl ~/datasets/throughput/cpu_alloc/feat_examples_stats.kvl`。

## 結果：每個 packet 多的 CPU（µs，(T＋特徵) − T，兩輪各自相減再平均）

**routed 的數字受 harness 的 bug 影響**：`mountpoint -q` 用 wnc 帳號執行，看不進 root 0750 的 `/var/log/wnc-gw`，每個 sweep 都在 `/var/log/wnc-gw/features` 疊一層新的 tmpfs（2026-11-30 改成 sudo）。routed 209 點裡 191 點有用到 swap（`swap_kb` 最多 1,364,616），bridge 223 點都是 0。bridge 的數字可以用，routed 不要拿來比。同一行的 `rm -f $FO/*` 也因為同樣的原因沒有刪掉舊檔（改成 sudo find -delete）。

**20 kpps**（括號是一顆 core 的 %：Δ × 20,000 ÷ 10^6）

| | bridge C17_Benign | bridge S_m60 | routed C17_Benign | routed S_m60 |
|---|---|---|---|---|
| T 本身 | 36.46 | 15.43 | 41.36 | 15.93 |
| perpacket | +31.34（62.7%） | +12.32（24.6%） | +29.94（59.9%） | +11.72（23.4%） |
| firstn | +1.18（2.4%） | +0.88（1.8%） | +1.10（2.2%） | +0.83（1.7%） |
| ladder | +0.88（1.8%） | −0.71（−2.22／+0.80，雜訊） | +1.99（4.0%） | +0.86（1.7%） |
| timewindow | +3.71（7.4%） | +1.34（2.7%） | +4.02（8.0%） | +1.44（2.9%） |
| window | +8.98（18.0%） | +7.25（14.5%） | +8.61（17.2%） | +8.59（17.2%） |
| flowend | +14.50（29.0%） | +2.45（4.9%） | +15.13（30.3%） | +2.83（5.7%） |
| connend | +10.12（20.2%） | +2.25（4.5%） | +11.27（22.5%） | +2.40（4.8%） |

**50 kpps**：T 是 25.48、10.16、28.95、10.59；perpacket +17.96、+10.27、+19.18、+12.02；flowend +8.49、+1.79、+8.55、+1.93。bridge C17_Benign 的 T 兩輪差 1.8 µs（26.40／24.56），firstn、ladder、timewindow 兩輪正負都有，不可靠。完整表用 `summary.py` 印。

容量（丟 ≤ 0.1%）：T 是 C17_Benign 80 kpps、S_m60 180 kpps。S_m60 掛特徵後除了 bridge 的 firstn（180）都降到 120–150；C17_Benign 在 bridge 是 80–120，routed 的 perpacket、firstn、timewindow、flowend、connend 有一輪或兩輪是 50。速率點之間間隔大（50、80、100、120…），每個值只有 2 輪，細節用 `summary.py` 印。

## 怎麼讀

- **成本跟送到 user space 的筆數、每筆要處理多少、每次讀的 map 大小有關（推論，沒有逐項拆開量）。** 每個 packet 都送（perpacket）比 T 多 80% 以上；只累加、很少送出的 firstn、ladder 約 1 µs；window 每 10 個 packet 送一筆，7–9 µs。
- **flowend、connend 在 connection 多時貴**：兩份程式，加上每秒讀整張還沒結束的 map。20k／50k 兩點拆（Δ(r) = F／r ＋ p，**估計**）：bridge C17_Benign flowend 每秒固定 0.200 秒、每個 packet 4.48 µs；connend 0.116 秒、4.31 µs。S_m60（59 條）只多 2–3 µs。
- **perpacket 不能用兩點拆**：它的 user space 成本和筆數（＝packet 數）成正比，不是每秒固定。
- **量的是穩態**：暖身時每條 connection 已經出現過，之後 firstn 不再送（C17_Benign 每次掃描 25,395–25,400 筆，約 5,079 × 5）；ladder 在 packet 數每翻倍時送一筆，越來越少（C17_Benign 整次掃描 41,785 筆，20 kpps 時約每 35 個 packet 一筆，**推算**）；`.fp` 沒有 FIN，flowend 在 bridge 結束的記錄是 0（routed 2,516–2,612，原因**沒有查**）。大量送出時的成本沒有量到。

## 輸出與遺失（每次掃描最後一份輸出檔）

- ring buffer 的 drops：bridge 全部 0；routed C17_Benign 第 1 輪 perpacket 丟 2,282 筆（約 0.4%），第 2 輪 0。
- window 的序號：C17_Benign 有重複和缺漏（例如 bridge 第 2 輪 kept 91,915、missing 5,531、dup 8,196），S_m60 少很多（missing 22–48）。推論是全域的窗在多個 CPU 同時更新（`../README.md`「多 CPU」），**沒有驗證**；perpacket、window 的輸出超過 64 MB 會 rotate，只檢查留下來的檔。
- conntrack 的 `insert_failed`（M002 warning）在 `routed` 的每次掃描都有（T 也有，每次 1–3 則），`bridge` 沒有；原因**沒有查**。

## 檔案

| 檔案 | 內容 |
|---|---|
| `feat_run.sh` | 筆電端：deploy、sweep、phase、all |
| `wnc-gw-feat` | Pi 上當 `GW=` 用的 wrapper：把 `$FEATS` 的 `[[features]]` 接到 `planb_pi.sh` 寫的 `setting.toml` 後面再 exec 真的 wnc-gw |
| `feat_stats.py` | Pi 上：每個輸出檔的行數、rotate 次數、最後的 drops、seq 缺漏 |
| `summary.py` | 彙整表（用 `tests/cpu_alloc/alloc.py` 的 `read`、`at`、`capacity`） |

原始資料（不在 repo）：`~/datasets/throughput/cpu_alloc/feat_examples.kvl`、`feat_examples_stats.kvl`、`feat_examples_run.log`（sha256 在同目錄 `feat_examples.sha256`）；`feat_smoke*` 是開跑前的試跑。

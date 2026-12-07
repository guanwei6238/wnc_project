# timewindow — 每個 source host 每 10 秒一窗（host aggregation）

host-aggregation-ids（IEEE Access 2025）：窗內的 packet 依 source IP 分組，每個 host 一列 7 個特徵：dst IP、src port、dst port、packet size、時間間隔五個 Shannon entropy（p_i＝該值在窗內的次數／窗內 packet 數），加 packet 數、bytes；窗長 10 秒（`research/literature/ai-features/existing-papers.md` 2.5）。這裡用 map 累加、wnc-gw 每 10 秒讀一次（`interval = 10`），用 `delta` 得到這一窗的量；entropy 由比對腳本用讀出來的計數算。

## 檔案

| 檔案 | 內容 |
|---|---|
| `../shared_prog/src/timewindow.rs` | eBPF（entry `timewindow`、`timewindow_small`） |
| `timewindow.json`、`timewindow_small.json` | 定義檔（`TW_COUNTS` 131,072 筆、`TW_COUNTS_SMALL` 2,048 筆） |
| `compare.py` | Python 參考實作＋比對（`python3 -I`）：試跑比整個 pcap 的累計，run 依每次讀的時間切窗 |
| `../run_docker.sh` | run（和 perpacket、ladder 一起） |

## eBPF 怎麼做

- **map**：`TW_COUNTS`，BTF **per-CPU** hash；key＝(saddr, kind, val)（12 bytes，`pad8`、`pad16` 明寫成 0，doctor 給 G008 note），value＝pkts、bytes（`merge: sum`）。kind：0 host 合計（val 0）、1 dst IPv4（val＝network order 的 4 bytes 當 u32）、2 src port、3 dst port（沒有 L4 header 的是 0）、4 IPv4 total length、5 和這個 host 上一個 packet 的間隔（µs 的 bit length）。另一個 key (0, 255, 0) 記插入失敗（map 滿）的次數：放在同一個 map 裡 wnc-gw 才讀得到。
- `TW_LAST`（一般 hash）：每個 source 上一個 packet 的 `bpf_ktime_get_ns()`，給 kind 5 用。
- **每個 packet**（IPv4）：5 或 6 次 lookup／insert，各自加 1 和 total length。per-CPU 所以加法不用 atomic，讀的時候 wnc-gw 依 `merge: sum` 合併各 CPU。
- **何時送出**：不送；wnc-gw 每 `interval` 秒讀整個 map。entry 沒有人刪。
- entropy 的離散化：論文沒有說時間間隔怎麼分，這裡用 µs 的 bit length（2 的冪次一格）。dst IP／port 的值數量沒有上限，每個 (host, 值) 一個 entry。

## 定義檔

```json
{"map": "TW_COUNTS", "key": [saddr ipv4, kind u8, val u32], "value": [pkts u64 merge sum, bytes u64 merge sum],
 "derived": [d_pkts = delta(pkts), d_bytes = delta(bytes)]}
```

## 指令

```bash
cd tests/features/examples
bash test_docker.sh timewindow ~/datasets/throughput/pcaps_cic/C17_Portscan.pcap \
  timewindow:timewindow:timewindow.json:10 timewindow_small:timewindow_small:timewindow_small.json:10
python3 -I timewindow/compare.py ~/datasets/throughput/pcaps_cic/C17_Portscan.pcap ~/datasets/feature_align/timewindow/timewindow.C17_Portscan.jsonl
# run：IPv4 only 的 pcap、原始速度
tcpdump -r ~/datasets/throughput/pcaps_cic/C17_Portscan.pcap -w ~/datasets/feature_align/timewindow/replay.C17_Portscan.pcap ip
bash run_docker.sh ~/datasets/feature_align/timewindow/replay.C17_Portscan.pcap portscan
R=~/datasets/feature_align/timewindow/run.portscan
python3 -I timewindow/compare.py $R/cap.pcap $R/fa_timewindow.jsonl --exclude-net 10.0.1.0/24 --exclude-net 10.0.2.0/24 --shift-ms 5
```

run 的參考是 gw eth0 上的抓包（時間戳和 JSON 的 `ts_ms` 是同一個時鐘）；窗 k＝（第 k−1 次讀，第 k 次讀］。

## 資料

`C17_Portscan.pcap`（CIC-IDS2017 PortScan 時段，200,000 個 packet、181 秒、243 個 source）。run 時只送 IPv4、超過 1,514 bytes 的 2,070 個送不出去，gw 收到 197,575 個。輸出在 `~/datasets/feature_align/timewindow/`。

## 結果（2026-11-21，Docker）

**試跑（一次讀完整個 pcap）**

| entry | map | key | 計數一致（pkts、bytes） | entropy（243 個 host） |
|---|---|---|---|---|
| `timewindow` | 131,072 | 36,975 | kind 0–4 **100%**；kind 5（間隔）3,284 個不同（試跑的時間不是 pcap 的） | dst IP、src port、dst port、size 全部相等；間隔 44／234 |
| `timewindow_small` | 2,048 | 36,154 | 5.6%；插入失敗 391,201 次（從 (0,255,0) 讀到） | dst port 只有 107／243 相等 |

**run（每 10 秒讀一次，19 次）**

- 讀的間隔 9,983–10,048 ms；最後一次讀的 host 合計 197,575＝抓包的 packet 數。
- 每個窗的 (host, kind, 值) 計數和抓包一致的比例：用 `ts_ms` 當窗的邊界 97.57%；邊界往前移 5 ms 時最高 **98.57%**（86,464／87,715；2 ms 97.99%、10 ms 98.57%、20 ms 98.04%、50 ms 96.57%）。`ts_ms` 是讀完、解碼完才取的時間，實際讀 map 早幾 ms。
- 不一致依 kind（邊界 5 ms）：0 26、1 34、2 104、3 96、4 52、5 939。kind 0–4 是邊界上的 packet 算到隔壁窗（不一致成對出現在相鄰兩窗）；kind 5 另外是 bit length 的邊界：eBPF 的時間和 tcpdump 的時間差約 0.3 µs（見 perpacket），落在 2 的冪次附近就分到不同格。
- 每個 host 每窗的 entropy 和 Python 相等的比例：dst IP 98.87%（1,140／1,153）、src port 98.09%、dst port 97.75%、size 97.83%、間隔 80.35%（879／1,094）；不相等的最大差 1 bit。
- `d_pkts` 是 null 的：35,574 筆（key 第一次出現的那次讀都沒有前一次的值）；比對腳本把它當成 pkts（map 從 0 開始、entry 不刪，所以這樣是對的）。
- 輸出量：每次讀都輸出整個 map，entry 從 2,754 長到 35,575，19 次共 201,738 筆，其中有值（這一窗不是 0）的只有約 87,700 筆。

## 需要改 wnc-gw 的地方

1. ~~**entropy**~~（2026-12-06 開發者決定先不做：常用的 dataset（CICFlowMeter、Zeek、CICIoT2023）都沒有時間窗和 entropy，只有 host-aggregation-ids 等個別論文用；等 edge AI 決定要用 host 時間窗類的特徵時，再量 B（陣列分 K 格）的誤差，在 A（wnc-gw 分組彙總）、B 之間選）：derived 沒有 log；而且 entropy 要把同一個 host 的很多個 entry（每個值一個）合起來算，現在的 derived 只能在一筆記錄裡面算，跨記錄的分組彙總做不到。兩種做法〔都未實作〕：(a) 加 `group by` 的彙總（依 key 的部分欄位分組、對 count 算 entropy）；(b) eBPF 把值分到固定 K 格、存成一個陣列欄位，derived 加一個對陣列算 entropy 的運算（和 percentile 一樣只看一筆），dst IP／port 要先 hash 到 K 格，是近似值。
2. **新 key 的 delta 是 null**：計數類的欄位應該可以設定「沒有前一次就當 0」，否則每個窗新出現的值都要讀取端自己補（這次 35,574 筆）。
3. **entry 沒人刪、每次輸出全部**：map 會滿（`timewindow_small` 插入失敗 391,201 次），輸出量隨時間一直長。時間窗最直接的做法是讀的時候順便刪：`BPF_MAP_LOOKUP_AND_DELETE_BATCH`（hash 和 per-CPU hash 都支援〔kernel 文件，未驗證〕）一次讀出並清掉，這樣讀出來的就是這一窗的值，不用 delta、不會滿、只輸出有值的 entry；代價是讀和刪之間到達的 packet 會被刪掉或算到下一窗〔推論〕。
4. **窗的時間**：`ts_ms` 是寫 JSON 前取的，不是讀 map 的時間；要精確切窗應該記讀 map 開始的時間。
5. 試跑沒有 pcap 的時間、而且只在最後讀一次：時間窗只能用 run 驗證。

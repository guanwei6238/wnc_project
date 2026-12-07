# flowend — 用 `[[features]]` 重現 CICFlowMeter 官方 CSV 的特徵（flow 結束時送一筆）

問題：使用者寫的 eBPF feature program＋JSON definition，經 wnc-gw 載入、讀 ring buffer／hash map、照 definition 解碼與算 derived，能不能產生 CIC-IDS2017、CIC-DDoS2019 官方 CSV（CICFlowMeter）的 76 個特徵，和 CSV 逐欄對得上。

標記：〔量測〕＝本目錄的程式實際跑出來的；〔推論〕＝沒有直接驗證。

## 結論

- 〔量測〕3 個片段、56,738 條 flow（只比「整條 flow 都在片段裡」的）：76 個特徵裡 **73 個在三個片段都 ≥ 99.9% 完全相同**（用 CSV 印出來的精度比；std／var 用 `"sample": true`，2026-12-06 重跑），其中 63 個是 eBPF＋definition 真的算出來的，4 個 Subflow 是 Total 的重複欄、6 個 Bulk 在 CSV 全是 0（沒有實作，常數）。
- 〔量測〕對不上的 3 個：`Fwd Header Length`、`Bwd Header Length`、`min_seg_size_forward`。**TCP flow 100% 相同**，UDP flow 幾乎全錯：CSV 裡 UDP 的 header 長度是**抓包檔裡前一個 TCP packet 的 header 長度**（92.4%／99.8%／98.5% 的 UDP flow 用這個規則算得出 CSV 的值），是 CICFlowMeter 的 bug，和那條 flow 本身無關，不重現。
- 〔量測〕剩下 < 0.4% 的差異有三種原因：ICMP 錯誤訊息被 CICFlowMeter 算進它引用的 TCP／UDP flow（看過 packet）、Protocol 0 flow 跟著少了這些 packet；~~wnc-gw 的 std 用 f64 從 sum／sumsq 算的數值誤差（≤ 6.1×10⁻⁶ 相對誤差）~~ 2026-12-06 wnc-gw 改用整數算之後沒有了；CSV 的 ARP frame 被當成 IPv4（`8.6.0.1-8.0.6.4`，對不到 IP packet，正確行為）。
- 〔量測〕`wnc-gw run`（tcpreplay 實際送 17,724 個 packet）和 `features test` 同一批 packet：1,808 條 flow 全部配得上，36 個計數／長度／flag／window 欄位 100% 相同；時間類差 median 169 µs（duration），是 replay 的時間誤差。
- 要改 wnc-gw 的地方見最後一節：~~樣本版 std、std 的精度~~（2026-12-06 做完）、一個程式讀多個 map、hash map 讀後刪除或閒置清除、`features test` 的時間戳。

## 檔案

| 檔案 | 內容 |
|---|---|
| `src/main.rs` | feature program（aya-ebpf，TC）。三個 entry：`flowend_tc`（`bpf_ktime_get_ns`，給 `run`）、`flowend_tc_pcap`（時間從 frame 開頭讀，給 `features test`）、`flowend_tc_pcap_pad`（同上，但 Ethernet padding 算進 payload，給 CIC-IDS2017） |
| `ended.json` | ring buffer `ENDED` 的 definition（flow 結束時的記錄：78 個欄位、32 個 derived） |
| `open.json` | hash map `FLOWS` 的 definition（還沒結束的 flow；value 和 `ended.json` 相同，多 key） |
| `lost.json` | array `LOST`（ring buffer 滿、hash map 滿的次數）。wnc-gw 每個 `[[features]]` 各載入一份程式，讀不到 `ENDED` 那一份的 `LOST`，所以實際上沒用（見最後一節） |
| `gen_definitions.py` | 從 `struct Flow` 產生 `ended.json`、`open.json` |
| `stamp_pcap.py` | 切 pcap，把每個 packet 的 µs 時間戳寫進 MAC 位址（bytes 0–7，8–11 是 `WNCT`） |
| `compare_csv.py` | 和官方 CSV 逐欄比對 |
| `align_docker.sh` | 編譯、寫 `[[features]]`、對每個片段跑 `features test`、比對 |
| `run_docker.sh`、`compare_run.py` | `wnc-gw run`＋tcpreplay，和 `features test` 比 |

中間產物在 `~/datasets/feature_align/flowend/`：`dl/`（官方 IDS2017 CSV zip）、`pcap/`（片段）、`out/`（`features test` 的 JSON lines）、`cmp/<片段>/`（`summary.json`、`features.tsv`、`mismatches.tsv`、`unmatched.tsv`）、`run/`。

## eBPF 怎麼做

- **map**：`FLOWS` 是 BTF hash（非 per-CPU，`BPF_F_NO_PREALLOC`，1,048,576 筆）。key 是正規化的雙向 5-tuple（`(addr, port)` 小的在前，16 bytes），value 是 `struct Flow`（416 bytes）。`ENDED` 是 4 MiB ring buffer，記錄就是 `struct Flow`。`SCRATCH`（per-CPU array）用來組新的 entry。
  - IAT、Active／Idle、方向都要「上一個 packet」的狀態，所以不能用 per-CPU map。`run` 時兩個方向在不同 CPU 同時更新同一個 entry 會有 race，沒有加鎖〔推論；這次的流量率低，沒有觀察到〕。
- **每個 packet**：解析 IPv4（非第一個 fragment、非 TCP／UDP 的記成 Protocol 0、port 0），查 `FLOWS`：
  - 沒有：用 packet 開一條 flow，它的 src 是 forward。
  - 距離 flow 開始 > 120 s：packet 數 ≥ 2 就把舊記錄送進 `ENDED`（reason 2），用這個 packet 原地重開。TCP／UDP 沿用舊方向，但第一個 packet 一律算 forward；Protocol 0 用新 packet 的方向（這兩條規則都是比對 CSV 得到的，見下）。
  - 有 FIN：先累加，再送出（reason 1），刪 entry。RST 不結束。
  - 其他：先更新 Active／Idle（距上一個 packet > 5 s 就結算一段），再累加。
- **累加**的狀態：每個方向的 packet 數、payload 總和、平方和、min、max、header 長度總和、上一個 packet 的時間；三個 IAT 序列（flow、fwd、bwd）各自的 n、sum、sumsq、min、max（**有號數**：pcap 時間不是遞增時 CSV 會出現 −1）；Active／Idle 各自的 n、sum、sumsq、min、max；第一個 packet 的 payload（CSV 把它在全方向長度統計裡算兩次）與 8 個 flag；每種 flag 整條 flow 的次數（對照用）；第一個 forward 的 window、最後一個 backward 的 window、有 payload 的 forward packet 數（不含第一個）、forward 最小 header 長度。
- **沒有結束的 flow**：`features test` 一次只讀一個 map，所以寫兩個 `[[features]]`：`ended`（讀 ring buffer）、`open`（讀 hash map），同一支程式、同一個 pcap 各跑一次（兩份 map，內容相同）。比對時兩邊合起來、去掉 packet 數 < 2 的（CSV 不輸出）。
- **時間**：`BPF_PROG_TEST_RUN` 不帶 pcap 的時間，`stamp_pcap.py` 把 µs 時間戳寫進 MAC 位址，`flowend_tc_pcap` 讀出來；`flowend_tc` 用 `bpf_ktime_get_ns() / 1000`，只用差值。
- **verifier**（gw 容器沒有 `CAP_PERFMON`）遇到的：`u64::saturating_mul` 編成 `__multi3`（128 位元乘法，載入時找不到符號）→ 自己判斷；6 個參數的函式（BPF 只有 5 個暫存器，`R11 is invalid`）→ 減參數；連續清零被 LLVM 合成 `memset` 迴圈（`pointer arithmetic with it prohibited for !root`）→ `write_volatile`；`Option<Pkt>` 回傳也變成 `memset` → `#[inline(always)]`。

## definition

`ended.json`／`open.json` 的 derived（全是 wnc-gw 現有的運算）：`duration = last_us − first_us`、`duration_s = scale(1e-6)`；`pkts`、`bytes`；四個速率 `div(…, duration_s)`；每方向長度 `mean`、`std`；全方向長度的 sum／sumsq 用 `add`、`mul` 把第一個 packet 再加一次，`len_n` 從 2 開始數，然後 `mean`、`var`、`std`；`avg_pkt_size = div(len_sum, pkts)`；`down_up_int = bucket(div(bwd_pkts, fwd_pkts), [1..256])`（CSV 是整數除法，用 bucket 當 floor，只到 256）；三個 IAT、Active、Idle 的 `mean`、`std`。

比對腳本另外做的（wnc-gw 做不到或不需要）：樣本版 std／var 在 n ≤ 1 時 wnc-gw 是 null、CSV 是 0（2026-12-06 之前是由比對腳本把母體版換算成樣本版）；n＝0 的 mean／min／max、duration＝0 的速率換成 CSV 的 0／Infinity／NaN；8 個 flag 欄位對應到第一個 packet 的哪個 flag；Subflow＝Total；Bulk＝0。

## 指令

```
# 切片段（中間產物不放 repo）
python3 -I stamp_pcap.py ~/datasets/cicids2017/pcap/wednesday.pcap ~/datasets/feature_align/flowend/pcap/ids2017_wed.pcap --start 1499258700 --end 1499260500 --max 1000000
bash align_docker.sh                         # 三個片段：features test、比對；結果在 ~/datasets/feature_align/flowend/cmp/
bash run_docker.sh <raw.pcap> <stamped.pcap> 192.168.10.0/24   # wnc-gw run＋tcpreplay，和 features test 比
```

`align_docker.sh` 用 testbed 的 wnc-gw 容器（`/tmp/feat-flowend/`），比對用 `systemd-run --user … -p MemoryMax=6G`。

## 片段

| 片段 | 來源 | 時間（UTC） | packets | CSV |
|---|---|---|---|---|
| `ddos0112_p0` | CIC-DDoS2019 01-12 `SAT-01-12-2018_0`（`PCAP-01-12_0-0249.zip` 的第一個檔，整個） | 13:17:10–14:36:06（含 DrDoS_NTP 開始） | 267,138 | `CSV-01-12.zip` 的 `DrDoS_NTP.csv`（當地時間＋4 h） |
| `ids2017_wed` | CIC-IDS2017 Wednesday（DoS slowloris 時段） | 12:45:00–13:15:00 | 492,554 | `GeneratedLabelledFlows.zip` 的 `Wednesday-workingHours.pcap_ISCX.csv`（＋3 h，只到分鐘、12 小時制） |
| `ids2017_mon` | CIC-IDS2017 Monday，檔案開頭的 100 萬個 packet | 11:55:58–12:17:28 | 1,000,000 | `Monday-WorkingHours.pcap_ISCX.csv` |

- `GeneratedLabelledFlows.zip` 從 Hugging Face 鏡像 `bencorn/CICIDS2017` 下載，md5 `5ca3f8f6…` 和官方 `.md5` 相同（`~/datasets/cicids2017/official_md5/`）。`~/datasets/cicids2017/labels/` 是 CNS 2022 修正版，不是官方 CSV。
- 只比「整條 flow 都在片段裡」的 CSV 列：開始時間 ≥ 片段開始、開始＋duration ≤ 片段結束；IDS2017 的時間只到分鐘，所以去掉片段第一個不完整的分鐘、結束時間多留 60 s；同一個 5-tuple 在片段開始前一小時內有 CSV 列的也去掉（CICFlowMeter 在片段開始時可能已經有這條 flow）。
- 配對：DDoS2019 用 5-tuple（不分方向）＋開始時間（µs）。IDS2017 用 5-tuple＋開始的分鐘；同一分鐘有多條時（Wed 9,358 列、Mon 2,780 列），用 fwd／bwd packet 數和 duration 配（≤ 6 條試全部排列，多的貪婪配），所以這三個欄位在這些列上會偏向相同；只看一對一的列：Wed 19,490／19,492、Mon 9,263／9,271 相同。

| 片段 | 範圍內 CSV 列 | 可比 | 配到 | TCP／UDP／Protocol 0 | 沒配到 |
|---|---|---|---|---|---|
| `ddos0112_p0` | 15,884 | 15,884 | 15,837 | 10,358／5,376／103 | 47：ARP 當 IPv4 33、TCP／UDP 11（看過的一條是 ICMP 錯誤訊息）、Protocol 0 3 |
| `ids2017_wed` | 36,297 | 28,850 | 28,850 | 20,211／8,639／0 | 0 |
| `ids2017_mon` | 13,111 | 12,061 | 12,051 | 4,423／7,616／12 | 10（Protocol 0 8、DNS 2） |

配到的 flow 方向（CSV 的 Source IP／Port＝我們的 forward）三個片段都 100%。

## 對齊結果

完全相同（CSV 印的精度：IDS2017 ≥ 10⁷ 的值只印 3 位有效數字，例如 `1.00E+07`，以最後一位的一半為容許誤差；其他是 10⁻⁹ 相對誤差）。

| 組 | 特徵 | DDoS2019 | IDS2017 Wed | IDS2017 Mon |
|---|---|---|---|---|
| Flow Duration | 1 | 99.97% | 99.99% | 99.93% |
| 封包數與 payload 總量 | 4 | ≥ 99.97% | ≥ 99.99% | ≥ 99.96% |
| 每方向長度 Max／Min／Mean／Std | 8 | 100% | ≥ 99.99% | ≥ 99.96% |
| 全方向長度 Min／Max／Mean／Std／Variance | 5 | 100% | ≥ 99.99% | 100% |
| 速率 | 4 | ≥ 99.95% | 99.99% | ≥ 99.93% |
| IAT | 14 | ≥ 99.95% | ≥ 99.99% | ≥ 99.93% |
| Fwd／Bwd PSH／URG Flags | 4 | 100% | 100% | 100% |
| 8 個 Flag Count | 8 | 100% | 100% | 100% |
| Down/Up Ratio、Average Packet Size、Segment Size Avg | 4 | ≥ 99.97% | ≥ 99.99% | ≥ 99.96% |
| Init_Win_bytes 兩個、act_data_pkt_fwd | 3 | 100% | 100% | 100% |
| Active／Idle | 8 | ≥ 99.95% | 100% | ≥ 99.98% |
| Subflow（＝Total） | 4 | ≥ 99.97% | ≥ 99.99% | ≥ 99.96% |
| Bulk（CSV 全 0，常數） | 6 | 100% | 100% | 100% |
| Fwd／Bwd Header Length、`min_seg_size_forward` | 3 | 68.4–69.1%（TCP 100%、UDP 6.8–9.1%） | 70.1–70.2%（TCP 100%、UDP 0–0.5%） | 36.9–38.6%（TCP 100%、UDP 0.1–2.9%） |

每個特徵的數字在 `~/datasets/feature_align/flowend/cmp/<片段>/features.tsv`（含 TCP／UDP／Protocol 0 分開的相同數）。2026-12-06 之前（母體版由比對腳本換算、f64 公式）的結果在 `cmp_population/`：IAT ≥ 99.95%／99.90%／99.92%，Active／Idle ≥ 99.82%／99.64%／99.79%（都是 std）；改了之後 std／var 的相同數只有增加（例如 Wed 的 Idle Std 28,745 → 28,850／28,850），其他特徵不變。剩下不同的 std 和同一條 flow 的 mean、max 一起不同（上面的 ICMP 錯誤訊息等），不是算法。

## 對齊時確認的 CSV 語意〔量測〕

和 `research/literature/ai-features/cicflowmeter.md` 不同或補上「未能確認」的：

| 項目 | 結果 | 證據 |
|---|---|---|
| packet 長度 | IDS2017 **把 Ethernet padding 算進 payload**（60 bytes 的 ACK 是 6 bytes）；DDoS2019 不算（到 IP total length 為止） | IDS2017 只有用 frame 長度時 100%；DDoS2019 用 frame 長度時 `Total Length of Fwd Packets` 只有 56.4%，改成 IP 長度後 100% |
| 8 個 Flag Count | 只算第一個 packet，欄位順序是 **Java 8 HashMap 的走訪順序**（RST, PSH, ECE, SYN, ACK, FIN, URG, CWR）。IDS2017 照這個順序填 FIN…ECE 八欄；DDoS2019 整排右移一欄（`FIN Flag Count` 永遠 0、CWR 沒有出現）。Rosay 說的「SYN↔PSH、FIN↔URG 互換」不對 | 每一欄對 16 個候選（第一個 packet／整條 flow × 8 個 flag）算相同率，上述對應三個片段都是 100%；用 Java 8 的 `hash ^ (hash >>> 16)` 算 8 個字串的 bucket 得到同一個順序（Java 7 的 hash 得不到） |
| PSH／URG 方向欄 | 只算第一個 packet，算在 forward；Bwd 永遠 0 | 100% |
| 第一個 packet 在全方向長度裡算兩次 | 兩個 dataset 都是（Packet Length Mean／Std／Variance、Average Packet Size） | 照這樣算 100%；不算兩次會變的 flow：DDoS 61.6%、Wed 87.3% |
| Init_Win_bytes_backward | 最後一個 backward packet 的 window；沒有就是 −1 | last 100%，first 83.8%（DDoS） |
| Subflow | IDS2017 也＝Total | 100% |
| 120 s 逾時重開 | TCP／UDP 沿用舊方向，但新 flow 的第一個 packet 一律算 forward；Protocol 0 不沿用方向 | 改成「第一個 packet 照舊方向分邊」時 DDoS 的 Total Fwd Packets 從 15,814 掉到 15,768；Protocol 0 沿用方向時 23 條全部方向錯，改了之後方向 15,837／15,837 |
| UDP 的 header 長度 | 抓包檔裡**前一個 TCP packet** 的 header 長度（20、32…），UDPLag 的怪值可能也是這樣〔推論〕 | 用 Python 照這個規則重算 UDP flow 的 Fwd Header Length：DDoS 4,969／5,376、Wed 15,020／15,056、Mon 7,616／7,729 相同 |
| ICMP 錯誤訊息 | 用外層 IP、內層 TCP／UDP port 算進被引用的 flow | Monday `192.168.10.3:137 ↔ 192.168.10.51:137`：CSV 多 6 個 backward packet、duration 多 67 µs，pcap 裡正好是 6 個 `udp port 137 unreachable`；DDoS 沒配到的 `172.16.0.5-192.168.50.1-5060-65509-17` 是 2 個 `udp port 5060 unreachable` |
| pcap 時間倒退 | IAT 照減，會是負的（CSV 有 −1） | Wed 範圍內 Flow IAT Min 為負的 56 列，IAT 改成有號數之後 56 列都有同 5-tuple、同分鐘的記錄算出相同的值（改之前算成 0） |
| IDS2017 CSV 的精度 | ≥ 10⁷ 的值只有 3 位有效數字（`1.21E+07`） | CSV 原文 |
| 抓包檔有大於 MTU 的 frame | 抓包端做過 GRO／TSO：> 1514 bytes 的 frame 佔 Wed 7.3%、Mon 24.2%、DDoS 12.8%，最大 21,654／23,414／38,014 bytes。CSV 是用這些合併後的 packet 算的 | `stamp_pcap.py` 統計；第一次 replay 有 1,529 個送不出去（veth MTU 1500） |

## `wnc-gw run` 的確認（`run_docker.sh`）

- 片段：Wednesday 12:50:00–12:51:00 UTC，去掉 > 1514 bytes 的 frame 後 17,724 個 packet。wnc-rep 用 `tcpprep --cidr=192.168.10.0/24` 分邊（內網送 lan、其他送 wan），`tcprewrite` 把 destination MAC 改成 gw 的兩個 port，所以 frame 進到 gw 兩個 port 的 tc-ingress，之後因為沒有路由被丟掉，不會到 cli、srv。`tcpreplay` 照原本的時間送，60.06 s。
- 兩個 `[[features]]`：`flowend_ended`（ring buffer）、`flowend_open`（hash map，每 2 s 讀一次，取最後一次讀到的），entry `flowend_tc`。對照：同一批 packet 打上 pcap 時間後跑 `features test`。
- 〔量測〕1,808 條 flow 全部配得上（兩邊都沒有多的）；36 個計數、長度、header、flag、window、reason、IAT 個數欄位 1,808／1,808 相同；Active／Idle 段數 1,807／1,808 相同；時間差（`run` − 試跑）：duration median 169 µs、p99 71.6 ms、max 82.0 ms，Flow IAT Mean median 52 µs。
- GRO：testbed 的 veth `generic-receive-offload: off`，這次 TC 看到的就是送出的 frame，**沒有驗證 GRO 的影響**。〔推論〕Pi 的實體網卡開 GRO 時 TC 看到合併後的 skb，packet 數變少、長度變大；`parse` 用 IP total length，GRO 會改寫它，所以算的是合併後的長度。資料集本身也有合併過的 frame（上表），XDP（GRO 之前）看到的 packet 數會比 CSV 多，TC 看到的取決於 gateway 的 GRO，兩者都不一定和抓包端一樣。

## 需要改 wnc-gw 的地方

| # | 要改什麼 | 為什麼（證據） |
|---|---|---|
| 1 | ~~`var`／`std` 加樣本版（n−1），例如 `"sample": true`~~ 2026-12-06 做完（DECISIONS.md §23） | CICFlowMeter 用樣本版；88.9% 的 DDoS flow 至少有一個 std 不是 0，母體版會全部不同。這次是比對腳本換算的 |
| 2 | ~~`var`／`std` 的輸入是整數時用整數算（`n·sumsq − sum²` 用 i128）再轉 f64~~ 2026-12-06 做完 | 現在是 f64 的 `sumsq/n − mean²`，相減時失去精度：DDoS 的 26 個 Idle Std 不同（相對誤差最大 6.1×10⁻⁶），用整數公式重算 26／26 相同 |
| 3 | ~~一個 `[[features]]` 讀同一支程式的多個 map（或每個 map 一個輸出），而不是一個 feature 載入一次程式~~ 2026-11-30 改成同一支程式的幾個 `[[features]]` 共用一次載入（DECISIONS.md §23），`lost.json` 加成第三個 feature 就讀得到 `ENDED` 那一份的計數 | 要拿到「結束的 flow」和「還沒結束的 flow」只能寫兩個 `[[features]]`，`run` 時兩份程式都掛在 port 上（每個 packet 跑兩次、兩份 1M 筆的 hash map）；`ENDED` 那一份的 `LOST` 計數讀不到（`lost.json` 讀到的是另一份程式自己的，ring buffer 沒人讀，數字沒有意義） |
| 4 | hash map 的「讀完刪除」或「last 時間超過 T 的讀出後刪除」 | 沒有 FIN、也沒有下一個 packet 觸發逾時的 flow 永遠留在 map 裡（eBPF 自己清要 `bpf_timer`），滿了之後新 flow 插不進去；每次讀都把整張表寫出來：60 s 的 replay 讀了 32 次，最後一次 1,604 筆，`flowend_open.jsonl` 共 27,915 筆、58 MB。「flow 結束送一筆」的用法需要 wnc-gw 端的閒置結束 |
| 5 | ~~`features test` 把 pcap 的時間傳給程式~~ 不改，見 `../README.md`「需要改 wnc-gw 的地方」1 | `BPF_PROG_TEST_RUN` 不帶時間，`bpf_ktime_get_ns` 是試跑當下的時間，duration、IAT、逾時都測不了；這次用「時間戳寫進 MAC」繞過。TC 可以在 `ctx_in`（`struct __sk_buff`）放 `tstamp`〔推論，沒試；XDP 沒有對應欄位〕 |
| 6 | （小）兩個欄位取 min／max、n＝0 時的預設值、整數除法 | 全方向 min／max 改在 kernel 多記兩個欄位；整數除法用 `bucket` 當 floor（只到 256）；n＝0 的 0 由比對腳本補 |

## 沒有做、沒有驗證的

- Bulk 的正確版（狀態機）沒寫；CSV 全 0。
- ICMP 錯誤訊息算進 TCP／UDP flow、UDP 用前一個 TCP 的 header 長度、ARP 當 IPv4：都是 CICFlowMeter 的 bug，沒有重現。
- XDP 版沒寫；GRO 的影響、多核心同時更新同一個 entry 的 race、Pi 上每個 packet 的成本都沒量。

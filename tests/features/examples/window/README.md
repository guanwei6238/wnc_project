# window — CICIoT2023 的「每 N 個 packet 一個窗」用 wnc-gw 的特徵框架算

2026-11-21。用使用者寫的 eBPF feature program＋JSON definition，在 `wnc-gw features test` 裡算 CICIoT2023 釋出版 CSV 的 39 個特徵，和官方 CSV 逐窗、逐欄比對。特徵的定義與來源見 `research/literature/ai-features/ciciot2023-iot23.md` §2。

標記：〔實測〕跑過、有數字；〔推論〕沒有驗證。

## 結論

- 〔實測〕9 個 pcap 片段、17,390 個窗，39 欄裡 37 欄和官方 CSV 在相對誤差 1e-9 內 100% 相同（整數欄全部完全相同）。
- 〔實測〕`Rate`、`IAT` 不是逐位元相同：pcap2csv 用 float64 的 epoch 秒相減，我們用整數 ns。把兩邊用到的時間差反推回來，差距最多 2.38e-7 s，等於 2023 年附近 float64 的間距（2^-22 s）。也就是說，差的只是官方 CSV 自己的捨入誤差。相對誤差在窗很短（幾十 µs）時最大到 3.2e-2。
- 〔實測〕`Std`、`Variance`：definition 的 `std`／`var` 是母體版，pandas 是樣本版（n−1）；比對時乘上 n/(n−1) 才相同（相對誤差 ≤ 1.1e-11）。wnc-gw 目前沒有樣本版。
- 〔實測〕多個 CPU 同時更新同一個窗：結果不能用（2–8 個 CPU 時，窗內 packet 數不是 N 的佔 21–64%，送出的窗有 28–66% 是重複送出同一個窗）。`features test` 只用一個 CPU，所以上面的對齊結果不受這個問題影響；實際 `run` 時要另外處理。

## 檔案

| 檔案 | 內容 |
|---|---|
| `src/main.rs` | feature program（aya-ebpf，獨立 crate，編法同 `security_gateway/build.rs`） |
| `windows.json` | ring buffer `WINDOWS` 的 definition（每個滿 N 的窗一筆） |
| `partial.json` | array map `WIN` 的 definition（pcap 讀完時還沒滿的最後一個窗） |
| `pcap_stamp.py` | `stamp`：把 pcap 的時間戳寫進 frame 的前 8 bytes；`split`：照 `tcpdump -C 10` 切 10 MB 的小檔（pcap2csv 的第一步） |
| `run_docker.sh` | 編譯、複製到 wnc-gw 容器的 `/tmp/feat-window/`、每個片段切檔、蓋時間戳、跑 `features test` |
| `compare.py` | 和官方 CSV 逐窗、逐欄比對 |
| `race/`、`race_docker.sh` | 多 CPU 同時更新的實驗（一個 CPU 一個 thread 呼叫 `BPF_PROG_TEST_RUN`） |

中間產物：`~/datasets/feature_align/window/`（`csv/` 官方 CSV、`pcap/` 從 NAS 取的前 12 MB、`out/<case>/` 切好的小檔和輸出、`compare.md` 比對結果全文、`race.txt`）。

## eBPF 怎麼做

- map：BTF 的 `Array<Window, 1>`（`WIN`，只有 index 0，全域一個累加器）、BTF 的 `RingBuf<Window>`（`WINDOWS`，256 KiB）。`Window` 200 bytes，全部是整數。
- 掛點：TC（`classifier`）。entry：`window10_tc`、`window100_tc`（時間用 `bpf_ktime_get_ns()`），`window10_tc_pcapts`、`window100_tc_pcapts`（時間從 frame 的前 8 bytes 讀，給 `features test` 用，見下面「需要改 wnc-gw 的地方」1）。N 是 const generic，10 和 100 各一個 entry。
- 每個 packet：只算 Ethernet type 是 IPv4 或 ARP 的（和 pcap2csv 一樣，IPv6、802.3、其他都不算進窗）。長度是 `skb->len`（整個 frame）。照 pcap2csv（dpkt）的規則取值：
  - IPv4：TTL、protocol；不是 fragment（offset = 0）才解 L4。TCP：header 長度（data offset × 4，`Header_Length`）、flags、port；UDP：header 長度 8、port。ARP 這些都是 0。
  - 累加：packet 數、長度總和與平方和、min／max、時間的 min／max、和前一個 packet 的時間差總和（前一個 packet 是全域的，跨窗）、header 長度和 TTL 的總和、7 個 TCP flag 的個數、15 個 protocol 指示的個數（HTTP=80、HTTPS=443、DNS=53、Telnet=23、SMTP=25、SSH=22、IRC=21、DHCP=67↔68，port 是 src 或 dst 任一個；`LLC` 在 pcap2csv 裡恆等於 `IPv`）。
  - `Protocol Type` 是窗內 protocol 的眾數（pandas `mode()`，同票取最小值）：0（ARP）、1、2、6、17 各一個計數器，其他 protocol 共用一個計數器並記第一個看到的值，每個 packet 增量更新眾數。窗內出現兩種以上「其他」protocol 時會不準，`other_conflict` 記次數（這次 17,390 個窗都是 0；GRE 47 的窗有 147 個）。
- 送出：packet 數到 N 時，用 `bpf_ringbuf_output` 把整個 entry 送進 `WINDOWS`，再歸零（保留跨窗的上一個時間戳和窗的序號 `seq`）。
- verifier（gw 容器只有 `CAP_BPF`、`CAP_NET_ADMIN`）：一開始被拒兩次，都是 `R4 tried to add from different maps, paths or scalars, pointer arithmetic with it prohibited for !root`——編譯器把「依條件加到不同欄位」合成「算 offset 再加到指標」。改成每個欄位都無條件加（`w.tcp += t`，`t` 是 0 或 1）、選欄位時先 `read_volatile` 讀出所有候選值再選；另外 `Option<Packet>` 回傳時有沒初始化的 stack，改成 `#[inline(always)]`。

## definition

`windows.json`（ring buffer，沒有 key）和 `partial.json`（array，key 是 `index` u32）的 value 一樣，都是 `Window` 的 42 個欄位，derived：

| CSV 欄位 | derived |
|---|---|
| `Header_Length`、`Time_To_Live`、`AVG`、`Tot size` | `mean`（總和 ÷ packet 數） |
| 7 個 `*_flag_number`、15 個 protocol 指示 | `div`（個數 ÷ packet 數） |
| `Rate` | `sub`（`ts_max − ts_min`）→ `scale`（×1e-9）→ `div`（packet 數 ÷ 秒）；跨度 0 時是 null（pandas 是 inf） |
| `IAT` | `mean`（時間差總和 ÷ packet 數）→ `scale` |
| `Std`、`Variance` | `std`、`var`（母體版；比對時乘 n/(n−1)） |
| `ack/syn/fin/rst_count`、`Tot sum`、`Min`、`Max`、`Number`、`Protocol Type` | 原欄位 |

## 指令

```
bash tests/features/examples/window/run_docker.sh            # 全部 9 個；也可以只給 case 名稱
cd ~/datasets/feature_align/window && python3 -I <repo>/tests/features/examples/window/compare.py out csv > compare.md
bash tests/features/examples/window/race_docker.sh           # 多 CPU 實驗
```

## 片段來源

官方 CSV 從 Hugging Face 鏡像 `bencorn/CIC-IoT-2023` 的 `CSV/CSV/<資料夾>/<檔名>.pcap.csv` 下載（`tests/detection/hf_download.sh`，對鏡像記的 sha256）。pcap：5 個小檔在 `~/datasets/official_spot/`（和官方 sha256 核對過，見 `tests/detection/README.md`）；N=100 的 4 個從 NAS `ciciot2023/pcap_sample/` 取前 12 MB（`head -c`），只用切出來的第一個 10 MB 小檔（完整的）。

pcap2csv 先用 `tcpdump -C 10` 把 pcap 切成 10 MB 的小檔，每個小檔各自算窗（窗不跨小檔、小檔最後一個窗不滿 N、每個小檔第一個 packet 的 IAT = 0），再照 `os.listdir` 的順序把各小檔的 CSV 接起來。所以比對時也先切小檔（`pcap_stamp.py split`，和 `tcpdump -C 10` 逐位元組相同，Backdoor_Malware、Mirai-greip_flood 檢查過），每個小檔各跑一次 `features test`，再到 CSV 裡找連續相同的那一段。

| case | N | 小檔（用到的） | IPv4＋ARP 窗 | 在 CSV 的列 |
|---|---|---|---|---|
| Backdoor_Malware | 10 | 2（全部） | 3,218 | 2–3,219（CSV 全部） |
| Recon-PingSweep | 10 | 1 | 2,262 | 全部 |
| SqlInjection | 10 | 1 | 5,245 | 全部 |
| Uploading_Attack | 10 | 1 | 1,252 | 全部 |
| XSS | 10 | 2（全部） | 3,846 | 全部 |
| DDoS-SYN_Flood | 100 | 第 1 個（共約 200 個） | 1,133 | 102,545–103,677 |
| Mirai-udpplain | 100 | 第 1 個 | 172 | 14,036–14,207 |
| Mirai-greeth_flood | 100 | 第 1 個 | 89 | 13,007–13,095 |
| Mirai-greip_flood | 100 | 第 1 個 | 173 | 13,470–13,642 |

## 對齊結果（17,390 個窗）

| 欄位 | 完全相同 | 相對誤差 ≤ 1e-9 | ≤ 1e-6 | ≤ 1e-3 |
|---|---|---|---|---|
| 33 欄：7 個 flag 比例、4 個 count、14 個 protocol 指示（`DHCP` 以外）、`Protocol Type`、`Header_Length`、`Tot sum`、`Min`、`Max`、`AVG`、`Tot size`、`Number` | 100% | 100% | 100% | 100% |
| `Time_To_Live`、`DHCP` | 99.99% | 100% | 100% | 100% |
| `Std`（換成樣本版後） | 37.33% | 100% | 100% | 100% |
| `Variance`（換成樣本版後） | 25.20% | 100% | 100% | 100% |
| `Rate` | 0.02% | 0.26% | 66.38% | 99.75% |
| `IAT` | 0.00% | 0.30% | 69.74% | 99.79% |

- `Rate`、`IAT`：每個窗反推「N ÷ `Rate`」（窗的時間跨度）和「`IAT` × N」（時間差總和），兩邊差距每個 case 最多 2.10e-7～2.38e-7 s，沒有一個窗超過 float64 在 1.68e9 s 附近的間距 2.38e-7 s。〔實測〕
- `Std`、`Variance` 不是逐位元相同：我們用 Σx²/n − mean²，pandas 用兩次掃描的公式，最後幾位不同。〔推論，依公式〕
- 每個 case 的表、前幾個不同的窗：`~/datasets/feature_align/window/compare.md`。

## 找到的 dataset 細節（影響「部署時算出來和 CSV 一不一樣」）

1. **frame 長度是 tcpdump 截過的**〔實測〕：Mirai-greip_flood 的 pcap 檔頭 snaplen 是 1,500，但記錄裡的 frame 最長 8,634 bytes（GRO／TSO 合併過）。`tcpdump -r` 讀檔時照 libpcap 的行為截到 snaplen，所以 CSV 的 `Tot sum`、`Max` 最大就是 1,500；沒截之前第 3 個窗起就對不上（`Max` 2,922 vs 1,500）。gateway 上 `skb->len` 是實際長度，這類檔的長度特徵會和 CSV 不同。其他 8 個檔的 snaplen 是 262,144，沒有這個問題。
2. **10 MB 小檔的邊界**〔實測〕：每個小檔第一個 packet 的 IAT 是 0、最後一個窗不滿 N（Backdoor_Malware 第 2 個小檔最後一窗 8 個 packet）。gateway 是連續的流量，沒有小檔，每約 1 萬到 10 萬個 packet 才影響一個窗。
3. CSV 的列順序是 `os.listdir` 的順序，不是時間順序（DDoS-SYN_Flood 第一個小檔在第 102,545 列）。〔實測〕

## 多 CPU 同時更新（`race_docker.sh`，Docker，8 個 CPU）

`features test` 一次只在一個 CPU 上跑。實際 `run` 時每個收 packet 的 CPU 都會改同一個 `WIN` entry，讀—改—寫沒有原子性。`race/` 用 aya 載入同一支程式，開 T 個 thread、各自綁一個 CPU，把 packet 輪流分給它們呼叫 `BPF_PROG_TEST_RUN`（10 次重複），主 thread 同時讀 ring buffer。〔實測，數字每次跑會變〕

| 輸入 | T | 窗數（應為） | 算進窗的 packet ÷ 實際 | 窗內 packet 數 ≠ N | 長度總和不在 [min×n, max×n] | 同一個 seq 送出 2 次以上 |
|---|---|---|---|---|---|---|
| DDoS-SYN_Flood 第 1 小檔，N=100 | 1 | 11,325（11,325） | 100% | 0 | 0 | 0 |
| | 2 | 14,800 | 124% | 3,516 | 7,512 | 4,473 |
| | 4 | 20,197 | 151% | 10,479 | 10,226 | 11,783 |
| | 8 | 17,829 | 110% | 11,093 | 8,081 | 11,747 |
| Backdoor_Malware 第 1 小檔，N=10 | 1 | 30,110（30,110） | 100% | 0 | 0 | 0 |
| | 4 | 47,525 | 142% | 22,927 | 6,866 | 26,325 |
| | 8 | 36,375 | 94% | 23,196 | 9,589 | 23,178 |

- 超過 100% 是因為兩個 CPU 都看到 packet 數到 N、都送出同一個窗。這是每個 packet 都在搶同一個 entry 的壓力測試；實際搶的頻率看 NIC 把流量分到幾個 CPU（RSS），沒有量。〔推論〕
- 可能的做法（都沒做）：per-CPU 窗（每個 CPU 各自數 N 個，和「依到達順序連續 N 個」的定義不同）；`bpf_spin_lock` 包住更新（是否 GPL-only、wnc-gw 讀帶 lock 的 map 有沒有問題：未查）；或確認實機只有一個 RX queue。

## 需要改 wnc-gw 的地方

1. ~~**`features test` 沒有把 pcap 的時間戳給程式**~~（不改 wnc-gw，見 `../README.md`「需要改 wnc-gw 的地方」1）：`src/features/pcap.rs` 的 `packets()` 只回傳 frame bytes，`UserProgram::test_run` 的 `BPF_PROG_TEST_RUN` 也沒有 `ctx_in`。程式裡的 `bpf_ktime_get_ns()` 是試跑當下的時間，`Rate`、`IAT` 這類時間特徵無法用試跑驗證。這次的做法是 `pcap_stamp.py` 把時間戳寫進 frame 的前 8 bytes（MAC 位址的位置，這兩個 dataset 的特徵都不用 MAC），程式多一個 `*_pcapts` entry 去讀。建議：TC 試跑時把 pcap 時間放進 `ctx_in` 的 `__sk_buff.tstamp`（kernel 的 skb 試跑接受這個欄位，未在這台驗證），程式讀 `skb->tstamp`；XDP 的 `xdp_md` 沒有時間欄位，要另外想。
2. **樣本版 `std`／`var`**：`src/features/derive.rs` 的 `Moments` 是 Σx²/n − mean²（母體）。CICIoT2023（pandas）、CICFlowMeter 都是 n−1。建議 `std`／`var` 加一個參數（例如 `"ddof": 1`）。
3. **一支程式要同時讀 ring buffer 和 map**：滿 N 的窗走 ring buffer，pcap 結束時沒滿的窗在 array map。`features test` 一次只讀一個 map（要跑兩次，`win10`／`win10p`），`run` 時每個 `[[features]]` 各自載入、各自掛一份程式（`src/features/runtime.rs` 的 `start_one`），兩個 feature 等於同一個 packet 跑兩支程式、兩份 map。部署時只要 ring buffer 就夠，所以不是必要；但 connend 需要（見 `../connend/README.md`）。
4. 多 CPU：見上一節，是 feature program 的問題，不是 wnc-gw 的；但 doctor／文件可以提醒「全域累加器在多 CPU 下不正確」。

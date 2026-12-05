# connend — IoT-23 的 Zeek `conn.log`（connection 結束時一筆）用 wnc-gw 的特徵框架算

2026-11-21。用使用者寫的 eBPF feature program＋JSON definition，在 `wnc-gw features test` 裡算 IoT-23 `conn.log.labeled` 的欄位，和官方檔案逐條 connection、逐欄比對。欄位語意與 Zeek 的 timeout 見 `research/literature/ai-features/ciciot2023-iot23.md` §3。

標記：〔實測〕跑過、有數字；〔推論〕沒有驗證。

## 結論

- 〔實測〕6 個 scenario（完整 pcap，共 173,583 列）：IPv4 的 173,483 列全部對到一筆我們的記錄（多出 2 筆），10 個欄位逐欄相同的比例都 ≥ 99.98%：`proto`、`duration`、`orig_bytes`、`resp_bytes`、`conn_state`、`history`、`orig_pkts`、`orig_ip_bytes`、`resp_pkts`、`resp_ip_bytes`（`ts`、`id.*` 是比對用的 key，對到就相同）。
- 能做到這麼一致，是因為 eBPF 裡照 Zeek 的原始碼寫了 TCP 兩端的狀態機、sequence number 推算 payload、history 字母規則和各種 timer，不是只累加。最簡單的做法（payload 長度直接加總）`orig_bytes` 只有 99.66%。
- 〔實測〕沒做的：IPv6（Somfy-01 的 100 列）、`service`（Zeek 看 payload 判斷，這 6 個 scenario 有 8,741 列有值）、`missed_bytes`（要重組，13 列非 0）、TCP checksum 驗證和 content gap（`C`、`G`，造成 14–28 列不同）。
- 〔實測〕IoT-23 的 `conn.log` 是不同版本的 Bro／Zeek 產生的（`#open` 從 2018-05 到 2019-12），`history` 的 `T`、`W` 規則在 Bro 2.5、2.6、Zeek 3.0 不同；照日期選版本後 `history` 從 99.58% 升到 99.99%（3-1 這個 scenario：100% vs 99.58%）。
- 部署要補的：connection 結束主要靠 timer（S0 等 5 秒、UDP 閒置 60 秒），eBPF 沒有觸發點；這次一半的記錄（86,475／173,483）只能在 pcap 讀完時從 map 讀出來。**需要 wnc-gw 定期掃 map、把到期的輸出並刪掉**（見「需要改 wnc-gw 的地方」1；2026-12-05 做了，定義檔的 `"expire"`）。

## 檔案

| 檔案 | 內容 |
|---|---|
| `src/main.rs` | feature program（aya-ebpf，獨立 crate，編法同 `security_gateway/build.rs`） |
| `ended.json` | ring buffer `ENDED` 的 definition |
| `conns.json` | hash map `CONNS` 的 definition（value 和 `ended.json` 相同，多了 key） |
| `stats.json` | array `STATS`（packet 數、跳過的 packet、insert 失敗） |
| `run_docker.sh` | 編譯、複製到 wnc-gw 容器的 `/tmp/feat-connend/`、蓋時間戳（`../window/pcap_stamp.py`）、每個 scenario 每個版本跑 3 次 `features test`（ring、map、stats 各一次） |
| `compare.py` | 和 `conn.log.labeled` 比對 |
| `expire_docker.sh` | `run` 時用 `"expire"` 讀 `CONNS`：wnc-rep 重送一個 scenario，bpftool 每 10 秒數 map 的筆數，和不用 `expire` 比（2026-12-05：8-1 有 `expire` 時 940 → 8 → 2 筆、每條連線輸出一次；沒有時一直 2,064 筆、每秒全部輸出）。Pi 上的成本在 `security_gateway/DECISIONS.md` §23「到期刪除」：C17_Benign 每個封包少 2.8–6.0 µs |

中間產物：`~/datasets/feature_align/connend/`（`out/<scenario>.<版本>.{ring,map,stats}.jsonl`、`compare.md` 比對結果全文、`zeek_src/` 對照用的 Zeek／Bro 原始碼）。

## eBPF 怎麼做

- map：
  - `CONNS`：BTF hash，262,144 entries。key 16 bytes = 以 originator 為準的 5-tuple（`k_orig_h`、`k_resp_h`、`k_orig_p`、`k_resp_p`、`k_proto`）；value 320 bytes（`ConnFlat`：connection 的時間、timer、history，和兩端各 21 個欄位）。
  - `ENDED`：BTF ring buffer，4 MiB，記錄就是整個 value（`bpf_ringbuf_output` 直接從 map value 複製）。
  - `STATS`：BTF array，8 個計數器；`BLANK`：per-CPU array 一格，全 0，新 connection 拿它當 insert 的初值（避免在 stack 上清 320 bytes）。
- 掛點：TC（`classifier`）。entry：`connend_tc`（`bpf_ktime_get_ns()`，Zeek 3.0 以後的規則）；`connend_tc_pcapts`、`connend_tc_pcapts_bro26`、`connend_tc_pcapts_bro25`（時間從 frame 前 8 bytes 讀，給 `features test`；三個版本的 history 規則）。
- 每個 packet（IPv4、非 fragment 的 TCP／UDP／ICMP；其他跳過並計數）：
  1. 找 connection：先查正向 5-tuple（這個 packet 是 originator 送的），再查反向（responder 送的）。ICMP 的「port」照 Zeek：src = type，dst = 對應的回覆 type（echo 8↔0 等）或 code；沒有對應回覆的 type 只查正向。
  2. 已有的 connection 先看「如果中間沒有 packet，Zeek 的 timer 會不會已經把它移掉」或這個 SYN 是不是重用 5-tuple（`IsReuse`）：UDP／ICMP 閒置 60 秒；DNS port（53、137、5353、5355）的 DNS analyzer timer（每 10 秒檢查，閒置 9 秒就移除）；TCP 的 attempt timer（只有 SYN、5 秒）、關閉後 5 秒（`tcp_close_delay`）、RST 後 5 秒、半關閉的 expire timer（每 6 秒）、閒置 5 分鐘（port 21、22、23、513 建立後 1 小時，Bro 的 `conn/inactivity.bro`）。是的話把舊的送進 `ENDED`（`reason` = 2，`cause` 記是哪個）並刪掉，當成新 connection。
  3. 新 connection：照 Zeek 的 `likely_server_ports`（Bro 2.6 base scripts 的清單）決定要不要對調 originator（UDP：src 是常見 server port、dst 不是；TCP：第一個 packet 不是單純 SYN 時），對調時 history 先記 `^`。
  4. 兩個方向各自累加 packet 數、IP total length；TCP 照 `TCPSessionAdapter::Process` 跑：`init_endpoint`、相對 sequence、history 字母（`S`／`H`／`F`／`R` 依 sequence 去重，`A`／`D`／`I`／`Q` 每方向一次，`T`／`W` 依版本）、ack 更新對方、`update_last_seq`、兩端狀態機（INACTIVE、SYN_SENT、SYN_ACK_SENT、PARTIAL、ESTABLISHED、CLOSED、RESET）、`ConnectionClosed`。UDP：`D`／`d` 一次、payload 是 UDP length − 8。ICMP：payload 是 IP payload − 8。
  5. 每個 packet 之後重算 `o_size`／`r_size`（`TCP_Endpoint::Size()`：由 sequence 推 payload byte 數）、`conn_state`（照 `conn_state()` 的 13 種）、`deadline_ns`（沒有新 packet 時哪個時間點會結束，給 user space 掃 map 用）。
  6. TCP 的關閉第一次完成時（兩邊 FIN，或 RST），把當下的內容送進 `ENDED`（`reason` = 1，「早送」的版本，見下面）。
- 方向只在編譯期決定：`tcp_packet::<ORIG, V>` 對 originator／responder 各產生一份，`V` 是 Zeek 版本（25、26、30）。執行時才決定要改哪一端的話，編譯器會產生 verifier 不接受的指標運算（gw 容器沒有 `CAP_PERFMON`）；需要在執行時二選一的地方先 `read_volatile` 兩個值再選。第一次載入就通過 verifier。
- `history` 存成兩個 u64（`hist_lo`、`hist_hi`，每 byte 一個字母，最多 16 個；這 6 個 scenario 沒有超過 16 個字母的）＋`hist_len`。

## verifier：Pi 只有 `CAP_BPF` 時（2026-12-05）

〔實測〕原本的程式在 Pi（kernel 6.18）只有 `CAP_BPF`＋`CAP_NET_ADMIN` 時載不進去：`processed 1000001 insns (limit 1000000)`（E2BIG），一次載入牆上 106 秒；root 可以過（97,139 條）。筆電 kernel 7.0（Docker）沒有這個問題，所以 11-21 沒發現。log 顯示爆在 `tcp_packet` 裡（`frame1`，同一條指令最多 118 種狀態）：Zeek 的 TCP 狀態機有很多互相獨立的分支（端點狀態、SYN／FIN／RST 的 history、序號繞回、零視窗），每段的區域變數在不同路徑上值域不同，verifier 合併不了，組合數相乘；沒有 `CAP_PERFMON` 時還要再驗推測執行的路徑。

改法：`tcp_packet` 拆成五個 `#[inline(never)]` 的子程式，照原本的順序呼叫（`tcp_init_endpoint`、`tcp_history`、`tcp_acks`、`tcp_last_seq`、`tcp_state`），每段需要的 SYN／FIN、長度、序號由 `seg()` 從 packet 重算。每段的結果寫在 map value（`Conn`）裡，verifier 不追蹤 map 內容，子程式回傳後這段的分支就不會和下一段相乘。邏輯沒改。

| | 改前 | 改後 |
|---|---|---|
| Pi cap，`connend_tc`（verified_insns） | 被拒絕（到上限 1,000,001） | 72,382（verify 0.36 s） |
| Pi cap，三個 `_pcapts` entry | （沒試） | 71,103–72,189 |
| Pi root，`connend_tc` | 97,139（verify 1.03 s） | 18,900（0.07 s） |
| Docker `run_docker.sh` 的 54 個輸出檔 | | 去掉 `ts_ms`、排序後（hash map 的讀取順序每次不同）逐行和改前相同 |
| Pi，connend 本身每個封包的 eBPF 時間（`bpf_stats`，bridge、20k／50k，各 2 輪） | C17_Benign 1,590–1,688 ns、S_m60 655–693 ns | 1,730–1,801、698–719 ns |

- 〔實測〕每個 TCP 封包多 4 次子程式呼叫，C17_Benign（大多 TCP）每個封包多約 0.11–0.14 µs（7–8%），S_m60（大多 UDP，不進 `tcp_packet`）多約 0.03–0.04 µs；整台 CPU（µs/pkt：C17 50k 33.25／33.66 對 33.73／33.62）在雜訊內。
- 原始資料（不在 repo）：`~/datasets/throughput/incore/connend_split/`（`ce.kvl` 載入、`ce_split.kvl` 流量；`run.sh`、`pi_ce.sh`、`main.rs.before`；sha256 在 `SHA256SUMS`）；Docker 輸出 `~/datasets/feature_align/connend_split/{before,after}/out/`。流量量測用 `incore-features` branch 的 `tests/features/incore/pi/feat_run.sh`（工作負載 Ce、Ce2，`BPFSTATS=1`）。

## definition

`ended.json`、`conns.json` 的 value 是 `ConnFlat` 的 66 個欄位（兩端的欄位前綴 `o_`、`r_`），derived：

| 欄位 | derived |
|---|---|
| `duration` | `sub`（`last_ns − first_ns`）→ `scale`（×1e-9）。`last_ns` 是 Zeek 的 `last_time`：兩端都送過 FIN 之後不再更新 |
| `proto` | `enum`（1 icmp、6 tcp、17 udp） |
| `conn_state` | `enum`（1–13 → S0、S1、SF、REJ、S2、S3、RSTO、RSTR、RSTOS0、RSTRH、SH、SHR、OTH） |
| `orig_bytes`／`resp_bytes`、`orig_pkts`／`resp_pkts`、`orig_ip_bytes`／`resp_ip_bytes` | 原欄位 `o_size`／`r_size`、`o_pkts`／`r_pkts`、`o_ip_bytes`／`r_ip_bytes`。Zeek 在 duration 為 0 時把 `duration`、`orig_bytes`、`resp_bytes` 寫成 `-`，比對時同樣處理 |
| `history` | `hist_lo`、`hist_hi`、`hist_len`（definition 沒有字串型別，`compare.py` 解碼） |

## 指令

```
bash tests/features/examples/connend/run_docker.sh           # 全部 6 個 scenario × 3 個版本；也可以只給 scenario
systemd-run --user --wait --pipe --collect -p MemoryMax=6G -p MemorySwapMax=0 \
  python3 -I <repo>/tests/features/examples/connend/compare.py ~/datasets/feature_align/connend/out \
  ~/datasets/iot23/extracted/run1/opt/Malware-Project/BigDataset/IoTScenarios > ~/datasets/feature_align/connend/compare.md
```

## 片段來源

本機 `~/datasets/iot23/extracted/run1/.../IoTScenarios/` 的完整 pcap 和同資料夾的 `bro/conn.log.labeled`（原始壓縮檔的 md5 和 Zenodo 一致，見 `ciciot2023-iot23.md` S9）。都是經典 pcap、Ethernet、100 萬個 packet 以下，不用切：

| scenario | packets | conn.log 列 | `#open` | 用的版本 |
|---|---|---|---|---|
| CTU-IoT-Malware-Capture-3-1 | 496,959 | 156,103 | 2018-05-21 | Bro 2.5 |
| CTU-IoT-Malware-Capture-8-1 | 23,623 | 10,403 | 2018-08-08 | Bro 2.5 |
| CTU-Honeypot-Capture-7-1/Somfy-01 | 8,276 | 130（100 列 IPv6） | 2019-07-09 | Bro 2.6 |
| CTU-IoT-Malware-Capture-20-1 | 50,156 | 3,209 | 2019-10-18 | Zeek 3.0 |
| CTU-IoT-Malware-Capture-21-1 | 50,277 | 3,286 | 2019-10-20 | Zeek 3.0 |
| CTU-Honeypot-Capture-4-1 | 21,664 | 452 | 2019-12-05 | Zeek 3.0 |

版本是依 `#open` 日期和釋出時間（Bro 2.6 約 2018 年 11 月底、Zeek 3.0 約 2019 年 9 月底，`compare.py` 用 2018-11-27、2019-09-23 當分界，確切日期未查證）推的，IoT-23 沒寫實際用的版本。〔推論〕

## 對齊結果

對應方式：(orig_h, orig_p, resp_h, resp_p, proto, ts 到 µs) 相同；只有 5-tuple 對調後才相同的算 originator 判斷錯（2 列，都是 UDP，Zeek 在中途對調了方向）。

| proto | 列數 | `duration` | `orig_bytes` | `resp_bytes` | `conn_state` | `history` | `orig_pkts` | `orig_ip_bytes` | `resp_pkts` | `resp_ip_bytes` |
|---|---|---|---|---|---|---|---|---|---|---|
| tcp | 162,566 | 99.98% | 100% | 100% | 100% | 99.99% | 99.99% | 99.99% | 99.996% | 99.996% |
| udp | 9,708 | 100% | 99.99% | 99.99% | 99.98% | 99.98% | 99.99% | 99.99% | 99.99% | 99.99% |
| icmp | 1,209 | 100% | 100% | 100% | 100% | 100%（都是 `-`） | 100% | 100% | 100% | 100% |

- 簡單版 `orig_bytes`（每個 packet 的 TCP payload 長度直接加總，`o_payload`）：tcp 99.66%、`resp_bytes` 99.93%——重傳會被重複算。
- history 用哪個版本的規則（TCP 列數）：

| scenario | Bro 2.5 規則 | Bro 2.6 規則 | Zeek 3.0 規則 |
|---|---|---|---|
| 3-1（2018-05） | **154,158／154,158** | 154,112 | 153,510 |
| 8-1（2018-08） | **8,224／8,224** | 8,224 | 8,224 |
| Somfy-01（2019-07） | 9／10 | **10／10** | 9／10 |
| 20-1（2019-10） | 14／17 | 14／17 | **14／17** |
| 21-1（2019-10） | 12／15 | 12／15 | **12／15** |
| 4-1（2019-12） | 135／142 | 135／142 | **134／142** |

  差在：Bro 2.5 的 `T`（重傳）每方向只記一次、沒有 `W`（zero window）；Bro 2.6 的 `T`、`W` 依次數記（1、10、100…）；Zeek 3.0 起「segment 結尾剛好等於已看到的最後一個 byte」也算重傳。粗體是依日期選的。4-1 用 2.6 規則反而多對 1 列，可能當時用的是 2.6。

### 不一致的原因（全部列出）

| 欄位 | 列數 | 原因 |
|---|---|---|
| tcp `history` | 13 | Zeek 的 history 有 `C`／`c`（checksum 錯）或 `G`／`g`（content gap）：我們沒驗 checksum、沒有重組 |
| tcp `history` | 1 | 未查 |
| tcp `orig_pkts`、`orig_ip_bytes` | 8＋2 | 8 列同上（Zeek 丟掉 checksum 錯的 packet，不計數）；2 列未查 |
| tcp `resp_pkts`、`resp_ip_bytes` | 7 | 同上（checksum） |
| tcp `duration` | 28 | 兩邊都 FIN 之後 Zeek 還在更新 `last_time`。看過其中 2 條：Zeek 的 duration 包含 FIN 之後 20 秒的 packet，我們在關閉 5 秒後把它當成新的 connection（就是多出來的 2 筆，history `F`、`SH`）。Zeek 在 reassembler 還有未送出的資料時延後關閉（`DataPending`），我們沒有重組〔推論，依原始碼〕 |
| udp 各欄 | 1–2 | Zeek 在 connection 中途對調方向（history `D^d`、`^d`） |
| 沒對到的 100 列 | 100 | 全部是 Somfy-01 的 IPv6（ICMPv6 48、UDP 52），程式只處理 IPv4 |

### 「早送」：TCP 關閉時就送

`reason` = 1 的記錄是關閉完成當下的內容（不等 Zeek 的 5 秒）。8,540 條 TCP 有這筆記錄，和最後的記錄比：`conn_state` 99.98%、`duration` 99.47%、`history` 95.68%、`resp_pkts` 91.50%、`orig_pkts` 只有 29.81%——關閉後最後的 ACK 等 packet 還會進來（Zeek 會算進去）。〔實測〕

### 結束的記錄從哪裡來、要等多久

- 最後的記錄有 87,008 筆是 eBPF 自己送的（同一個 5-tuple 之後又有 packet，才發現上一條已經結束），86,475 筆是 pcap 讀完時從 map 讀出來的。〔實測〕前者多半是掃描器重用同一個 source port（3-1 的 73,545 筆是 S0 的 attempt timer）；實際流量裡大部分 connection 結束後不會再有同一個 5-tuple 的 packet〔推論〕，所以要靠 user space 掃 map。
- 用 `deadline_ns` 算「最後一個 packet 之後多久，掃 map 才會輸出」〔實測，pcap 時間〕：

| proto | conn_state | 列數 | 中位數 | 最大 |
|---|---|---|---|---|
| tcp | S0 | 153,843 | 5.0 s | 5.0 s |
| udp | SF | 6,855 | 60 s | 60 s |
| tcp | SF | 6,105 | 5.0 s | 5.0 s |
| udp | S0 | 2,850 | 60 s | 60 s |
| tcp | REJ | 2,324 | 5.0 s | 5.0 s |
| icmp | OTH | 1,209 | 60 s | 60 s |
| tcp | S1 | 45 | 3,600 s | 3,600 s |
| tcp | S2 | 33 | 3,600 s | 3,600 s |
| tcp | OTH | 14 | 300 s | 300 s |

  長連線沒有 active timeout：一直有 packet 就一直不會有記錄（Zeek 也是）。

## 需要改 wnc-gw 的地方

1. ~~**掃 map、輸出到期的 connection 並刪除**~~（2026-12-05 做了：定義檔的 `"expire"`，`conns.json` 已加 `"expire": "deadline_ns"`；`security_gateway/README.md`、DECISIONS §23「到期刪除」；Docker 驗證 `expire_docker.sh`）：`run` 時 hash map 是每個 interval 整個讀出來、每筆都寫一行、不刪（`src/features/runtime.rs` 的 `Source::Table`：`table.read` → `plan.round` → `json`）。connection 結束時一筆的用法需要：每次讀時只輸出「到期」的 entry，輸出後刪掉。建議 definition 加一個欄位指定到期時間（例如 `"expire": "deadline_ns"`，和 `bpf_ktime_get_ns()` 同一個時鐘 `CLOCK_MONOTONIC`），wnc-gw 讀到 `deadline_ns ≤ now` 的就輸出並刪除。刪除和 eBPF 更新之間有 race（讀完到刪掉之間進來的 packet 會不見），要用 `BPF_MAP_LOOKUP_AND_DELETE_ELEM` 或刪除前再比一次；`deadline_ns` = 0 表示沒有 timer。這次的數字：一半的記錄（86,475／173,483）只能這樣拿到。
2. **一支程式、多個輸出**（2026-11-30 起同一個 ELF、entry、hook 的幾個 `[[features]]` 共用一份載入的程式，只剩 `features test` 一次讀一個 map、要跑 3 次）：同一支程式要同時讀 ring buffer（`ENDED`）和掃 map（`CONNS`）。現在每個 `[[features]]` 只有一個 map，而且各自載入、各自掛一份程式（`runtime.rs` 的 `start_one` 每個 spec 呼叫一次 `UserProgram::load`）；設兩個 feature 等於每個 packet 跑兩份、兩份 map。`features test` 也一次只讀一個 map，這次每個 pcap 要跑 3 次（ring、map、stats）。建議一個 feature 可以列多個 map 各自的 definition。另外，`features test` 只會讀那個 feature 的 map：跑 `ce_stats` 時沒人讀 ring buffer，`STATS` 的 ring buffer 滿的計數（3-1 有 69,981 次）是這個原因，不是 ring run 漏資料（ring run 收到的 `reason` = 2 筆數和 `STATS` 的結束次數都是 74,699）。
3. **`features test` 沒有 pcap 時間戳**：同 `../window/README.md`「需要改 wnc-gw 的地方」1。這裡的 duration、所有 timer 都靠時間，沒有 `*_pcapts` 的做法就無法驗證。
4. **definition 不能描述巢狀 struct**：BTF 比對只看 struct 第一層的成員名稱（`src/features/check.rs` 的 `compare()`），程式裡兩端的 `Ep` 必須攤平成 `ConnFlat` 給 map 用（程式內部用同 layout 的 `Conn`，編譯期檢查 offset 相同）。可以接受，但文件要寫。
5. **沒有字串型別**：`history` 只能輸出成兩個 u64＋長度，要讀取端自己解碼。建議 `u8` 陣列加 `"as": "text"` 之類的選項。
6. 〔推論〕map 滿了（262,144 條）insert 會失敗、這條 connection 就不會有記錄，`STATS` 有計數（這次 0）；實際部署要用 LRU 或靠第 1 點把結束的刪掉。

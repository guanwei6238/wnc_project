# perpacket — 每個 packet 一筆（Whisper）

Whisper 每個 packet 取三個欄位：IPv4 total length、protocol（程式碼裡是依 TCP flag 編的 proto code）、和同一個 source IPv4 上一個 packet 的時間間隔；key 是 source IPv4（`research/literature/ai-features/whisper.md` C0）。這裡每個 packet 送一筆 ring buffer。

## 檔案

| 檔案 | 內容 |
|---|---|
| `../shared_prog/src/perpacket.rs` | eBPF（entry `perpacket`、`perpacket_small`） |
| `perpacket.json`、`perpacket_small.json` | 定義檔（`PP_EVENTS` 4 MiB、`PP_EVENTS_SMALL` 4 KiB） |
| `compare.py` | Python 參考實作＋比對（`python3 -I`） |

## eBPF 怎麼做

- **map**：`PP_LAST`（BTF hash，65,536 筆，key＝source IPv4，value＝上一個 packet 的 `bpf_ktime_get_ns()`）；`PP_STATS`（array：[0] 看過的 IPv4 packet 數，當作 `seq`；[1] ring buffer 滿的次數；[2] `PP_LAST` 滿的次數）；`PP_EVENTS` ring buffer。
- **每個 packet**（Ethernet＋IPv4，沒有 VLAN）：`seq` = fetch-add `PP_STATS[0]`；查 `PP_LAST` 算 `ipd_ns = now − last` 並寫回 now，key 第一次出現時 insert、`ipd_ns = 0`；reserve 一筆 56 bytes 的記錄，直接寫進 ring buffer：saddr、total_len、proto、tcp_flags、proto_code（Whisper `parserWorker.hpp`：SYN 1、FIN 40、RST 1、其他 TCP 1000、UDP 3、其他 10，依這個順序判斷）、seq、ts_ns、ipd_ns、`skb->tstamp`、drops（到這一筆為止 ring buffer 滿了幾次）。
- **何時送出**：每個 IPv4 packet 都送。ring buffer 滿就丟，`PP_STATS[1]` 加一，下一筆送出去的記錄帶著累計數；`seq` 的缺號也看得出來。
- Whisper 在 user space 相減算 interval，這裡在 eBPF 算；首包 Whisper 設 1e-5 秒，這裡是 0（讀取端換）。

## 定義檔

`saddr ipv4, total_len u16, proto u8, tcp_flags u8, proto_code u16, seq u64, ts_ns u64, ipd_ns u64, skb_tstamp u64, drops u64`（56 bytes）；derived：`ipd_s = scale(ipd_ns, 1e-9)`、`proto_name = enum(proto)`。

## 指令

```bash
cd tests/features/examples
bash test_docker.sh perpacket ~/datasets/throughput/pcaps_cic/C17_Benign.pcap \
  perpacket:perpacket:perpacket.json perpacket_small:perpacket_small:perpacket_small.json
python3 -I perpacket/compare.py ~/datasets/throughput/pcaps_cic/C17_Benign.pcap ~/datasets/feature_align/perpacket/perpacket.C17_Benign.jsonl
# run（和 ladder、timewindow 一起，見 ../README.md）
bash run_docker.sh ~/datasets/feature_align/timewindow/replay.C17_Portscan.pcap portscan
python3 -I perpacket/compare.py ~/datasets/throughput/pcaps_cic/C17_Portscan.pcap ~/datasets/feature_align/timewindow/run.portscan/fa_perpacket.jsonl \
  --max-frame 1514 --capture ~/datasets/feature_align/timewindow/run.portscan/cap.pcap --exclude-net 10.0.1.0/24 --exclude-net 10.0.2.0/24
```

## 資料

- `features test`：`C17_Benign.pcap`（CIC-IDS2017 Monday，200,000 個 packet，其中 IPv4 198,361 個，712 秒）。
- `run`：`C17_Portscan.pcap`（CIC-IDS2017 PortScan 時段，200,000 個 packet、181 秒），只留 IPv4（`replay.C17_Portscan.pcap`，199,645 個），wnc-rep 以原始時間 tcpreplay；超過 1,514 bytes 的 2,070 個 frame（抓包時 offload 合併的）送不出去，實際送 197,575 個。gw eth0 同時 `tcpdump -p` 當參考。
- 輸出在 `~/datasets/feature_align/perpacket/`（試跑）和 `~/datasets/feature_align/timewindow/run.portscan/`（run）。

## 結果（2026-11-21，Docker）

**`features test`（Benign）**

| entry | ring buffer | 記錄 | saddr、total_len、proto、tcp_flags、proto_code、是不是首包 | ipd |
|---|---|---|---|---|
| `perpacket` | 4 MiB | 198,361／198,361 | 全部 100% | 和 pcap 不一樣：wnc-gw 中位數 2,276 ns，pcap 408,000 ns |
| `perpacket_small` | 4 KiB | 12,600（6.35%） | 照 `seq` 對回去，留下的 100% | 同上 |

- `perpacket_small`：最後一筆的 `drops` = 184,840，`seq` 缺號 199 段。4 KiB 放得下 64 筆（每筆 56＋8 bytes header），`features test` 每 1,000 個 packet 才讀一次 ring buffer（`src/cli/features.rs` 的 `RING_DRAIN_EVERY`），所以每 1,000 個只留前 64 個。
- **ipd 在試跑裡沒有意義**：`BPF_PROG_TEST_RUN` 時 `bpf_ktime_get_ns()` 是跑測試的當下，pcap 的時間戳沒有傳進去，`skb->tstamp` 也是 0（198,361 筆都是 0）。

**`run`（Portscan，原始速度 1,083 pps）**

| 比對 | 結果 |
|---|---|
| 記錄數 | 197,575／197,575，`drops` 0，`seq` 不缺號 |
| 欄位（和 gw 上的抓包逐筆比） | 197,575／197,575 一致 |
| ipd 對 gw 上的抓包 | 197,332 個間隔；誤差中位數 324 ns、p90 772 ns、p99 2,120 ns、最大 33.6 µs；≤ 10 µs 的 99.77% |
| ipd 對原始 pcap | 誤差中位數 9.4 µs、p90 23.1 µs、p99 1.54 ms（tcpreplay 的時間誤差，不是 wnc-gw 的） |
| `skb->tstamp` | 197,575 筆都是 0（gw eth0 上有 tcpdump 在抓也是 0） |

**`run`，兩顆 CPU 同時 top speed**（`CPUS="1 2"`，`make_race_pcap.py` 的單一 UDP flow，每顆 200,000 個，合計約 52 萬 pps；`race_check.py`）

- ring buffer 丟了 158,548／400,000（39.6%），記錄裡的 `drops` 剛好也是 158,548；wnc-gw 讀了 29 次（每次最多 10,000 筆）。
- `PP_LAST` 的 race：18 個 ipd 是負的（另一顆 CPU 先寫了較晚的時間，`now − last` 在 u64 繞回）；6 筆的 `ts_ns` 比前一個 `seq` 早。單一 CPU（試跑、原始速度的 run）沒有出現。

## 不一致的原因

- 試跑的 ipd：時間來源不是 pcap（見上）。欄位本身沒有不一致。
- run 的 ipd 誤差：eBPF 的 `bpf_ktime_get_ns()` 和 tcpdump 的時間戳在 kernel 不同位置取（AF_PACKET 的 tap 在 tc ingress 之前），中位數 0.3 µs。
- 多 CPU：`last` 的讀和寫不是原子的；要避免可以用 `xchg` 換出舊值（BPF atomic 有 xchg），但同一個 source 的 packet 在不同 CPU 上的先後本來就沒有定義〔推論，未實作〕。

## 需要改 wnc-gw 的地方

1. ~~**試跑沒有 pcap 的時間**~~（不改 wnc-gw，見 `../README.md`「需要改 wnc-gw 的地方」1）：任何用時間的特徵（間隔、時間窗）都不能用 `features test` 對齊。kernel 的 `BPF_PROG_TEST_RUN` 對 skb 程式接受 `ctx_in`（`struct __sk_buff`，含 `tstamp`）〔kernel 文件，未在這裡驗證〕，wnc-gw 可以把 pcap 的時間放進 `tstamp`；但 run 時 tc ingress 的 `skb->tstamp` 在 veth 上是 0（上面量到的），程式得自己判斷「有 tstamp 用 tstamp、沒有用 ktime」，這要寫進範例和文件。XDP 的 `xdp_md` 沒有時間欄位。
2. **試跑每 1,000 個 packet 才讀 ring buffer**：小 ring buffer 在試跑丟的比 run 多（6.35% 留下），試跑結果不能代表 run；可以每個 packet 後都讀，或 ring buffer 的記錄數上限小於 1,000 時在 doctor／試跑提醒。
3. **一個 `[[features]]` 只讀一個 map**：`PP_STATS`（ring 滿、`PP_LAST` 滿的次數）沒辦法輸出；ring 滿的次數只能塞進每筆記錄。見 `../README.md`。
4. ring buffer 在 52 萬 pps 時丟 40%：要不要在 eBPF 先累積再送（Whisper 50 個一組）、或 wnc-gw 讀得更快，要等讀取端定了再量。

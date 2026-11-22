# ladder — 門檻階梯（NetBeacon）

NetBeacon 在 flow 的第 2、4、8…個 packet 各推論一次，flow-level 特徵是「flow 開頭到現在」的累積值：packet size 的 max／min／mean／variance、min IPD、size 落在某些區間的 packet 數；有 variance 時推論點放在 2 的冪次（`research/literature/ai-features/netbeacon.md` B1–B2、C2–C3）。這裡每到 2 的冪次送一筆累積快照，mean／variance 由 wnc-gw 的 derived 算。

## 檔案

| 檔案 | 內容 |
|---|---|
| `../shared_prog/src/ladder.rs` | eBPF（entry `ladder`） |
| `ladder.json` | 定義檔（`LD_EVENTS` ring buffer） |
| `compare.py` | Python 參考實作＋比對（`python3 -I`） |
| `../race_check.py`、`../make_race_pcap.py` | 兩顆 CPU 同時送同一條 flow 的檢查 |

## eBPF 怎麼做

- **map**：`LD_FLOWS`（BTF hash，65,536 筆；key＝雙向共用的五元組 `FlowKey`；value＝pkts、sum、sumsq、ipd_min_ns、last_ns、size_max、size_min、bins[8]）、`LD_STATS`（[0] ring 滿、[1] flow map 滿）、`LD_EVENTS` ring buffer。
- **每個 packet**（IPv4＋TCP／UDP，size＝IPv4 total length，NetBeacon 用 `ipv4.total_len`）：第一次出現時 `BPF_NOEXIST` insert（pkts 1、ipd_min = u64::MAX）；之後 pkts、sum、sumsq、所在的 bin 用 atomic fetch-add；size_max／size_min、`ipd = now − last_ns`、ipd_min 是一般的讀改寫。
- **何時送出**：fetch-add 回傳的 pkts＋1 是 2 的冪次（n & (n−1) = 0）時，reserve 一筆 96 bytes 的記錄寫入當下的累積值。fetch-add 讓每個門檻只有一個 packet 觸發。
- bins：NetBeacon P2P 的 [48,64)、[80,96)，加 covert channel 的 [96,112)…[176,192)（每 16 bytes）。用 `match` 每個分支固定的索引（變數索引 map value 會被 verifier 拒，見 `../README.md`）。
- 推論點不是 2 的冪次的任務（DDoS 的 {2, 5, 8, 16}）只要改觸發條件（例如查一個小陣列），這裡沒做。

## 定義檔

`a_addr ipv4, b_addr ipv4, a_port u16 big, b_port u16 big, proto u8, pkts u64, sum u64, sumsq u64, ipd_min_ns u64, size_max u32, size_min u32, bins u32×8, drops u32`；derived：`size_mean = mean(sum, pkts)`、`size_var = var(sum, sumsq, pkts)`（母體變異數，和 NetBeacon 的 E(X²)−E(X)² 相同）、`ipd_min_us = scale(ipd_min_ns, 1e-3)`。

## 指令

```bash
cd tests/features/examples
bash test_docker.sh ladder ~/datasets/throughput/pcaps_cic/C17_Benign.pcap ladder:ladder:ladder.json
python3 -I ladder/compare.py ~/datasets/throughput/pcaps_cic/C17_Benign.pcap ~/datasets/feature_align/ladder/ladder.C17_Benign.jsonl
# run（和 perpacket、timewindow 一起）
bash run_docker.sh ~/datasets/feature_align/timewindow/replay.C17_Portscan.pcap portscan
python3 -I ladder/compare.py ~/datasets/throughput/pcaps_cic/C17_Portscan.pcap ~/datasets/feature_align/timewindow/run.portscan/fa_ladder.jsonl \
  --max-frame 1514 --capture ~/datasets/feature_align/timewindow/run.portscan/cap.pcap --exclude-net 10.0.1.0/24 --exclude-net 10.0.2.0/24
# 兩顆 CPU
python3 -I make_race_pcap.py ~/datasets/feature_align/ladder/race.pcap 200000
CPUS="1 2" bash run_docker.sh ~/datasets/feature_align/ladder/race.pcap race --topspeed
python3 -I race_check.py ~/datasets/feature_align/timewindow/run.race 400000
```

## 資料

試跑用 `C17_Benign.pcap`（11,266 條 flow）；run 用 `C17_Portscan.pcap` 的 IPv4（原始速度，見 `../perpacket/README.md`）；兩顆 CPU 用 `make_race_pcap.py` 產生的單一 UDP flow（每個 packet 100 bytes）。輸出在 `~/datasets/feature_align/ladder/`、`~/datasets/feature_align/timewindow/run.portscan/`、`run.race/`。

## 結果（2026-11-21，Docker）

| 情境 | 參考快照 | wnc-gw | pkts、sum、sumsq、max、min、bins | mean、var（derived） | ipd_min |
|---|---|---|---|---|---|
| 試跑，Benign | 31,693 | 31,693 | **100%** | 100%（相對誤差 1e-6 內） | 不能比（試跑沒有 pcap 時間） |
| run，Portscan，對 gw 抓包 | 87,073 | 67,865 | 有的 67,865 筆 100%；**缺 19,208（22%）** | 100% | 誤差中位數 492 ns、p90 1.2 µs；≤ 10 µs 99.75% |

- 試跑的快照數：n=2 11,248、4 10,227、8 4,799、16 3,617、32 1,214 … 2048 2。
- run 缺的 19,208 筆全部是 `LD_FLOWS` 滿了之後的 flow：抓包裡有 84,196 條 flow（port scan 每個 port 一條），有快照的 flow 依首次出現的順序最大是第 65,535 條（0 起算），也就是只有前 65,536 條被追蹤。插入失敗的次數在 `LD_STATS[1]`，wnc-gw 讀不到。
- ipd_min 對原始 pcap：誤差中位數 12.5 µs（tcpreplay 的時間誤差）。
- **兩顆 CPU**（合計約 52 萬 pps、400,000 個 packet）：18 個門檻（2…262,144）各觸發一次；18 筆裡 1 筆不一致：n=262,144 的快照 sum、sumsq、bin 都是 262,145 個 packet 的量（pkts fetch-add 之後、讀快照之前，另一顆 CPU 的 packet 加進去了）。size 都一樣，所以 max／min 的 race 這裡看不到；last_ns 的 race 見 `../perpacket/README.md`（18 個負的間隔）。

## 不一致的原因

- map 滿：見上，entry 沒有人刪。
- 快照不是一致的截面：只有 pkts 和觸發是 atomic，其他欄位在讀快照時可能已經多了別的 CPU 的 packet；size_max／size_min／last_ns／ipd_min 是讀改寫，多 CPU 時可能遺失更新〔推論：max／min 沒有量到〕。要完全一致要用 `bpf_spin_lock`（map value 裡放 `struct bpf_spin_lock`，需要 BTF）〔未實作〕。不能用 per-CPU map：觸發要看整條 flow 的 packet 數。

## 需要改 wnc-gw 的地方

1. **閒置的 entry 沒人刪**：長時間跑或 flow 很多（掃描、DDoS）時 map 一定會滿，之後的 flow 全部沒有特徵（這裡 22% 的快照）。需要 wnc-gw 依一個時間欄位刪過期的 entry（eBPF 的 `bpf_timer` 是 GPL-only），或用 LRU hash 並接受被擠掉的 flow 重算。
2. **一個 `[[features]]` 只讀一個 map**：`LD_STATS` 讀不到，map 滿了沒有人知道。
3. 試跑沒有 pcap 的時間（同 `../perpacket/README.md`）：ipd_min 只能用 run 驗證。

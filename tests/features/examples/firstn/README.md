# firstn — 每條 flow 的前 N 個 packet（nPrint）

nPrint 入侵偵測的設定：每條 flow 前 5 個 packet 的 IPv4＋TCP／UDP header（`-4 -t -u`，無 payload），每個 bit 一欄、header 不在的位置填 −1（`research/literature/ai-features/nprint.md` B、C.1）。這裡驗證 eBPF 能不能把這些 bytes 原樣送出來。

## 檔案

| 檔案 | 內容 |
|---|---|
| `../shared_prog/src/firstn.rs` | eBPF（entry `firstn`、`firstn_small`） |
| `firstn.json` | 定義檔（`FN_EVENTS` ring buffer） |
| `compare.py` | Python 參考實作＋比對（`python3 -I`），也示範把一筆記錄轉成 nPrint 的 bit 欄 |

## eBPF 怎麼做

- **計數 map**：`FN_COUNT`，BTF hash，65,536 筆；key 是雙向共用的五元組（較小的 (address, port) 放前面，`FlowKey` 16 bytes，pad 明寫成 0），value 是 u32 的 packet 數。
- **每個 packet**：只看 IPv4 且有 TCP／UDP header 的（不是後續 fragment）。查 `FN_COUNT`：有就 atomic fetch-add 拿到這個 packet 的序號；沒有就 `BPF_NOEXIST` insert 1（序號 0），insert 失敗（別的 CPU 先插了）再查一次並 fetch-add。所以多 CPU 時每個序號只會給一個 packet。
- **何時送出**：序號 < N（N=5，常數）時 reserve 一筆 ring buffer，把 `ip[60]`、`l4[60]` 先清 0，再用 `bpf_skb_load_bytes` 複製 IHL×4 bytes 的 IPv4 header 和 data offset×4（TCP）或 8（UDP）bytes 的 L4 header。記錄另外帶方向（saddr、daddr、sport、dport）、序號、`ip_len`、`l4_len`、`drops`（ring buffer 滿而沒送出的累計數）。
- `firstn_small`：同一支程式但計數 map 只有 1,024 筆，用來看 map 滿了會怎樣。
- 計數 map 的 entry 沒有人刪（沒有閒置過期），所以 map 大小就是「能追蹤的 flow 總數」。
- `-1` 填充、bit 展開留給讀取端：定義檔只能描述固定長度的陣列，所以 eBPF 把 header 補 0 到 60 bytes，並送 `ip_len`／`l4_len` 讓讀取端知道 header 到哪裡（`compare.py` 的 `nprint_bits`）。

## 定義檔

```json
{"map": "FN_EVENTS", "value": [saddr ipv4, daddr ipv4, sport u16 big, dport u16 big, proto u8, index u8,
  ip_len u8, l4_len u8, drops u32, ip u8×60, l4 u8×60]}
```

## 指令

```bash
cd tests/features/examples
bash test_docker.sh firstn ~/datasets/throughput/pcaps_cic/C17_Benign.pcap firstn:firstn:firstn.json firstn_small:firstn_small:firstn.json
python3 -I firstn/compare.py ~/datasets/throughput/pcaps_cic/C17_Benign.pcap ~/datasets/feature_align/firstn/firstn.C17_Benign.jsonl
```

（大檔案用 `systemd-run --user --wait --pipe --unit … -p MemoryMax=4G -p MemorySwapMax=0 python3 -I …` 跑。）

## 資料

`~/datasets/throughput/pcaps_cic/C17_Benign.pcap`：CIC-IDS2017 Monday（2017-07-03 22:00 UTC 起）200,000 個 packet、712 秒（`tests/ids_throughput` 實驗 5 的切片）。輸出在 `~/datasets/feature_align/firstn/`（`*.jsonl`、`*.log`、`*.compare.txt`）。

## 結果（2026-11-21，Docker，`features test`）

| entry | 計數 map | flow | 參考記錄 | wnc-gw 記錄 | 完全一致 | header bytes |
|---|---|---|---|---|---|---|
| `firstn` | 65,536 | 11,266 | 48,799 | 48,799 | **48,799（100%）** | 1,916,268／1,916,268 |
| `firstn_small` | 1,024 | 11,266 | 48,799 | 4,551 | 4,551（9.3%）；缺 44,248，沒有錯的 | 181,256／181,256 |

- 依序號：0 是 11,266、1 是 11,248、2 是 10,331、3 是 10,227、4 是 5,727（少於 5 個 packet 的 flow 只有前幾個）。
- 一致的定義：方向、ports、`ip_len`、`l4_len`、header 的每個 byte（含 TCP options），以及 header 之後補的 0。
- `firstn_small`：只有最先出現的 1,024 條 flow 有記錄，其他 10,242 條一筆都沒有。插入失敗的次數記在 `FN_STATS[1]`，但 wnc-gw 讀不到（見下面）。

## 限制與要改 wnc-gw 的地方

- **計數 map 沒有人清**：entry 永遠不刪，map 滿了之後新的 flow 全部拿不到（`firstn_small` 的結果）。這個 pcap 712 秒就有 11,266 條；長時間跑一定會滿。改成 LRU hash 不會滿，但被擠掉的 flow 再出現時會從序號 0 重算、多送 5 筆。要正確需要 wnc-gw 能刪閒置的 entry（例如定義檔指定一個「最後時間」欄位和逾時，讀的時候刪），或 eBPF 用 `bpf_timer`（GPL-only，專案不用）。〔推論〕
- **一個 `[[features]]` 只讀一個 map**：`FN_STATS`（ring 滿、計數 map 滿、header 讀不到的次數）沒有辦法輸出。每個 `[[features]]` 各自載入一份 ELF，map 也各自一份，所以另外寫一個 `[[features]]` 指向 `FN_STATS` 讀到的是另一份、永遠是 0。現在的做法是把 ring 滿的次數放進每筆記錄的 `drops`；map 滿的次數沒有地方放。需要 wnc-gw 讓同一個 feature 讀多個 map（或附帶一個計數 map）。
- **順序**：多 CPU 時 ring buffer 裡的順序不一定等於到達順序；記錄自己帶 `index`，所以讀取端可以照序號排。
- `features test` 只有一顆 CPU，沒有測到多 CPU 的情況；序號用 fetch-add 和 `BPF_NOEXIST`，設計上不會重複（未在多 CPU 下量）。

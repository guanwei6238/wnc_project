# tests/features/examples — 主流 ML 流量分析要的特徵，用 `[[features]]` 做不做得到

四種用法（`research/literature/ai-features/SYNTHESIS.md` §1）各寫一支 eBPF feature program＋定義檔，和 Python 從同一個 pcap（或 gw 上同時抓的包）算的參考值逐筆比。細節在各目錄的 README。

| 目錄 | 系統 | 怎麼送 | 做得到？ | 一致率（2026-11-21，Docker） |
|---|---|---|---|---|
| `perpacket/` | Whisper | 每個 packet 一筆 ring buffer | 能 | 試跑欄位 198,361／198,361；run 的間隔對 gw 抓包 ≤ 10 µs 99.77%（中位數誤差 0.3 µs） |
| `firstn/` | nPrint（N=5） | per-flow 計數 map，前 N 個送 header bytes | 能 | 48,799／48,799 筆、1,916,268 bytes 全部相同 |
| `ladder/` | NetBeacon | per-flow 累積，第 2^k 個送快照 | 能，flow 數超過 map 時不能 | 試跑 31,693／31,693；run 有的 67,865 筆全對，但 map 滿了缺 22% |
| `timewindow/` | host aggregation（10 s） | per-CPU map 累加，每 10 s 讀、delta | 計數能；entropy 要讀取端算 | 試跑 kind 0–4 100%；run 每窗 98.57%（窗邊界），entropy 相等 97.8–98.9%（間隔 80%） |

## 檔案

| 檔案 | 內容 |
|---|---|
| `shared_prog/` | 四種共用的 eBPF crate（aya-ebpf）：`main.rs`（Ethernet＋IPv4 解析、雙向共用的 `FlowKey`、atomic add），`perpacket.rs`、`firstn.rs`、`ladder.rs`、`timewindow.rs` |
| `pcapref.py` | Python 參考實作共用：讀經典 pcap、照 eBPF 的規則解析 |
| `lib.sh` | 編譯、複製到 wnc-gw 容器、寫 `[[features]]` |
| `test_docker.sh` | `wnc-gw features test`（`BPF_PROG_TEST_RUN`），輸出到 `~/datasets/feature_align/<kind>/` |
| `run_docker.sh` | `wnc-gw run`＋wnc-rep tcpreplay＋gw eth0 tcpdump；perpacket、ladder、timewindow 一起跑 |
| `make_race_pcap.py`、`race_check.py` | 兩顆 CPU 同時送同一條 flow（`CPUS="1 2"`）的 pcap 與檢查 |
| `bpf_atomics.py` | 列出 ELF 裡的 atomic 指令有沒有 `BPF_FETCH` |

中間產物都在 `~/datasets/feature_align/<kind>/`（不在 repo）。

## 編譯

和 `security_gateway/build.rs` 相同（`nightly-2026-11-13`、`bpfel-unknown-none`、`-Z build-std=core`、bpf-linker `--btf`），**另外加 `-Ctarget-cpu=v3`**：fetch-and-add（`BPF_ATOMIC | BPF_FETCH`）要 v3。`core::sync::atomic` 在這個 target 不能用，改用 `core::intrinsics::atomic_xadd`（`#![feature(core_intrinsics)]`）。

**`Relaxed` 會編錯**：用 `AtomicOrdering::Relaxed` 時 bpf-linker 0.13 產生的是不帶 `BPF_FETCH` 的 atomic add（`bpf_atomics.py`：16 個都是 imm 0x0），但程式照樣把暫存器當成舊值用，結果是加的數字本身（1）：ladder 的 428 筆快照 pkts 全是 2、firstn 的序號只有 0 和 1。改成 `SeqCst` 之後 imm 0x1（有 FETCH），結果正確。verifier 不會擋這種錯。

## verifier（容器只有 `CAP_BPF`、`CAP_NET_ADMIN`，沒有 `CAP_PERFMON`）

`../README.md` 列過的四種之外，這次又遇到三種（2026-12-05 加第四種）：

| 錯誤 | 原因 | 改成 |
|---|---|---|
| `attempt to corrupt spilled pointer on stack` | LLVM 把 u32 存進原本放指標的 stack slot（沒有 `CAP_PERFMON` 不准部分覆寫） | 記錄直接寫進 ring buffer 的 reserve，不先在 stack 組；長度用 u64；統計 map 的指標用到才查（少留幾個指標在 stack） |
| `R5 pointer arithmetic with it prohibited for !root` | 30 個清 0 的 store 被 LLVM 合成 memset 迴圈（ringbuf 指標加變數） | `write_volatile` |
| `R4 invalid zero-sized read: u64=[0,252]` | LLVM 知道長度 ≥ 20 就把檢查拿掉，verifier 看不到下界 | 複製前用 `core::hint::black_box` 再檢查一次範圍 |
| `BPF program is too large. Processed 1000001 insn`（只在 Pi kernel 6.18 的 cap 出現；筆電 7.0 沒有） | 一個函式裡互相獨立的分支太多，verifier 合併不了狀態、組合數相乘，沒有 `CAP_PERFMON` 時還要驗推測執行的路徑（connend 的 `tcp_packet`） | 拆成幾個 `#[inline(never)]` 的子程式，每段把結果寫進 map value 再回傳（`connend/README.md`「verifier：Pi 只有 `CAP_BPF` 時」）；要在 Pi 上用 cap 試載，Docker 測不出來 |

## Docker testbed 的注意事項

- `run` 時 wnc-rep 用 tcpreplay 從 lan 口送：dataset 原本的 MAC 會讓 wnc-lan bridge 把 dataset 的 router MAC 學在 wnc-rep 那一口、之後不再 flood，gw 只收到 125／197,575 個。所以 `run_docker.sh` 先 `tcprewrite` 成 dst＝gw eth0、src＝wnc-rep；gw 沒有 dataset 位址的路由，rp_filter（loose）在 tc ingress 之後把它們丟掉，不會轉送、不會進 Suricata。
- tcpreplay 送不出超過 MTU 的 frame（CIC 的 pcap 有抓包 offload 合併的大 frame）：Portscan 2,070 個，比對時用 `--max-frame 1514` 或直接用 gw 上的抓包當參考。`features test` 收 13,194 bytes 的 frame 沒問題（kernel 7.0）。
- feature 的輸出在 `/var/log/wnc-gw/features/<name>.jsonl`，其他人也在用，所以 run 的 feature 叫 `fa_*`；容器內的檔案在 `/tmp/feat-<kind>/`（run 用 `/tmp/feat-timewindow/`）。

## 需要改 wnc-gw 的地方（證據在各目錄）

1. ~~**試跑沒有 pcap 的時間**~~（perpacket、ladder、timewindow；2026-12-06 開發者決定不改 wnc-gw：實驗時依需要把 pcap 的時間寫進特徵用不到的 header 欄位（現在是 MAC 位址），程式多一個讀它的 entry；試跑只驗證「給定這些封包和時間，算出來的對不對」，實際的時鐘、多 CPU、GRO 用 run 和 Pi 驗證。計畫方需要標準做法時，再考慮由 wnc-gw 在每個封包前寫一個約定的全域變數（TC、XDP 都能用）。）：`bpf_ktime_get_ns()` 是測試當下（試跑的間隔中位數 2.3 µs，pcap 是 408 µs），`skb->tstamp` 是 0；任何時間類特徵都只能用 run 驗證。可以把 pcap 時間放進 `BPF_PROG_TEST_RUN` 的 `ctx_in`（`__sk_buff.tstamp`）〔未驗證〕，但 run 時 veth 的 tc ingress `skb->tstamp` 也是 0（量到的），程式要自己選時間來源。
2. **map 的 entry 沒人刪**（firstn、ladder、timewindow）：Portscan 181 秒 84,196 條 flow，65,536 筆的 map 只追蹤得到前 65,536 條，ladder 缺 22% 快照；小 map 的版本更明顯。需要過期刪除，時間窗則適合讀的時候刪（`BPF_MAP_LOOKUP_AND_DELETE_BATCH`）。
3. **一個 `[[features]]` 只讀一個 map，而且每個 `[[features]]` 各載入一份 ELF、map 各自一份**：程式內部的統計（ring 滿、map 滿、讀不到 header）沒辦法輸出；只能把 ring 滿的次數塞進每筆記錄（`drops`），或把計數放進同一個 map 的特殊 key（timewindow）。
4. ~~**entropy**~~（2026-12-06 開發者決定先不做：常用的 dataset（CICFlowMeter、Zeek、CICIoT2023）都沒有時間窗和 entropy，只有 host-aggregation-ids 等個別論文用；等 edge AI 決定要用 host 時間窗類的特徵時，再量 B（陣列分 K 格）的誤差，在 A（wnc-gw 分組彙總）、B 之間選）：沒有 log，而且要跨記錄分組（同一個 host 的每個值各一個 entry），derived 只能在一筆裡算。
5. **新 key 的 delta 是 null**、**每次讀輸出整個 map**（timewindow：201,738 筆裡約 87,700 筆有值）。
6. 小的：試跑每 1,000 個 packet 才讀 ring buffer（4 KiB 的 ring 只留 6.35%）；`ts_ms` 比實際讀 map 晚約 5 ms。

## 多 CPU（`run`，兩顆 CPU 同時 top speed，合計約 52 萬 pps）

- ladder 的門檻每個只觸發一次（fetch-add），18 筆快照有 1 筆多算了另一顆 CPU 的 1 個 packet。
- perpacket 的 ring buffer 丟 39.6%（記錄的 `drops` 和缺號一致）；`last` 的讀改寫有 18 個負的間隔。
- 試跑只有一顆 CPU，原始速度的 run 也幾乎都在送端那顆 CPU 上（veth 在送端的 CPU 收），這些 race 只有在同一條 flow／host 同時進兩顆 CPU 時才出現。Pi 的實體網卡依 RSS 分 CPU，同一條 flow 通常在同一顆〔推論，未在 Pi 上量〕。

# tests/cpu_alloc — 同一台 Pi 上，網卡中斷、轉送、Suricata、edge AI 怎麼分 CPU

問題（2026-11-02）：地端會有 rule（Suricata）和 edge AI，edge AI 跑在 gateway 同一台機器上（`.claude/skills/gateway-architecture/references/decisions.md` O19）。Pi 4 的 4 顆核心要分給網卡中斷、轉送、Suricata 和 edge AI。
- 實驗 1：CPU 0 是所有網卡中斷所在、也是 10/30 量到的轉送瓶頸。RPS、搬 IRQ、threaded NAPI 能把天花板推多高？
- 實驗 2：edge AI 和 Suricata 搶 CPU 時，三種分配做法下各損失多少？

實驗計畫先給一個 subagent 審查過（審查意見：CPU 改用 `/proc/stat` 的「經過時間 − idle」、要算 qdisc 丟包、eth0 只有 IRQ 29 有流量、xhci 的 IRQ 搬不動、實驗 2 改成比較三種分配做法）。

## 量法

- 平台：Pi 4 Model B 4 GB、**鎖 1000 MHz**、governor performance、kernel 6.18.50+rpt-rpi-v8、Suricata 8.0.7；系統的 suricata.service 停掉。
- 拓樸：方案 B（`tests/ids_inline/planb_pi.sh`）。筆電 USB 網卡 ── Pi eth0 [netns wgw: br0] Pi eth1.20 ── 筆電 eno2.20；筆電的 tcpreplay 在 `wnc-gen` 容器、依 MAC 從兩張網卡送。
- **eth0 的 Ethernet PAUSE 關掉**（`alloc_pi.sh pause off`）：開著的話 Pi 會讓筆電暫停，看不到丟包（10/30 的發現）。實驗結束後改回 on。
- 工作負載：
  - B0 只有 bridge（沒有 wnc-gw、沒有 nft 規則）
  - B1 wnc-gw `protection = "ips"`、full rules（ET Open 2026-10-30 快照）、2 個 queue，S_m17（掃描，99.8% 純 SYN、很多 flow）
  - B2 wnc-gw ips、1 queue、全部信任（ct mark），S_m60（一條 UDP 連線為主）
  - 每個 pcap 約 20 萬個封包、平均 60–71 bytes；B0、B2 用 `--loop` 讓每個速率點至少 5 秒
- 放置（`alloc_pi.sh place`）：
  - A0 預設：IRQ 29（eth0 的 RX 和 5 個 TX ring）、xhci 的 IRQ 30 都在 CPU 0，RPS 關
  - R1：eth0 rx-0 的 RPS 到 CPU 1
  - R123：RPS 到 CPU 1–3
  - I1：IRQ 29 搬到 CPU 1
  - T1：eth0 threaded NAPI，NAPI kthread 綁 CPU 1
  - xhci（USB 網卡 eth1）的 IRQ 是 brcmstb MSI，不能搬；S_m17 99.8%、S_m60 99% 的封包從 eth0 進來，所以 eth1 不設 RPS。
- 每個速率點前後各讀一次 `alloc_pi.sh snap`：
  - 各 CPU 的忙碌時間 = 經過時間 − idle − iowait（`/proc/stat`；NO_HZ 下 idle 是精確的，而且 idle 時處理的中斷不算 idle）
  - softnet（backlog 丟包、squeeze、RPS 次數）、IRQ 29/30 與 NET_RX/NET_TX 的每 CPU 次數
  - qdisc 丟包（eth0、eth1.20、eth1）、方案 B 的計數（rx/tx、網卡 miss/drop、nfq 丟包）
  - Suricata worker 執行緒與 burner 的 schedstat
  - 溫度、throttled、時脈、swap
- 處理不過來而丟（cap_loss）= nfq queue 滿 + qdisc 丟 + max(沒收到 + softnet backlog 丟, 網卡 miss + rx_dropped)。網卡的 rx_dropped 已含 backlog 丟的，所以兩邊取大的。**容量 = cap_loss ≤ 0.1% 的最高實際速率**；連續兩個速率 > 1% 就停。
- loss_pct 是端到端（送出 − 轉送出去），包含 Suricata 自己的判決丟包（S_m17 是重播，約 26–28% 被 Suricata 以 stream 錯誤丟掉，和容量無關，10/29 已知）。ips 下 wnc-gw 啟動後的**第一個速率點**判決丟包比較多（S_m17 約 48%、S_m1 約 30–37%，之後的點 26–28%、4–13%）；容量只看 cap_loss，不受影響。
- µs/封包（全機）= 4 顆 CPU 忙碌時間總和 ÷ Pi 收到的封包；這個數字也包含窗口裡 ssh 讀計數的背景（每點約幾十 ms），在低速時會偏高一點。

## 檔案

| 檔案 | 用途 |
|---|---|
| `alloc_pi.sh` | Pi 端：snap、place、pin_suricata、pause、burner_start／stop |
| `alloc_run.sh` | 筆電端：sweep（實驗 1）、ai（實驗 2）、exp1、exp2、exp1b、exp2b、exp1c、exp1d、exp3（acctpt）、exp4（routed 對 bridge）、exp5–exp8（多份複本） |
| `alloc.py` | 兩次 snap 相減、彙整成表（`cap`、`ai`、`modes`、`copies`、`trust`）；ids 另算複本丟失（copy_loss）和檢查容量，多份複本另算讀取端的丟失（xcopy_loss） |
| `burner.c` | edge AI 替身：cpu（L1 內運算）、mem（STREAM triad，每執行緒 3×8 MiB）、mlp（float32 MLP 256-1024-1024-256，權重約 6 MiB） |
| `fanout/` | 實驗 5 的 user space 分發程式（Rust）：從一個 NFLOG group 收複本，分給 N 個讀取執行緒（各一個 8 MiB 環狀緩衝，每 1 ms 讀一次），統計寫在 `/dev/shm/fanout.stats` |
| `trust_run.sh` | 實驗 13 筆電端：不信任（U）、ct mark 信任（C，`16137e0` 的 wnc-gw）、TC 信任（T）的速率掃描，`round` 跑兩種模式 × 切片 × U C T × ips ids |
| `gw_pcap.py` | 實驗 13 的切片處理：留下經過 gateway 的封包（`.gw`）、信任後會走 fast path 的封包和它們的連線（`.fp`、`.fp.flows`）、只留開頭有 SYN 的 TCP 連線（`.whole`） |
| `drop_check.sh`、`trust_diag_*.sh`、`core_counters.sh` | 實驗 13 的診斷：U 的 Suricata 丟包原因、兩張網卡的順序、wnc-gw 自己的 CPU、量測期間走 fast path 的比例 |

原始資料：筆電 `~/datasets/throughput/cpu_alloc/alloc.kvl`（每點一行，含 exp1b、exp2b、exp1c、exp1d、exp3）、`main.log`、`ext.log`、`exp1c.log`、`exp1d.log`、`night_laptop.log`（exp3）；實驗 4、5 在 `night1104.kvl`、`night1104.log`、`night1104b.log`、`night1104d.log`，routed 丟包的診斷在 `routed_diag.log`、`routed_ct_diag.txt`、`diag.kvl`；實驗 13 在 `trust.kvl`、`trust_run.log`（`pilot.kvl` 是試跑），診斷在 `drop_check.kvl`、`probe*.log`、`probe3.kvl`、`probe4.kvl`、`top_*.log`、`run_*.log`，切片在 `~/datasets/throughput/planb/trust/`；複本在 `results/`。

## 實驗 1 結果（2 輪，數字是「輪 1／輪 2」）

### 容量（cap_loss ≤ 0.1% 的最高速率，kpps；速率間隔 B0 50k、B1 5k、B2 20–30k）

| 放置 | B0 只有 bridge | B1 檢查（ips、2 queue） | B2 全部信任（單一 flow） |
|---|---|---|---|
| A0 預設（中斷都在 CPU0） | 100／100 | 60／60 | 50／50 |
| I1（IRQ 29 → CPU1） | 100／100 | 60／55 | 80／80 |
| T1（threaded NAPI → CPU1） | 100／100 | 55／60 | 80／80 |
| R1（RPS → CPU1） | 150／150 | 50／60 | 80／50 |
| R123（RPS → CPU1–3） | **300／300** | 45／45 | 80／80 |

第一個丟包點的原因：B0、B2 都是網卡收不完（`nic_drop`，CPU0 或接手的那顆滿了）；B1 在 A0、I1、T1 是網卡、在 R1、R123 是 Suricata 的 queue 滿（`nfq_drop`）。

### 每個封包的 CPU（µs，全機與各 CPU；在大家都不丟包的速率）

| 工作負載 | 放置 | 全機 | CPU0 | CPU1 | CPU2 | CPU3 |
|---|---|---|---|---|---|---|
| B0 @100k | A0 | 9.5 | 8.6 | 0.4 | 0.3 | 0.2 |
| | I1 | 9.2–9.4 | 0.6 | 8.0 | 0.3 | 0.2 |
| | R1 | 9.9 | 3.5 | 6.0 | 0.3 | 0.2 |
| | R123 | 11.0 | 3.5 | 2.6 | 2.6 | 2.4 |
| B1 @40k | A0 | 54–55 | 17 | 10–16 | 13 | 8–14 |
| | R123 | 60 | 17 | 13 | 13 | 17 |
| B2 @50k | A0 | 14.1 | 12.2 | 0.6 | 0.7 | 0.7 |
| | I1 | 13.9–14.6 | 1.2 | 11.6 | 0.7 | 0.7 |
| | R123 | 14.6–14.9 | 4.1 | 0.7 | 9.5 | 0.6 |

### 延伸：3、4 個 queue（`exp1b`，B4 = 3 queue、B5 = 4 queue，S_m17，2 輪）

| 放置 | 3 queue | 4 queue | 全機 µs/封包 @50k |
|---|---|---|---|
| A0 | 60／60 | 55／55 | 57.9（3q）、60.4（4q） |
| I1 | 60／60 | 60／60 | 58.2、59.8 |
| T1 | 60／60 | 60／55 | 59.9、61.7 |

加 queue、搬中斷都推不過 60 kpps：每個檢查過的封包 57–61 µs，60 kpps 就要約 3.5 顆核心，**整台機器已經滿了**。queue 越多，每個封包還多花 1–4 µs。

### 解讀
- **CPU0 只是「轉送」的天花板，不是「檢查」的天花板。** 只轉送時，RPS 分到 3 顆核心可以到 300 kpps（3 倍）；RPS 本身每個封包多花約 0.5–1.5 µs（跨核心）。
- **檢查（ips、full rules）每個封包約 55–57 µs**，4 顆核心加起來的理論上限約 70 kpps；2 個 queue 實測 55–60 kpps。RPS 分到 Suricata 所在的核心反而變差（R123：45 kpps、60 µs/封包）。
- **信任的封包每個約 14 µs**（bridge + conntrack + 我們的 nft table；只有 bridge 是 9.5 µs）。和 10/28 量的「信任每封包省 39–67 µs」一致：這次是 55 → 14，省 41 µs。
- 單一 flow 的信任流量：把收封包移出 CPU0（I1、T1、R123）從 50 提高到 80 kpps；RPS 對單一 flow 只會整條送到同一顆核心。
- **對 edge AI 的意涵**：檢查流量時 Suricata 幾乎吃滿整台機器；edge AI 能用的 CPU 幾乎全部來自信任（每個信任封包省約 41 µs）。例如 40 kpps、全部檢查時約用掉 2.2 顆核心，80% 信任時只用約 0.9 顆。

### 延伸：ids（NFLOG）、1 個 queue、第二個 pcap（`exp1c`、`exp1d`，2 輪，2026-11-03）

- 工作負載：B9 = ips 1 queue；B1／B4／B5 = ips 2／3／4 queue；B6／B3／B7／B8 = `protection = "ids"`、1／2／3／4 group。都是 full rules。
- pcap：S_m17（掃描，99.8% 純 SYN，200,000 個封包只有 188 個從路由器那側來）；S_m1（49% 純 SYN，**18.4% 從路由器那側來**，這些封包從 Pi 的 eth1（USB 網卡）進來，eth1 的中斷在 CPU0、搬不動，也沒設 RPS）。
- ids 有兩個容量：**轉送容量**（cap_loss ≤ 0.1%，和 ips 同一個定義）和**檢查容量**（Suricata 漏掉的複本 ≤ 0.1%）。「≥」表示到掃描停止時（轉送已經連續兩點丟 > 1%）複本都還沒漏，檢查容量至少這麼多。

**容量（kpps；ips 是一個數字，ids 是「轉送（檢查）」；兩輪不同時寫「輪 1／輪 2」）**

| 工作負載 | S_m17 A0 | S_m17 I1 | S_m17 R123 | S_m1 A0 | S_m1 I1 | S_m1 R123 |
|---|---|---|---|---|---|---|
| ips 1 queue | 30 | 30／20 | 20 | 30／20 | 30／20 | 20 |
| ips 2 queue | 60 | 60／55 | 45 | 40 | 50 | 40 |
| ips 3 queue | 60 | 60 | 60 | 40 | **60** | 60／50 |
| ips 4 queue | 55 | 60 | 60 | 40 | **60** | 60／50 |
| ids 1 group | 30（≥60／≥50） | 40（≥60） | 120（50） | 30（≥50） | 40（60／≥60） | 50（60） |
| ids 2 group | 30（≥50） | 30（≥50） | 100／120（70） | 30（≥50） | 40（≥60） | 50（≥70） |
| ids 3 group | 30（≥50） | 30（≥50） | **120（80）** | 30（≥50） | 40（≥60） | **50（≥70／≥80）** |
| ids 4 group | 30（≥50） | 30（≥50） | 120（80） | 30（≥50） | 40（≥60） | 50（≥70） |

第一個丟包點的原因：ips 1 queue 都是 Suricata 的 queue 滿（`nfq_drop`）；ids 都是網卡收不完（`nic_drop`）。

**每個封包的 CPU（µs，@30 kpps，括號是 Suricata worker 的部分；兩輪平均）**

| 工作負載 | S_m17 A0 | S_m17 R123 | S_m1 A0 | S_m1 R123 |
|---|---|---|---|---|
| ips 1 queue | 53.3（33.6） | —（< 30k） | 56.5（32.9） | —（< 30k） |
| ips 2 queue | 54.8（34.2） | 61.0（36.9） | 58.5（34.9） | 66.9（40.0） |
| ips 3 queue | —（@50k 57.8） | 63.9（37.4） | 64.2（38.5） | 69.0（42.5） |
| ips 4 queue | —（@50k 61.0） | 65.5（41.2） | 66.7（47.4） | 70.8（47.2） |
| ids 1 group | 49.0（17.8） | 41.6（16.1） | 52.1（17.5） | 48.3（16.4） |
| ids 2 group | 52.6（19.8） | 44.2（22.8） | 56.9（19.3） | 52.0（22.2） |
| ids 3 group | 52.8（19.2） | 45.7（27.1） | 58.0（20.1） | 53.2（26.9） |
| ids 4 group | 53.2（19.0） | 47.7（29.1） | 58.8（20.5） | 55.2（31.2） |

CPU0 每個封包：ids A0 約 26–30 µs、ids R123 5–11（S_m17）／15–19（S_m1）；ips A0 約 17–28。

解讀：
1. **ids 的轉送要靠 RPS。** ids 下轉送和 NFLOG 複本都在收封包那顆 CPU 的 softirq 裡做完，A0、I1 只有 30–40 kpps；ips 的轉送在 Suricata 判決後由 worker 執行緒做，所以 ips 的 A0 可以到 60。開 RPS 到 CPU1–3 後，ids 在 S_m17 轉送 100–120 kpps。
2. **ids 的檢查容量比 ips 高**：R123 下 S_m17 1 group 50、2 group 70、3–4 group 80 kpps；ips 最好是 60。worker 的成本約是 ips 的 6 成（@30k A0：19.8 對 34.2 µs）。
3. **S_m1 下 ids 的轉送只到 50 kpps**（S_m17 是 100–120）。60 kpps 時網卡丟包、softnet backlog 沒有丟、CPU0 的 NAPI 用完額度（squeeze）330 次。[推測] 原因是那 18.4% 從 eth1 進來的封包：它們的轉送和複本全部在 CPU0 做。給 eth1 也設 RPS 可能有幫助，沒有量。
4. **ips 只有 1 個 queue 時 20–30 kpps**（一個 worker 的上限）；RPS 讓 1–2 個 queue 的 ips 變差（RPS 的處理和 worker 搶同一批核心）。S_m1 下 2 個 queue 在 A0 只有 40；兩個 pcap 都到 60 的是 **I1 + 3 或 4 個 queue**。
5. **queue／group 越多，每個封包越貴。** ids R123 @50k、S_m17 的 worker 成本：1 group 15.6、2 group 21.8、3 group 26.1、4 group 29.2 µs（每個封包只有一份複本，複本數 ≈ 收到的封包數，不是重複送）。ips 也一樣（2 → 4 queue：34 → 41–50 µs）。[推測] 每個 worker 每次讀到的封包變少、批次變小；沒有量。
6. 對預設值的意涵（還沒決定）：這兩個 pcap 下，ids 最好的組合是 RPS（CPU1–3）+ 3 group，ips 是 I1 + 3 queue；ids 有流量從 USB 網卡進來時，要另外處理 eth1 的中斷。

## 實驗 2 結果（B1 固定 40 kpps，A0 下這個速率不丟包；2 輪）

三種分配做法：
- α：中斷在 CPU0，Suricata 2 個 worker 綁 CPU1、2，AI 1 個執行緒綁 CPU3
- β：RPS → CPU1，Suricata 綁 CPU2、3，AI 2 個執行緒也在 CPU2、3 但用 `SCHED_IDLE`（只在空閒時跑）
- γ：都不綁，AI 3 個執行緒

| 做法 | AI 負載 | Suricata 丟包 % | Suricata worker µs/封包 | AI 吞吐被拖慢 |
|---|---|---|---|---|
| α | 無 | 0／0 | 37 | — |
| α | cpu（L1 內運算） | **0／0** | 37 | **0%** |
| α | mem（吃記憶體頻寬） | **31.7／31.9** | **71（變 2 倍）** | 13% |
| β | 無 | 0／0 | 37 | — |
| β | cpu，SCHED_IDLE | **29.3／28.4** | 26（被搶走時間） | 34% |
| β | mem，SCHED_IDLE | 47.4／41.7 | 27 | 23% |
| γ | 無 | 0／0 | 39 | — |
| γ | cpu ×3 | 22.2／16.6 | 42 | 20% |
| γ | mem ×3 | 54.8／57.7 | 49 | 8% |
| γ | mem ×1 | 31.3 | 72 | 13% |

### 解讀
1. **純運算的 AI 只要綁在別的核心，完全不干擾**（α-cpu：0 丟包、Suricata 每封包成本不變、AI 也沒變慢）。
2. **吃記憶體頻寬的 AI，綁在別的核心也擋不住**：Suricata 每封包成本從 37 變 71 µs（2 倍），40 kpps 就丟 32%。Pi 4 的 4 顆核心共用 L2 和記憶體頻寬（STREAM 1 個執行緒就吃到約 3.5 GB/s 的上限）。這和文獻（RT-Gang：Pi 3 上 DNN 和吃記憶體的鄰居一起跑慢 10.33×）同一個現象。
3. **調低優先權（SCHED_IDLE）也擋不住**：和 Suricata 共用核心時仍丟 28–47%，AI 還拿到 1.3–1.4 顆核心的時間。[推測] worker 處理封包之間有空檔，AI 就在空檔跑；封包來時喚醒和切換有延遲，快取也被洗掉，queue 就滿了。沒有量喚醒延遲。
4. 都不綁（γ）介於中間，而且不可預測。
5. **真正的 edge AI 模型多半是吃記憶體的那一種**（權重大於 1 MiB 的 L2，batch 1）。所以「綁核心」不夠，要限制 AI 的記憶體頻寬或工作比例，見延伸實驗。

## 延伸實驗：真實大小的模型、限制 AI 的工作比例、δ 分配（`exp2b`，40 kpps，2 輪）

- δ：IRQ 29（eth0）搬到 CPU1，Suricata 綁 CPU2、3，AI 1 個執行緒綁 CPU0（CPU0 只剩 USB 網卡的中斷）。
- mlp：float32 MLP 256-1024-1024-256，權重約 6 MiB（大於 1 MiB 的 L2），batch 1，單核每秒約 184 次推論。
- duty：每 100 ms 只做 25 或 50 ms。

| 做法 | AI 負載 | Suricata 丟包 % | Suricata worker µs/封包 | AI 被拖慢 |
|---|---|---|---|---|
| α | mlp | 0／0 | 43（無 AI 時 37，+17%） | 0% |
| α | mem，duty 25% | 0.96／1.63 | 42–44（+16%） | 13% |
| α | mem，duty 50% | 5.2／5.8 | 48–50（+32%） | 15% |
| α | mem，duty 100%（實驗 2） | 31.7／31.9 | 71（+92%） | 13% |
| δ | 無 | 0／0 | 37 | — |
| δ | cpu | 0／0 | 37 | 1% |
| δ | mlp | 0／0 | 42.5（+15%） | 2% |
| δ | mem | 28.9／29.6 | 60（+63%） | 13% |

解讀：
1. **接近真實的小模型（MLP、權重 6 MiB）綁在別的核心時，40 kpps 不丟包，但 Suricata 每個封包貴約 15–17%**。這是記憶體干擾的代價；離容量越近，這 15% 越可能變成丟包（40 kpps × 43 µs ≈ 1.7 顆核心給 2 個 worker）。
2. **吃記憶體頻寬的負載，干擾大致和它的工作比例成正比**（25% → +16%、50% → +32%、100% → +92%）。所以「依負載調整 edge AI 的推論量」是有效的控制旋鈕，而且要以記憶體頻寬、不是以 CPU 時間來看。
3. **δ：把 eth0 的中斷搬走後，CPU0 可以放 edge AI**（cpu、mlp 都不丟包），四顆核心可以分成「CPU1 收封包、CPU2–3 Suricata、CPU0 AI」。記憶體干擾一樣存在。
4. Linux 限制記憶體頻寬要靠 resctrl，背後需要 x86 的 MBA 或 ARM 的 MPAM（ARMv8.4 之後）；Pi 4 的 Cortex-A72 是 ARMv8.0，沒有。所以只能靠 AI 自己限制工作比例或 batch 大小（[推測] 正式設備若有 MPAM 可以改用硬體限制，要查規格）。

## 實驗 3：conntrack 計數（`nf_conntrack_acct`）的轉送成本（`exp3`，A0，3 輪，2026-11-03）

3d 要讀每條連線的封包數和 bytes，要開 `net.netfilter.nf_conntrack_acct=1`（Pi OS 預設 0）。每個點都重新啟動 wnc-gw，acct 0／1 的順序每輪打亂。

| 工作負載 | acct=0（範圍，平均） | acct=1（範圍，平均） | 差 |
|---|---|---|---|
| B2 信任、1 queue、S_m60 @40k | 16.35–16.55，16.47 | 16.55–16.70，16.60 | +0.13 µs（+0.8%） |
| B1 ips 2 queue、S_m17 @40k | 60.00–60.35，60.15 | 61.10–61.60，61.40 | +1.25 µs（+2.1%） |
| B3 ids 2 group、S_m17 @30k | 55.60，55.60 | 56.10–56.20，56.17 | +0.57 µs（+1.0%） |

（µs 是全機每個封包；18 個點都沒有 cap_loss；B1 的 loss 48.7% 是判決丟包，acct 0／1 一樣，見「量法」。）

解讀：開 conntrack 計數每個封包多 0.1–1.3 µs（≤ 2%），轉送成本上可以開。讀出來的成本（ctnetlink 整表 dump）在 `tests/ctnetlink/bench`。

## 實驗 4：routed 對 bridge（`exp4`，2 輪，2026-11-04）

問題（開發者 11/04）：10/24 在 veth 上量到 routed 比 bridge 便宜 35%，預設是不是該用 routed？這次用實體網卡量。

- routed 的拓樸（`planb_pi.sh up` 加 `MODE=routed`）：eth0（10.99.1.1/24）、eth1.20（10.99.2.1/24）不接 bridge，Pi 做 IP 轉送。下一跳是假的 MAC，筆電的網卡不收，轉送出去的封包不會被筆電再轉送。pcap 裡的 LAN 網段經 eth0，其餘走 eth1.20。送進來的封包目的 MAC 先改成 Pi 的（`planb_run.sh routed_pcap`）。wnc-gw 設 `mode = "routed"`。
- 工作負載、放置同實驗 1：B0（只轉送）、B1（ips 2 queue）、B2（ips、全部信任、S_m60）、B7（ids 3 group）× A0、R123。兩種模式的先後每輪對調。

**容量（kpps；ids 是「轉送（檢查）」；兩輪不同時寫「輪 1／輪 2」）**

| 工作負載 | A0 bridge | A0 routed | R123 bridge | R123 routed |
|---|---|---|---|---|
| B0 只轉送 | 100 | **150** | 300 | 300 |
| B2 ips 信任、S_m60 | 50 | 50 | 80／50 | 80 |
| B1 ips 2 queue | 60／55 | 60 | 45 | 45 |
| B7 ids 3 group | 30（≥50） | 50（≥70）＊ | 120／100（80） | 120（80） |

**每個封包的 CPU（µs，全機，兩輪平均；兩種模式都不丟包的速率）**

| 工作負載 | bridge | routed | 差 |
|---|---|---|---|
| B0 A0 @100k | 9.97（CPU0 8.99） | 8.02（CPU0 7.08） | −20% |
| B0 R123 @100k／@300k | 11.79／10.18 | 9.99／8.54 | −15%／−16% |
| B2 A0 @50k | 13.98（CPU0 12.07） | 11.13（CPU0 9.17） | −20% |
| B2 R123 @50k | 14.60 | 13.51 | −7% |
| B1 A0 @30k／@40k | 56.58／56.52 | 51.75／55.20 | −9%／−2% |
| B1 R123 @30k／@40k | 63.12／63.00 | 60.70／59.52 | −4%／−6% |
| B7 R123 @30k／@80k | 45.77／45.08 | 44.42／43.97 | −3%／−2% |
| B7 A0 @30k | 52.65 | 43.23＊ | 不能比 |

解讀：
1. **routed 的轉送每個封包少約 2 µs。** 只轉送（B0）時是 15–20%，省的主要是收封包那顆 CPU：A0 下 CPU0 每個封包從 9.0 降到 7.1 µs，所以 A0 的只轉送容量從 100 提高到 150 kpps。R123 兩種模式都到 300（350 時都丟）。veth 上量到的 35%，在實體網卡上是 15–20%。
2. **有 Suricata 時差距變小、容量一樣。** ips 少 2–9%、ids R123 少 2–3%，因為大部分 CPU 花在 Suricata 上。
3. **routed 不轉送非 IP 的封包。** S_m60 有 0.38% 是 ARP 等非 IP 封包，所以 routed 的端到端 loss 比 bridge 多約 0.4%；bridge 照常轉送。
4. **＊ B7 A0 routed 少送了 21–42%，但沒有一個丟包計數器有記到。**
   - 丟在哪：kfree_skb 顯示是 POSTROUTING 的 `NETFILTER_DROP`。`IpForwDatagrams` 399,886 但 `IpOutTransmits` 只有 269,617。conntrack 的 `insert_failed` 和丟掉的數量一樣（@20k：83,732 對 83,790）。
   - 為什麼：S_m17 有 **50% 的封包和前一個一模一樣**（IoT-23 擷取時重複記錄，相隔約 12 µs）。[推測] 沒開 RPS 時，網卡收進來的封包是整批（list）送進 IP 層。同一批裡同一條新連線的兩個副本都先過 PREROUTING、各自建了 conntrack；第二個在 confirm 時撞上第一個，TCP 沒有 clash resolution，就被丟掉。
   - 為什麼只有這個組合：R123 時 RPS 逐個處理，bridge 的路徑也是逐個，所以都沒有（實測 0）。ips（B1）的重複副本在 bridge 下也會被 Suricata 丟掉，所以 B1 兩種模式的 loss 一樣（26–48%）。
   - 影響：丟的都是重複的那一份，每條連線的第一個封包都有轉送，對真實流量沒有影響。但 B7 A0 routed 少送、少做了 2–4 成，它的容量和 µs/封包不能拿來和 bridge 比。
5. 對預設的意涵（還沒決定）：
   - routed 省的是轉送的那約 2 µs，在只轉送、信任的流量上最明顯；有檢查時只差 2–9%。
   - 代價在部署面：兩個 port 要有各自的 IP 網段和路由，不轉送非 IP 的封包，和既有網路的接法不同。

## 實驗 5：ids 一個封包複製多份（`exp5`–`exp8`，bridge，2 輪，2026-11-04）

問題（老師 11/04）：Suricata、edge AI、雲端特徵各要一份複本時，Pi 撐得住嗎？三種做法都量：
- (a) **kernel 多送幾份 NFLOG**：wnc-gw 照常送 Suricata 一份（group 10..）。另一個 table `inet wnc_copy`（forward priority 10，在 wnc-gw 之後）對每個封包再 `log group 20..`。
- (b) 同 (a)，每份**只複製前 128 bytes**（規則的 `snaplen 128`）。
- (c) kernel 只多送一份給 **user space 的分發程式**（`fanout/`），它再分給 2 個讀取端。

讀取端只收、不處理：(a)(b) 是 `tcpdump -i nflog:N -s 0 -w /dev/null`（buffer 1 MiB，和 Suricata 一樣），(c) 是 fanout 的讀取執行緒。

| 代號 | 內容 |
|---|---|
| K0 | 只有 Suricata（ids、1 group） |
| K1／K2 | ＋ kernel 1／2 份 |
| K2h | ＋ kernel 2 份，每份前 128 bytes |
| U2 | ＋ kernel 1 份，fanout 分成 2 份 |
| K0g3、K2g3、U2g3 | 同上，Suricata 3 group（實驗 1 裡 ids 最好的組合，只量 R123） |

- pcap：
  - S_m17：掃描，小封包、很多 flow。
  - bulk_fixed：一條 iperf3 TCP 連線，1454-byte 的封包。網卡的 GRO 會把同一條 TCP 平均約 6.8 個封包合成一個再交給 nft，所以每份複本的數量約是封包數的 15%。
- 讀取端容量：讀取端漏掉的複本 ≤ 0.1% 的最高速率。漏掉的算法：netlink socket 滿了被 kernel 丟的，加上 fanout 的環狀緩衝滿了丟的。
- **K2h、K0g3、K2g3 是重跑的數字**，第一次的數據不算：
  - 第一次 K2h 的讀取端用 `tcpdump -s 128`。libpcap 的接收緩衝只有 snaplen + 128 bytes，kernel 一批送來的複本會被截掉：小封包只收到約 1 成，大封包時 tcpdump 直接結束（Docker 重現過）。重跑時改成 tcpdump `-s 0`、截短交給規則的 snaplen（exp7）。
  - 第一次 K0g3、K2g3 時 fanout 沒結束，一直佔著 group 20：背景啟動的程式會忽略 SIGINT，fanout 自己又沒處理。結果 K2g3 的第一份複本進了 fanout，K0g3 多了 fanout 空轉的 CPU。重跑時改用 SIGTERM，啟動前也會檢查有沒有殘留的讀取端（exp8）。
  - 順帶量到：fanout 空轉時（2 個讀取執行緒每 1 ms 醒來一次）每秒用掉約 70 ms CPU。

**容量（kpps，轉送（讀取端）；兩輪不同時寫「輪 1／輪 2」；「≥」表示掃到最高速率都沒丟）**

| 工作負載 | S_m17 A0 | S_m17 R123 | bulk A0 | bulk R123 |
|---|---|---|---|---|
| K0 | 40 | 120 | 60 | ≥88 |
| K1 | 30（≥50） | 120（100） | 50（40） | ≥88（80／70） |
| K2 | 30（≥50） | 100（100） | 40（30） | 80／70（70／60） |
| K2h | 30（≥50） | 100（100） | 50／60（≥70） | ≥88（≥88） |
| U2 | 30（≥50） | 120／100（100） | 40（30） | 70（60） |
| K0g3 | | 120／100 | | ≥88 |
| K2g3 | | 100（80） | | 70（60） |
| U2g3 | | 100（100／120） | | 70（50／60） |

Suricata 自己的檢查容量（Suricata 漏掉的複本 ≤ 0.1%）：
- S_m17 R123：1 group 40–50 kpps，3 group 70–80 kpps，和實驗 1 一致。
- bulk_fixed：所有組合都 < 10 kpps。這是單一 TCP 連線，3 group 也只有一個 worker 在做；10 kpps（約 116 Mbps）時那個 worker 已經 100% 忙，漏掉 15%。

**每個封包多花的 CPU（µs，全機，兩輪平均；括號是讀取端自己的部分）**

| 比較基準 | K1 | K2 | K2h | U2 |
|---|---|---|---|---|
| S_m17 A0 @30k，K0 = 48.6 | +5.1（1.8） | +10.6（3.8） | +11.2（3.6） | **+5.8**（3.1） |
| S_m17 R123 @30k，K0 = 41.8 | +3.4（5.2） | +6.5（9.6） | +7.0（8.9） | +6.0（8.0） |
| S_m17 R123 @30k，K0g3 = 46.7 | | +9.5（6.6）（K2g3） | | +7.4（4.8）（U2g3） |
| bulk A0 @20k，K0 = 81.4 | +7.8（6.6） | +12.8（10.7） | **+3.6**（1.6） | +16.2（11.5） |
| bulk R123 @20k，K0 = 81.2 | +8.7（6.9） | +14.8（14.5） | **+3.4**（2.0） | +17.8（14.7） |
| bulk R123 @20k，K0g3 = 82.3 | | +15.1（14.4）（K2g3） | | +18.1（13.4）（U2g3） |

（bulk 的 µs 是每個線上的封包。R123 下讀取端的時間比 A0 多，[推測] 是因為 R123 時 CPU1–3 也在跑 RPS 的 softirq，被算進當時正在跑的讀取端。所以讀取端那欄只當參考，比較時看全機。）

解讀：
1. **每多一份 kernel 複本：小封包約 +3–5 µs，大封包約 +7–8 µs**，大致和份數成正比。加 2 份讓整機每個封包貴 13–22%。轉送容量少約 2 成：S_m17 R123 120 → 100、bulk R123 ≥88 → 70–80、A0 40 → 30。
2. **只要 header 就用 snaplen。** S_m17 的封包本來就小於 128 bytes，K2h 和 K2 一樣。bulk 就差很多：2 份只多 +3.4–3.6 µs（整份是 +12.8–14.8），轉送容量和沒有複本時一樣。注意 GRO 合併過的封包只有一份複本，128 bytes 只看得到第一段的 header。
3. **user space 分發（c）在小封包時比較省，大封包時比較貴。**
   - 小封包：A0 +5.8 對 kernel 2 份的 +10.6；R123 差不多（+6.0 對 +6.5；3 group +7.4 對 +9.5）。
   - 大封包：+16–18 對 +13–15，因為 fanout 在 user space 又把資料複製了兩次（每個環狀緩衝一次）。改成共用一份緩衝可能更省，沒有做。
4. 讀取端只收不處理時，跟得上 100 kpps（S_m17 R123）、60–70 kpps（bulk）。真正的 edge AI 或特徵程式還要加上自己的處理時間，而且會和 Suricata 搶 CPU（實驗 2）。

## 整體結論（給設計用）

| 問題 | 答案 |
|---|---|
| CPU0 是瓶頸嗎？ | 只對轉送和信任流量是。RPS 分到 CPU1–3 讓只轉送的容量從 100 到 300 kpps；信任的單一 flow 從 50 到 80 kpps（I1、T1、R123）。 |
| 檢查的容量上限？ | 全部檢查（ips、full）時每個封包約 55–61 µs，4 核心約 60 kpps 就滿；加 queue、搬中斷都推不過 60。ids（NFLOG）配 RPS、3 group 可以檢查到 80（S_m17），但 ids 的轉送在 A0 只有 30，一定要開 RPS。 |
| queue／group 開幾個？ | ips 1 queue 只有 20–30；ips 用 I1 + 3 queue、ids 用 RPS + 3 group 在兩個 pcap 都最好。多開會讓每個封包更貴。 |
| 開 conntrack 計數？ | 每個封包多 0.1–1.3 µs（≤ 2%）。 |
| edge AI 的 CPU 從哪來？ | 幾乎全部來自信任：信任的封包約 14 µs、檢查的約 55 µs。 |
| 怎麼放 edge AI？ | 綁在 Suricata 以外的核心（α 或 δ）；不要和 Suricata 共用核心，SCHED_IDLE 也不行。 |
| 綁核心就夠了嗎？ | 不夠。記憶體頻寬是共用的：真實大小的模型讓 Suricata 貴 15–17%，吃記憶體的負載讓它貴到 2 倍。要依 Suricata 的負載調整 AI 的工作比例。 |
| routed 還是 bridge？ | routed 的轉送每個封包少約 2 µs：只轉送少 15–20%（A0 容量 100 → 150 kpps），有檢查時只少 2–9%、容量一樣。預設用哪個還沒決定（部署面的取捨）。 |
| 一個封包複製 2–3 份撐得住嗎？ | 撐得住：kernel 多 2 份讓每個封包貴 13–22%、轉送容量少約 2 成。只要 header 時用 snaplen（大封包幾乎不加成本）；小封包多時 user space 分發比較省，大封包時 kernel 複製比較省。 |

品質檢查：312 個量測點全部 `throttled=0x0`（量測前後）、時脈 1000 MHz、swap 0、最高溫 63.3°C；沒有 ssh 讀取失敗的點。exp1c、exp1d 的 392 個點和 exp3 的 18 個點也都是 `throttled=0x0`、1000 MHz、swap 0、PAUSE 0 個，最高溫 67.6°C。實驗 3b（Docker）在實驗 1 第二輪的 B1 期間跑過約 6 分鐘，B1 兩輪的容量在 5 kpps 的速率間隔內一致。實驗 4、5 的 776 個點（含重跑）也都是 `throttled=0x0`、1000 MHz、swap 0、PAUSE 0 個、沒有 ssh 讀取失敗，最高溫 68.1°C。

限制：Pi 4 鎖 1000 MHz；流量是 IoT-23 切片重播（S_m17 掃描、S_m60 單一 UDP flow）；edge AI 是替身，不是合作方的模型；實驗 2 只量 40 kpps 一個速率；`µs/封包（全機）` 在有 AI 時包含 AI 的 CPU，那一欄只在沒有 AI 時有意義。

## 實驗 9（exp9，2026-11-14）：TC fast path 對 ct mark 信任

B0、B2 和 F2（B2 加上 TC fast path：`alloc_pi.sh fastpath_start` 掛 `tests/ebpf/bench` 的 ebpf-bench v4）× A0、I1，都用 S_m60，2 輪。結果和解讀在 `tests/ebpf/README.md`「E1」；原始資料 `~/datasets/throughput/cpu_alloc/e1.kvl`。

## 實驗 10（exp10，2026-11-14）：wnc-gw 本身的 TC fast path，bridge 對 routed（步驟 C3）

Pi 4、鎖 1000 MHz、方案 B、eth0 PAUSE 關、I1（IRQ 29 → CPU1）；2 輪，每輪兩種模式的順序對調、工作負載的順序隨機。T1、T1k 啟動後先以 20 kpps 送一次整個 pcap（讓 conntrack 有這些連線），再 `alloc_pi.sh trust_flows` 逐條 `wnc-gw trust add`。原始資料：筆電 `~/datasets/throughput/cpu_alloc/e3.kvl`（`e3_try.kvl` 是一個試跑的點）。

| 工作負載 | 內容 |
|---|---|
| B0 | 只有 bridge／routing（沒有 wnc-gw） |
| U1 | wnc-gw ips、full、1 queue，沒有信任（全部檢查），S_m60 |
| T1 | U1 再用 `wnc-gw trust add` 信任 S_m60 的 101 條 flow（1 條 TCP 在暖身時已經結束），信任的封包走 TC fast path |
| T1k | 同 T1，1,000 條合成的 UDP flow（`X_udp1000`，60 bytes） |

每封包 CPU（µs，整台 Pi＝經過時間 − idle，兩輪平均，只算沒丟包的點）：

| 速率 | B0 bridge | B0 routed | T1 bridge | T1 routed | T1k bridge | T1k routed | U1 bridge | U1 routed |
|---|---|---|---|---|---|---|---|---|
| 10k | — | — | — | — | — | — | 57.55 | 53.65 |
| 30k | — | — | — | — | — | — | 48.33 | 45.22 |
| 50k | 13.71 | 11.71 | 9.01 | 10.40 | 8.82 | 10.34 | — | — |
| 80k | 10.13 | 8.09 | 8.72 | 10.02 | 8.51 | 10.05 | — | — |
| 120k | 9.21 | 7.37 | 7.80 | 9.16 | 7.61 | 8.96 | — | — |
| 150k | 丟 | 6.92 | 7.32 | 8.31 | 7.11 | 8.09 | — | — |

容量（cap_loss ≤ 0.1%，kpps，兩輪相同）：

| | B0 | U1 | T1 | T1k |
|---|---|---|---|---|
| bridge | 120 | 30 | 150（180 時丟 0.33%） | 180 |
| routed | 180 | 30 | 150 | 150 |

怎麼讀：
- **信任的封包：bridge 比 routed 每個少約 1.4 µs**（T1、T1k 各速率都是），T1k 的容量 180 對 150 kpps。routed 的 fast path 要多做減 TTL、修 checksum（兩次 helper 寫入）和 `bpf_redirect_neigh` 裡的路由查詢、neighbor 輸出。
- **沒被信任（檢查）的封包：routed 比 bridge 每個少 3.1–3.9 µs**（約 7%），容量一樣（Suricata 是瓶頸）；只轉送的 B0 也是 routed 少約 2 µs、容量 180 對 120，和 11/04 相同。
- 所以整體哪個便宜看信任的比例 f：bridge − routed ≈ −1.4 f + 3.5 (1 − f) µs，**f 大於約 70% 時 bridge 才比較便宜**（只用這組 pcap 和 I1 估的）。
- bridge 的 fast path 比只有 bridge 的 B0 還便宜（7.80 對 9.21 µs @120k），routed 的 fast path 反而比只有 routing 的 B0 貴（9.16 對 7.37）：kernel 的 routing 本身很便宜，`bpf_redirect_neigh` 每個封包重新查路由和 neighbor。可能的改善（沒試）：在 map 裡記下一跳的 MAC，自己改寫 MAC 後用 `bpf_redirect`（不用 GPL-only 的 `bpf_fib_lookup`）。
- 1,000 條信任 flow 的 T1k 和單一大 flow 的 T1 一樣或更便宜（60 bytes 的 UDP，沒有 TCP 控制封包），map 有 2,000 筆時看不出查表變貴。
- 和 E1 的 bench V4（F2，bridge）一致：T1 bridge 50k 9.01、80k 8.72 µs 對 F2 9.02、8.53 µs；E1 的 ct mark 信任（B2）80k 是 13.96 µs。
- 限制：只用 I1（IRQ 搬到 CPU1）、S_m60 和一個合成 pcap、2 輪；U1 的差主要在 bridge＋br_netfilter 對 routing，與 fast path 無關。

## 實驗 11（exp11，2026-11-14）：routed 的三種送法

routed、I1、S_m60、2 輪；F5n／F5h／F5f 是 U1（wnc-gw ips、沒有信任）再在 TCX 最前面掛 `tests/ebpf/bench` 的 v5（信任 S_m60 的 102 條 flow；98.9–99.3% 在 TC 送出），T1 是 wnc-gw 本身（`bpf_redirect_neigh` 不帶參數）。原始資料 `~/datasets/throughput/cpu_alloc/e4.kvl`（`e4_try.kvl` 是一個試跑的點）。

| 送法 | 50k | 80k | 120k | 150k | 容量（kpps） |
|---|---|---|---|---|---|
| F5n `bpf_redirect_neigh` 不帶參數（kernel 查路由＋neighbor） | 9.96 | 9.55 | 8.57 | 7.84 | 150／150 |
| **F5h `bpf_redirect_neigh` 帶下一跳**（kernel 只查 neighbor） | **9.15** | **8.76** | **7.91** | **7.38** | **180／180** |
| F5f `bpf_fib_lookup`＋自己改 MAC＋`bpf_redirect` | 9.84 | 9.41 | 8.48 | 7.78 | 150／150 |
| T1 wnc-gw 本身（同 F5n 的送法） | 10.46 | 10.06 | 9.20 | 8.27 | 150／150 |

（µs／封包，整台 Pi，兩輪平均，只算沒丟包的點。）

怎麼讀：
- 貴的是**查路由**，不是 neighbor：帶下一跳（不查路由）每個少約 0.7 µs、容量 150 → 180；`bpf_fib_lookup` 也要查路由，只比不帶參數少 0.1 µs，還是 GPL-only，沒有好處。
- 帶下一跳的 routed（7.91 µs @120k）和 bridge 的 fast path（exp10 T1 bridge 7.80）差不多。
- wnc-gw 本身（T1）比同樣送法的 bench（F5n）貴約 0.6 µs，原因沒查（bridge 時 exp10 的 T1 對 E1 的 F2 也貴約 0.3 µs）。
- 沒量的：(a) 把下一跳的 MAC 記在 map 裡，因為 MAC 會過期（IP 換到別台機器時，最多 10 秒送錯）而排除。

## 實驗 12（exp12，2026-11-14）：routed 改成帶下一跳之後重量

exp10 的 T1、T1k（wnc-gw 本身），兩種模式、I1、2 輪；routed 的 wnc-gw 帶下一跳（`agent/nexthop.rs`），`trust_flows … hops` 確認每條都有下一跳之後才開始量（`with_next_hops=101`、`102`、`1000`）。原始資料 `~/datasets/throughput/cpu_alloc/e5.kvl`（`e5_try.kvl` 是一個試跑的點）。

| 速率 | T1 bridge | T1 routed | T1k bridge | T1k routed |
|---|---|---|---|---|
| 50k | 9.00 | 9.53 | 8.76 | 9.30 |
| 80k | 8.75 | 9.23 | 8.55 | 9.23 |
| 120k | 7.79 | 8.28 | 7.60 | 8.29 |
| 150k | 7.38 | 7.74 | 7.06 | 7.53 |
| 容量（kpps） | 150／150 | 150／150（180k 丟 0.13–0.18%） | 180／180 | 180／150 |

（µs／封包，整台 Pi，兩輪平均。）

怎麼讀：
- routed 的信任封包比 exp10（不帶下一跳）每個少 0.7–0.9 µs（T1 9.16 → 8.28、T1k 8.96 → 8.29 @120k），bridge 不變（7.80 → 7.79）。
- bridge 和 routed 的差從 1.4 µs 縮到約 0.5 µs。沒被信任的封包 routed 少 3.1–3.9 µs（exp10 的 U1），所以只有信任的封包佔約 87% 以上時 bridge 才整體便宜（−0.5 f + 3.5 (1 − f)）。
- wnc-gw 本身仍比 exp11 的 bench F5h（7.91）貴約 0.4 µs，原因沒查。

## 實驗 13（2026-11-16）：不信任、ct mark 信任、TC 信任，四個 dataset 的切片

問題：fast path 從 ct mark（netfilter 裡放行）換到 TC（`tests/trust_sim/` 的 B）之後，真實流量的每個信任封包省多少？E1（實驗 9）只量了 S_m60 一個切片、只有一條大 flow，而且 ct mark 是在 prerouting 每個封包設一次。

做法（`trust_run.sh round 1`、`round 2`；Pi 4、鎖 1000 MHz、PAUSE 關、I1、每個速率至少 5 秒、2 輪）：

| 工作負載 | wnc-gw | 信任 | 送的封包 |
|---|---|---|---|
| U | 現在的版本 | 沒有 | `<切片>.gw`：經過 gateway 的全部封包（一端在內網、一端在外網，含控制封包） |
| C | `16137e0`（eBPF 之前） | 暖身送完一次之後，`conntrack -U -m 0x80000000/0x80000000` 一次設好全部連線（和舊版自動信任用 ctnetlink 設 mark 一樣，不是每個封包設） | `<切片>.fp` |
| T | 現在的版本 | 暖身之後 `wnc-gw trust add` 逐條信任；routed 等到每條都有下一跳 | `<切片>.fp` |

- `.fp`（`gw_pcap.py`）只有信任後會走 fast path 的封包：TCP 去掉 SYN／FIN／RST、UDP、單播、沒有分片。純 SYN 會刪掉 TC 的信任，同一個 pcap 重送時 T 的信任會不見、C 不會；控制封包在兩版都一律檢查，成本相同，所以拿掉之後 C 和 T 的差就是「每個信任封包的差」，可以直接乘上 `tests/trust_sim/` 算出的比例。
- 切片（每個 20 萬個封包，`../ids_throughput/` 實驗 5 的）：IoT-23 S_m60、S_h5，CIC-IDS2017 C17_Benign、C17_FTP-Patator，CIC-DDoS2019 D12_Benign，CICIoT2023 I23_Benign_Final、I23_DNS_Spoofing（`tests/trust_sim/` 模擬時信任比例高的；攻擊為主的切片幾乎不信任，C、T 沒有差別）。連線數 31–8,362 條。
- 內網網段：IoT-23 的 192.168.100.0/24、192.168.1.0/24、10.0.1.0/24、192.168.2.0/24，CIC-IDS2017 192.168.10.0/24，CIC-DDoS2019 192.168.50.0/24，CICIoT2023 192.168.137.0/24；tcpprep 用 `--cidr` 決定從哪一側送，routed 的路由（`planb_pi.sh`）也加了這幾段。
- `trust add` 加不上的：I23_DNS_Spoofing 3,002 條裡 37 條、I23_Benign_Final 2 條、C17_Benign 1 條；C 設 mark 時也有少數連線已經不在 conntrack。
- 彙整：`python3 -I alloc.py trust ~/datasets/throughput/cpu_alloc/trust.kvl 20 50 80`。

**50 kpps 時的每封包 CPU（µs，整台 Pi，兩輪平均，C → T）**

| 切片 | bridge ips | bridge ids | routed ips | routed ids |
|---|---|---|---|---|
| S_m60 | 14.2 → 8.8（−5.4） | 13.9 → 8.8（−5.1） | 11.1 → 9.2（−1.9） | 11.1 → 9.2（−1.9） |
| S_h5 | 30.5 → 24.7（−5.7） | 30.4 → 24.8（−5.7） | 29.4 → 25.2（−4.2） | 29.4 → 25.2（−4.2） |
| C17_Benign | 30.8 → 26.4（−4.5） | 30.5 → 26.5（−4.0） | 28.6 → 26.9（−1.7） | 28.5 → 26.9（−1.6） |
| C17_FTP-Patator | 30.1 → 22.6（−7.5） | 30.1 → 22.7（−7.4） | 27.2 → 23.2（−4.0） | 27.3 → 23.1（−4.2） |
| D12_Benign | 29.5 → 26.6（−2.9） | 29.6 → 26.7（−2.9） | 27.3 → 25.3（−1.9） | 27.3 → 24.0（−3.3） |
| I23_Benign_Final | 29.6 → 25.7（−3.9） | 29.6 → 26.3（−3.3） | 27.3 → 29.5（**+2.3**） | 27.3 → 29.6（**+2.4**） |
| I23_DNS_Spoofing | 28.3 → 25.7（−2.6） | 27.1 → 23.9（−3.1） | 26.4 → 25.8（−0.6） | 25.1 → 23.3（−1.9） |

**容量（cap_loss ≤ 0.1% 的最高速率，kpps；每輪；U；C；T）**

| 切片 | bridge ips | bridge ids | routed ips | routed ids |
|---|---|---|---|---|
| S_m60 | 25／30；80／80；180／180 | 20／20；80／80；180／180 | 30／30；120／120；180／180 | 50／50；120／120；180／180 |
| S_h5 | 40／40；50／80；127 ↑／127 ↑ | 20／20；80／80；127 ↑／127 ↑ | 50／50；100／100；127 ↑／127 ↑ | 20／20；100／100；127 ↑／127 ↑ |
| C17_Benign | 25／25；80／80；80／80 | 50／50；80／80；80／80 | 30／30；80／80；80／120 | 50／50；80／80；80／80 |
| C17_FTP-Patator | 15／15；80／80；193 ↑／197 ↑ | 50／50；80／100；195 ↑／196 ↑ | 15／15；120／100；196 ↑／195 ↑ | 50／50；100／120；197 ↑／196 ↑ |
| D12_Benign | 20／20；80／80；80／50 | 50／50；80／80；80／80 | 10 ↑／10 ↑；80／80；50／100 | 50 ↑／50 ↑；80／80；100／100 |
| I23_Benign_Final | 15／20；80／80；100／100 | 50／50；80／80；100／100 | 10 ↑／10 ↑；80／80；50／50 | 50 ↑／50 ↑；80／80；50／50 |
| I23_DNS_Spoofing | 30／30；50／50；50／80 | 50／50；80／80；100／100 | 10 ↑／10 ↑；80／80；80／80 | 50 ↑／50 ↑；100／100；100／100 |

（↑：掃到最後都沒有超過。routed 的 U 扣掉了 `.gw.rt.pcap` 裡目的 MAC 是多播的幀（tcprewrite 保留多播位元，routed 的網卡不收，S_h5 40、C17_Benign 377、C17_FTP-Patator 52、D12_Benign 2,965、I23_Benign_Final 3,120、I23_DNS_Spoofing 2,304 個），掃描時用的是沒扣的數字，超過 1% 就停，所以有幾組只量到 10 kpps。ids 的 U 只看轉送，Suricata 的複本丟失另算。）

怎麼讀：
- **bridge：TC 每個信任封包比 ct mark 少 2.6–7.5 µs（−9%～−38%，50 kpps），7 個切片都是**。S_m60（−5.1～−5.4）和 E1 的 −5.4～−5.9 一致；E1 的 ct mark 每個封包多跑一條 prerouting 規則，這次沒有，差距沒有變小。ids 和 ips 幾乎一樣（信任的封包兩版都不送 Suricata）。
- **routed：差距小一半**（−0.6～−4.2），因為 ct mark 在 routed 本來就比 bridge 便宜（S_m60 11.1 對 13.9，沒有 bridge 和 br_netfilter）；TC 兩種模式差不多（8.8 對 9.2）。
- **容量**：C 大多 80 kpps（routed 100–120），T 80–197 kpps；大封包（C17_FTP-Patator 1,289 bytes）、少連線（S_m60、S_h5）時 T 是 C 的 1.5–2.4 倍，C17_Benign、D12_Benign 兩者都是 80（T 在 100 kpps 丟 0.1% 以上，原因沒查）。
- **例外：routed 的 I23_Benign_Final，T 比 C 貴 2.3–2.4 µs**（20 kpps 時 +12.7～+13.0）。查過的（`trust_diag_redirect.sh`、`trust_diag_gwcpu.sh`，2026-11-16）：量測期間 99.96% 的封包都有 redirect（194,088／194,167），不是掉回 kernel；Suricata 的 CPU 是 0；這個切片沒有 IPv6；wnc-gw 程序本身的 CPU 在 bridge 和 routed 一樣（見下一點）。多出來的在 CPU1（網卡中斷）：20 kpps 時 bridge 14.4%、routed 23.3%（每封包 39.55 對 47.15 µs）；同樣做法的 D12_Benign 是 routed 比較便宜（41.35 對 36.20）。原因沒有找到（Pi 的 `perf_event_paranoid=4`，沒有用 perf），它是 8,360 條連線最多、平均封包最小（301 bytes）的切片。
- **wnc-gw 本身的固定成本**：8,360 條連線信任之後，wnc-gw 程序一直用約 130 ms／秒（一顆核心的 13%），沒有流量時也一樣，bridge、routed 相同（`trust_diag_gwcpu.sh`：信任後 0–30 秒 129.8、60–90 秒 129.4、20 kpps 時 143.0 ms／秒）。20 kpps 時等於每個封包多 6.5 µs，所以低速率、連線多的切片 T 省得少（I23_Benign_Final bridge 20 kpps 只差 −0.3～+1.3）。是哪一段程式在用沒有查（閒置清除每 10 秒讀整個 trust map、下一跳、control socket 都有可能），連線數和這個成本的關係也沒量。
- **U（不信任）的數字偏低，不能當成「檢查一個封包的成本」**：Suricata 在 ips 會把很多封包判決丟掉（S_h5 99.6%、C17_Benign 31%、D12_Benign 20%，第一次送就這樣），丟掉的封包不用轉送。`drop_check.sh`（Suricata 的 `ips.drop_reason.*`）：幾乎都是 `exception_policy_flow_drop`，觸發的全是 app-layer error（TLS 的 gap → `app-layer.error-policy=drop-flow`）；只送開頭有 SYN 的連線（C）結果一樣，所以不是從中途接上；同一個 wnc-gw 重送第 2、3 次時丟得更多（被 drop 的 flow 還在 Suricata 的 flow 表裡）。gap 的來源有兩個：CIC 的切片有很多超過 1,514 bytes 的幀（D12_Benign 32,334 個、C17_Benign 9,373 個，最大 38,014，錄製時的 offload），網卡送不出去（tcpreplay `Failed packets`）；S_h5 沒有大幀（最大 1,474），但 5,000 pps 時有 8–9 次 midstream pickup、32–34 次 ack_unseen_data、2–3 條 flow 有 gap，500 pps 送同樣 15,000 個封包時 0 個丟包、midstream 1 次（`trust_diag_order.sh`，各 2 次），是兩個方向從兩張網卡（LAN 側是 USB 網卡）送、到 Pi 的順序和 pcap 不同造成的。實機的連線不會有這兩種情況，所以 U 要另外用沒有大幀、單一網卡或低速率的流量重量。

**套到 dataset**（`tests/trust_sim/` 的 fast path 比例 × 這裡 bridge ips 50 kpps 的差）：CIC-IDS2017 43.1% × C17_Benign −4.5 µs ≈ 每個封包平均 −1.9 µs；CICIoT2023 Benign 55.5% × I23_Benign_Final −3.9 ≈ −2.2 µs；攻擊為主的 dataset（IoT-23 0.14%、CIC-DDoS2019 0.07%、CICIoT2023 全部 0.39%）不到 0.03 µs。和全部檢查的成本相比是幾 %，但 U 的數字現在不可靠，百分比要等 U 重量。

## 實驗 14（2026-11-17）：`[trust] backend` 的 ctmark 對 tc，以及加選項有沒有變慢

問題：（1）`[trust] backend = "ctmark"`（9d1826a）在真實切片上比 TC 貴多少；核心 eBPF 程式在 ctmark 時照樣掛著（之後算特徵要用），每個封包多一次查不到的 trust map lookup。（2）加了 backend 這個選項之後，TC 的路徑有沒有變慢（選項只在啟動時看一次，每個封包的路徑在 kernel 裡）。

做法：和實驗 13 相同的 7 個切片、`.fp` pcap、Pi 設定（`EXP=14 WORKLOADS="K T O" KVL=trust14.kvl bash trust_run.sh round 1`、`round 2`，2 輪，168 次掃描）。

| 工作負載 | wnc-gw | 信任 |
|---|---|---|
| K | 9d1826a，`[trust] backend = "ctmark"`（`planb_pi.sh` 的 `TRUST_BACKEND`） | 暖身之後 `wnc-gw trust add` 逐條設 ct mark；routed 沒有下一跳 |
| T | 9d1826a，預設 `tc` | 同實驗 13 的 T |
| O | 46a96d2（加選項之前），`tc` | 同 T |

- 每次掃描後讀 nft 的 counter：K 的 forward chain 裡，信任的 mark 那條 accept 收到暖身之後的封包（例如 I23_DNS_Spoofing bridge 一次掃描 1,576,791 個），純 SYN 清 mark 那條是 0（`.fp` 沒有 SYN）。
- `trust add` 加不上的條數和實驗 13 一樣（I23_DNS_Spoofing ips 36–38 條，ids 0 條），兩種 backend 相同。
- 彙整：`python3 -I alloc.py trust14 ~/datasets/throughput/cpu_alloc/trust14.kvl 50 120`。

**50 kpps 時的每封包 CPU（µs，整台 Pi，兩輪平均；T−K、T−O 是兩輪各自相減再平均）**

| 切片 | bridge ips K／T／O | T−K | T−O | routed ips K／T／O | T−K | T−O |
|---|---|---|---|---|---|---|
| S_m60 | 15.59／8.55／8.48 | −7.04 | +0.07 | 11.03／9.03／9.11 | −2.00 | −0.08 |
| S_h5 | 30.67／24.37／24.46 | −6.30 | −0.09 | 29.04／24.94／24.98 | −4.11 | −0.05 |
| C17_Benign | 31.43／26.14／26.11 | −5.29 | +0.04 | 28.61／26.62／26.54 | −1.98 | +0.09 |
| C17_FTP-Patator | 30.80／22.33／22.26 | −8.46 | +0.07 | 27.30／22.91／23.00 | −4.38 | −0.09 |
| D12_Benign | 30.43／26.20／26.17 | −4.23 | +0.02 | 27.50／23.66／23.62 | −3.84 | +0.04 |
| I23_Benign_Final | 30.44／24.67／25.21 | −5.77 | −0.54 | 27.44／28.93／29.16 | **+1.49** | −0.23 |
| I23_DNS_Spoofing | 29.11／25.38／25.47 | −3.72 | −0.08 | 26.57／25.74／25.15 | −0.83 | +0.59 |

ids 的 T−O 在 ±0.2 µs 以外的：bridge I23_Benign_Final −1.74（−2.45／−1.03）、routed D12_Benign +1.40（+2.80／+0.00）、routed I23_Benign_Final +0.83（−0.26／+1.91）、routed I23_DNS_Spoofing −0.48（−1.18／+0.22）。容量：K 在 bridge 50–80 kpps、routed 50–120 kpps，T 和 O 一樣（50–197 kpps，同實驗 13 的 T）。

**K 和實驗 13 的 C（16137e0，沒有核心 eBPF 程式的 ct mark）比，50 kpps**：bridge 貴 +0.19～+1.54 µs（14 格平均 +0.8），routed −0.39～+0.33（平均 +0.1）。同一台 Pi、隔一天，T 本身變了 −0.2～−0.5（排除 I23_Benign_Final、D12_Benign 的 ±1–1.7），所以扣掉之後 bridge 約 +1 µs、routed 約 +0.3 µs。

怎麼讀：
- **加選項沒有讓 TC 變慢**：T−O 28 格裡 21 格在 ±0.2 µs 內；其餘 7 格裡 5 格是一輪偏大、另一輪在 ±0.3 內，I23_Benign_Final bridge ids（−2.45／−1.03）和 routed ips（−0.17／−0.30）兩輪同向但都是 T 比較快；沒有兩輪都是 T 變慢的格子。
- **ctmark 比 tc 貴**：bridge 每個信任封包多 3.7–8.5 µs，routed 多 0.8–4.4 µs；容量 bridge 少一半以上（例如 C17_FTP-Patator 80 對 195 ↑）。和實驗 13 的 C 對 T 一樣，只有 routed 的 I23_Benign_Final 反過來（+1.5，原因同實驗 13，沒找到）。所以 `tc` 維持預設，`ctmark` 只在 TCX 不能用時用。
- **ctmark 時掛著的核心 eBPF 程式**：bridge 約多 1 µs，routed 約 0.3 µs，比 C 和 T 的差小一個數量級。bridge 比 routed 多的原因沒有查（兩種模式每個封包都查一次 map；K 的 forward chain 也比 16137e0 多幾條規則：FORWARDED mark、SYN／FIN／RST 送 ids，沒有拆開量）。

## 實驗 15（2026-11-19）：特徵程式（`[[features]]`）每個封包多多少，以及 user space 讀 map 的成本

問題：T（TC 信任）再掛一個使用者的特徵程式時，每個封包多多少 CPU；三種 hook（tc-egress、tc-ingress、xdp generic）各多少。特徵程式是 `tests/features/prog/` 的 `flows_tc`／`flows_xdp`（每個封包更新五元組的 hash map `FLOWS`），定義檔 `tests/features/flows.json`（7 個 `derived`），每秒讀一次，輸出寫到 tmpfs。

做法：和實驗 13 相同的 Pi 設定、`.fp` pcap；切片 S_m60（59 條連線）和 C17_Benign（5,079 條連線，bridge 兩個方向各一筆，每次讀 9,741 筆）；只跑 ids；2 輪（`SLICES="S_m60 C17_Benign" WORKLOADS="T Fe Fi Fx" PROTS=ids EXP=15 KVL=… bash trust_run.sh round 1`、`round 2`）。

| 工作負載 | 特徵程式（`planb_pi.sh` 的 `FEATURE`） |
|---|---|
| T | 沒有 |
| Fe | `hook = "tc-egress"` |
| Fi | `hook = "tc-ingress"`（排在核心程式後面，backend tc 時看不到信任的封包） |
| Fx | `hook = "xdp"`、`xdp_mode = "generic"`（USB 網卡沒有 native XDP） |

跑了兩次：改之前的 wnc-gw（`trust15.kvl`，讀 map 用 next_key＋lookup、每筆約 76 次記憶體配置），和改成「定義檔編譯成步驟＋`BPF_MAP_LOOKUP_BATCH`」之後（`trust15_plan.kvl`，同一天、同一台 Pi、其他都一樣）。彙整：`python3 -I alloc.py trust15 ~/datasets/throughput/cpu_alloc/<kvl> 20 50`。

**每封包 CPU 的差（µs，整台 Pi，兩輪各自相減再平均；括號是改之前）**

| 切片 | 模式 | T | Fe−T | Fi−T | Fx−T |
|---|---|---|---|---|---|
| C17_Benign @20k | bridge | 34.87 | +6.82（+42.79） | +3.32（+40.25） | +8.03（+44.64） |
| C17_Benign @50k | bridge | 25.43 | +4.52（+20.35） | +1.38（+17.44） | +5.76（+21.68） |
| C17_Benign @20k | routed | 35.42 | +7.59（+41.88） | +4.23（+39.66） | +8.77（+43.60） |
| C17_Benign @50k | routed | 26.19 | +4.62（+19.58） | +2.00（+16.73） | +5.63（+20.16） |
| S_m60 @20k | bridge | 11.04 | +1.49（+1.77） | +0.08（+0.38） | +2.33（+2.63） |
| S_m60 @20k | routed | 11.41 | +1.69（+1.88） | +0.03（+0.35） | +2.30（+2.62） |

容量兩次都一樣（C17 50 kpps、S_m60 20 kpps：S_m60 在 50 kpps 時四種工作負載都丟超過 0.1%、80 kpps 反而不丟，和特徵無關，原因沒查）。

把 C17 的差拆成「每秒固定」加「每個封包」（用 20k、50k 兩個點解兩個未知數，是估計）：

| | 每秒固定（user space 讀 map） | 每個封包（eBPF） |
|---|---|---|
| 改之前，三種 hook、兩種模式 | 0.74–0.78 秒／秒 | — |
| 改之後，Fe bridge／routed | 0.077／0.099 秒／秒 | 3.0／2.6 µs |
| 改之後，Fi bridge／routed | 0.065／0.074 秒／秒 | 0.1／0.5 µs |
| 改之後，Fx bridge／routed | 0.076／0.105 秒／秒 | 4.3／3.5 µs |

怎麼讀：
- **改之前 C17 多的 40 µs 幾乎都是 user space 的固定成本**：速率從 20k 到 50k，差從 +42 降到 +20，固定成本約 0.75 秒／秒。bench（`tests/features/bench/`）量到原本讀 map 到寫 JSON 每筆 57.8 µs × 9,741 筆 = 0.56 秒／秒，其餘約 0.2 秒／秒沒有拆開。拆開的原因和改法在 `security_gateway/DECISIONS.md` §23「讀取的成本」。
- **改之後固定成本降到約 0.07–0.10 秒／秒（約 8–11 倍）**。bench 量到的 wnc-gw 每筆 5.1 µs × 9,741 筆 = 0.050 秒／秒，實測多出 0.015–0.055 秒／秒；有流量時的 cache、tokio 的喚醒、每秒 3.6 MB 的 tmpfs 寫入都可能，沒有拆開量。
- **每個封包的 eBPF 成本**：S_m60（59 條連線）Fe 約 1.5–1.7 µs、Fi 約 0.03–0.08 µs（看不到信任的封包）、Fx 約 2.3 µs；C17（5,079 條）的估計比較大（Fe 2.6–3.0、Fx 3.5–4.3 µs），map 大、每個封包查表 cache miss 多是可能的原因，沒驗證。generic XDP 比 tc-egress 貴約 1 µs。
- 改之後 S_m60 的差也小了 0.2–0.3 µs：S_m60 每秒只讀 117 筆，舊做法約 0.007 秒／秒，20k 時約 0.3 µs／封包，對得上。

## 實驗 16（2026-12-06）：trust 正確性修正（REVIEW A1–A9）有沒有讓 fast path 變慢

問題：A3（FlowKey 多一個 family 欄位）、A6（FIN／RST 刪 trust）、A7（IP header 長度檢查）改了核心 eBPF 程式每個封包都會走的路徑，信任的封包有沒有變貴。

做法：和實驗 14 相同的 Pi 設定、`.fp` pcap 與 T、O 的信任方式；T 是修正後的 wnc-gw（未 commit 的工作樹），O 是 91e2126（`/tmp/wncgw/old/wnc-gw`）；4 個切片、只跑 ips、2 輪（`EXP=16 WORKLOADS="T O" PROTS=ips SLICES="S_m60 C17_Benign D12_Benign I23_Benign_Final" KVL=trust_a.kvl bash trust_run.sh round 1`、`round 2`）。原始資料 `~/datasets/throughput/cpu_alloc/trust_a.kvl`（208 行，sha256 `4d75aba2…94b02`）；208 筆的 throttled 都是 0x0、swap 0、時脈 1000 MHz。彙整用實驗 14 的 `trust14`（`exp` 改成 16）。

- `.fp` 沒有 SYN／FIN／RST，所以 A6 的刪除不會發生；A7 擋掉的封包（長度不合）在這些切片裡是 0 個。量到的是每個封包多做的比較和 key 的寫入。
- 每次掃描進 netfilter 的封包數（nft 的 forward counter）T 和 O 一樣（例如 I23_Benign_Final 277,024–280,174），`trust add` 加不上的條數也一樣（I23_Benign_Final 2、C17_Benign 1，同實驗 13）。

**每封包 CPU（µs，整台 Pi，兩輪平均；T−O 是兩輪各自相減再平均，括號是每輪）**

| 切片 | 模式 | T 容量／O 容量（kpps） | T @20k | T−O @20k | T @50k | T−O @50k |
|---|---|---|---|---|---|---|
| S_m60 | bridge | 180／180；180／180 | 12.98 | +0.37（+0.65／+0.10） | 8.61 | +0.02（+0.07／−0.03） |
| C17_Benign | bridge | 80／80；80／80 | 35.98 | −0.15（−0.15／−0.15） | 26.13 | +0.02（+0.04／+0.00） |
| D12_Benign | bridge | 80／80；50／80 | 37.01 | −0.04（+0.14／−0.22） | 26.16 | −0.02（−0.04／+0.00） |
| I23_Benign_Final | bridge | 100／100；100／100 | 39.14 | −5.99（−4.93／−7.04） | 25.51 | −1.32（−0.84／−1.81） |
| S_m60 | routed | 150／180；150／180 | 13.28 | +0.17（−0.10／+0.45） | 9.28 | +0.04（+0.18／−0.10） |
| C17_Benign | routed | 80／120；80／80 | 36.79 | −0.07（+0.00／−0.14） | 26.57 | −0.07（+0.00／−0.15） |
| D12_Benign | routed | 100／100；100／50 | 37.78 | +0.59（+1.40／−0.22） | 23.56 | −2.90（−2.57／−3.24） |
| I23_Benign_Final | routed | 50／100；100／50 | 48.44 | +0.20（+4.32／−3.92） | 28.17 | −0.07（+1.78／−1.91） |

怎麼讀：
- **沒有變慢**：16 格裡沒有兩輪都是 T 變慢超過 0.2 µs 的；兩輪同向而且超過 0.2 的三格（bridge I23_Benign_Final 兩個速率、routed D12_Benign @50k）都是 T 比較快。容量 T 都不比 O 低。
- T 比較快的那幾格不是修正帶來的：routed D12_Benign @50k 的 T（23.56）和實驗 14 的 T（23.66）、O（23.62）一樣，這次是 O 偏高（26.47）；I23_Benign_Final 在實驗 13、14 就是最不穩的切片（實驗 14 bridge ids 的 T−O −1.74）。沒有再查。

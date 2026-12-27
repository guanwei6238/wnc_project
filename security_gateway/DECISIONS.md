# wnc-gw 的決策與依據

這份文件回答「為什麼用這個」：每個決定比較過哪些選項、做了什麼實驗、量到什麼、還有哪些限制。決策的完整討論過程在 `.claude/skills/gateway-architecture/references/decisions.md`（下面的 D3、O4、O14 等編號就是那份文件的章節）。

每一節的格式：
- **決定**：用什麼、狀態、日期。狀態的標記和 README 相同：〔已實作〕〔已決定，未實作〕〔待決〕。
- **選項**：比較過哪些。
- **依據**：實驗（平台、量法、數字），或不是靠實驗的理由（安全、部署、設計）。
- **限制**：哪些情況沒量過。
- **腳本與結果**：可以重跑的寫 repo 裡的路徑；不在 repo 的另外註明。

## 共同的量測條件

| 名稱 | 內容 |
|---|---|
| Pi | Raspberry Pi 4 Model B 4 GB，**鎖 1000 MHz**（`pi_lab_mode.sh`，持續滿載不降頻的時脈）、governor performance，kernel 6.18.50+rpt-rpi-v8。Suricata 10/29 以前是 7.0.10，10/30 起是 8.0.7 |
| veth 拓樸 | Pi 內的 netns（`tests/ids_inline/env.sh`：wtest 送、wgw 轉送），tcpreplay 綁 CPU 1。沒有實體網卡、沒有 GRO |
| 方案 B | 筆電的 tcpreplay 從兩張實體網卡送進 Pi 的 eth0 和 eth1.20（`tests/ids_inline/planb_*.sh`）。10/30 起量容量時關掉 Pi eth0 的 Ethernet PAUSE |
| Docker testbed | 筆電上的 wnc-gw、cli、srv 容器，共用筆電的 kernel；用來驗證功能，不拿來比效能 |
| µs／封包 | Suricata 執行緒的 CPU（`/proc/<pid>/task/*/schedstat`）或整台機器的 CPU（`/proc/schedstat` 或「經過時間 − idle」）÷ 封包數；10/30 以前用 `/proc/stat` 的整台機器數字是錯的（見 §2） |
| 容量 | 處理不過來而丟的封包 ≤ 0.1% 的最高速率（kpps） |
| pcap | IoT-23 的切片：17-1 掃描（99.8% 純 SYN）、1-1 約一半純 SYN、60-1 一條 UDP 連線佔大部分、42-1 同一對 IP 有很多連線、39-1 IRCBot、Honeypot-7-1 一條 TLS 連線佔大部分 |

## 總覽

| § | 決策 | 主要依據 | 狀態 |
|---|---|---|---|
| 1 | 轉送模式預設 bridge | 部署（透明）；Pi 實體網卡上 routed 每個封包少約 2 µs（只轉送 −15～−20%，有檢查 −2～−9%），TC fast path 下信任的封包 bridge 少約 0.5 µs | 〔已實作〕2026-11-15 開發者決定維持 bridge |
| 2 | ids 用 NFLOG、ips 用 NFQUEUE | Pi 量測 | 〔已實作〕 |
| 3 | 多個 queue／group 用 symhash 分流 | Pi 量測 | 〔已實作〕 |
| 4 | Suricata 強制 runmode=workers | Pi 量測 | 〔已實作〕 |
| 5 | 信任：10-28 用 ct mark，11-14 改成 TC 的 trust map（fast path） | 安全理由＋Pi 量測 | 〔已實作〕（11-14 的做法） |
| 6 | SYN／FIN／RST 一律檢查、純 SYN 清信任（11-14 起在 TC 做） | Pi 量測＋kernel 行為 | 〔已實作〕 |
| 7 | 手寫 ctnetlink（11-14 起只用來讀連線） | Pi 量測 | 〔已實作〕 |
| 8 | nftables 用 nft JSON | 授權＋Pi 量測 | 〔已實作〕 |
| 9 | table 骨架寫死、黑名單放 nft set | 設計 | 〔已實作〕（set 未做） |
| 10 | wnc-gw 啟動 Suricata，READY=1 後才送封包 | 當機重現 | 〔已實作〕 |
| 11 | `when_unavailable` 預設 accept、exception policy 跟著它 | 設計＋功能驗證 | 〔已實作〕 |
| 12 | 強制接手從中間開始的連線 | 功能驗證 | 〔已實作〕 |
| 13 | 其他強制給 Suricata 的設定 | 功能驗證 | 〔已實作〕 |
| 14 | 停止時移除 table、SIGHUP 正常停止 | 功能驗證 | 〔已實作〕 |
| 15 | 監控 conntrack 表和漏掉的複本 | 功能驗證＋成本 | 〔已實作〕 |
| 16 | Suricata 8.0.7、最低 8.0 | EOL＋重量 | 〔已實作〕（版本檢查未做） |
| 17 | XDP 預設原則、fast path 用 tc eBPF | 設計 | 〔已決定，未實作〕 |
| 18 | log 只印 stderr | 平台限制 | 〔已實作〕（systemd 部分未做） |
| 19 | 3d：讀 Suricata 的 alert（EVE 檔、poll）、自動信任、log 只放重要資訊 | 實驗（EVE 行為與成本、poll 對 inotify）＋Docker、Pi 功能驗證 | 〔已實作〕（自動信任的預設值待確認） |
| 20 | 還沒決定、但已有實驗的事項 | — | 〔待決〕 |
| 21 | 設定只保留相關的值 | 設計 | 〔已實作〕 |
| 22 | 信任方式 `[trust] backend`：tc〔預設〕／ctmark，二選一 | 開發者要求＋Pi 量測（實驗 13、14） | 〔已實作〕 |
| 23 | 特徵：使用者載入自己的 eBPF，JSON 定義檔描述格式和運算，wnc-gw 驗證格式、解碼、計算 | 開發者要求＋設計＋Docker 驗證（掛點、run、試跑） | 〔已實作〕（Pi 的載入確認和成本未量） |
| 24 | trust 的正確性修正（REVIEW A1–A9） | review＋Docker、Pi 驗證 | 〔已實作〕 |
| 25 | 內建特徵：七種範例特徵編進核心程式（`builtin_features`） | 開發者要求＋Pi 量測（batch W、Y、Zn、Zi 等） | 〔2026-12-13 移除，由 §26 取代〕 |
| 26 | 宣告式特徵：用 JSON 描述特徵，wnc-gw 產生 map 和 eBPF（feature spec） | 開發者要求＋oracle、差分、隨機差分測試＋Pi 量測 | 〔已實作：wnc-gw 產生指令（A）〕 |

---

## 1. 轉送模式 `mode`：bridge〔預設〕／routed

**決定**：兩種都支援，預設 bridge，bridge 由 OS 建立、wnc-gw 只檢查。〔已實作〕D3，2026-10-24。2026-11-04 在實體網卡上量過；2026-11-15 開發者決定預設維持 bridge（開發者：「先預設bridge」）。

**兩種模式的架構差異**

| | bridge（L2） | routed（L3） |
|---|---|---|
| 部署 | 插在中間即可，LAN 和 WAN 同一個網段，內網設定不用改 | LAN 和 WAN 是不同網段。我們不做 NAT，所以上游路由器要加一條到內網的路由，內網的 gateway 也要指向它 |
| 封包怎麼進 nftables | 經過 `br_netfilter`：被橋接的 IP 封包也走 `inet` 的 forward hook | 一般的 IP 轉送，直接走 `inet` 的 forward hook |
| doctor 檢查 | LAN、WAN 在同一個 bridge；`br_netfilter` 已載入；`net.bridge.bridge-nf-call-iptables`、`-ip6tables` = 1（必要） | LAN、WAN 都不在 bridge 裡；`net.ipv4.ip_forward` = 1（必要）、`net.ipv6.conf.all.forwarding` = 1（建議）；IPv4 的位址和路由（見下面「routed 的網路設定」） |
| 判斷封包從哪個 port 進來 | forward chain 看到的 `iifname` 都是 `br0`，要在 netdev ingress 打 mark〔已決定，未實作〕 | `iifname` 就是實體 port；但決定兩種模式都用 ingress 的 mark，規則才能共用 |
| fast path（tc eBPF） | `bpf_redirect` 直接送到另一個 port | 減 TTL 後 `bpf_redirect_neigh`，帶 user space 查好的下一跳（§17）；不用 GPL-only 的 `bpf_fib_lookup` |
| nft flowtable | 不能用（只接受 ip、ip6、inet family，純橋接流量不經過） | 可以用（O5，待決） |
| 每個封包的轉送成本（veth，見下面） | 10.7 µs | 7.9 µs |

在程式裡，兩種模式是 `forwarding/` 裡同一個 trait（`Forwarding`）的兩個實作：各自宣告需要的 kernel 模組和環境檢查，nft table 完全相同。

**依據**
- 預設 bridge 的理由是**部署**，不是效能：gateway 插進既有的公司網路時不用改任何設定。
- 2026-11-15 開發者決定預設維持 bridge：效能差異主要在只轉送、信任的流量，routed 要改網段和上游路由（部署面）。TC fast path 下（`tests/cpu_alloc/README.md` 實驗 10、12，Pi、ips）：信任的封包 bridge 7.79 µs、routed 帶下一跳 8.28 µs（@120k），檢查的封包 routed 少 3.1–3.9 µs；信任比例約 87% 以上 bridge 才整體便宜（120k 和 30k 合算的粗估，只量了 ips）。
- 功能（2026-10-24，筆電 kernel 7.0 和 Pi，都在 netns 裡）：
  - 沒載入 `br_netfilter`，或 `bridge-nf-call-iptables=0` 時，`inet` 的 forward chain 看到 **0 個**被橋接的封包，等於完全繞過規則。所以 doctor 把它列為必要條件。
  - 載入後 forward chain 看得到全部封包，`iifname` 是 `br0`；netdev ingress 打的 mark 帶得到 forward chain；ct mark 可以用；queue 給 Suricata 照常轉送和 alert。
  - Pi 的 kernel 沒有 `nf_conntrack_bridge`，所以不能用 `bridge` family 加 conntrack，只能走 `br_netfilter`。
- 成本（2026-10-24，Pi、veth、單一 UDP flow、60-byte frame、發送和轉送在同一顆 CPU、3 輪差異 < 2%）：

  | 設定 | 每個封包的轉送成本 |
  |---|---|
  | bridge（沒有 br_netfilter） | 3.1 µs |
  | routed | 4.0 µs |
  | bridge + br_netfilter（沒有規則） | 6.9 µs |
  | routed + nft + conntrack | 7.9 µs |
  | bridge + br_netfilter + nft + conntrack | 10.7 µs（比 routed 多約 35%） |

- 成本（2026-11-04，Pi、方案 B 的實體網卡、2 輪；`tests/cpu_alloc/README.md` 實驗 4）：

  | 工作負載 | bridge | routed |
  |---|---|---|
  | 只轉送，A0 @100k | 9.97 µs，容量 100 kpps | 8.02 µs（−20%），容量 150 kpps |
  | 只轉送，RPS @100k | 11.79 µs，容量 300 kpps | 9.99 µs（−15%），容量 300 kpps |
  | ips、全部信任，A0 @50k | 13.98 µs | 11.13 µs（−20%） |
  | ips 2 queue @30–40k | 56.5–63.1 µs | 51.8–60.7 µs（−2～−9%），容量一樣 |
  | ids 3 group，RPS @30–80k | 45.1–45.8 µs | 44.0–44.4 µs（−2～−3%），容量一樣 |

  routed 的轉送每個封包少約 2 µs，省的主要是收封包那顆 CPU。veth 上的 35% 在實體網卡上是 15–20%（只轉送）；有檢查時只差 2–9%。
- 行為差異（2026-11-04 同一組實驗）：
  - routed 不轉送非 IP 的封包（ARP 等），bridge 照轉。
  - routed、沒開 RPS 時，同一條新 TCP 連線的兩個一模一樣的封包如果同一批收進來，第二個會在 conntrack confirm 時被丟（`insert_failed`）；丟的是重複的副本。S_m17 有一半的封包是重複的，所以 ids A0 少送了 21–42%。開 RPS、或 bridge 都沒有。

**限制**：只量了方案 B 的兩個 pcap（S_m17 掃描、S_m60 單一 UDP flow）；routed 的下一跳是假的 MAC，沒有真的路由器和 ARP。

**routed 的網路設定**（2026-11-05 決定）：和 bridge 一樣由 OS 設定，wnc-gw 不設位址和路由，只在 doctor 檢查。wnc-gw 自己設的話會和 OS 的網路管理（NetworkManager、之後的 OpenWrt UCI）搶同一份設定，而且上游路由器那條路由它一樣設不到。

| 檢查 | 結果 | 理由 |
|---|---|---|
| LAN、WAN 都有 IPv4 位址（169.254.0.0/16 不算） | 沒有：warning | 和 link down 一樣：WAN 用 DHCP 時開機那一刻可能還沒拿到。報 error 的話 `run` 不啟動，之後位址拿到了 kernel 照樣轉送，流量卻完全沒經過檢查 |
| LAN、WAN 的網段不和彼此、也不和其他介面重疊 | 重疊：error | 設定本身矛盾，不會自己好 |
| 預設路由走 WAN | 沒有、走別的介面、是 blackhole 等：warning；有 kernel 預設之外的 `ip rule`：無法確認（warning） | 公司內部網段可能本來就只用特定路由；只看 main table，policy routing 時不下結論 |
| 內網 gateway、上游路由 | note，用實際的位址寫出來 | Pi 上查不到，只能提醒 |

rp_filter 不另外檢查：路由設對時 strict 模式不會擋正常流量，還能擋偽造來源；會誤擋的情況（從 WAN 進來、回程卻走別的介面）就是「預設路由走 WAN」抓的，訊息裡順便提。IPv6 的位址和路由等真的要支援 IPv6 再加。

成本：doctor 多三次 rtnetlink dump（位址、路由、rule），`run` 啟動前也會跑。筆電 Docker 裡第一次 149 µs、之後每次約 37 µs（同一個 doctor 列介面每次約 240 µs）；Pi 還沒量。

**腳本與結果**：10/24 的量測腳本（`perf-fwd.sh`、`udpblast.rs`）放在當時的暫存目錄，**沒有進 repo**；功能驗證的紀錄在 `research/literature/trust-bypass/SYNTHESIS.md` §11 D3。

---

## 2. 檢查模式 `protection`：ids〔預設〕用 NFLOG、ips 用 NFQUEUE

**決定**：ids 用 NFLOG 送複本給 Suricata，封包立刻轉送；ips 用 NFQUEUE，封包等 Suricata 判決。〔已實作〕O18，2026-10-29。預設 ids 是開發者的要求（前期只標記、不擋）。

**選項**：ids 可以是 (A) NFQ 但一律放行、(B) NFLOG 送複本、(C) af-packet。(C) 先排除：af-packet 看不到 ct mark，信任就沒有用（af-packet IPS 是 Suricata 自己在兩張網卡之間搬封包，不經過 bridge 和 nft）。

**依據**
- 功能（Docker，Suricata 8.0.7，`nflog_docker.sh`）：複本完整，TCP 第 1300 bytes 之後的 payload 照樣 alert；信任後 log 規則的計數停住；Suricata 被 SIGKILL 時 ping 100/100，轉送不受影響；多個 group 用 symhash vmap，8 條連線 8/8 alert。
- 成本（Pi、veth、10,000 pps、1 個 queue／group、2 輪、Suricata 8.0.7、workers，`nflog2.kvl`）：

  | scenario | rules | Suricata NFQ | Suricata NFLOG | 整台 NFQ | 整台 NFLOG |
  |---|---|---|---|---|---|
  | 60-1 | empty | 40.8／41.2 | 19.2／19.3 | 80.7／80.0 | 55.8／56.6 |
  | 60-1 | full | 43.3／42.3 | 21.1／21.2 | 87.1／81.2 | 58.2／59.5 |
  | 1-1 | empty | 43.9／43.0 | 22.1／22.2 | 83.7／81.6 | 60.0／61.6 |
  | 1-1 | full | 47.8／47.0 | 24.4／24.4 | 86.0／85.4 | 62.2／63.5 |
  | 17-1 | empty | 35.3／35.5 | 21.3／21.3 | 66.2／66.9 | 59.7／60.3 |
  | 17-1 | full | 37.6／37.8 | 23.4／23.3 | 68.2／68.7 | 64.4／63.2 |

  （µs／封包；整台含 tcpreplay，只能看差距。）NFLOG 讓 Suricata 執行緒的工作約減半，整台機器省 4–25 µs。NFQ 貴在判決之後 kernel 的轉送是在 Suricata 的 syscall 裡做。
- 容量（方案 B、PAUSE 關、full，2026-11-03，`tests/cpu_alloc/README.md`）：ids 開 RPS（CPU1–3）、3 個 group 時，17-1 轉送 120 kpps、Suricata 不漏複本到 80 kpps；ips 最好約 60 kpps。但 **ids 不開 RPS 時轉送只有 30–40 kpps**：ids 的轉送和複本都在收封包那顆 CPU 的 softirq 裡做完，ips 的轉送則分散到 Suricata 的執行緒。
- 7.0.10 時的舊量測（`nflog1.kvl`）只有 Suricata 那兩欄正確；整台機器那兩欄用 `/proc/stat`（tick 取樣，10,000 pps 和 tick 對齊）量錯了，曾經得出「NFLOG 不省總 CPU」的錯誤結論，10/30 用上面的方法重量後推翻。

**代價（doctor 和啟動時會警告）**
- ids 的偵測不會擋任何流量。
- **checksum 檢查一定要關**（`capture.checksum-validation=none`）：方案 B 用 iperf3 的大量 TCP 送進 Pi，GRO 平均把 6.7 個封包合併成一份複本，開著檢查時 74% 被判成 checksum 錯誤、payload 規則比對不到。關掉的代價是 insertion：攻擊者送出接收端會因 checksum 錯而丟掉的封包，Suricata 照樣檢查，可以用來混淆。NFQ 沒有這個問題（kernel 會標出 checksum 還沒算的封包）。
- Suricata 跟不上時，不管 `when_unavailable` 怎麼設，封包照樣轉送，只是複本被丟掉；所以 wnc-gw 要監控漏掉的複本（§15）。

**腳本與結果**：`tests/ids_inline/nflog_docker.sh`、`run_nflog.sh`、`nflog.py`、`results/nflog1.kvl`、`results/nflog2.kvl`；GRO 與 checksum、10/29 的方案 B 容量在筆電 `~/datasets/throughput/planb/`（`nflog.kvl`、`checksum.kvl`、`bufcheck.kvl`）；容量在 `tests/cpu_alloc/`。

---

## 3. 多個 queue／group 的分流：kernel 的 symhash

**決定**：ips 用 `queue to symhash mod N`，ids 用 `symhash mod N vmap { … }` 分到每個 group 一條 chain。〔已實作〕O14，2026-10-27 決定、10-28 實作。

**選項**：nft 的 `queue num 0-(N-1)`（kernel 只用兩端位址和協定算 hash）；symhash（含 port、兩個方向算出同一個值）；Suricata 的 autofp（見 §4）。

**依據**
- 位址 hash 的問題（Pi、veth、full、全速、Suricata 直接跑 NFQ、3 個 queue；`addr*.kvl`、`sym*.kvl`）：

  | 42-1（同一對 IP 很多連線） | queue 分配 | 處理 kpps | 丟失 |
  |---|---|---|---|
  | 位址 hash，7.0.10（10/27） | 5／7／88% | 12.9 | 46.8% |
  | symhash，7.0.10（10/27） | 37／33／30% | 26.4 | 0% |
  | 位址 hash，8.0.7（11/03） | 94／3／4% | 9.2 | 62.6% |
  | symhash，8.0.7（11/03） | 30／36／34% | 24.9 | 0% |

  其他 scenario 兩種 hash 結果相同。symhash 讓 kernel 每個封包多 0.7–1.8 µs。
- 分片：symhash 對分片只能用位址算（後面的分片沒有 port）。沒有 conntrack 時，同一條連線的分片會落到不同 queue（Pi bridge，24 條連線有 18 條被拆開）；table 用到 conntrack 時 kernel 會在進 queue 前組回分片（0/24，IPv4、IPv6 都是）。我們的 table 一定有 ct mark 規則，conntrack 一定啟用，所以不另外處理。
- ids 的 group 一樣用 symhash：Docker 和 Pi 都是 8 條連線兩個方向進同一個 group，8/8 alert。

**限制**：一條連線佔大部分流量時（60-1、Honeypot-7-1），不管幾個 queue 都只有一個 worker 在忙，上限就是一個 worker（約 30 kpps）；這要靠信任（§5）。非 0 的 offset（queue 不是從 0 開始）實際怎麼分流沒有測。

**腳本與結果**：`tests/ids_inline/run_mq.sh`、`mq.py`、`frag_pi.sh`、`results/mq1.kvl`、`sym1.kvl`、`addr1.kvl`（7.0.10）、`mq2.kvl`、`sym2.kvl`、`addr2.kvl`（8.0.7）。

---

## 4. Suricata runmode：強制 workers

**決定**：wnc-gw 一律加 `--set runmode=workers`，蓋過 suricata.yaml。每個 queue／group 一個 worker 執行緒，多核靠多個 queue／group。〔已實作〕O18，2026-10-30。

**選項**：workers（一條執行緒從收封包做到判決）；autofp（RX 執行緒收封包，再交給幾條 worker；NFQ 另有 TX 執行緒送判決）。Debian 預設的 yaml 沒寫 runmode，NFQ 和 NFLOG 都會變成 autofp。

**依據**（Pi、veth、10,000 pps、1 個 queue／group、2 輪、8.0.7，`nflog2.kvl`；µs／封包，兩輪平均、四捨五入；每一輪的數字在 `nflog2.kvl` 和 decisions.md O18）：

| scenario | rules | Suricata workers（NFQ／NFLOG） | Suricata autofp（NFQ／NFLOG） | 整台 workers（NFQ／NFLOG） | 整台 autofp（NFQ／NFLOG） |
|---|---|---|---|---|---|
| 60-1 | full | 43／21 | 59／36 | 84／59 | 96／74 |
| 1-1 | full | 47／24 | 69／41 | 86／63 | 106／81 |
| 17-1 | full | 38／23 | 64／38 | 68／64 | 103／79 |

- autofp 每個封包都比較貴：Suricata 多 15–30 µs、整台多 15–35 µs，貴在執行緒之間交接（RX、TX 合計 NFQ 43–54、NFLOG 約 19 µs）。
- 分流放在 kernel（symhash，+0.7–1.8 µs）比在 Suricata 裡交接便宜很多；兩者都把同一條連線交給同一條執行緒，分得一樣平均。
- 只剩一顆核心時，autofp 的幾條執行緒擠在同一顆核心上更差。
- 驗證（`protection_docker.sh runmode`、`protection_pi.sh runmode`）：yaml 明寫 autofp 時，wnc-gw 起的 Suricata 也只有 W 執行緒，沒有 RX、TX。

**代價**：只開 1 個 queue／group 時只用一顆核心檢查。2026-11-03 方案 B：ips 1 個 queue 只有 20–30 kpps。預設開幾個還沒決定（§20）。autofp 單一 queue 的容量沒量。

**腳本與結果**：`tests/ids_inline/run_nflog.sh`（`RUNMODES`）、`nflog.py`、`results/nflog2.kvl`、`protection_docker.sh`、`protection_pi.sh`。

---

## 5. 信任：ct mark，以一條連線為單位

> **2026-11-14 改掉，已實作**（步驟 C；Docker routed、Pi bridge 驗過，見 §17）：trust 只放在 TC 的 BPF map（五元組、每個方向一筆），不再用 ct mark：信任的封包在 TC 直接 redirect，不進 bridge、netfilter、conntrack。核心程式掛不上時就沒有信任（全部檢查，D001／D005 維持 warning、log 寫明信任停用）。沒有 conntrack 的 TCP 序號窗檢查：偽造五元組相同的封包可以不經檢查送進內網，這是 RQ3 第 4 項（SYNTHESIS §6.1）的實驗條件，緩解（TC 自己檢查序號窗）在那個實驗做，map 的 value 先預留欄位。依據：E1（Pi 實體網卡、bridge）：信任的封包 TC redirect 比 ct mark 少 5–6 µs（−39～−46%），IRQ 在 CPU1 時容量 80 → 150 kpps；E2：map 寫一筆 2.8 µs、ctnetlink 14.5 µs；兩種做法查到時每封包成本相同，map＋ct mark 還要每 5 秒對帳（`tests/ebpf/README.md`）；選項與差別見架構 skill 的 `decisions.md` O17。下面是 10-28 的 ct mark 做法和它的量測，留著當 RQ3 第 4 項的對照（程式在 git 歷史，`1faa17d` 之前）。

**決定**：已信任的連線在 conntrack entry 上設 mark 的最高位元（`0x80000000`），forward chain 看到就直接 accept、不進 Suricata。〔已實作〕O17，2026-10-28。目前用 `wnc-gw trust add／del／list` 手動設定；自動判定（控制迴路）還沒做。

**選項**：(a) ct mark；(b) nft set 放五元組，元素帶 TTL。

**依據**
- **安全（主要理由）**：(b) 以五元組為單位，port 重用或偽造封包就會被當成已信任；(a) 是 conntrack 的一條連線，新連線沒有 mark。conntrack 本來就要用（分片重組、之後的計數），所以 (a) 沒有多出 conntrack 的代價。
- 只用最高位元、寫入時帶 mask：其他程式（例如 mwan3）用的是低位元。
- 信任省多少（Pi、veth、10,000 pps、full、2 輪；整台機器 µs／封包，含 tcpreplay）：

  | scenario | 只轉送 | 全部進 Suricata | 全部信任 | 信任省下（7.0.10 → 8.0.7） |
  |---|---|---|---|---|
  | 39-1 | 37.3 | 106.2 | 38.0 | 66.6 → 68.2 |
  | 1-1 | 36.7 | 79.6 | 37.6 | 40.8 → 42.1 |
  | 44-1 | 37.6 | 94.5 | 32.8 | 60.8 → 61.8 |
  | Honeypot-5-1 | 37.5 | 71.1 | 33.1 | 38.6 → 38.0 |
  | Honeypot-7-1 | 39.6 | 106.0 | 40.4 | 64.3 → 65.6 |

  （表中前三欄是 8.0.7。）信任的封包和不檢查一樣便宜；conntrack + ct mark 規則本身（全部信任 − 只轉送）在 −4.8～+3.5 µs，量測雜訊內。
- 實體網卡（方案 B、PAUSE 關，2026-11-02）：信任的封包整台約 14 µs、檢查的約 55 µs；一條連線佔大部分的 60-1，檢查時上限 30 kpps，全部信任時 50 kpps（網卡中斷搬到 CPU1 時 80）。
- conntrack 表被掃描塞滿時（Pi、`ctfull_pi.sh`）：early drop 只清沒有 assured 的 entry，被信任的 TCP 連線不受影響；只有單向的 UDP 不會變 assured，可能被清掉，清掉後回到 Suricata（多檢查，不會少檢查）。

**限制**：掃描流量幾乎都是純 SYN，一定進 Suricata（§6），信任對它沒有用。

**腳本與結果**：`tests/ids_inline/ctmark_docker.sh`、`ctmark_pi.sh`、`trust_cost.sh`、`trust.py`、`ctfull_pi.sh`、`results/trust1.kvl`（7.0.10）、`results/trust2.kvl`（8.0.7）。

---

## 6. 控制封包一律檢查（L2）、純 SYN 清掉信任

> **2026-11-14 起在 TC 做**：核心 eBPF 程式看到 TCP 的 SYN／FIN／RST 一律交回 kernel（所以一定進 netfilter 和 Suricata，nft 裡不再需要 L2 規則）；純 SYN 先刪掉這組五元組兩個方向的信任。nft 的 forward chain 只剩 counter、設 forwarded 位元、jump ids。Docker 驗證（`tests/ebpf/fastpath_docker.sh reuse`）：同一個來源 port 重新連線，信任從 1 筆變 0 筆。下面是 10-28 在 netfilter 的做法。

**決定**：forward chain 依序是：純 SYN 碰到已信任的 entry 先清掉信任位元 → SYN／FIN／RST 一律進 Suricata → 已信任的 accept → 其他進 Suricata。〔已實作〕2026-10-28。

**依據：L2**
- 放行之後的可見性：信任之後 Suricata 仍看得到每條連線的建立和結束。Shunting（CCS'07）等四個前例都這樣做（`research/literature/trust-bypass/SYNTHESIS.md` §4.3）。
- 成本（同 §5 的量測，「信任 + L2」減「全部信任」）：長連線約 +1 µs（控制封包只佔 0.01–0.04%）；39-1 +59 µs、1-1 +22 µs，因為控制封包佔 91%、53%。掃描類流量本來就不會被信任，所以不影響信任能省的部分。
- Honeypot-5-1 的「信任 + L2」2 輪差 13.5 µs：重播時後面的封包搶先經過 conntrack，被判成 INVALID 而進 queue；降到 500 pps 時是 0 個，是重播造成的假象。

**依據：純 SYN 清掉信任**
- kernel 的行為（kernel 6.18 `nf_conntrack_proto_tcp.c`）：舊連線沒有 FIN／RST 經過就消失（例如裝置重開機），entry 會停在 ESTABLISHED；同一組五元組的新 SYN 會被 conntrack 重新同步到舊 entry，**id 不變、mark 被沿用**，新連線就直接被信任。
- 重現（Docker `synreuse_docker.sh`、Pi `synreuse_pi.sh`）：沒有這條規則時新連線只有 4 個控制封包進 Suricata；有這條規則時新連線全部進 Suricata。
- 成本（Pi、10,000 pps、empty；同一條規則複製 500 條再除回去）：每條規則每個封包 52–159 ns，1 條在量測雜訊內。
- 判斷錯的方向只會多檢查：偽造純 SYN 只能讓一條被信任的連線回到 Suricata，不能讓沒被信任的連線被放行。UDP 沒有這種訊號，只能靠 TTL。

**腳本與結果**：`tests/ids_inline/trust_cost.sh`、`synreuse_docker.sh`、`synreuse_pi.sh`、`results/synclear.kvl`。

---

## 7. 寫 ct mark：手寫 ctnetlink

> **2026-11-14 起只用來讀**：自動信任讀轉送的連線和計數、`wnc-gw trust add` 確認連線存在而且是轉送的；信任不再寫 ct mark。

**決定**：wnc-gw 自己組 ctnetlink 訊息（`kernel/conntrack.rs`），不用 crate、也不 spawn `conntrack`。〔已實作〕O17，2026-10-28。這是「netlink 用 rust-netlink」原則的例外，只限 ctnetlink。

**依據**（Pi、單核、表 1,000 筆；µs／筆；`tests/ctnetlink/bench/`）：

| 做法 | 設一筆 | 一次 100 筆 | 讀一筆 |
|---|---|---|---|
| netlink-packet-netfilter + netlink-proto | 51–52 | 13.5–13.9 | — |
| netlink-packet-netfilter + netlink-sys `Socket` | 19.9–20.8 | 5.4 | 74 |
| 手寫 + netlink-sys `Socket` | 13.0–13.7 | 2.4 | 19.6 |

- netlink-proto 每個請求要經過兩個 channel 和 task 切換；crate 每筆配置好幾層 `Vec`，musl 的記憶體配置慢。兩種編碼出來的位元組完全相同（單元測試比對）。
- `conntrack -U`（conntrack-tools 1.4.8）每改一筆就讀一次整張表：表 1 千、1 萬、5 萬筆時每筆 16、78、354 ms（2026-10-25），不能當寫入路徑。
- 實作後（表 6 萬筆）：設一筆 14.5 µs、讀一筆 23.4 µs；啟動時清掉 6 萬筆信任要 636 ms。整表 dump 每筆 7.10 µs，開 `nf_conntrack_acct` 時 7.25 µs（2026-11-03）。

**腳本與結果**：`tests/ctnetlink/bench/`；10/25 的 `conntrack -U` 量測在 Pi 的 `~/ctbench/`，沒有進 repo。

---

## 8. 操作 nftables：nft JSON，spawn `/usr/sbin/nft`

**決定**：`nftables` crate 產生 JSON，交給 `nft` 執行。〔已實作〕O4，2026-10-25。

**選項**：`rustables`（netlink，GPL-3.0+）、`nftnl`（連結 GPL-2+ 的 libnftnl）、自己寫 netlink。

**依據**
- **授權**：專案可能閉源。連結 GPL 的函式庫會讓 wnc-gw 也受 GPL 約束；spawn 獨立的 `nft` 程式不受影響。
- 成本（Pi，2026-10-25）：只影響寫入，不影響每個封包的轉送。plain set 加元素：nft 每次約 7.7 ms、自己寫 netlink 約 53 µs；一次寫 1000 個時 nft 17.2 ms、netlink 1.66 ms；set 裡已有 10 萬個元素時一樣。interval set 隨 set 變大線性變慢（10 萬個元素時 nft 每次約 1.9 s）。
- 所以：寫入 set 元素要設計成一次一批；常變動的黑名單用 plain set。之後如果 nft 寫入太吃 CPU，只把「寫入元素」換成自己寫 netlink。

**腳本與結果**：量測在 Pi 的 `~/nftbench/`，沒有進 repo。

---

## 9. table 骨架寫死在程式裡、黑名單放 nft set

**決定**：chain、hook、priority、規則都寫在 `src/datapath/firewall.rs`，設定檔只能改參數；使用者只能管理 set 的內容。黑名單放在 nft set，不交給 Suricata。〔已實作〕（set 還沒做）O11，2026-10-25。

**依據（設計，不是量測）**
- 程式依賴 table 的結構（ct mark 的值、queue 編號、chain 名稱）；讓使用者改整張 table 等於開放 `nft -f`，可能把信任模型改壞。
- 黑名單放 nft：已信任的連線和之後的 fast path 都不經過 Suricata，黑名單放在 Suricata 就擋不到；放在 nft，被擋的封包在 kernel 查一次 hash 就丟掉。
- Suricata 就緒或停止時只換 `ids` chain 的規則，不重裝整張 table，避免清掉之後 set 裡的動態內容。

---

## 10. Suricata 由 wnc-gw 啟動，收到 READY=1 才送封包

**決定**：wnc-gw spawn Suricata（設 `NOTIFY_SOCKET`），收到 `READY=1` 之後才把 `ids` chain 換成 queue 或 log 規則；Suricata 結束時先換回「沒在檢查」的規則，換好才重啟。重啟的退避從 1 秒加倍到 60 秒。〔已實作〕O14，2026-10-26。之後也要支援由 systemd 管理，兩者實作同一個生命週期介面。

**依據**
- Suricata 在初始化時收到封包會 segfault（7.0.10 和 8.0.7 都有）。原因用 gdb 確認過：NFQ 執行緒等 kernel 回覆時就把 queue 裡的封包交給還沒初始化完的統計計數器。

  | 情況 | 結果 |
  |---|---|
  | Docker，7.0.10，啟動前就有封包進 queue | 20 次 11 次 segfault |
  | Docker，8.0.7，同上 | 50 次 42 次 |
  | Docker，8.0.7，收到 `READY=1` 才加 queue 規則 | 30 次全部正常 |
  | Pi，7.0.10，啟動後 0.1 秒內有封包 | 9／9 segfault；0.2 秒之後 0／6 |
  | NFLOG 直接跑、有流量時啟動 | Docker 8.0.7 5／20、Pi 7.0.10 4／20、Pi 8.0.7 2／20 |
  | Pi，經過 wnc-gw（等 READY=1），`ping -f` 下啟動 | 20／20 正常 |

- 自己 spawn 而不是一開始就用 systemd：順序最好推理，能在 Docker（沒有 systemd）驗證，OpenWrt 也能用。代價是 Suricata 和 wnc-gw 共用帳號，doctor 會警告。
- `PR_SET_PDEATHSIG`：wnc-gw 被強制結束時 Suricata 也結束，不會留下佔著 queue 的孤兒。
- 同一台機器只能跑一個 `wnc-gw run`（flock `/run/wnc-gw/wnc-gw.lock`）：兩個同時跑時，一個收尾會刪掉另一個的 table。

**腳本與結果**：NFQ 的 Docker 重現（10/25）和 gdb 分析沒有留下腳本；NFLOG 是 `tests/ids_inline/nflog_docker.sh`、`nflog_startup_pi.sh`；經過 wnc-gw 的驗證是 `protection_pi.sh startup`。

---

## 11. Suricata 沒在檢查時 `when_unavailable`：accept〔預設〕／drop；exception policy 跟著它

**決定**
- Suricata 還沒就緒、重啟中、跟不上時：accept〔預設〕直接放行（ips 時 queue 加 `bypass`、強制 `nfq.fail-open=yes`），或 drop 丟掉。不管哪一種都一定記 log：何時開始沒檢查、沒檢查了多久（`uninspected_ms`）。〔已實作〕O14，2026-10-26。
- Suricata 檢查不了某一條 flow 時（memcap 用完、app-layer 解析錯誤）的 exception policy 也跟著它：ips 時 accept → ignore、drop → drop-flow（flow、defrag 用 drop-packet）。ids 一律 ignore（拿到的是複本，丟了也擋不到）。〔已實作〕O16，2026-10-28。

**依據**
- 預設 accept 是設計選擇：Suricata 出問題不該讓整個公司網路斷掉；但沒檢查的時段一定要能從 log 查到。
- Debian 預設的 `exception-policy: auto` 在 NFQ 模式等於 drop-flow：Suricata 記憶體不夠時會丟掉正常流量，和 `when_unavailable` 是同一個問題，只是範圍是一條 flow。
- 功能驗證（`exception_policy_pi.sh`：flow memcap 調到 512 KiB，對 5000 個 port 各送 1 個 UDP）：

  | | Docker（8.0.7） | Pi（7.0.10） |
  |---|---|---|
  | accept | 5000／5000 送達 | 5000／5000 送達 |
  | drop | 送達 2203，丟 2797 | 送達 2101，丟 2899 |

- SIGKILL Suricata（重啟約 1.1–1.3 秒）：accept 120／120 送達，drop 96–98／120。Suricata 當掉時還在 queue 裡等判決的封包會被 kernel 丟掉，`bypass` 只管之後的封包（Docker：每秒 20 個 ping 掉 2 個）。

**腳本與結果**：`tests/ids_inline/exception_policy_pi.sh`、`protection_docker.sh kill`、`protection_pi.sh kill`。

---

## 12. 強制接手從中間開始的連線

**決定**：強制 `--set stream.midstream=true` 和 `--set stream.midstream-policy=ignore`。〔已實作〕O16，2026-10-27。

**依據**
- 我們的設計會常常產生「從中間開始」的連線：Suricata 重啟後所有既有連線、信任之後回到 Suricata 稽核的連線。
- Pi 上用 Debian 預設設定時，連 empty 規則都丟掉 39-1 26% 的封包：29 條從中間開始的 flow 之後全部被丟。
- Docker（8.0.7）：TCP 連線送 100 行，中途讓 Suricata segfault 重啟：

  | 設定 | 連線 | 重啟後的 alert | Suricata 丟的封包 |
  |---|---|---|---|
  | 預設 | 斷（只收到 27 行） | 沒有 | 整條連線 |
  | 只開 `stream.midstream` | 100 行 | 有 | 0 |
  | 只改 `exception-policy: ignore` | 100 行 | 有 | 5（靠 TCP 重傳才沒斷） |
  | 兩個都改 | 100 行 | 有 | 0 |

- 另外強制 midstream-policy=ignore：yaml 若設成 `pass-flow`，接手後不再檢查；設成 `drop-flow`，Suricata 說不合法但實際仍然丟。強制之後每一種 yaml 都是「連線不斷、照常 alert」。

---

## 13. 其他強制給 Suricata 的設定

| 設定 | 為什麼（都在 Docker 或 Pi 上重現過） |
|---|---|
| `detect.delayed-detect=no` | 設成 yes 時 Suricata 先送 `READY=1` 才載入規則，wnc-gw 會把沒有規則的那段記成「已檢查」 |
| `coredump.max-dump=0` | Suricata 預設把 core 上限放寬成 unlimited；Pi 上每次當機寫 154 MB（載入完整規則時 1 GB 以上），寫檔時卡在 D 狀態幾十秒，反覆當機可能寫滿 SD 卡 |
| `engine.init-failure-fatal=no` | 一條壞規則不該讓整個網路失去檢查；改成 Suricata 照常啟動、wnc-gw 記 WARN（`suricata could not load some rules`） |
| `stop_timeout` 預設 90 秒（原本 10 秒） | Suricata 結束前要把每條開著的 flow 寫進 eve.json，Pi 上 full 處理過 18 萬條 flow 要 11–13 秒，10 秒會被 SIGKILL |

---

## 14. 停止時移除 table；SIGHUP 也正常停止

**決定**：停止時先換回沒檢查的規則，再停 Suricata，最後移除 table；wnc-gw 沒在跑時流量直接通過。SIGHUP 和 SIGINT、SIGTERM 一樣正常停止。〔已實作〕O14，2026-10-28、10-29。

**依據**
- 開發者：「沒 run 當然就是通過」。
- SIGHUP 原本沒處理，收到就直接結束：table 留著、Suricata 跟著結束，drop 模式下所有轉送流量被丟到 wnc-gw 重啟為止，而且沒有 log。SSH 斷線就會送 SIGHUP。
- Docker 驗證：`kill -HUP`、強制關掉執行 `run` 的終端機、輸出經過管線，三種都正常收尾。測的時候發現終端機斷掉後 `eprintln!` 會 panic，改成寫不出去的 log 就丟掉。Pi：經過 `ssh -tt … sudo` 斷線也正常停止。

---

## 15. 執行中監控：conntrack 表、漏掉的複本

**決定**：`run` 每 10 秒用 ctnetlink 讀 conntrack 的筆數、上限和丟包計數；ids 時每 10 秒讀 Suricata 的 netfilter socket 的 Drops，增加就記 WARN。〔已實作〕2026-10-29。

**依據**
- conntrack：10,000 pps 的掃描 8 秒就把表塞滿（上限 65,536），所以 10 秒讀一次；到 90% 記 WARN、丟包或 early drop 增加記 WARN。
- 漏掉的複本：Suricata 自己的統計不算 NFLOG socket 丟掉的複本。驗證時 kernel 的 Drops 和 wnc-gw 記的 `missed` 完全相同（Docker 53,425；Pi 28,016）。
- 成本：讀一次約 340 µs（Pi），每 10 秒一次可以忽略。

---

## 16. Suricata 8.0.7，最低要求 8.0

**決定**：用 trixie-backports 的 8.0.7。最低要求 8.0，低於時 doctor 報 error、`run` 不啟動〔已決定，未實作〕。2026-10-20、10-30。

**依據**
- 7.0 已在 2026-07-07 EOL。
- 2026-11-03 在 8.0.7 重量（`tests/ids_inline/results/inline2.kvl` 等，和 7.0.10 對照）：1 個 queue、full 時多數 scenario 每個封包變便宜（最多約 −15%），Honeypot-7-1 貴 16%、42-1 貴 7%；載入完整規則的記憶體多約 170 MB（1,358–1,396 MB），就緒從 34 秒變 38 秒。信任省下的量和 7.0.10 相同。

---

## 17. XDP 預設原則、fast path 用 tc eBPF

**決定**
- `xdp = auto`〔預設〕：網卡有 native XDP 才掛 XDP，否則掛 TC；不會自動選 generic XDP。doctor 已會判斷每個 port 用哪一種，核心 eBPF 程式本身〔已決定，未實作〕。2026-10-24。
- fast path（已信任的 flow 直接轉送）用 tc eBPF，不用 XDP。〔已決定，未實作〕2026-10-20。
- XDP 只負責算特徵（GRO 合併前的原始 frame，大小和 IAT 準），之後可能加 ban；轉送和 trust 一律在 TCX，有 native XDP 的硬體上也一樣。`xdp` 設定改指特徵程式掛在哪。〔已決定，未實作〕2026-11-14。
- 接下來的順序：eBPF 骨架 → trust 從 netfilter 搬到 TC（fast path）→ 算特徵送 user space，和 edge AI、雲端一起做。〔已決定〕2026-11-14。
- 核心 eBPF 程式用 Rust（aya-ebpf），排在 TCX 第一；授權先用 GPL 相容的開源授權（字串待定，建議 `Dual MIT/GPL`），之後要閉源再改。〔已決定〕2026-11-14。
- 骨架（步驟 A1）〔已實作〕2026-11-14：`run` 裝好 table 後把核心程式掛到兩個 port 的 TCX ingress 第一位，只計數、回傳 NEXT；不 pin（wnc-gw 結束或被 `kill -9` 時 kernel 自動卸下）。ELF 用 `Dual MIT/GPL` 嵌進 wnc-gw。**掛不上時記 ERROR D001、照常執行**（我替開發者選的：程式現在不改變轉送；之後 fast path 掛不上時，信任仍由 netfilter 的 ct mark 處理，只是比較慢）。Docker、Pi 6.18（沒有 vmlinux BTF）都驗過。
- 揭露別的 TCX 程式（步驟 A2）〔已實作〕2026-11-14：doctor 列出每個 port 的 TCX ingress（D002 排在前面、D006 不是 wnc-gw 的、D004 查不了、D005 沒有 TCX），run 每 10 秒確認核心程式還在第一位（D002、D003，只在改變時記，不自動重掛），全部是 warning。查詢自己呼叫 `bpf(BPF_PROG_QUERY)`（新增一處 `unsafe`，開發者同意），只要 `CAP_NET_ADMIN`，之後的 privd 也能用；aya 的 `query_tcx` 要 `CAP_SYS_ADMIN`，沒有用。
- **trust 搬到 TC（步驟 C）〔已實作〕2026-11-14**：核心程式查 trust map（`gw-common` 的 `FlowKey`：五元組 40 bytes，2026-12-06 起 `proto` 從 u32 拆成 `proto`、`family`（`NH_INET`／`NH_INET6`）、`pad`，IPv4 `a.b.c.d` 和前 4 bytes 相同、其餘為 0 的 IPv6 不再是同一個 key（REVIEW A3）；每個方向一筆，HASH 32,768 筆；value 是封包數、bytes、最後時間、方向，另外預留 RQ3 第 4 項的欄位），查到就 redirect：bridge 用 `bpf_redirect`；routed 減 TTL（IPv4 用 `l3_csum_replace` 修 checksum，TTL ≤ 1 交回 kernel）再 `bpf_redirect_neigh`。廣播／多播、IPv4 分片、TCP 的 SYN／FIN／RST 交回 kernel。寫入由 `LocalPrivd` 負責（它持有核心程式）；`wnc-gw trust` 經 `/run/wnc-gw/control.sock`（0600、`SO_PEERCRED` 只收 root 或 run 的帳號）請 run 寫，`add` 先用 ctnetlink 確認連線存在而且有 forwarded 位元（送給 gateway 自己的連線 redirect 出去會錯）。自動信任的狀態機：已信任的連線不在 conntrack 表裡（UDP 逾時）或換了 entry（控制封包建了新的）也留到 TTL 再刪 map。核心程式掛不上時沒有信任，自動信任關閉（T014）。
  - Docker（routed testbed，`tests/ebpf/fastpath_docker.sh all`）：TCP、UDP 信任期間 forward chain 的 counter 停住（65 → 65、32 → 32），`trust del` 後恢復；srv 收到的 TTL 是 63；160 行／160 個全部收到；port 重用時信任被刪；送給 gw 自己的連線 `is not forwarded by the gateway`；nobody `permission denied`；run 沒在跑 `wnc-gw run is not running`。自動信任（`protection_docker.sh autotrust`，ids、ips）和 11/04 的結果相同。沒有 CAP_BPF 時 D001＋T014。
  - Pi（bridge，`tests/ebpf/core_pi.sh fastpath|auto`）：IPv4 TCP、UDP、IPv6 TCP 都在信任期間停住、`del` 後恢復，TTL／hop limit 64（bridge 不減）；自動信任的 ids chain 停在 47，TTL 到期再信任，FIN 的 alert 撤銷。
  - 閒置清除（C3）〔已實作〕2026-11-14：run 每 10 秒列一次 trust map，兩個方向的封包數合計沒變超過 UDP 120 秒、TCP 600 秒（建議值，分別對齊 conntrack 的 UDP stream 和 Suricata 的 established 逾時）就刪掉，記一行 INFO。用封包數有沒有變判斷，不讀 kernel 的時間（`bpf_ktime_get_ns` 是 CLOCK_MONOTONIC，std 拿不到，要 `unsafe` 或新的 crate）；精度是 10 秒。自動信任的連線也適用（TTL 到期時 map 已經沒有這筆就略過）。Docker：UDP 停止送之後 132 秒被清掉。
  - 補測（C3，2026-11-14）：Docker（routed）帶 IP option 的 IPv4（走 `bpf_skb_load_bytes` 那條）50 個全部走 fast path；TTL 1 的信任封包交回 kernel、srv 收不到、cli 收到 ICMP time exceeded（kernel 限速每秒一個）；control socket 收到不是 JSON、缺欄位、超過 64 KiB、1 秒內沒送完都回錯誤，之後照常；`kill -9` 留下的 control.sock 由下一個 run 換掉；socket 被放寬權限時其他帳號被拒絕（L007）；trust map 滿（`--ignored` 的單元測試，gw 容器裡用 root 跑）：16,384 條剛好放得下、第 16,385 條 `map "TRUST" is full`、不留半筆；demo（`TARGET=docker`、`TARGET=pi`）的長連線被信任後 ids chain 停住。Pi（routed，`ROUTED=1 core_pi.sh fastpath|auto`）：IPv4 TCP、UDP、IPv6 TCP 信任期間 forward chain 完全停住、TTL／hop limit 63、160／160；自動信任和 bridge 相同。
  - routed 帶下一跳（2026-11-14，開發者同意；exp11 量過三種送法，`tests/cpu_alloc/README.md` 實驗 11）：查路由才是貴的那段，所以信任時 user space 先查好每個方向的下一跳（`agent/nexthop.rs`：先 `ip route get <來源>` 找來源在哪個 port，再用 kernel 轉送的查法 `ip route get <目的> from <來源> iif <port>` 查兩個方向，出口一定要是另一個 port、不能是 multipath 或 via，否則不填），寫進 trust map 的 value（`nh_family`、`nh`、`nh_generation`），核心程式用 `bpf_redirect_neigh` 帶下一跳（kernel 只查 neighbor，MAC 照樣每個封包跟上）。安全：訂閱 kernel 的路由變更（`RTNLGRP_IPV4_ROUTE`／`IPV6_ROUTE`），任何變更都把 `CONFIG` 的路由版本號加一（寫一次 map），版本號不同的下一跳 kernel 端就不用、回到每個封包自己查路由；路由安靜 10 秒後才重新填，每秒最多 100 條；變動持續 60 秒記 WARN D007、恢復記 INFO；訂閱失敗或中斷就完全不用下一跳（D008）。寫回下一跳用 `BPF_EXIST`，讀和寫之間被純 SYN 刪掉的信任不會被寫回來。沒有排除的風險：從路由改變到 wnc-gw 收到通知的幾 ms 內仍用舊的下一跳；通知在 socket 滿時可能漏掉（路由劇烈變動時）。不採用：在 map 記 MAC（IP 換機器時最多 10 秒送錯，排除）、`bpf_fib_lookup`（也要查路由，只快 0.1 µs，又是 GPL-only）。Docker（`fastpath_docker.sh nexthop`）：信任後兩個方向都有下一跳、路由一改 0.3 秒內變成沒有、12 秒後填回；每 0.5 秒改一次路由持續 70 秒：D007 一次、999／999 行都走 TC 送達、停止後 INFO。另外修了 `trust list` 在 1,000 條時回應超過 64 KiB 被截斷：請求維持 64 KiB 的上限，CLI 讀回應的上限改成 16 MiB。Pi（exp12，`tests/cpu_alloc/README.md` 實驗 12）：routed 的信任封包 9.16 → 8.28 µs（T1 @120k）、T1k 8.96 → 8.29，bridge 7.79；bridge 只有在信任的封包佔約 87% 以上時才整體便宜。大路由表、很多目的地、路由頻繁變動時的成本還沒量（之後做）。
  - 成本（C3，exp10，Pi 實體網卡、I1、2 輪，`tests/cpu_alloc/README.md` 實驗 10）：信任的封包 bridge 7.80、routed 9.16 µs @120k（bridge 少約 1.4 µs），容量 bridge 150–180、routed 150 kpps；1,000 條信任 flow 和單一 flow 一樣。沒被信任（ips 檢查）的 routed 少 3.1–3.9 µs。routed 的 fast path 比只有 kernel routing 還貴（9.16 對 7.37 µs）：`bpf_redirect_neigh` 每個封包查路由和 neighbor，可改成 map 記下一跳 MAC＋`bpf_redirect`（沒試）。
- 成本（步驟 A3）〔已量〕2026-11-14（`tests/ebpf/README.md`，Pi 4、1000 MHz、veth、10 kpps）：進 TCX 本身約 0.52 µs／封包（整台 CPU，同一輪相減，標準差 0.07）；程式本身（bpf_stats）計數 +47 ns、解析 header＋五元組查一次空的 hash map +449 ns。現在的核心程式約 0.57 µs、加上 fast path 每個封包一定要做的查表約 1.0 µs，每個封包都要付；信任的封包約 14 µs、全部檢查 55–61 µs。

**依據（設計，沒有在 Pi 上量過）**
- generic XDP 比 TC 差：省不到建 skb 的成本，可能要重新配置並複製封包，而且整張網卡會跳過 GRO。
- Pi 4 的 bcmgenet 和常見的 USB 網卡驅動（r8152、lan78xx、smsc95xx）都沒有 native XDP（原始碼確認），所以 Pi 上一律是 TC。
- tc 而不是 XDP：XDP 只有 ingress、有些硬體不支援；tc ingress 比 netfilter 早執行，信任的 flow 繞過 netfilter 時 tc 的特徵計算仍看得到這些封包。

**限制**：照 CLAUDE.md 第 6 條要量，但要等核心 eBPF 程式寫出來；有 native XDP 的硬體上 XDP 對 TC 的差距也還沒量。

---

## 18. log：只印到 stderr

**決定**：wnc-gw 用 tracing 印到 stderr（`--log-format json` 可以給程式讀），不自己寫檔；Debian 上用 systemd 的 `LogNamespace=wnc-gw` 讓 log 持久保存〔已決定，未實作〕。O15，2026-10-26。

**依據**：Raspberry Pi OS 的 journald 設成 `Storage=volatile`，重開機後 log 就消失，查不到 Suricata 什麼時候掛掉；把整個系統改成 persistent 會讓所有服務都寫 SD 卡，自己的 namespace 只影響 wnc-gw。

---

## 19. 3d：讀 Suricata 的 alert、自動信任

**決定**（O22，2026-11-04，3d 的步驟 1）〔已實作〕：
- alert 從 suricata.yaml 設定的 eve-log 檔讀（enabled、filetype regular、types 有 alert），只讀上次之後新增的部分。
- 每 `eve_interval` 秒（預設 0.5，0.05–10，可以有小數）讀一次（poll）。設定原本是 `eve_interval_ms`，同日改成秒，和其他時間設定一致（開發者：「統一改秒好了，這樣比較直觀」）。原本另有 `eve_watch = "inotify"`，Pi 量測後刪掉（2026-11-04，開發者：「poll 是最佳解，沒理由用 inotify」）。
- 觀察期間的封包數和 bytes 之後用 conntrack 計數，EVE 只讀 alert。
- wnc-gw 的 log 只放重要資訊和出事時能定位的資訊：每筆 alert 是 DEBUG（`--log-level debug`），每 60 秒有 alert 時一行 INFO 摘要；講到連線的都帶五元組和 `flow_id`。

**選項**：alert 從 unix_stream 讀；wnc-gw 強制 Suricata 另外輸出一個只有 alert 的檔；讀的時機用 inotify（量過，刪掉）。

**依據**
- unix_stream 的行為（Docker、Suricata 8.0.7，`tests/eve_output/README.md`）：
  - 離線（`-r`）時 socket 是 blocking：讀取端停多久，Suricata 就停多久。
  - live（NFQ、NFLOG）時是 non-blocking：讀取端停 15 秒，封包照常轉送（ips 的 ping 0 丟），但丟掉 4,833 個事件，只在 Suricata 結束時記一行 WARN，執行中沒有計數。
  - alert 被默默丟掉，就等於有問題的連線可能被信任，所以不用 unix_stream。寫檔不會丟，成本也只差約 7%（Pi 離線：每個 flow 事件寫檔 103 µs、unix_stream 95 µs）。
- 不強制另外輸出：Suricata 的 `--include` 會整個蓋掉 `outputs` 清單（測試用的 af-packet 設定、wnc-gw 的 nflog 設定都是靠這個行為整段換掉），使用者原本的輸出會不見；用 `--set` 指定清單位置又依賴清單順序。所以改由 doctor 檢查 yaml，沒有寫 alert 的輸出就給 warning。
- 觀察用 conntrack 計數而不是 EVE flow：EVE 的 flow 事件要等連線結束或逾時才輸出，長連線等不到；`nf_conntrack_acct` 每個封包多 0.1–1.3 µs（`tests/cpu_alloc` 實驗 3）。
- 原本 poll 和 inotify 都做成設定（開發者的要求），Pi 量測（下面「成本與延遲」）後只留 poll：alert 多時 poll 便宜 3 倍；inotify 只省閒置的 0.17 ms／秒和 alert 稀疏時的延遲，而自動信任要觀察 5 秒、信任後只剩 SYN/FIN/RST 會產生 alert、ips 的擋由 Suricata 自己做，都不需要毫秒級的延遲。要更快就調小 `eve_interval`（成本沒量）。刪掉也拿掉了唯一的 `unsafe`（`kernel/inotify.rs`）。

**功能驗證**（Docker，`tests/ids_inline/protection_docker.sh alerts`；刪掉 inotify 前 poll 和 inotify 各一次，刪掉後再跑一次）：
- fast.log 的 5 筆 alert（ICMP 2、TCP payload 3）和 wnc-gw 的 DEBUG 筆數相同。
- `mv eve.json eve.json.1` 再對 Suricata 送 SIGHUP（輪替）：wnc-gw 先讀完舊檔、再從頭讀新檔，記一行「was replaced」。Suricata 重開檔案之前會繼續寫在舊檔，所以路徑暫時不見時 wnc-gw 繼續讀手上的舊檔。
- `: > eve.json`（截斷）：記一行「was truncated」，之後的 alert 照樣讀到。
- 停止時一行 INFO `suricata raised alerts alerts=5 connections=4`（同一條 flow 的兩個方向用 `flow_id` 算成一條）。
- 啟動時沒有「讀不到檔案」的 WARN：Suricata 第一次就緒才開始讀，那之前不會有封包，也就不會有 alert。
- 只輸出 dns 的 eve-log 時，doctor 印 `no alerts` 並給 warning。

**Pi 驗證**（2026-11-04，Pi 4 鎖 1000 MHz，`tests/ids_inline/protection_pi.sh alerts`；刪掉 inotify 前後都跑過）：和 Docker 相同，5 筆都讀到，換檔、截斷後照樣讀。

**成本與延遲**（Pi，`tests/ids_inline/autotrust_cost_pi.sh eve|latency`；UDP 每個封包帶一筆 alert；CPU 是 wnc-gw 所有執行緒的 schedstat；延遲是 wnc-gw 的 log 時間減 eve 的 timestamp；結果 `tests/ids_inline/results/autotrust_cost.kvl`；inotify 是刪掉前的版本，程式留在 `~/datasets/throughput/func_20261104/worktree_with_inotify.diff`）：

| | poll（每 500 ms） | inotify（最短間隔 500 ms） |
|---|---|---|
| 沒有 alert 時 wnc-gw 的 CPU | 0.37 ms／秒 | 0.20 ms／秒 |
| 每秒 100 筆 | 2.2 ms／秒 | 6.5 ms／秒 |
| 每秒 1000 筆 | 16.3 ms／秒（每筆 16 µs） | 50.8 ms／秒（每筆 51 µs） |
| 延遲，每秒 1 筆 | 241 ms（送的節奏剛好和 poll 對齊；隨機時是 0–500 ms） | 中位數 2.5 ms |
| 延遲，每秒 10 筆 | 中位數 250、最大 450 ms | 中位數 231、最大 461 ms |

- inotify 有 alert 時比 poll 貴 3 倍。監看的是整個 log 目錄，Suricata 每筆 alert 會交替寫 eve.json 和 fast.log；kernel 只合併「和上一個相同」的事件，所以每次寫入都會叫醒 wnc-gw。每秒 1000 筆時 wnc-gw 每秒被叫醒 1966 次（poll 是 4 次），每次約 18 µs。最短間隔只限制多久讀一次檔案，沒有限制被叫醒幾次。
- 改成只監看 eve.json 本身的寫入（連續的寫入會合併）可以把叫醒次數降下來，但最多追平 poll。
- inotify 只在 alert 稀疏時延遲比較低；alert 頻繁時兩種都受 500 ms 的間隔限制。所以刪掉 inotify。

**限制**：log 保存多少還沒做：wnc-gw 自己的 log 要等 systemd unit，Suricata 的 eve.json、fast.log、stats.log 目前沒有上限。

**腳本與結果**：`src/ids/eve.rs`、`src/monitor/alerts.rs` 和對應的單元測試；`tests/ids_inline/protection_docker.sh alerts`、`protection_pi.sh alerts`、`autotrust_cost_pi.sh eve|latency`；`tests/eve_output/`。

### 自動信任（步驟 2、3）

**決定**（O22，2026-11-04）〔已實作〕；數值是建議值，待開發者確認：
- `[trust] auto`，預設 false（只能手動 `wnc-gw trust`）。打開後，Suricata 在檢查的期間，一條連線兩個方向都有 `min_packets`（預設 50，2026-12-27 從 10 改）個封包、觀察滿 `min_age`（預設 5）秒、而且沒有 alert，就信任 `ttl`（預設 900）秒；`check_interval`（預設 5）秒讀一次 conntrack。只信任 TCP（已建立）和 UDP。
- 有 alert：還在觀察的連線之後都不信任；已信任的立刻撤銷（記 WARN）。alert 比第一次觀察早到也算（記住 10 分鐘）。
- TTL 到期：取消信任，回到檢查，要再觀察一次才會再信任。
- Suricata 停止時，觀察到一半的連線全部重來（那段時間沒有 alert 可以參考）；已信任的照常到期。
- **沒有即時的 alert 就不新增信任**（2026-11-14，開發者：「要否則會出現被繞過的問題，我們要重視資安」）。原則是「alert 是唯一的『有問題』訊號，看不到它時不能用『沒有 alert』當理由信任」：
  - doctor 確定 Suricata 沒有寫 alert 的 eve-log：error（T002），run 不啟動。
  - 讀不到 Suricata 的設定而無法確認（S002、S010；run 時是 S024）：warning（T012），run 照常啟動、**關掉自動信任**，全部送檢查。不選「不啟動」：run 沒啟動時 table 不存在，routed 下 kernel 照轉，等於全部不檢查，比少了信任更糟。
  - 執行中 EVE 讀不到（E002）或落後（E003）：暫停新增信任（T013），觀察中的連線重新觀察；已信任的照常到期，之後讀到的 alert 照樣撤銷。恢復時記 INFO。
  - 修正前的漏洞：doctor 在 `--build-info` 或 `--dump-config` 失敗時整段跳過信任檢查，run 照常開自動信任，卻讀不到 alert（subagent 在 Docker 上用假 Suricata 重現）。
  - 成本：都是啟動時或每次讀 EVE 時的布林判斷，不在封包路徑上，沒有另外量。
- 只看經過 gateway 的連線：forward chain 在連線第一次經過時把 ct mark 的 `0x40000000` 設上（只寫一次），wnc-gw 用 ctnetlink 依這個位元列連線（kernel 端過濾），gateway 自己的連線（例如 SSH）不會被算進來。
- 寫入走 `agent::Privd` trait（架構 §3：privd 的介面先定成 trait、方法隨功能才加），現在的實作 `LocalPrivd` 在同一個 process 裡直接用 ctnetlink。
- 預設值的理由：
  - 預設關：信任是 gateway 最危險的動作（架構 §5 第 6 條），要使用者明確打開；doctor 開著時一律 warning。
  - `ttl` 900 秒：比 Suricata 預設的 `flow-timeouts.tcp.established`（600）長。信任結束時 Suricata 已經忘了這條連線，會當成從中間開始接手；如果還記得，序號過時，ips 會自己丟封包（O21 的實驗 3b）。ips 模式下 `ttl` 不夠長時 doctor 給 warning。
  - `min_age` 5 秒：要比讀 alert 的延遲（`eve_interval`，0.5 秒）長很多，又不能長到短連線都等不到。沒有實驗依據。
  - `min_packets` 50（2026-12-27 從 10 改，開發者同意）。離線模擬（四個 dataset 加 CTU-SME-11，`min_age` 都是 5 秒）：

    | | 10 | 50 | 完全不信任 |
    |---|---|---|---|
    | CIC-IDS2017 網頁暴力破解，有 alert 的連線（ET＋自己的規則 v4，共 73 條） | 7 | 22 | 39 |
    | 惡意連線因為信任而漏掉的 alert（只用 ET） | 9 | 0 | 0 |
    | 正常流量走 fast path 的封包，CIC-IDS2017 週一 | 46.3% | 44.2% | — |
    | 同上，CICIoT2023 | 23.1% | 18.0% | — |

    - 原因：累積次數的規則（例如 60 秒內 10 次登入）還沒數滿，連線就被信任，之後的封包 Suricata 看不到。
    - 效益有限：第一筆 alert 的時間兩種門檻相同（攻擊開始約 1 秒後），差別只在後面的連線。**不是防禦**：攻擊者可以先送滿 50 個封包；DNS 外洩的 6 條連線兩種門檻都一樣被信任。
    - 實測（`tests/ids_inline/protection_{docker,pi}.sh minpackets`，ids、ips）：Docker 和 Pi 相同。預設 50 時 40 個封包的連線不被信任、要數到 40 次的規則有 alert；改成 10 時被信任、沒有 alert。
    - 封包從 wnc-gw 第一次看到這條連線之後才算，而且每 `check_interval`（5 秒）才判斷一次，所以實際是連線開始後約 10–16 秒才信任。

**評估過、沒有實作：主機有 alert 就暫時不信任它的新連線**（2026-12-27，離線模擬，`min_packets` 50，alert 後 10 分鐘內不給新的信任）：

| 做法 | CIC-IDS2017 週一正常流量走 fast path（bytes） | 因信任漏掉的 alert（CIC-IDS2017，ET＋自己的規則 v4） |
|---|---|---|
| 現在：只看單一連線 | 66.0% | 17 |
| 連線發起端整台主機，任何 alert | 37.1% | 0 |
| 連線發起端整台主機，只算嚴重度 1 | 65.9% | 0 |
| 同一對主機，只算嚴重度 1 | 66.0% | 0 |

- 整台主機的代價太大：正常電腦也常觸發低嚴重度的 alert（影響最大的是 2027863，DNS 查 .biz）；擋 1 小時只剩 0.3%。
- 好處小：17 個 alert 都來自同一次網頁暴力破解、同一條規則，那一對主機本來就有 alert；只用 ET 時漏掉的本來就是 0。
- 會被濫用：模擬中每 590 秒替每台內網主機放一個嚴重度 1 的假 alert，整台主機的做法 fast path 變成 0%，同一對主機不受影響。
- 從頭到尾沒有 alert 的外洩和 C2，這個方法擋不到。
- 沒有在實際的 wnc-gw 上跑，也沒有做 CIC-DDoS2019。

**功能驗證**（Docker，`tests/ids_inline/protection_docker.sh autotrust`，設定改成 5 個封包、2 秒、TTL 10 秒、每秒檢查）：

| | ids | ips |
|---|---|---|
| 乾淨的長連線（每 0.1 秒一行，25 秒） | 約 3 秒後信任；ids chain 的計數 65 → 65 停住；TTL 到期後再信任一次 | 同左（45 → 45） |
| 帶攻擊標記的連線（第一段資料就有標記） | **先被信任，連線結束時才因 alert 撤銷** | 被觀察之前就有 alert，一直不信任 |
| 已信任的連線結束（FIN 觸發的測試規則） | alert → 撤銷，記 WARN | 同左 |

- doctor：`nf_conntrack_acct` 是 0 時報 error；ips、`ttl` 600 時警告（Suricata 的 established 逾時也是 600）。
- **ids 模式下 alert 晚到**：同一條連線在 ips 立刻有 alert，在 ids 要到連線結束才有。[推測] ids 模式的 Suricata 依 TCP 重組處理複本，raw stream 的比對要累積到 `stream.reassembly.toserver-chunk-size`（Debian 預設 2560 bytes）或連線結束才做；這條連線之後每秒只送 50 bytes，所以要等到 FIN。可能的做法（待決）：ids 時要求送往 server 的資料超過 chunk 大小才信任、調小 chunk（Suricata 多花 CPU）、或加大 `min_age`。

**Pi 驗證**（2026-11-04，Pi 4 鎖 1000 MHz，`tests/ids_inline/protection_pi.sh autotrust`，同樣的設定）：ids、ips 的結果和上表相同；ids 下帶標記的連線一樣先被信任、之後才撤銷。doctor 的 `nf_conntrack_acct` 檢查相同。routed 模式（veth）的 ids、ips 也測過：信任、有 alert 不信任都正常。demo 全流程見 `tests/demo/README.md`。

**成本**（Pi，`tests/ids_inline/autotrust_cost_pi.sh saving|check`）：
- 省多少：8 條 TCP 連線，共 4,000 封包／秒，ids，信任用當時的預設值（`min_packets` 10）。Suricata 從 100.5 降到 13.6 ms／秒（剩下的是 Suricata 閒置時本來就有的成本），wnc-gw 從 0.5 升到 1.9 ms／秒。合計每秒省 85 ms，等於每個封包省 21 µs。
- 每次讀 conntrack：
  - 固定約 7 ms。kernel 要掃過整個 hash table：65,536 個 bucket，全機共用，跟 netns 裡有幾筆無關。用 conntrack 指令對照，空表時 dump 比只數筆數多 6.6 ms。
  - 每條經過 gateway 的連線再加約 9.4 µs。`check_interval` 1 秒時，1,000 條是 17 ms／秒，10,000 條是 101 ms／秒。
  - 換算到預設每 5 秒一次：連線很少時 1.4 ms／秒，1 萬條時約 20 ms／秒（一顆核心的 2%）。
- 讀表是同步的，讀的期間 wnc-gw 的事件迴圈會停住：1 萬條約 0.1 秒，6 萬條〔推算〕約 0.57 秒（§7：整表 dump 每筆 7.25 µs，其餘是 wnc-gw 解析和觀察表的成本）。可能的改法（待決）：讀表放到另一個執行緒；或改用 conntrack 的 NEW／DESTROY 事件維護觀察表，只查觀察中連線的計數。
- forward chain 多的那條 forwarded 規則沒有單獨量；同類的 ct mark 規則以前量過，每條每個封包 52–159 ns（§6）。

**腳本與結果**：`src/agent/`（`trust.rs`、`mod.rs`）、`src/datapath/firewall.rs`（`FORWARDED_MARK`、`forwarded()`）、`src/kernel/conntrack.rs`（`Counters`）和對應的單元測試；`tests/ids_inline/protection_docker.sh autotrust`、`protection_pi.sh autotrust`、`autotrust_cost_pi.sh saving|check`。

---

## 20. 還沒決定、但已經有實驗的事項

| 事項 | 目前的數據 | 還缺什麼 |
|---|---|---|
| 預設開幾個 queue／group、網卡中斷和 RPS 怎麼放 | 方案 B、PAUSE 關（`tests/cpu_alloc/README.md`）：ids 用 RPS（CPU1–3）＋3 個 group 最好（17-1 轉送 120、檢查 80 kpps），不開 RPS 時轉送只有 30–40；ips 用「IRQ 搬到 CPU1＋3 個 queue」兩個 pcap 都到 60，1 個 queue 只有 20–30；queue／group 越多每個封包越貴（ids worker 15.6 → 29.2 µs） | 有 18% 流量從 USB 網卡進來時 ids 只到 50（推測是 eth1 的中斷在 CPU0、沒開 RPS），eth1 開 RPS 沒量 |
| ids 一個封包複製多份（Suricata、edge AI、雲端特徵） | Pi（2026-11-04，`tests/cpu_alloc/README.md` 實驗 5）：kernel 每多一份，小封包 +3–5 µs、大封包 +7–8 µs；多 2 份轉送容量少約 2 成。只複製前 128 bytes 時大封包幾乎不加成本。user space 分發在小封包時比 kernel 複製省（A0 +5.8 對 +10.6 µs），大封包時比較貴 | 讀取端真的處理資料時的成本；要哪種做法看各用途要整個封包還是只要 header |
| Suricata 要不要輸出 EVE flow 事件 | 3d 的觀察已決定用 conntrack 計數（§19），但 Debian 預設的 eve.json 仍輸出 flow、dns、http 等事件。Pi 離線時每個 EVE flow 事件約 100 µs（筆電 7 µs），主要是 Suricata 自己的 CPU；開 `nf_conntrack_acct` 每個封包多 0.1–1.3 µs（≤ 2%），dump 每筆 7.25 µs（`tests/eve_output/README.md`、`tests/cpu_alloc` 實驗 3） | live 模式下每個 EVE 事件的成本 |
| 自動信任的預設值（§19） | Docker、Pi 功能驗證；Pi 上 4,000 封包／秒時每秒省 85 ms（每個封包 21 µs）；數值是建議值 | 開發者確認；真實流量下會不會信任到不該信任的連線 |
| alert 記錄滿了（`agent/trust.rs` 的 `MAX_ALERTED`，10,000 條、記 10 分鐘；REVIEW C5） | 單元測試重現：記滿之後，還沒開始觀察的連線如果有 alert，不會被記住，之後會被信任（`an_alert_is_remembered_even_when_many_others_came_first`、`alerts_are_remembered_during_an_alert_flood` 目前失敗）。另外讀程式看到：記滿後每個新 alert 都會掃過整份記錄，成本沒有量 | 選修法；alert 很多時的 CPU 成本 |
| ids 模式下 alert 比 `min_age` 晚到（§19） | Docker、Pi：帶攻擊標記的連線在 ids 先被信任、結束時才撤銷，ips 一開始就不信任 | 確認原因（重組的 chunk 大小）；選做法：要求送往 server 的資料超過 chunk、調小 chunk、加大 `min_age` |
| 每次讀 conntrack 會停住事件迴圈（§19） | Pi：固定約 7 ms（掃 65,536 個 bucket）＋每條連線 9.4 µs；1 萬條約 0.1 秒 | 選做法：放到另一個執行緒、改用 conntrack 事件；連線很多時的實測 |
| log 保存多少 | 沒有實驗 | wnc-gw 的 log 要等 systemd unit；Suricata 的 eve.json 等要選做法：限制事件種類、Suricata 輪替加上刪舊檔、logrotate |
| edge AI 的 CPU 分配（O19） | 純運算的替身綁在 Suricata 以外的核心時 0 干擾；共用核心時即使 `SCHED_IDLE` 也丟 28–47%；吃記憶體的負載綁在別的核心仍讓 Suricata 每個封包貴 2 倍；6 MiB 的 MLP 貴 15–17%；IRQ 搬到 CPU1 後 CPU0 可以放 AI | 合作方的真實模型；傳輸方式、權限 |
| 已信任 flow 的部分檢查（O20）、稽核前要不要讓 Suricata 忘掉 flow（O21） | Docker 實驗（`tests/partial_inspect/README.md`）：只檢查每段開頭可以抓到後段攻擊，約送 5–8% 的封包；固定長度會被「先塞資料再攻擊」繞過，隨機長度 83–90% 抓得到 | tc eBPF 的實作成本、Pi 上的量測 |
| 拆成多個 process（O1） | 沒有實驗 | 做控制迴路之前要決定 |
| 步驟 C：trust 只放在 TC 的 map，還是 map＋ct mark（2026-11-14 已決定：只放 TC，§5） | E1（`tests/ebpf/README.md`，Pi 實體網卡、bridge、單一大 flow）：信任的封包 TC redirect 比 ct mark 少 5–6 µs（−39～−46%），IRQ 搬到 CPU1 時容量 80 → 150 kpps；兩種做法查到時的每封包成本相同。E2：map 寫一筆 2.8 µs、刪一筆 2.6 µs，ctnetlink 14.5 µs（批次 2.4） | 開發者決定；很多條信任 flow、routed 模式還沒量 |

**還沒解釋的量測**
- 8.0.7 下 wnc-gw 和直接跑 Suricata NFQ 的每個封包成本比值是 0.81–1.21（7.0.10 時 0.97–1.01）：60-1 wnc-gw 便宜 18%，Honeypot-7-1 full 貴 21%。wnc-gw 多傳了 midstream、exception policy、delayed-detect、fail-open 等設定，原因沒查；這組每格只量 1 次（`tests/ids_inline/results/compare2.kvl`）。
- af-packet IPS 比 NFQ 便宜 0–20%（8.0.7），但看不到 ct mark，所以沒有選（§2）。

## 21. 設定：只保留相關的值，不相關的欄位直接報錯

**決定**（2026-11-14，開發者：「不同的 mode、protection 應該只能存在他相關的設定，不然會出現 bug」）〔已實作〕：
- 讀設定時，設了用不到的欄位就報錯（C004），doctor 和 run 都不往下走：`suricata.queue` 只能配 `protection = "ips"`、`suricata.group` 只能配 `"ids"`、`trust.min_packets`／`min_age`／`ttl`／`check_interval` 只能配 `trust.auto = true`。和 `deny_unknown_fields`（打錯欄位名稱就報錯）同一個理由：設了沒作用，使用者會以為生效了。
- 程式內部的型別也只放相關的值：`SuricataSettings.delivery` 是 `Delivery::Queue(QueueRange)` 或 `Delivery::Copy(GroupRange)`，沒有另一個；`TrustSettings` 是 `Manual { source }` 或 `Auto(AutoTrust)`，手動時程式拿不到 `min_packets`，信任的計時器也不會建立。
- `mode` 目前沒有只屬於 bridge 或 routed 的欄位；之後加的時候照同樣方式（型別分開、另一個模式設了就報錯）。
- 考慮過的其他做法：doctor 只給 warning（切換 ids／ips 做實驗比較方便，但容易沒注意到）；改成 `[protection.ips]` 這種格式（格式本身就排除，但現有設定檔、腳本、文件都要改）。
- 成本：只在讀設定時判斷，沒有執行期成本。省下的記憶體只有幾個欄位，主要的好處是不會讀到沒作用的值。
- 現有的設定檔和腳本（`docker/wnc-gw/`、`tests/demo/demo.sh`、`tests/ids_inline/*.sh`、`tests/cpu_alloc/`）都只寫相關的欄位，不受影響。

## 22. 信任方式 `[trust] backend`：tc〔預設〕／ctmark，二選一

**決定**（2026-11-17，開發者：「給 forwarding 兩個選項是 TC／ct mark，這樣如果沒辦法用 TC 可以用 ct mark，但是兩個只能用一個」）〔已實作〕：
- `[trust] backend = "tc"`（預設，§5 的 11-14 做法）或 `"ctmark"`（§5 的 10-28 做法拿回來：ctnetlink 設 `0x80000000`、forward chain 裡純 SYN 清 mark、SYN／FIN／RST 先送檢查、有 mark 的 accept）。手動信任和自動信任都照這個設定。放在 `[trust]` 裡而不是最上層：最上層的 `trust = "tc"` 和既有的 `[trust]` 區塊在 TOML 裡衝突。
- 不自動切換：設 tc 但核心程式掛不上時照舊沒有信任（D001、T014），log、doctor（D005）和 `wnc-gw explain` 建議改用 ctmark（開發者：「warning 比較好，這樣使用者才會知道」）。
- ctmark 時核心 eBPF 程式照樣掛（開發者：「要，因為還是會用到 eBPF 做特徵分析」）；trust map 是空的，每個封包多一次查不到的 lookup（量測見下）。掛不上也不影響信任。
- ctmark 不做閒置清除、不做 routed 的下一跳；run 啟動時、裝 table 之前先清掉上一次留下的 mark（`untrust_all`，失敗是 T005，和 10-28 一樣）。
- 程式：`datapath::TrustStore` trait（trust、untrust、trusted），`CoreProgram` 和 `firewall::CtMarks` 各實作一份；`LocalPrivd` 依設定在 `store()` 選一次。nft table 依 backend 產生（`firewall::forward_rules`）。
- 執行期成本：設定只在啟動時選一次。每個封包的路徑都在 kernel（TC 程式或 nft 規則），Rust 的判斷不在上面；agent 每 5 秒對每條連線一次 trait 呼叫，相對於一次寫入（map 2.8 µs、ctnetlink 14.5 µs）可以忽略。實驗 14（`tests/cpu_alloc/README.md`，Pi，7 個切片 × bridge／routed × ips／ids，2 輪）：加選項後的 tc 和加選項前（46a96d2）50 kpps 時 28 格裡 21 格差在 ±0.2 µs 內，沒有兩輪都變慢的格子。ctmark 比 tc 每個信任封包貴：bridge 3.7–8.5 µs、routed 0.8–4.4 µs（例外：routed 的 I23_Benign_Final 是 ctmark 便宜 1.5 µs，同實驗 13）；和沒有核心程式的舊 ct mark（實驗 13 的 C）比，掛著核心程式的 ctmark 在 bridge 約多 1 µs、routed 約 0.3 µs（扣掉隔天的漂移）。
- 驗證：單元測試（設定、table 規則、doctor 的 D005、ct mark 的 `trusted_flow`）；Docker `tests/ebpf/fastpath_docker.sh all` 和 `BACKEND=ctmark … all`（`tests/ebpf/README.md`）；Pi 方案 B 的實驗 14。

## 23. 特徵：使用者的 eBPF ＋ JSON 定義檔

**決定**（2026-11-18，開發者）〔已實作〕：
- **eBPF 由使用者提供、wnc-gw 載入**，我們不預先提供特徵程式（開發者：「eBPF 也是由使用者載入，我們不預先提供」）。延續 10-22「框架只定描述方式」。2026-12-12 起另外有編進核心程式的內建特徵（§25），`[[features]]` 照樣保留。
- **不預先定義特徵，只提供運算**（開發者：「我們只提供可能會用到的運算像是速率，不先定義好特徵，單純可以用我們提供的運算做操作」）。使用者用這些運算組出自己的特徵。
- **格式用我們自己的簡單 JSON**，不用 JSON Schema（開發者：「json schema 有很多功能在這個專案用不到，應該只要簡單的格式支援」）：JSON Schema 沒有整數寬度、byte order、欄位順序，`$ref`、`oneOf` 這些也用不到。
- **eBPF 照常送 bytes**，wnc-gw 啟動時讀定義檔、建出解碼計畫（每個欄位的 offset 和型別），不是產生程式碼。
- **padding 自動算**（開發者：「要求明寫 padding 會不會很複雜」）：照 C 的自然對齊（欄位對齊到自己的大小、整個 struct 補到最大的對齊），和 clang 編 BPF、Rust `#[repr(C)]` 相同；`"packed": true` 時不補。doctor 印出算出來的每個欄位 offset 和總長，讓使用者對照自己的 struct。
- **驗證**用 Docker（功能）；Pi 只做最後一次載入確認（Pi 的 kernel 沒有 vmlinux BTF）和成本量測（讀 map、解碼、運算每筆幾 µs；核心程式如果多一個給使用者程式的呼叫點，每個封包的成本）。

**定義檔**（草案，欄位名稱實作時可能微調）：

```json
{
  "map": "FLOWS",
  "key":   [{"name": "saddr", "type": "ipv4"}, {"name": "sport", "type": "u16", "endian": "big"}, {"name": "proto", "type": "u8"}],
  "value": [{"name": "packets", "type": "u64", "merge": "sum"}, {"name": "bytes", "type": "u64", "merge": "sum"},
            {"name": "len_sumsq", "type": "u64", "merge": "sum"}, {"name": "first_ns", "type": "u64", "merge": "min"},
            {"name": "last_ns", "type": "u64", "merge": "max"}],
  "derived": [{"name": "pps", "op": "rate", "of": "packets"},
              {"name": "len_mean", "op": "div", "args": ["bytes", "packets"]},
              {"name": "len_std", "op": "std", "sum": "bytes", "sumsq": "len_sumsq", "count": "packets"}]
}
```

- 型別：u8／u16／u32／u64、i8～i64、`ipv4`、`ipv6`（network order，解成位址字串）、固定長度陣列（`"len": N`）。`endian` 預設 little（BPF 在 Pi 和 x86 都是 bpfel）。
- `merge`（per-CPU map 才需要）：sum、min、max、or、last。
- 運算（第一版候選）：add、sub、mul、div、ratio；mean、var、std（由總和、平方和、次數推）；delta、rate（和上一次讀到的值比，第一次讀沒有值）；直方圖陣列的近似百分位數；單位換算、分桶、整數對應成 enum（送雲端只能是數值、bool、enum，SKILL.md §5-9）。除以 0 輸出 null。`derived` 可以引用別的 `derived`，載入時排序、檢查循環。
- 運算寫成 JSON 物件，不用運算式語言：不需要 parser，避開 CEL parser 那類 DoS 漏洞（`field-scripts.md` §3）。跨 flow 的彙總（依主機分組、時間窗）第一版不做。

**格式驗證**：

| 檢查 | 時機 | 抓得到 |
|---|---|---|
| ELF 有這個 map、種類支援 | 載入前（doctor、run） | 名稱打錯、種類不對 |
| map 的 `key_size`、`value_size` 等於定義算出來的長度 | 載入前，一定做 | 漏欄位、型別寫錯 |
| ELF 帶 BTF 時逐欄比對名稱、offset、大小；沒有 BTF 給 warning | 載入前 | 長度一樣但順序寫反 |
| `derived` 引用的欄位存在、型別能做這個運算、沒有循環 | 載入前 | 定義檔本身寫錯 |
| ring buffer 每筆記錄的長度 | 執行時；不合就丟掉、計數、記 log | ring buffer 在 ELF 裡沒有記錄長度 |

欄位的意思對不對（eBPF 是不是真的把封包數寫進 `packets`）無法自動驗證；另外提供試跑命令：用 `BPF_PROG_TEST_RUN` 把 pcap 的封包餵給使用者的程式，印出解碼和運算後的結果。aya 有沒有對應的 API、需要什麼權限〔待查證〕。

**定義檔的 JSON Schema**（2026-11-29，開發者）〔已實作〕：上面「不用 JSON Schema」指的是不拿它描述 map 的排列；定義檔本身的格式另外附一份 schema，給編輯器和使用者自己的流程用。
- 檢查分三類：A 單一值的範圍（名稱格式、`len` 1–1024、個數上限、`p`、enum 的 key 和 label）；B 同一個欄位裡的組合（位址不能設 `endian`／`len`、位址只能 `merge: first`、key 欄位不能 `merge`）；C 要看整份定義檔（引用的欄位存在、名稱不重複、循環、型別能做這個運算、`bounds` 個數、delta／rate 要有 key、`edges` 嚴格遞增）。schema 只放 serde 那一層（欄位名稱、必填、型別、op）和 A；B 要手寫 `if/then`，C 是 JSON Schema 表達不了的，都只由 wnc-gw 檢查（開發者：「其他的我們都會檢查並報錯所以應該還好」）。所以 schema 比 wnc-gw 寬鬆。
- 用 schemars 1.2.3 從 `definition.rs` 的 `File*` 型別產生（`derive(JsonSchema)`，A 寫成 `#[schemars(...)]` 標註），不手寫 schema，也不在執行時用 `jsonschema` 驗證（開發者：「那好像用schemars就好了避免太肥」）。schemars 原本就由 `nftables` 帶進來，`Cargo.lock` 沒有新的 crate。
- 只附檔案 `feature_schema.json`，不加子命令（開發者提議、確認）。原本的 `wnc-gw features schema` 在執行時產生，x86_64 musl release strip 後多 200 KiB（6,476,320 → 6,681,120 bytes）；改成只在測試產生之後是 6,472,224 bytes，和改之前一樣。之後真的只給執行檔時再加子命令（可以用 `include_str!` 印這個檔，約 10 KB）。
- 測試比對 `feature_schema.json` 和程式產生的逐字相同；改了型別或 A 的限制後用 `WNC_GW_WRITE_SCHEMA=1 cargo test --target x86_64-unknown-linux-musl features::definition::tests::schema` 重新產生。A 的限制在標註和程式裡各寫一次，沒有測試比對兩邊（只檢查名稱 pattern 的長度、保留名稱、enum key 的寫法和程式一致）：schema 比程式寬鬆時 wnc-gw 照樣報錯，比程式嚴格時編輯器會把 wnc-gw 接受的定義檔標成錯的，所以兩處要一起改。
- 定義檔可以寫選填的 `"$schema"`（開發者選 (a)），wnc-gw 略過；另一個做法是格式不變、由使用者在編輯器設定（VS Code 的 `json.schemas`）。

**到期刪除 `expire`**（2026-12-05，開發者）〔已實作〕：
- 問題：hash map 每次讀都整張輸出。「連線結束時一筆」的特徵（connend、flowend）裡，還沒結束的連線每秒送一次、數字一直變大，讀的一方要自己去重；沒有 FIN 的連線（UDP、S0、閒置的 TCP）沒有人刪，map 會滿（ladder 範例 84,196 條 flow 超過 65,536，少了 22%）。eBPF 沒有計時器可以用（`bpf_timer` 是 GPL-only）。
- 做法：定義檔加 `"expire": "<value 欄位>"`。程式在每個封包寫這個欄位（到期時間，`bpf_ktime_get_ns()` 的時鐘），wnc-gw 讀 map 時只輸出到期的、並刪掉。到期時間由程式算（開發者同意）：Zeek 的 timer 依狀態不同（SYN 沒回應 5 秒、關閉後 5 秒、UDP 閒置 60 秒、port 21／22／23／513 閒置 1 小時），只有程式知道；另一個做法是 wnc-gw 用固定的閒置秒數判斷，表達不了這些規則。
- 放在定義檔、不放 `[[features]]`（開發者選 A）：哪個欄位是到期時間是程式和 map 的語意，程式改了欄位，定義檔本來就要跟著改。用頂層的關鍵字指向使用者取名的欄位，不保留一個欄位名稱（例如叫 `expire_ns` 就自動刪）：會刪資料的行為要明寫，保留名稱越多越容易踩到。`ts_ms`、`feature` 的保留和輸出共用同一份常數（`definition.rs` 的 `TS_MS`、`FEATURE`）。
- 「只輸出有變的」（上次讀之後更新過的 entry）這次不做（開發者同意）：現在的範例用不到，之後要再加一個選項。
- 檢查：欄位要在 value、`u64`、不是陣列（G001）；map 要是 hash 類（array、ringbuf 沒有 entry 可刪，G005）。
- 競爭：讀到到期之後、刪掉之前，封包可能更新它。用 `BPF_MAP_LOOKUP_AND_DELETE_ELEM` 一次取出並刪掉，取出的值再判斷一次：已經不到期就用 `BPF_NOEXIST` 放回去；放不回去表示程式已經建了同 key 的新 entry，就照樣輸出（同一條連線分成兩筆）。程式在下一個封包到時也可能自己判斷到期並送出（connend 會），兩邊在同一個微秒處理同一筆時可能各送一筆。
- `features test` 不套用：pcap 的時間和現在的時鐘不能比，而且它只在最後讀一次。
- 驗證（Docker，kernel 7.0）：`Table::take_expired` 的權限測試 2 個（只刪到期的、讀後被更新的放回去或照樣輸出）；`tests/features/examples/connend/expire_docker.sh` 用 run 送 IoT-23 8-1（23,623 個封包、2,000 pps）：有 `expire` 時 CONNS 從 940 筆（重送中）降到 8（10 秒後）、2（60 秒後，剩下兩條建立中的 TCP），`ce_conns` 2,062 行、每條連線一次；沒有時一直是 2,064 筆，每秒全部輸出（41,280 行以上）。`features test` 的 IoT-23 比對 54 個輸出和加 `expire` 之前相同。
- Pi 成本（2026-12-05，Pi 4、1000 MHz、bridge、tc-egress，拆開後的 connend，`incore-features` branch 的 `pi/feat_run.sh`，工作負載 T、Ce2（`conns` 每秒整張輸出）、CeX（`conns` 加 `expire`），各 2 輪，全部 throttled 0x0、沒有 swap、沒有丟包）〔已量〕：

| | Ce2 − T | CeX − T | CeX − Ce2 | 其中 wnc-gw | `conns` 每個 sweep 的行數（Ce2／CeX） |
|---|---|---|---|---|---|
| C17_Benign（5,079 條）20 kpps | +7.88／+9.51 | +1.91／+4.06 | **−5.97／−5.45** | −5.28／−5.00 | 71,120／259–294 |
| C17_Benign 50 kpps | +5.79／+5.60 | +2.99／+2.29 | **−2.80／−3.31** | −1.90／−2.26 | |
| S_m60（59 條）20 kpps | +1.41／+0.56 | +1.36／+0.46 | −0.05／−0.10 | | 3,304–3,352／0 |
| S_m60 50 kpps | +1.21／+0.91 | +1.06／+0.86 | −0.15／−0.05 | | |

  （µs／封包，兩輪。）省下的幾乎都在 wnc-gw：每秒不再把 5,079 筆寫成 JSON，約每秒 0.11–0.17 秒 CPU（20k × 5.7 µs、50k × 3.1 µs）。每秒還是整張讀進來檢查到期，剩下的 CeX − T 是 eBPF 本身（connend 每個封包約 1.7 µs，`tests/features/examples/connend/README.md`）加上讀表。這個實驗是同一段 pcap 重複送，連線一直有封包，建立中的 TCP 不會到期（CeX 輸出的 259–294 行是只有 SYN、5 秒到期的）；真的流量裡連線會結束，輸出的筆數是「每秒結束的連線」。原始資料 `~/datasets/throughput/incore/connend_expire/`（sha256 在 `SHA256SUMS`）。

**樣本版 `var`／`std`，整數算法**（2026-12-06，開發者）〔已實作〕：
- 問題：`var`／`std` 是母體版（除以 n），CICFlowMeter、pandas 是樣本版（除以 n−1），n 小時差很多（3 個封包差 1.5 倍）；flowend 對齊時由比對腳本換算。另外原本用 f64 算 `sumsq/n − mean²`，大的數值差異很小時兩個大數相減失去精度（CIC-DDoS2019 有 26 個 Idle Std 差到 6.1×10⁻⁶）。
- 做法：`var`／`std` 加選填的 `"sample": true`（開發者選 A；B 是把預設改成樣本版，C 是新增 `std_sample`、`var_sample` 兩個 op）。不寫是母體版，現有的定義檔不變。選擇放在定義檔：公式還是 wnc-gw 固定的兩種，材料還是程式累加的 sum、sumsq、count，eBPF 不用改；該用哪一種看下游模型用什麼資料訓練（CICFlowMeter 產的要樣本版），只有寫定義檔的人知道。樣本版 n ≤ 1 時是 null（照 count ≤ 0 輸出 null 的規則；CICFlowMeter 的 CSV 是 0）。
- 精度：三個輸入都是整數時，用 i128 算出精確的分子 n·sumsq − sum²，最後轉 f64 除以 n² 或 n(n−1)，只捨入一次；乘法溢位或有浮點輸入時退回 f64 公式。這部分不改變意思，所以不做成選項。
- 驗證（Docker，2026-12-06）：單元測試（10⁹、10⁹＋1、10⁹＋2：舊公式 0，新的 2/3；樣本版 1；n＝1 是 null）。flowend 改成 `"sample": true`、比對腳本不再換算，三個片段重跑：std／var 的相同數只有增加（DDoS Idle Std 15,808 → 15,834／15,837；Wed Fwd IAT Std 28,836 → 28,850、Bwd IAT Std 28,820 → 28,848、Idle Std 28,745 → 28,850／28,850；Mon Idle Std 12,026 → 12,050／12,051），其他特徵不變。母體版的範例：window 22 個輸出 17,390 筆，`var_pop` 原本 5,606 筆、`std_pop` 8,093 筆和精確值（分數算）完全相同，改了之後全部相同（原本最大相對誤差 1.1×10⁻¹¹）；ladder 31,693 筆改前改後都和精確值相同。
- 成本：沒有在 Pi 量。每筆每個 std 多三次 i128 乘法，和寫 JSON 比很小〔推論〕。

**名稱和 enum 的 key**（2026-11-29，開發者，REVIEW B5、B6）〔已實作〕：
- `ts_ms`、`feature` 是保留名稱，key、value、derived 用到就報錯：JSONL 每一行開頭就是這兩個 key，同名時一行裡有重複的 key，多數 parser 取後面那個，wnc-gw 寫的時間和名稱會被蓋掉。schema 的 `Name` 也加了 `not`。另一個做法是把使用者的欄位放進巢狀物件，輸出格式會變，沒有選。
- enum 的 key 只接受標準的整數寫法（`0`、`-5`；不能有前導 0、`+`、`-0`），寫法和數字一對一，所以不會有兩種寫法對到同一個數字（開發者選 (i)；(ii) 是照樣接受、解析後發現重複才報錯）。schema 的 pattern 是 `^(0|-?[1-9][0-9]*)$`。同一個 key 寫兩次（`{"1": "a", "1": "b"}`）在讀檔時報錯：serde_json 讀 map 時預設留後面那個，schema 也看不出來。
- `of` 是 key 或 value 欄位時，key 要在欄位型別的範圍內（u8 配 `256`、`-1` 報錯）。`of` 是另一個 derived（例如 `bucket` 的輸出）時不檢查範圍。

**掛點**（2026-11-18，開發者：「在開發的時候不要先考慮 pi 我要做的就是把所有可能都處理了」）〔設定和 doctor 已實作〕：`hook` 必填、沒有預設（三個位置看到的封包不同，沒有一個涵蓋全部）：

| hook | 程式型別 | 信任的封包 | 被丟掉的封包 | GRO |
|---|---|---|---|---|
| `xdp`（`xdp_mode` 預設 native；`"generic"` 要明寫） | XDP（section `xdp`） | 看得到（XDP 在核心程式之前） | 看得到 | native 看到合併前的原始 frame；generic 讓整張網卡不做 GRO |
| `tc-ingress`（排在核心程式後面） | TC（section `classifier`） | backend tc 時**看不到** | 看得到 | 合併後 |
| `tc-egress`（另一個 port 的出口） | TC | 看得到 | **看不到**（ips 被 Suricata 丟、之後的 ban） | 合併後 |

- 為什麼 tc-ingress 看不到信任的封包：核心程式對未信任的封包回傳 `TCX_NEXT`，信任的封包回傳 redirect，TCX 的鏈就結束（`gw-ebpf/src/main.rs`）。Docker 驗證（`tests/ebpf/hook_docker.sh`，routed，只數 342 bytes 的 UDP 幀）：backend tc 時 20 個不信任、再 20 個信任，LAN 口 ingress（核心程式後面）20 → 20、WAN 口 egress 20 → 40；backend ctmark 時兩邊都 40。bridge（`bpf_redirect`）經過 egress 是依 kernel 路徑的推論，Pi 上要確認。
- freplace（核心程式在 redirect 前呼叫使用者替換的函式）沒有做：每個封包都多一次呼叫，沒用特徵的人也要付。
- doctor 檢查程式型別和 hook 對不對得上（G003）；`xdp` native 時查每個 port 有沒有 native XDP，沒有就是 error（G009）；generic 給 warning（G010）。
- 限制：aya 0.16 只認 section `classifier`、`xdp`，libbpf 慣用的 `SEC("tc")`、`SEC("tcx/egress")` 讀不到。

**設定**〔已實作〕：

```toml
[[features]]                  # 最多 16 個
name = "flows"                # 小寫英文、數字、底線，不能重複
program = "/etc/wnc-gw/features/flows.o"
entry = "flows"
definition = "/etc/wnc-gw/features/flows.json"
hook = "tc-egress"
xdp_mode = "native"           # 只能配 hook = "xdp"，否則 C004
interval = 1                  # 讀 hash／array map 的間隔，1–3600 秒，預設 1
```

**已實作的部分**（`src/features/`，2026-11-18）：
- `definition.rs`（定義檔、排列、`derived` 排序）、`record.rs`（解碼、per-CPU 合併：沒寫過的 CPU 副本全是 0，跳過，否則 min 永遠是 0）、`derive.rs`（13 種運算；整數加減乘保持整數、溢位和除以 0 輸出 null；var／std 預設是母體變異數，`sample` 是樣本版，整數輸入用 i128 算；percentile 回傳桶的上界）。merge 是 sum、min、max、or、first（`last` 拿掉：分不出哪個 CPU 最後寫）。`ipv4`、`ipv6` 對齊到 4（C 的 `__u32`、`struct in6_addr`）。
- `elf.rs`（用 aya-obj 讀程式和 map 的種類、大小）、`btf.rs`（自己解析 `.BTF`：aya-obj 的 BTF 型別欄位是私有的）、`check.rs`（比對）、`load.rs`（讀檔，ELF 上限 16 MiB）。BTF 比對只對 libbpf 方式（`.maps`，`__type(key/value)`）或 aya-ebpf `#[btf_map]` 宣告的 map 有效；aya-ebpf `#[map]` 的舊式 map 沒有 BTF，只比長度（G007）。BTF 宣告的 ring buffer 有記錄型別，載入前就比；libbpf 的 ring buffer 不宣告型別，執行時才逐筆查長度。
- doctor：每個 feature 印出 map、算出來的 offset、`derived`；代碼 G001–G010；ELF 和定義檔加進非 root 可改的檢查（A001）。Docker 驗證（`tests/features/`：一支程式四種 map）：BTF hash／per-CPU hash 通過（key 的 `pad` 成員是 G008 note）、舊式 map G007、`packets`／`bytes` 對調 G006。

**run 和試跑**（2026-11-19）〔已實作〕：
- 讀 hash／array map 自己呼叫 `bpf(BPF_MAP_LOOKUP_BATCH)`（2026-11-19 起；之前是 `BPF_MAP_GET_NEXT_KEY`＋`BPF_MAP_LOOKUP_ELEM`，現在留作 kernel 不支援 batch 時的退路），試跑呼叫 `bpf(BPF_PROG_TEST_RUN)`：aya 0.16 的型別化 API 要在編譯期知道 key／value 型別，讀 bytes 的包裝是 crate 內部私有。ring buffer 用 aya 的 `RingBuf`，等資料用 tokio 的 `AsyncFd`（tokio 1.54 只剩 `unsafe fn register`）。新增兩處 `unsafe`，都在 `src/kernel/bpf/user.rs`（開發者 11-19：「適當的 unsafe 是可以的」）：一個 `bpf_syscall`，傳進去的指標都指向依 map 的 key_size／value_size（per-CPU 是每個 CPU 一格 8 bytes 對齊）配好的緩衝區；一個 `AsyncFd::register`，fd 屬於同一個物件裡的 `RingBuf`。
- 一次一個 key 讀 hash map 時有 entry 被刪，kernel 會從第一個 key 重來；同一個 key 出現第二次就停，每次最多讀 `max_entries` 筆。batch 是一個 bucket 一個 bucket 讀，沒有這個問題。array map 全是 0 的 entry 不輸出（沒寫過的 index）。
- 輸出：`<log 目錄>/features/<name>.jsonl`（目錄 0750、檔案 0640），每筆一行，64 MiB 時改名成 `.jsonl.1`（只留一份舊的）。run 時的代碼：G011（啟動不了，照常執行）、G012（讀不到，恢復時記一次）、G013（記錄長度不合，每分鐘最多一次）、G014（寫不進去）。
- `wnc-gw features test <name> <pcap>`：程式只載入、不掛；每個封包跑一次 `BPF_PROG_TEST_RUN`，最後讀一次 map，印出和 run 相同格式的 JSON lines 與每種回傳值的封包數。pcap 只支援經典格式、Ethernet，最多 100 萬個封包。
- Docker 驗證（`tests/features/run_docker.sh`、`test_docker.sh`）：
  - run，routed，20 個 UDP（342 bytes 的幀）不信任、`trust add` 之後再 20 個：tc backend 時 tc-egress 40、tc-ingress（per-CPU）20、xdp（veth native）40、ringbuf 40 筆；ctmark 時 tc-ingress 也是 40。bytes、長度平方和、直方圖、mean、std、enum、percentile、span、pps（多 20 個的那一秒 19.98）都和手算一致。
  - 試跑：20 個 UDP＋5 個 TCP 的 pcap，四種都得到 20／5 兩條 flow（ringbuf 25 筆），TC 回傳 `TCX_NEXT` ×25、XDP `XDP_PASS` ×25。
  - 使用者的程式要在沒有 `CAP_PERFMON` 時通過 verifier（gw 容器只有 `CAP_BPF`、`CAP_NET_ADMIN`，和 privd 的規劃一樣）：測試程式原本的小陣列清零（編成 memset 迴圈）、map value 用變數索引、XDP 的 `data_end - data` 都被拒，改成純量欄位、每個分支固定索引、`bpf_xdp_get_buff_len`。

- Pi 的功能確認（2026-11-19，`tests/features/features_pi.sh`，bridge，veth）：bridge 的 `bpf_redirect` 出去的封包經過另一個 port 的 egress（tc-egress 40、tc-ingress 20）；BTF 宣告的 map 在沒有 vmlinux BTF 的 Pi kernel 上照樣載入；試跑一樣。一張網卡只能掛一個 XDP 程式（native 和 generic 也不能同時），第二個回 `EEXIST`，所以 doctor 加了 G015：兩個以上 `hook = "xdp"`，或 port 上已經有別的 XDP 程式，都是 error。

**同一支程式的幾個 feature 共用一次載入**（2026-11-30，開發者）〔已實作〕：一個 `[[features]]` 只讀一個 map，要讀同一支程式的兩個 map（例如 flowend 的 `ENDED` 和 `FLOWS`）就要寫兩個 `[[features]]`。之前每個都各自載入、掛上一份程式，每個封包跑兩支一樣的程式，各自維護一份 map，沒人讀的那一份白做（`tests/features/examples/flowend/README.md`「需要改 wnc-gw 的地方」3）。in-core 評估（branch `incore-features`，`tests/features/incore/results_traffic.md`）量到 flowend、connend 在 in-core 每個封包省 0.6–2.0 µs，主要就是少跑這一份。
- 現在 `Features::start` 先檢查每個 feature，再把 ELF 內容相同、`entry` 和 `hook` 相同、讀不同 map 的分成一組（`shared()`，純函式、有單元測試），一組只呼叫一次 `UserProgram::load` 和 `attach`，各 feature 從同一份程式取自己的 map；程式用 `Arc` 共用，最後一個 feature 停止時才卸下。設定格式不變。
- 兩個 feature 讀同一個 map 時各自載入一份（`take_table`／`take_ring` 會把 map 拿走），和之前的行為一樣。一組載入或掛不上時，組裡每個 feature 都記 G011；取 map 或開輸出檔失敗只影響那一個 feature。
- 比較過的做法：讓一個 `[[features]]` 讀多個 map 要改設定和定義檔的格式；這個做法不改格式。
- Docker（flowend，`run_docker.sh`，CIC-IDS2017 Wednesday 60 秒）：兩個 feature 同一個 prog_id，1,808 條 flow 全部配對、所有計數欄位相同，時間差中位數 148 µs（之前 169 µs），結束後 tc 上沒有留下程式〔已驗證〕。Pi（2026-11-30，branch 的 `results_traffic.md`「共用載入之後」，4 種組合 × 2 輪）：50 kpps 分開掛的 flowend、connend、兩個一起每個封包少 0.20–2.23 µs，和 in-core 的差從 −0.56…−2.89 變成大多 −0.1…−0.3 µs〔已量〕。

**讀取的成本**（2026-11-19）〔已實作〕：
- 實驗 15（`tests/cpu_alloc/README.md`）：C17（每秒讀一次 9,741 筆）掛特徵程式時每個封包多 40 µs 以上，幾乎都是每秒固定的 user space 成本（約 0.75 秒／秒）。改了之後降到 0.07–0.10 秒／秒，Fe−T 在 20 kpps 從 +42.8 降到 +6.8 µs。
- 拆開量（`tests/features/bench/`；Pi 1000 MHz、hash map 5,079 筆、20 輪中位數，ns／筆）：

  | 做法 | 讀 map | 解碼 | 衍生 | 寫 JSON | 寫檔＋釋放 | 合計 | 每筆配置 |
  |---|---|---|---|---|---|---|---|
  | 原本（`Value` 動態型別、`serde_json`、`format!`、next_key＋lookup） | 6,578 | 4,543 | 12,392 | 30,472 | 3,864 | 57,849 | 76 |
  | 定義檔編譯成步驟、直接寫 JSON | 6,521 | 747 | 1,111 | 2,035 | 822 | 11,236 | 6 |
  | 再加 batch 256（bench 的版本） | 647 | 747 | 1,179 | 2,032 | 366 | 4,982 | 0 |
  | 現在的 wnc-gw（`Table`＋`Plan`，bench 的 `gw` 模式；解碼和衍生合在一起量） | 648 | 2,022 | | 2,085 | 360 | 5,115 | 0 |
  | 同上，強制一次一個 key（kernel 不支援 batch 時） | 3,914 | 2,034 | | 2,074 | 360 | 8,381 | 0 |

  - 原本的成本主要是配置記憶體（每筆 76 次），不是 JSON 本身；Pi 上 musl 的 malloc 特別慢：原本的做法只換 mimalloc 就快 2.05 倍，現在的做法每筆不配置，換不換一樣。
  - next_key＋lookup 兩次 syscall 約 3.8 µs（Pi 最簡單的 syscall 0.8 µs，筆電 0.1 µs）；batch 64、256、1024 只差 6%，選 256。1,000 筆（map 上限 16,384）時 batch 每筆 0.79 µs，空的 bucket 也要掃，影響不大。
  - per-CPU hash（4 核心）：原本 64.5 µs，現在的 wnc-gw 6.9 µs（一次一個 key 10.4 µs）。
  - 二進位輸出（每格一個型別 byte）寫出來每筆 0.47 µs，比 JSON 少 1.6 µs；格式等讀取端（edge AI、雲端）定了再決定，到時把讀取端解析的成本一起量。
- 正確性：bench 把原本的程式留一份（`legacy.rs`），每次執行前用同一次讀取、同一個時間點跑新舊兩邊，中間打封包讓 rate 變動，比 3 輪：hash 和 per-CPU 都逐字相同，batch 和一次一個 key（`Table::read_one_at_a_time`，強制走退路）也一樣。單元測試保留原本的預期值，另外加了 derived 的 delta、200 個 key 的 rate、浮點數和 serde_json 的寫法一致。Docker 的 `run_docker.sh`、`test_docker.sh` 結果和 11-19 相同；Pi 上 bench 的 `gw` 模式（batch 和一次一個 key）和舊程式比對逐字相同，新舊兩版 `features test` 的輸出（去掉時間欄位、排序後）相同；實驗 15 的 run 沒有 G011–G014，S_m60 每次讀 117 筆、`bad_records=0`。
- 測試程式 `prog/` 的 per-CPU map 有個問題（不是 wnc-gw 的）：一條 flow 第一次出現在某顆 CPU 時，那顆 CPU 的副本是 0，程式只在 `insert` 時設 `first_ns`，所以合併時 min 是 0、`span_s` 變成開機到現在的秒數。寫 example 時修。

**待決**：
- Pi 的成本：特徵程式每個封包多幾 µs（三種 hook，實驗 15）；讀 map 的成本見上面，連線多時每次讀要多久（讀的期間事件迴圈停住）還沒量。
- ring buffer 每筆記錄還是各自配置一次（aya 的 `RingBuf` 給的是借用，現在複製成 `Vec`）。
- 處理完的記錄之後送 edge AI、雲端（O12、O19）；現在只寫本機檔案。
- 安全：簽章（SKILL.md §5-2）之後補；現在是 `AbsolutePath`、doctor 檢查非 root 改不改得了 ELF 和定義檔、log 記 prog_id。

## 24. trust 的正確性修正（REVIEW A1–A9，2026-12-06）

開發者：「A都要修」「一次做完，並實驗沒問題給我一個報告」。每一項先確認測試在修之前的程式上失敗（REVIEW.md 11/22 寫的單元、test_run、整合測試；缺的先補：`half_close.sh`、`nat.sh` 的 ctmark、`agent/trust/tests/nat.rs`），再改程式。細節和每一項的取捨在 REVIEW.md（只在本機）。

| 項目 | 問題 | 修法 | 改的地方 |
|---|---|---|---|
| A3 | IPv4 `a.b.c.d` 和前 4 bytes 相同、其餘為 0 的 IPv6 是同一個 trust key | `FlowKey` 的 `proto: u32` 拆成 `proto: u8`、`family: u8`（`NH_INET`／`NH_INET6`）、`pad: u16`，key 還是 40 B | gw-common、gw-ebpf、`datapath/ingress.rs` |
| A6 | FIN、RST 之後 trust 還在，關掉的連線繼續走 fast path、佔 map | eBPF 看到 FIN 或 RST 就刪兩個方向（照樣交回 kernel 給 Suricata） | gw-ebpf |
| A7 | 截斷或格式錯的 IPv4／IPv6 照樣 redirect | IPv4：version 4、IHL ≥ 5、total length ≥ header、14＋total length ≤ skb 長度；IPv6：version 6、54＋payload length ≤ skb 長度；TCP 至少 20、UDP 至少 8 bytes；不合交回 kernel | gw-ebpf |
| A4 | trust、到期、撤銷寫入失敗時狀態已經改了，不重試 | trust 失敗改成 `TrustFailed`，下一次檢查再試（WARN T008 只記第一次）；到期、撤銷失敗放進 `untrusting`，每次檢查重試到刪掉 | `agent/trust.rs` |
| A9 | alert 已寫進 EVE、wnc-gw 還沒讀到時照樣 trust | trust 的決定先放進 `pending`，等一次在讀 conntrack 之後至少 `ALERT_LAG`（500 ms）才開始的 EVE 讀取；中間到的 alert 讓它不被寫入 | `agent/trust.rs`、`monitor/alerts.rs`（`read_started`）、`cli/run.rs` |
| A1 | backend tc 時 TC 轉送的封包不經過 NAT | `Privd::keeps_nat()`（tc 否、ctmark 是）；tc 不 trust 有 NAT 的連線（`Connection::translated()`：reply 不是 original 反過來），`trust add` 報錯；ctmark 照常 | `kernel/conntrack.rs`、`agent/`、`cli/run.rs` |
| A2 | 有 NAT 時 Suricata 看到的位址和 conntrack 的 original 對不上，alert 對不到連線 | agent 也記 reply 反向的 key，alert 用它對回連線 | `agent/trust.rs` |
| A5 | 第三張網卡（docker0、wg0…）和 WAN 之間的連線也被打 forwarded 位元、被 trust，回程被 redirect 到 LAN | forwarded 位元只打在 LAN 和 WAN 之間：routed 是 `iifname`／`oifname` 為 (lan, wan)、(wan, lan)；bridge 是 (bridge, bridge)（br_netfilter 給的 in／out 都是 bridge） | `datapath/firewall.rs`（`Crossing`）、`kernel/nft.rs`（`InputName`、`OutputName`）、`cli/run.rs` |
| A8 | backend tc 時 trust 期間 conntrack 看不到封包，trust 結束後 TCP 的序號超出窗、被判 INVALID、再也不會被 trust | trust TCP 時用 ctnetlink 設這條連線兩個方向的 `IP_CT_TCP_FLAG_BE_LIBERAL`（nft flowtable offload 也這樣做），只影響這一條；失敗記 WARN T015 | `kernel/conntrack.rs`（`set_tcp_liberal`）、`agent/mod.rs`、`issue.rs` |

取捨：
- A4 沒有改成「寫入成功才改狀態」（REVIEW 的 b）：observe 的單元測試和狀態機都以「observe 決定就改狀態」為前提，改成失敗時退回 `TrustFailed` 只動 apply。
- A9 的 500 ms 是假設 Suricata 在 500 ms 內把封包的 alert 寫進 EVE；Suricata 自己積壓時（例如 ids 的 NFLOG 複本來不及處理）仍可能漏。Suricata 的處理延遲沒有量。代價是 trust 晚 0.5–1 秒（`eve_interval` 預設 0.5）。
- A1 選「tc 不 trust 有 NAT 的連線」，沒有在 eBPF 做 NAT（REVIEW 的 b，等於重寫 flowtable、每個封包變貴），也沒有讓兩種 backend 混用（c）。要 trust 有 NAT 的連線就用 `backend = "ctmark"`。
- A8 用每條連線的 `BE_LIBERAL`，沒有用全域的 `nf_conntrack_tcp_be_liberal = 1`（影響所有連線）。代價：這條連線之後也不檢查序號窗，和 flowtable offload 過的連線一樣。REVIEW 原本另外寫的「trust 期間定期延長 conntrack 的逾時」沒有做：TCP established 的逾時 5 天，UDP 在 `trust_end.sh` 本來就會再被 trust。
- A5 的 bridge 部分依據的是 br_netfilter 的行為（README 表格「方向判斷」那一列，D3 2026-10-24 記的），這次筆電沒有載入 br_netfilter，bridge 的整合測試沒有跑。

驗證（Docker，筆電 kernel 7.0）：
- 單元測試 499 通過、16 失敗（都是 REVIEW B、C 類的既有測試：B1、B2、B3、B4、B7、B9、B13、C4、C5），A 類的全部通過；需要 CAP_BPF＋CAP_NET_ADMIN 的 test_run 38 個全部通過。
- 整合測試（`tests/integration/`）跑兩輪：A 類相關的 `half_close`、`nat`、`routed`、`third_port`、`trust_end` 全部通過；失敗的只有 B11（`doctor`）、C1（`table`）；`bridge`、`vlan` 沒有 br_netfilter 所以跳過。
- 測試本身修了一個偶發問題：`server_report` 在 `$( )` 裡 `wait` 不到 server，偶爾讀到空的報告（之前 `trust_end` 的 JSONDecodeError）。
- Pi（kernel 6.18、只給 CAP_BPF＋CAP_NET_ADMIN）：core eBPF 的 35 個 test_run 全部通過（verifier 接受新程式）。
- Pi 的成本（`tests/cpu_alloc/README.md` 實驗 16）：修正後對 91e2126，4 個切片 × bridge／routed × 20k、50k pps，信任封包的每封包 CPU 沒有兩輪都變慢超過 0.2 µs 的格子，容量也沒有變低。`.fp` 沒有 FIN／RST，所以量的是 A3、A7 每個封包多做的事，不含 A6 刪 trust 之後封包回到 kernel 的成本（那是正確性要的行為）。

## 25. 內建特徵：特徵編進核心程式（`builtin_features`）

**移除**（2026-12-13，開發者：「如果沒有要實驗那個數據可以把他刪除」）〔已移除〕：feature spec（§26）上線、batch SGa／SGu 量完之後，手寫的七種特徵、頂層 `builtin_features`、`src/features/builtin*`、`builtin_features/` 都刪掉（最後的版本在 commit `0425683`，實驗資料和結果照舊在 `tests/features/builtin/`）。理由：依 dataset 分組、整組開關的做法和「依使用者要的欄位剪枝」（§26）衝突；三種已經能寫成 spec（`spec_examples/`，產生的程式在 Pi 上和手寫一樣快），另外四種可以用 `tests/features/examples/` 的程式照 §23 掛。設定裡還寫 `builtin_features` 時讀設定就報錯並說明怎麼改。以下是當時的紀錄。

**決定**（2026-12-12，開發者）〔2026-12-13 移除〕：
- 七種範例特徵（perpacket、firstn、ladder、timewindow、window、flowend、connend）編進核心 eBPF 程式，使用者在設定列要的輸出，不用自己寫 eBPF。取代 12/05「in-core 不 merge」的決定（branch `incore-features` 留作紀錄）。`[[features]]`（§23）照樣保留，給目錄裡沒有的特徵。
- 開發者的理由：只要一次掛載（TC 上沒有「特徵程式排在 core 前或後」的問題：排後面看不到 trusted 封包，排前面它的回傳值能繞過 core，掛 tc-egress 看不到被丟的封包）；特徵之間能共用 map；之後有 native XDP 的硬體時寫另一份 core、依設定載入（「兩份 core 根據 setting 載入」）。
- 「一定要算的特徵」（trusted 也要算，給先好後壞的攻擊）**先不支援**：還沒研究（開發者 12/12）。特徵照現在一樣每個封包都算（(a)）；交回 kernel 的封包另外留了一個呼叫點（`features::handed_back`，目前是空的），之後做「只算沒信任的」（(b)）再量。

**依據**（branch `incore-features` 的 `tests/features/incore/results_bench.md`、`results_traffic.md`）：
- CPU：真的流量上分開掛和 in-core 量不出差別（batch R、X：7 種全開 in-core − 分開 −0.99…+0.88 µs，兩輪常常不同號）〔已量〕。
- 記憶體（E7）：in-core 縮小沒開的 map 之後，和「每個特徵一個 ELF」的分開掛差 0.1–0.5 MB；今天的分開掛因為範例把四種特徵編在同一個 ELF，每載入一次就建一整份 map，7 種全開 375 MB，in-core 195.5 MB〔已量〕。
- 載入（E8）：connend 照 80c4e77 拆成子程式之後，in-core 在 Pi 只給 CAP_BPF 時 128 種組合都能載入〔已量〕。
- 共用 map（E9）：只有特徵在同一支程式裡才做得到「只算一次」：Pi 上 perpacket＋timewindow 每封包 −7…−8%、firstn＋ladder −12…−14%、四個都開 −12…−13%，7 種全開的 map 少 11 MB（−5.6%）；輸出 24 組逐筆相同〔已量〕。flowend 的 `FLOWS` 和 connend 的 `CONNS` 不能共用（flow 結束的規則和 key 的方向都不同）。

**設計**：
- **設定**：頂層 `builtin_features = ["flowend_ended", ...]`，列的是輸出（12 個：perpacket、firstn、ladder、timewindow、window、window_partial、flowend_ended／open／lost、connend_ended／conns／stats）。和 `[[features]]` 一樣一個輸出讀一個 map、寫 `features/<name>.jsonl`，名稱不能重複（C002）。用輸出而不是特徵：可以只開 flowend 的 `ended`，不必連每秒整張表輸出的 `open` 一起開（batch C：5,079 條時 wnc-gw 每秒 0.09–0.27 秒）。`[features]` 表不能用：TOML 裡 `features` 已經是 `[[features]]` 的陣列。
- **兩份核心程式**：`gw-ebpf` 的 cargo feature `builtin-features` 加上 `src/features/`，build.rs 編兩份 ELF。有列輸出才載入有特徵的那份，`.rodata` 的 `FEAT_*` 打開用到的特徵（沒開的程式碼載入後被刪掉、不會執行；但 2026-12-13 量到 Pi 6.18 沒有 CAP_PERFMON 時 verifier 仍會走過它，載入時間不因關掉而變短，見 §26 步驟 3），沒開的特徵的 map 用 `map_max_entries` 縮到最小（hash／array 1 筆、ringbuf 64 KiB：沒有 unsafe 拿不到 page size，64 KiB 是 Linux 最大的 page，任何 page size 都合法）。**沒列時載入的核心程式和之前完全相同**（verified 1,323、xlated 695、JIT 3,101 bytes，反組譯逐行相同）〔已驗證〕。
- **特徵程式**：每個特徵一個 BPF-to-BPF 子程式（和 fast path 的 stack 只在同一條呼叫鏈上相加，verifier 限 512 bytes），在查 trust 之前呼叫；開關每個用到才讀（E1 (3)：比先全部讀完少 1–20 ns）。perpacket 和 timewindow 共用 `LAST`（perpacket 開著時由它查、把間隔交給 timewindow，只開 timewindow 時它自己查）；firstn 和 ladder 都開時先跑 ladder，firstn 用它回傳的封包數，`FN_COUNT` 縮成 1。connend 用 80c4e77 拆成子程式的版本。範例的 pcap 時間路徑沒有放進來（12/06 決定 wnc-gw 不讀 pcap 時間），flowend 的 `PAD`（Ethernet padding 算 payload）也只給 pcap 對齊用，拿掉了。
- **`-Ctarget-cpu=v3`**：特徵的計數用 atomic fetch-add（回傳舊值：perpacket 的 `seq`、firstn 的序號、ladder 的 `n`），要 v3。**v3 時 LLVM 用 32 位元的 subregister，main 的 fast path（REVIEW A 之後的 IPv6 位址）會把 4 bytes 存進曾經 spill 過指標的 stack slot，沒有 CAP_PERFMON 時 verifier 拒絕（`attempt to corrupt spilled pointer on stack`）**：沒有任何特徵的核心程式用 v3 編也一樣被拒〔已驗證〕；`-Ctarget-feature=-alu32` 沒有作用（`-mcpu=v3` 會再打開）。只有部分寫入會被擋，所以特徵版的 IPv6 位址改成讀兩個 u64（`addr6`），只有核心的那份維持原寫法（上面的反組譯相同）。之前 branch 的 in-core 沒遇到，因為那時的 core 還沒有 REVIEW A 的改動。
- **user space**：`features::builtin`（`Output`：名稱、map、內嵌的定義檔 `builtin_features/`、讀取頻率；`object_options()`：開關和縮小）；`CoreProgram::attach(ports, mode, builtin)`、`take_map`（`COUNTERS`、`TRUST`、`PEER`、`CONFIG` 不給）；run 在 core 交給 privd 之前把輸出的 map 拿出來給 `Features`（`Builtins`），啟動時一樣用 `check()` 把定義檔對 ELF 比對；core 掛不上時每個輸出記 G011。doctor 印每個輸出的排列、做同樣的比對；`features test` 接受輸出名稱（要在 `builtin_features` 裡），用設定的開關載入核心程式（不掛）試跑。讀取頻率：timewindow、flowend_lost、connend_stats 10 秒，其他 hash／array 1 秒（目前不能改）。
- 程式碼來源：branch 的 `tests/features/incore/prog/`（範例原封不動複製、E9 的共用、E8 的 connend），整理成只有共用的版本。

**驗證**：
- 單元測試：每個輸出的名稱、定義檔對 ELF 的比對（沒有會擋載入的問題）、每個 map 都存在而且全關時沒有 map 留在原大小、開關與縮小的規則（`features/builtin/tests.rs`）；設定（`config/tests.rs`）。全部 506 通過、27 失敗，和改之前相同（都是 NOTE／REVIEW 的既有測試）〔已驗證〕。
- 只給 CAP_BPF＋CAP_NET_ADMIN 的 test_run（`datapath/ingress/tests/builtin.rs`）：12 個輸出全開時 12 種封包（信任、回覆方向、UDP、IPv6、不信任、IP option、TTL 1、長度不對、多播、SYN-ACK、FIN、FIN 之後）在 bridge、routed 的回傳值和輸出封包都和只有核心的程式相同；map 的記錄數；每個輸出單獨載入。Docker（kernel 7.0）和 Pi（6.18）都通過；同時跑的其他 test_run 只有兩個 NOTE（T3、T6）失敗，和改之前相同〔已驗證〕。
- Docker（routed testbed）：`fastpath_docker.sh all`（新增 `GWCONF`）用 12 個輸出全開的設定和原本的設定各跑一次，88 行輸出只差在背景封包數和閒置清除的 131／132 秒，`redirected` 每一項都相同；12 個 JSONL 都有寫出。設定錯誤（不認得的名稱、重複、和 `[[features]]` 同名）doctor、run 都拒絕；拿掉 CAP_BPF 時 D001＋每個輸出 G011、其他照常〔已驗證〕。
- 輸出和範例相同：`tests/features/builtin/README.md`（12 個輸出，C17、IoT-23；時間相關的欄位不比）〔已驗證〕。
- Pi（Pi 4 Model B 4 GB，kernel 6.18）〔已量〕：
  - 載入（`incore-bench`，各 3 次的中位數，1800 MHz，map 沒縮）：只有核心 verify 4.5 ms、整體 45 ms（CAP_BPF）／2.6 ms、40 ms（root）；有特徵的核心全關 0.44 s、0.71 s／8 ms、0.28 s；7 種全開 0.58 s、0.84 s／0.13 s、0.41 s。比 branch 的 E8（1.0–1.2 s）快。原始 `~/datasets/throughput/incore/e89/pi_main/load_times.txt`。
  - 每封包（E1 的方法：test_run、5 輪 p50 的平均，鎖 1000 MHz、throttled 0x0；bench 改用 main 的 `gw-common`，舊的 bench 用舊的 trust key、信任的封包對不上；ns，bridge 不信任／bridge 信任／routed 不信任／routed 信任）：

    | | root | CAP_BPF |
    |---|---|---|
    | 只有核心 | 252／477／252／590 | 278／470／275／601（雙峰，標準差 20–32） |
    | 有特徵的核心、全關 | 270／496／269／588 | 257／489／257／582 |
    | perpacket＋timewindow | 2,042／2,306／2,038／2,426 | 2,064／2,320／2,056／2,470 |
    | firstn＋ladder | 893／1,151／894／1,270 | 1,018／1,234／1,018／1,360 |
    | 7 種全開 | 4,712／5,032／4,716／5,260 | 6,283／6,570／6,289／6,798 |

    全關比只有核心多 17–19 ns（root；routed 信任那欄 −2）；CAP_BPF 時被只有核心那列的雙峰蓋過（E1 是 +18–42）。沒列內建輸出時載入的是只有核心的程式，不付這個成本。有開的特徵和 E9 的共用版本差 2% 以內；7 種全開比 E8 沒有共用的版本少 327–432 ns（root）、153–311 ns（CAP_BPF）。原始 `~/datasets/throughput/incore/e89/pi_main/e1_main2.kvl`（`e1_main.kvl` 是舊 bench 那次，信任欄不能用）。
  - test_run（只給 CAP_BPF＋CAP_NET_ADMIN）：`datapath::ingress` 40 個，只有 NOTE T3、T6 失敗（同 Docker）。
  - `wnc-gw run`（bridge、ids、planb 的 empty 規則、release 版）：12 個輸出全開，核心掛上 eth0、eth1.20，12 個都啟動、寫出 JSONL，停止時乾淨卸下；doctor 列出 12 個、沒有 G／D 的 error。
- Pi 真的流量（batch W，`tests/features/builtin/README.md`「Pi 真的流量」）〔已量〕：同樣 9 個輸出，內建對分開掛（每個特徵一個 ELF）在 4 種情境、兩輪都是內建比較省，50 kpps 每封包少 0.96–2.36 µs（9 個輸出本身 +22.5…+29.5 µs 的 3–10%）；firstn＋ladder 8 輪都省 0.14–0.56 µs；perpacket＋timewindow 50 kpps 都省、20 kpps 的 bridge S_m60 貴 0.63。容量 B9 ≥ S9（routed S_m60 80 對 50 kpps）。和 batch X（in-core 原型對分開量不出差別）不同：tc-egress 上的程式數一樣（7 支），這次多了共用 map、connend 換成拆開版、核心用 v3 編、分開那邊每個特徵一個 ELF、定義檔換成現在的版本；差異來自哪一項在下一條拆。
- 差別從哪裡來（batch Y／Ys／Zt／V／Zu／Zn／Zns／Zi，12/12–13，同一份 README 的「差別從哪裡來」「沒有信任」）〔已量〕：加了兩個對照，N9（編在核心程式裡但不共用 map，`pi/noshare.patch`）和 S9I（分開的程式改掛 tc-ingress）。
  - 有信任（封包全部走 fast path）：batch Y 重現 batch W，16 個單輪值都是內建省（−0.29…−2.80 µs，9 個輸出成本的 1–10%）。**共用 map**（B9 − N9）16 個單輪值 15 個省（−2.58…+0.41），eBPF 執行時間每封包少 0.2–0.8 µs（16 個單輪值都省）；**只放進核心程式**（N9 − S9）16 個裡 12 個省、4 個貴（−1.84…+2.06），沒有穩定的差，和 12/05 batch X 一致。記憶體 198.4（分開）／198.0（不共用）／186.9 MB（共用）。
  - 每種特徵單獨開（batch V）：28 個平均值 27 個是內建省，差都在 1.1 µs 以內；內建沒有比分開貴。
  - 沒有信任（每個封包都交回 kernel、送 Suricata；5／10／20 kpps）：三批、48 個單輪值都是內建省，bridge −0.4…−10.8、routed −6.1…−16.0 µs（9 個輸出成本的 4–18%）。來源：routed 時分開的程式從 tc-egress 改掛 tc-ingress 就少 5.2–12.8 µs（6 個單輪值都負），掛點相同時放進核心程式沒有穩定的差（12 個裡 9 省 3 貴），共用 map 少 1–3 µs（24 個裡 22 個省）。也就是沒有信任時多出來的差距來自**掛點**：內建在 ingress、查 trust map 之前算；分開的程式要看得到信任的封包只能掛 tc-egress。bridge 時掛點的差不一致，分不出來。沒被信任的封包為什麼在 tc-egress 算比較貴，還沒查。
  - 所以「放進核心程式」本身不省 CPU；省的是它帶來的兩件事：特徵之間共用 map，以及在 ingress 算又看得到每個封包。
- 沒做：XDP 版的核心、(b)「只算沒信任的」、「一定要算的特徵」；map 大小和讀取頻率的設定；doctor 對「有特徵的核心」在 Pi CAP_BPF 下要多 0.4–0.6 s 驗證的提示。

## 26. 宣告式特徵：用 JSON 描述特徵，由 wnc-gw 產生 map 和 eBPF（feature spec）

**決定**（2026-12-13，開發者）〔已實作：wnc-gw 產生指令（A）；通用程式（B）做過、量過後移除〕：
- wnc-gw 是框架，特徵要彈性：依使用者寫的特徵檔（JSON）**只算、只輸出用得到的**，沒用到的剪掉（開發者：「應該根據使用者要的來優化與剪支」）。§25 的內建特徵選的單位是整組輸出（例如 `flowend_ended` 一開就是 78 個累加欄位），不符合這個要求。
- 做法（開發者提出）：框架先定義好每個欄位怎麼從封包取得（例如 `dst_ip`），使用者在 JSON 裡指定哪些欄位當 key（找唯一的那筆）、哪些當 value（累加），框架依這些需求和 user space 的運算動態建出 map 和 eBPF。JSON 一開始描述不了的（TCP 狀態機、CICFlowMeter 的結束規則、全部封包共用一個窗…）也做成 eBPF 的機制、由 JSON 啟用；目標是七種內建特徵都能寫成這種檔案。
- 設定放在特徵檔（JSON），不放 setting.toml：要什麼、怎麼算放在同一個檔（開發者同意）。
- 實作順序（開發者）：**先 B 再 A**。B：一支預先編好的通用 eBPF 程式，讀 `.rodata` 裡的描述照做；A：依 JSON 產生專用的 eBPF 指令。邏輯複雜，**先把測試建起來**，同一套測試之後也拿來比較 A、B。
- 格式沿用 `[[features]]` 的定義檔（`map`、`key`、`value`、`derived`），不另起一套（開發者：「感覺跟 feature 的設定不一樣」）；欄位多寫值從哪裡來。
- 使用者要知道怎麼寫（開發者）：模式決定的東西框架自己補，不用寫；提供 JSON Schema 和一份填好固定部分的起始檔。
- `timewindow` 這種「一個封包更新好幾個 key」的寫法：共同的 key 欄位只寫一次，分組的編號由框架給（`group`，開發者同意）。
- setting 的寫法（開發者，2026-12-13）：不寫自己 eBPF 的特徵一律寫成 `[[features]]` 的 `name`＋`spec = "<特徵檔>"`（不用 `program`、`entry`、`hook`：產生的程式在核心程式裡、查 trust 之前跑）。**不另外支援「直接寫內建特徵名稱」的寫法**（我提的 `builtin = "perpacket"`），開發者：「這都可以寫在 spec 裡面，不要讓程式太複雜」。內建特徵只以起始檔的形式提供：`wnc-gw features init <檔案> --from <內建特徵>` 複製一份，再用 `spec` 指到它。依同一個原則，我的理解是七種內建特徵都寫成 spec 之後，§25 的頂層 `builtin_features` 也拿掉（在那之前還在用，保留）〔推論，開發者沒有明說〕。setting 這段要等 eBPF 端做好才實作。

**設計**（我提的名稱與細節，開發者看過步驟 1 的結果）：
- 模式二選一：`ring`（每個符合 `when` 的封包送一筆）或 `table`（依 `key` 累加 `value` 的 `add`，user space 定期讀）。值的來源 `from`／`add`：封包欄位（16 個，`src/features/spec.rs` 的 `SOURCES`，每個有預設型別和說明）、`state` 的名稱、數字、IPv4 位址、運算（`{"op", "args"}`，名稱沿用 derived 的寫法，另外加位元、比較、`all`／`any`／`not`、`bit_length`、`default`、`present`）、`case`。任何一個值缺了（狀態滿了、header 不完整）那一筆就不送。
- `state`：`count`（這個 key 之前幾個封包）、`since`（距離上一個同 key 的封包幾 ns）；key 是 `"flow"`（雙向 5-tuple，和 gw-ebpf 的 `flow_key` 同一個規則）、值的清單，或不寫（全部共用一個）。
- 依模式補的預設（`features check` 列出補了什麼）：`from` 是封包欄位時 `type`、`len` 照那個欄位；ring 4 MiB，沒寫 `ring.drops` 時自動加 `drops`（不強制每個 ring 都有序號，`ring.seq` 選用，起始檔預設放）；table 65,536 筆、per-CPU、value `u64`、`merge` `sum`；state 65,536 筆；`map` 用特徵名稱的大寫；`group` 的值 `u32`、編號 `u8`，自動加 derived `<name>_name`。
- spec 編譯成現有的 `Definition`，讀取、derived、JSONL 輸出走原本的程式。
- 幫使用者寫：`feature_spec_schema.json`（測試從型別產生並比對，和 §23 的 `feature_schema.json` 一樣只附檔案；字串只接受封包欄位、state 名稱格式或 IPv4 格式，打錯的欄位名稱編輯器會標出來）；`wnc-gw features init <檔案> --ring|--table|--from <內建特徵>`（起始檔＋旁邊的 schema，schema 用 `include_str!` 寫出）、`features check`、`features sources`。
- 和開發者同意的清單不同處：「doctor 印出補完的結果」先做成 `features check`，因為 setting 還沒有地方引用 spec（要等 eBPF 端）。

**驗證**（步驟 1，2026-12-13）〔已驗證〕：
- 參考模型（`src/features/spec/model.rs`，只在測試用）：照 spec 一個封包一個封包算出 eBPF 該給的記錄（和 eBPF 一樣的排列）與 table；封包解析照 gw-ebpf 的 `shared::parse`。
- oracle（`src/datapath/ingress/tests/spec.rs`，只給 CAP_BPF＋CAP_NET_ADMIN 的容器）：約 1,220 個封包（IPv6、VLAN、分片、IP option、截斷、TCP header 太短、port 0，加上 37 條 flow 雙向輪流送）同時給手寫的內建特徵（perpacket、firstn、timewindow 一起開）和參考模型，ring 的每一筆每個欄位、table 的每個 key 和 value 都相同。參考模型的時間取自手寫 perpacket 的 `ts_ns`（kernel 的時間無法預測），所以 `ts_ns` 本身相同是必然的，`ipd_ns` 和間隔分組是模型自己算的。
- 故意改壞 spec 9 種（Whisper 的預設碼、`index < 5` 改成 4 和 6、拿掉 `when: l4.present`、間隔除數、port 欄位、雙向 key 改單向、`default` 值、`add` 2），每一種都讓 oracle 失敗；過程中補了兩處測試資料（原本每條 flow 只有 1 個封包、沒有 port 0 的分片）。
- 三份 spec 編譯出的定義檔和手寫的 `perpacket.json`、`firstn.json`、`timewindow.json` 相同（timewindow 多一個自動的 `kind_name`）；最少寫法和完整寫法編出相同結果；31 種錯誤寫法都擋下並說明在哪、為什麼；jsonschema 驗過三份 spec 通過 schema。

**步驟 2：通用程式（B）**（2026-12-13，開發者「直接把 2 做完」）〔已實作〕：
- 編譯（`src/features/spec/compile.rs`）：全部 spec 編成一段指令（`gw-common/src/spec.rs`：`Insn`、`Field`、`Program`），運算式攤平成暫存器指令（32 個暫存器、`case` 變成由最後一項往前的 `SEL`、超過 32 位元的常數放常數表），每份 spec 決定用哪個 map slot 和每個 map 的大小。`Program` 經 aya 的 `override_global` 寫進 core 程式 `.rodata` 的 `SPEC_PROGRAM`；legacy map 的 key、value 大小 aya 不能改，wnc-gw 載入前直接改寫 ELF `maps` section 的 `bpf_map_def`（`kernel::bpf::resize_legacy_maps`）。
- 執行（`gw-ebpf/src/features/spec_vm.rs`）：有特徵的那份 core 程式裡，每個封包先算好封包欄位放進 per-CPU scratch，再用 `bpf_loop` 一次一條指令（callback 只驗一次）。在內建特徵之前呼叫：放在後面時 verifier 要為內建特徵留下的每種狀態各走一次，7 種全開加 3 份 spec 超過 100 萬條。
- 沒有 CAP_PERFMON 的 verifier 一路碰到的限制和解法（以後寫 eBPF 也適用）：
  1. 同一條「指標加偏移」的指令，每次走到偏移必須是同一種：讓 verifier 逐條把指令當常數展開時，每一圈的偏移是不同的常數（`R2 tried to add from different maps, paths or scalars`）→ 改 `bpf_loop`，偏移是有範圍的未知值。
  2. 同一條指令移動到不同 map（value 大小不同）也不行 → table 更新每個 slot 一份程式（泛型常數 `tupd_slot::<SLOT, PER_CPU>`）。
  3. ring buffer 的 reserve 大小要是常數 → 記錄先在 scratch 組好，用 `bpf_ringbuf_output`（接受有上限的變動大小）。
  4. map value 上的未知偏移，要和「value 大小 − 寬度」直接比，且比較的就是拿來移動指標的那個暫存器（`black_box`，否則 LLVM 重算一次）；value 大小在各 slot 的分支裡從 `.rodata` 以常數位置讀，verifier 才知道值。
  5. atomic 運算要對齊 → 偏移依寬度遮掉低位（欄位本來就自然對齊）。
  6. `attempt to corrupt spilled pointer on stack`：LLVM 重用存過指標的 stack 位置 → 各指令的處理拆成不 inline 的 subprogram。
  7. 複雜度（`BPF program is too large`）：展開的欄位結果放在區域變數，分支合併不了 → 結果寫進 scratch 記憶體、每個欄位的寫入做成 subprogram（回到呼叫端時狀態一樣）。71 萬條 → 21 萬條（筆電）。
- 驗證：參考模型對通用程式逐筆相同（三份內建 spec、每種運算各一欄、48 組隨機 spec，隨機的 47 組裡 40 組 ring 有輸出、43 組 table 有內容、6 組塞滿；「17 組有 overflow 計數」是錯的統計，算的是任何一筆的計數欄位大於 0，步驟 3 改正，見下）；故意改壞通用程式 6 處都被抓到（`shr` 第一次沒抓到，加了每種運算各一欄的測試）；隨機測試找到一個真的差異（同一筆記錄兩個 `ring.seq`），改成 spec 規則「`ring.seq` 最多一欄」。筆電 7.0（容器）、Pi 6.18 只給 CAP_BPF＋CAP_NET_ADMIN 都通過；整合測試 `feature_spec.sh` 通過。
- 成本（Pi 4、1000 MHz、CAP_BPF）：perpacket＋firstn＋timewindow 的 eBPF 每個封包手寫 2.3 µs、通用程式 11.7–11.8 µs（約 5 倍）；載入手寫 1.8 s、通用程式 4.3 s；verifier 處理 178,053 對 349,289 條。直譯的額外成本（每條指令一次 callback、暫存器和指令都在記憶體）是 A 要比的基準。真的流量見 `tests/features/builtin/README.md`（batch SPa、SPu）。
- setting：`[[features]]` 的 `spec`（`config.feature_specs`）；run 載入、編譯後交給 `CoreProgram::attach`，輸出的 map 交給讀取端（`runtime::SpecOutput`）；doctor 檢查並印出補完的結果；`features test` 接受 spec。

**步驟 3：產生專用指令（A）**（2026-12-13，開發者「可以繼續做並實驗最後給我結果」；優先序「先保證封包處理速度，再來才是記憶體」）〔已實作，run 用 A〕：
- 做法選擇（調查在 `research/literature/ebpf-codegen/`）：A 有兩條路：產生原始碼在 gateway 上用 clang/LLVM 編（A1，BCC、Cilium 早期的做法，要上百 MB 的工具鏈，兩者後來都往預先編好的方向走），或 wnc-gw 自己直接產生 eBPF 指令（A2，libpcap、Cloudflare cbpfc 為了拿掉 clang 改成這樣）。選 A2：Pi／OpenWrt 不放編譯器、改 JSON 就生效、不連 GPL 的東西。
- 接到 core 程式：用 tail call，不用 freplace（freplace 的 ctx 參數要 kernel 的 vmlinux BTF 判斷，Pi 沒有；§6 的規則是 core 不依賴 BTF）。有特徵的那份 core 多一個入口 `wnc_gw_after_specs`（core 的其餘部分）和 `SPEC_PROGS`（program array）；`.rodata` 的 `SPEC_TAIL` 打開時，core 先解析封包（IPv4 header 沒有 option 時直接讀封包，否則照原本用 helper）放進 `__sk_buff.cb`，tail call 產生的程式，它最後 tail call 回 `wnc_gw_after_specs`。沒有 spec 的 core 程式和之前相同。產生的程式用 core 程式的 map（B 的同一組 slot），讀取端不變。
- 產生（`src/features/spec/codegen.rs`）：從 B 的指令產生（同一個 compile），每個暫存器一個 stack slot，偏移、大小、map 都是常數。產生時就知道值在不在的不產生檢查；其他（state、除法、位移、l4.hdr_len）用 r7 的一個位元。最佳化：常數折疊、常數當立即值、同一個運算式只算一次（CSE，暫存器變成別名，被覆寫前才複製）、比較和邏輯運算與「全部都在」的 `case` 不用分支（用分支時每條路徑各有常數，verifier 每種組合都走一遍）、r7 在路徑合併處經過 per-CPU 記憶體（同樣理由）、刪掉到不了的指令（verifier 拒絕死碼）。載入：`kernel/bpf/raw.rs` 用 `BPF_PROG_LOAD` 直接載指令（新增一處 unsafe：回傳的 fd 包成 `OwnedFd`）。
- 最佳化的依據（筆電 `test_run`，同一個 TCP 封包）：第一版 A 三個一起 1,019 ns、手寫 522 ns（2 倍）；拆開量：perpacket 拿掉 `proto_code`（5 個條件的 `case`）從 574 降到 377 ns，這一個運算式約 200 ns，原因是同樣的值重算（`ip.proto` 讀 6 次、`proto == 6` 算 4 次）、常數先存進 stack 再讀；加上常數折疊、立即值、CSE 後三個一起 768 ns。
- 也改了 compile（A、B 都受益）：好幾份 spec 有相同的 state（kind、key、when、大小都一樣，不讀別的 state）時只算一次、共用一個 map，放在所有 spec 之前，各 spec 保留那些暫存器（`CLEAR` 的 imm）。perpacket 和 timewindow 的 `src_gap` 就是這樣，等於手寫內建共用 `LAST`。
- 驗證（只給 CAP_BPF＋CAP_NET_ADMIN：筆電容器、Pi 6.18）：同一套 oracle 對 A 和 B 都跑（`ENGINES`）；隨機測試 300 組 ×3 次（不同版本）全部相同。隨機測試抓到兩個最佳化的錯（寫入目的地也是運算元時，別名和常數被清掉後才讀），已改並加成固定測試。故意改壞產生器 10 處：7 處被抓到，2 處是等價的（改了結果不變），1 處（overflow 計數的位移）沒抓到 → 查出隨機產生器永遠把第一個值欄位當計數、而且真的 overflow 的只有 48 組裡 4 組（原本的統計算錯）；改成隨機挑計數欄位、有 overflow 的 table 只給 1–3 筆，現在 48 組裡 19 組真的 overflow，這個突變也抓到了，另加固定測試 `OVERFLOW_IN_SECOND_FIELD`。verifier 處理的指令數（產生的程式，300 組隨機 spec）：最初最大 763,353（接近 100 萬的上限），r7 經過記憶體後 250,794，比較不用分支後中位數 988、最大 38,483。
- 成本（`BPF_PROG_TEST_RUN`，同一個沒被信任的 TCP 封包；perpacket＋firstn＋timewindow）：

  | | 手寫內建 | B 直譯 | A 產生 |
  |---|---|---|---|
  | 筆電 eBPF 每封包 | 527 ns | 3,085 ns | 812 ns |
  | Pi 1000 MHz（兩輪） | 2.43／2.26 µs | 11.6／11.7 µs | 2.33／2.20 µs |
  | Pi perpacket／firstn／timewindow 單獨 | 1.26–1.32／0.52／1.12 µs | 5.1–5.2／2.0／4.9 µs | 1.34–1.37／0.60／1.14–1.22 µs |

  真的流量（Pi，整台 CPU 每封包，P3 − B3，2 輪平均；`tests/features/builtin/README.md`）：A 有信任 −2.7…+2.2 µs、沒有信任 +0.3…+2.0 µs，能撐的流量大多和手寫相同；B（較早的版本）有信任 +7.1…+20.4、沒有信任 +11.3…+17.4，四種情境都只撐 50 kpps。

  Pi 上 A 和手寫一樣快（三個一起時略快：共用 state）；筆電上 A 是手寫的 1.5 倍，其中約 110 ns 是固定的（兩次 tail call、交接），筆電的差在 Pi 上看不到（推測和 CPU 的間接跳躍成本有關，沒有量）。載入（Pi）：手寫 1.7 s，A 5.2 s（core 36 萬條＋產生的 2,356 條），B 4.2 s。
- Pi 上的 verifier 會走過 `.rodata` 關掉的程式碼（〔已驗證〕，影響 §25）：只開 firstn 時 core 的 verifier 處理 179,766 條、開三個 178,923 條（root 時 1,548 和 5,242，筆電 CAP_BPF 時 2,187 和 6,208）；JIT 後的大小和 root 相同（5,344 對 5,312 bytes），所以沒開的程式碼最後還是被拿掉、不會執行，只是載入時間不會因為關掉而變短。原因推測是沒有 CAP_PERFMON 時 kernel 為了 Spectre v1 也檢查不會走的分支（沒查原始碼）。A 的載入因此包含 B 直譯器的程式碼（關著）和 core 的第二個入口。
- **B 移除**（2026-12-13，和 §25 一起）：`spec_vm.rs`、`SpecEngine`、`.rodata` 的 `SPEC_PROGRAM` 都刪掉（最後的版本在 commit `0425683`），`features test` 改成載入 core 和產生的程式試跑。有特徵的 core 只多 A 的交接，不再需要 `-Ctarget-cpu=v3`（原本為了內建特徵的 atomic），v3 引起的 IPv6 位址權宜寫法也拿掉，和沒有特徵的 core 只差 `hand_over` 和第二個入口。移除後（Pi 1000 MHz、CAP_BPF）：3 份 spec 載入 5.2 s → **0.24 s**（core 的 verifier 處理 360,231 → 3,403 條：不再有關著的 B 和內建特徵讓 verifier 走過），eBPF 每封包 2.17–2.23 µs（不變）；Pi 上的 spec 特權測試 12 個 7 秒跑完（之前約 8 分鐘）；筆電沒有特徵的 core 仍是 verified 1,323、JIT 3,101 bytes（和加特徵之前相同）。
- 審查（2026-12-13，subagent 讀程式、補刁鑽設定的測試，`src/features/spec/tests/edge.rs`、`src/datapath/ingress/tests/spec_edge.rs`）找到 8 個問題，都已修；改之前用測試確認過的：(3) 產生的程式超過 32,767 條時跳躍位移被截斷（單元測試看到落點錯）→ 回報錯誤；(4) 指令上限差一；(5) 位址放進 ipv6 欄位到 compile 才擋、訊息錯 → spec 檢查擋；(7) overflow 常數比欄位寬被默默截斷 → 報錯；用修之前的程式跑特權測試確認的：(1) 位址放進 big-endian u32 欄位，A 寫出 `2.1.0.10`、模型 `10.0.1.2` → 位址照封包的順序，spec 拒絕 `endian: big`；(2) TCP data offset 0 時模型送一筆 `bytes.l4` 全 0、eBPF 不送 → 照模型送出；(6) ring 滿時本來就不會產生記錄的封包被算進 drops → 跟 ring 要空間之前先檢查 header 和封包長度；(8) `entries` 40 億時 kernel 回 E2BIG（測過），而 run 原本會因此整個不掛 core、trust 跟著沒了 → spec 加上限（`entries` 2^24、ring 2^30），run 在帶 spec 的 core 掛不上時記 ERROR、改掛沒有 spec 的 core（這條退路沒有測試觸發得到，靠讀程式）。

**步驟 4：`record` 和 `connection` 模式**（2026-12-24，開發者「可以一次做完」「一定要先寫好測試確定不會出問題」）〔已實作〕：
- 目的：剩下四種特徵（ladder、window、flowend、connend）也能寫成 spec。前三種共用一個機制：每個 key 一筆開著的紀錄，封包更新它，規則決定何時送出（`record`）。用法在 `docs/feature-spec.md` §11、§12。
- `connend` 的 TCP 狀態機不做成通用描述，直接內建（`connection`）：由手寫的 connend 改成第三份 ELF（`gw-ebpf/src/conn.rs`，每個 Zeek 版本一個入口），有 connection spec 才載入，接在產生的程式後面。spec 只能挑欄位。
- 多顆 CPU：`record` 的 map value 開頭是 `bpf_spin_lock`，一筆的更新、規則、複製都在鎖裡，ring 輸出在鎖外。kernel 要求 map 帶 BTF 說明鎖的位置，aya 沒有公開 API，所以 `kernel/bpf/raw.rs` 自己做最小的 BTF 並建 map（多兩處 unsafe：回傳的 fd 包成 `OwnedFd`）。另一個選擇是每顆 CPU 各一筆，但「每 N 個封包一個窗」就不是全部封包的 N 個。鎖的成本（只有鎖和 20 欄更新的小程式，Pi 1000 MHz）：185 → 385 ns。
- 刪除的競爭：一顆 CPU 查到紀錄、等鎖的時候，另一顆可能把它刪掉，kernel 還可能馬上把那塊記憶體給別的 key。第一版因此讓 80,000 個封包漏掉 1,600–3,600 個而且沒有計數。現在 value 多存狀態 3（正要刪除）和 key，拿到鎖之後核對，不符就重找，最多 4 次；還是不行就計入 G016 的計數。測試量到 80,000 個裡 5 個，全部有計數。
- verifier：暫存器放 stack 時，`flowend` 一份要處理 719,454 條，`window`＋`flowend` 超過 100 萬條被拒。有 record 時暫存器改放 per-CPU map（verifier 不追蹤裡面的值）：`flowend` 7,190 條，三份一起 15,510 條。沒有 record 的程式不變。
- 和手寫的差別：connection 沒有鎖（和手寫版相同），兩個方向同時在兩顆 CPU 上處理時計數可能少算；其他差別（key 用真的 protocol、`min` 沒有值時是 null、時間倒退）列在 `tests/features/spec_align/README.md`。
- 限制：user space 掃描刪除到期紀錄和封包更新之間有很短的空檔；`reset` 之後保留的 `carry` 欄位會隨到期消失；沒有 `expire` 的 flow 會佔滿 map（G016）；wnc-gw 停止時開著的紀錄不輸出。
- 過期（2026-12-24，開發者同意兩級做法）〔已實作〕：`ladder`、`flowend` 原本沒有 `expire`，重播 C17_Portscan 時 65,536 筆全滿。現在只有 1 個封包的 flow 閒置 5 秒、其他 120 秒就刪。只用 120 秒的話，每秒約 550 條新 flow 就會滿；兩級對只有 1 個封包的掃描約可承受每秒 13,000 條（65,536 ÷ 5，計算值）。新增 `expire_send`（到期時要不要送出），記在 status 的上半 16 位元，map 大小不變。
  - 代價：第 2 個封包晚於 5 秒才到的 flow，第 1 個封包不會算進去；閒置超過 120 秒的 `flowend` 會忘記原本的方向（CICFlowMeter 會保留）。所以 `hand.sh` 比對時拿掉過期設定，結果和之前相同。
  - 每秒 5,000 條新 flow、20 秒（`tests/integration/scenarios/feature_scan.sh`，Docker 和 Pi 1600–1800 MHz，netns）：有過期時沒有 G016；拿掉就有。Pi 上 wnc-gw 這 20 秒的 CPU 是 1.46 秒，沒有過期設定是 0.14 秒，兩個特徵合計多約 6.6% 的一顆 CPU（`/proc/<pid>/stat`，各一次）。
  - 成本（Pi 1000 MHz）：每個封包 `ladder` +40／+88 ns、`flowend` +85／−28 ns（在誤差內），`BPF_PROG_TEST_RUN`，同一次執行交錯量兩輪。map 有 64,000 筆、每秒掃描一次時，wnc-gw 用一顆 CPU 的 6.4%（ladder）、8.7%（flowend），空的 map 是 0.12%（schedstat，15 秒，一輪）。把 `interval` 調長可以省 CPU，但一個封包的 flow 也會晚點才刪，能承受的掃描速度跟著變低。
- 同時修掉一個原本就有的編譯器 bug：`let` 只是 state 的別名時，`let` 不再用到就把 state 的暫存器一起釋放，後面讀到別的值（隨機測試 200 組時發現）。範例沒有這種寫法。修正後隨機 1,000 組全部和模型一致。
- 驗證〔已驗證〕：
  - 參考模型（`model.rs`）和產生的 eBPF 逐筆相同：每種更新方式×寬度、規則順序、到期精確到 1 ns、map 滿、ring 滿、多顆 CPU、隨機 spec 筆電 600 組、Pi 400 組。都只給 CAP_BPF＋CAP_NET_ADMIN。
  - 故意改壞產生器 6 處，全部被抓到。
  - 和手寫程式逐筆比對：connend 520,455 筆 0 筆不同（IoT-23 6 個場景×3 個 Zeek 版本）；window、ladder 全部相同；flowend 只有封包時間倒退的 61 條不同（約 58,000 條裡）。
  - `run` 的整合測試 `tests/integration/scenarios/feature_records.sh`：四種一起跑、到期、G016。
- 載入（Pi 6.18、只有兩個 cap）：ladder 52 ms、window 40、flowend 88、connend 324。
- 成本（`BPF_PROG_TEST_RUN`，Pi 1000 MHz，每個封包，含核心程式的 0.26 µs）：ladder 0.96 µs、window 1.78、flowend 1.82、connend 0.98，四種一起 4.93。
- 真的流量（batch RCa，數字在 `tests/features/builtin/README.md`）：和手寫程式比，整台 Pi 每封包 ladder +0.1…+0.5 µs、connend −0.2…+0.1、window +1.2…+2.3、flowend +1.9…+3.3。window、flowend 多出的部分只有鎖的約 0.2 µs 量過，其餘原因沒有拆開量。window 是否改做法由開發者決定。

**還沒做**：一份 spec 帶好幾個輸出（flowend 的 ended／open／lost 共用一份狀態）；counter 模式（`flowend_lost` 這種固定幾個計數）；hook 不同時哪些欄位不能用（XDP 沒有 skb）；ring 塞不下時的模擬。

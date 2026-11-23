# slide_implement.md — Security Gateway 專案進度（2026-11-23）

> 投影片的規格：每一頁放什麼、數據從哪個檔案來、講稿要講什麼。
> 與 `src/main.typ` 同步；兩者不一致時以 `main.typ` 為準。講稿：`逐字稿.md`；草稿：`user_draft.md`。
> 頁碼一律是投影片右下角顯示的頁碼（封面、章節頁、Q&A 不編號）。
> 「當場講」「補充」的內容不印到投影片上。

---

## 0. 這次報告的定位

- 日期 2026-11-23。對象：計畫方（公司）和老師。
- 草稿：「這段時間新增的功能（ct mark、tc）與實驗數據，目前的 eBPF 算特徵的程式也可以稍微說明」。
- 上一次的專案報告是 11/09（專案介紹 & Demo）。11/13 是 group meeting 的論文報告（NetBeacon），和這次無關。
- 11/09 已經講過、這次不重講的：整體架構與 wnc-gw 的 subcommand、packet 怎麼走（SYN／FIN／RST 一律進 Suricata）、auto trust 的狀態機與 `[trust]` 參數、`when_unavailable`、`mode`／`protection`、`doctor`。需要時一句帶過。
- 11/09 講過、這次**要接上**的三件事（不接會被問）：
  1. 11/09 第 5 頁說「trust 用 ct mark，不用 5-tuple，因為 5-tuple 會被 port 重用或偽造的 packet 繞過」。這次 TC 的 trust map 就是 5-tuple，要說清楚 port 重用怎麼處理（第 4 頁）；偽造還沒處理，投影片上不講，被問到見第 4 頁補充。
  2. 11/09 第 2 頁說「eBPF 程式還沒寫，之後用來做 fast path」，現在已經做了（第 1–3 頁）。
  3. 11/09「下一步」說先接最小的 cloud 迴路、排在 eBPF 之前；11/14 改了順序（第 1 頁講稿要講原因）。
- 11/09 說「`mode` 的預設還沒決定」：11/15 開發者決定維持 `bridge`，第 2 頁講稿一句帶過。
- 11/21 起這次只講兩件事：ct mark 移到 TC 與相關的數據比較、自訂 eBPF 算特徵給 user space 用與設定檔（§10）。idle sweep 與長 connection、`tc` 的四個問題、hook 的三個位置、每個 hook 的 eBPF 成本都沒有投影片，內容在講稿補充；forwarding 要和 hook 的位置一起重新設計，eBPF 的順序（撤銷用的特徵 → forwarding → 給 AI 的特徵）**還沒設計**。

## 1. 查證結果（製作前）

對照的來源：`security_gateway/DECISIONS.md`（§1、§5、§17、§20、§22、§23）、`.claude/skills/gateway-architecture/references/decisions.md`（O13、O17）、`tests/ebpf/README.md`、`tests/cpu_alloc/README.md`（實驗 9–14）、`tests/trust_sim/README.md`、`tests/features/README.md`、`security_gateway/gw-ebpf/src/main.rs`、`gw-common/src/lib.rs`、`src/agent/idle.rs`、`src/features/derive.rs`、git log（11/05 之後）。

| 草稿的說法／要講的點 | 查證 | 結果與處理 |
|---|---|---|
| 「新增的功能（ct mark、tc）」 | ct mark 是 10/28 的做法，11/09 已經報告過；11/14 trust 搬到 TC（commit 1faa17d、11acc35），11/17 把 ct mark 拿回來當選項（9d1826a，`[trust] backend`） | **ct mark 不是新功能**。這次的新功能是「trust 搬到 TC 的 fast path」和「`[trust] backend = tc／ctmark` 二選一」。投影片照這個講法，ct mark 當成「上次的做法、現在是備用選項」 |
| 「目前的 eBPF 算特徵的程式」 | DECISIONS §23（11/18 開發者決定）：**wnc-gw 不預先提供特徵程式**；使用者自己寫 eBPF＋JSON definition，wnc-gw 檢查格式、載入、解碼。`tests/features/prog/` 是我們寫的**測試用**程式 | 投影片講「特徵框架」，不講成「我們算了哪些特徵」。範例用測試程式的 `flows.json`，並說明它是測試用的。11/20 決定範圍只講到「eBPF 算出特徵、user space 拿得到資料」，不講 user space 可以定義的運算（§8） |
| 特徵的成本 | `tests/cpu_alloc/README.md` 實驗 15、DECISIONS §23「讀取的成本」：Pi 上量過 feature program 每個 packet 多多少（三種 hook）和 user space 讀 map 的成本；**還沒量**的是 connection 多時一次讀要多久、讀的期間事件迴圈停住 | 11/21 起第 8 頁只講「特徵要多花多久」：第 9 頁六種範例在 Pi 上比只有 trust 轉送多多少（`tests/features/examples/pi/`，2026-11-21）；讀取的優化（實驗 15、DECISIONS §23）移到講稿補充最後「讀取特徵的成本與優化」，講稿標明限制（USB 2.0、測試程式比一般的多做事、估計的算法）和還沒量的部分 |
| TC 的 trust 單位 | `gw-ebpf/src/main.rs`：key 是 5-tuple（`FlowKey` 40 bytes），每個方向一筆；`TRUST_ENTRIES = 32768`（`gw-common/src/lib.rs`），所以最多 16,384 條 connection（單元測試第 16,385 條 `map "TRUST" is full`） | 和 11/09 的說法衝突，第 4 頁處理 |
| 交回 kernel 的 packet | `main.rs`：SYN／FIN／RST 交回、純 SYN（SYN 且沒有 ACK）刪掉兩個方向；routed 時 TTL ≤ 1 交回、減 TTL 修 checksum；bridge `bpf_redirect`，routed `bpf_redirect_neigh`；DECISIONS §17：廣播／多播、IPv4 分片也交回 | 和 DECISIONS 一致 |
| idle sweep | `src/agent/idle.rs`：TCP 600 s、UDP 120 s；DECISIONS §17：每 10 秒列一次 trust map | 一致 |
| 特徵的運算 | `src/features/derive.rs`：13 種運算 | 11/20 起這份報告不講 derived 和運算（只講到 eBPF 算出特徵、user space 拿得到資料），投影片和講稿都不放 |
| 實驗 13 的 U（不 trust、全部 inspection） | `tests/cpu_alloc/README.md`：U 被 Suricata 的 drop-flow 拉低（大幀、兩張網卡順序錯亂），**不能當成 inspection 的成本** | 投影片不放 U；不算「省了百分之幾」 |
| 套到 dataset 的「平均每個 packet 省多少」 | trust_sim 的 fast path 比例 × 實驗 13 bridge ips 50 kpps 的差：CIC-IDS2017 43.1% × −4.5 ≈ −1.9 µs、CICIoT2023 Benign 55.5% × −3.9 ≈ −2.2 µs | 算式核對過。這是推算，講稿要說「推算」，並註明假設一個 20 萬 packet 的 slice 能代表整個 dataset（沒有驗證） |
| 11/09 下一步的順序 | decisions.md O13：10/25 決定先接 cloud 迴路；**11/14 改成 eBPF 骨架 → trust 搬到 TC → 特徵（和 edge AI、cloud 一起）**。開發者：「算特徵給 user space 最後跟 edge ai, cloud ai 一起做」。代價：卸載成本（上傳 bytes、判定延遲）比較晚才量得到；先量 trust 省下的地端成本，對應論文主軸 | 第 1 頁講稿講 |
| 為什麼 TC 不能直接用 ct mark | decisions.md O17：TC 讀不到 ct mark（`__sk_buff` 沒有欄位；kfunc `bpf_skb_ct_lookup` 要 vmlinux BTF，Pi OS 沒有，而且是 GPL-only；conntrack 在 TC 之後才查） | 第 2 頁補充 |

沒放進這份報告的新東西（草稿沒提，被問到再講，寫在講稿的補充最後）：doctor／run 的每個訊息都有代碼、`wnc-gw explain`（3e61bd0）；設定只保留相關欄位（§21）；`wnc-gw trust` 改經 unix socket 請 `run` 寫 map。

## 2. 共通規則（照前幾次的回饋）

- 只放重點；說明句寫在講稿，不印在投影片上。圖裡只放節點名稱、箭頭上的短標籤、圖例。
- 先定義再放數據：表格的每個欄位、縮寫，在表格之前或同一頁講稿裡先定義，講稿也要寫。
- 只給比率不夠：直接標 µs／packet、kpps、多少個 packet。
- 技術名詞一律英文，全份統一（投影片、講稿都一樣）。沿用 11/09 的：

  | 用這個 | 不要寫成 |
  |---|---|
  | packet | 封包 |
  | connection（conntrack 的一條連線） | 連線、flow（Suricata 自己的名稱如 `flow-timeouts` 除外） |
  | trust、trusted、auto trust、revoke | 信任、自動信任、撤銷 |
  | TTL、alert、rule、verdict、inspection | 有效期、告警、規則、判決、檢查 |
  | ct mark、conntrack、netfilter、forward chain、`ids` chain、table | — |
  | edge AI、cloud | 邊緣 AI、雲端 |
  | scenario | 場景 |

  這次新增的：

  | 用這個 | 意思 | 不要寫成 |
  |---|---|---|
  | core eBPF program | wnc-gw 自己的 eBPF 程式，掛在兩個 port 的 TCX ingress 第一位 | 核心程式、主程式 |
  | TCX | TC 的新掛載方式（kernel 6.6+），可以排順序 | tc hook |
  | trust map | core eBPF program 查的 BPF hash map，key 是 5-tuple | 信任表 |
  | fast path | trusted packet 在 TC 直接 redirect 到另一個 port，不進 bridge、netfilter、conntrack | 快速路徑 |
  | redirect | `bpf_redirect`／`bpf_redirect_neigh` | 轉向 |
  | backend | `[trust] backend` 的值：`tc`、`ctmark` | 後端 |
  | next hop | routed 時下一跳的位址 | 下一跳 |
  | idle sweep | `tc` backend 每 10 秒刪掉閒置的 trust | 閒置清除 |
  | feature program | 使用者提供的 eBPF 程式（`[[features]]`） | 特徵程式 |
  | definition | 使用者提供的 JSON 定義檔 | 定義檔 |
  | hook | feature program 掛在哪（投影片只寫 hook、不列選項；現在有三個位置 `xdp`、`tc-ingress`、`tc-egress`，只在講稿補充最後一節，是暫時的做法） | 掛點 |
  | forwarding | 查 trust map、把 trusted packet 直接 redirect 到另一個 port 的那一段（fast path）；eBPF 順序裡的一個階段 | 轉送 |
  | 撤銷用的特徵 | 用來判斷要不要撤銷 trust 的特徵；要排在 forwarding 前面（還沒設計） | — |
  | 給 AI 的特徵 | 之後 edge AI、cloud 的模型要的特徵；排在 forwarding 後面（還沒設計） | — |

- 「tc」：指 backend 的值寫 `tc`（code 格式），指 kernel 的 Traffic Control 寫 TC。「ctmark」指 backend 的值（`ctmark`），講機制時寫 ct mark。
- setting 的值、子命令、檔名、helper 名稱用 code 格式。
- dataset 的 slice 一律帶 dataset 或 malware／設備名稱，例如 60-1 (Gafgyt)、Honeypot-5-1 (Amazon Echo)。
- 配色沿用 `template.typ` 的語意色：TC／XDP／eBPF = `c-stage1`、netfilter = `c-stage2`、Suricata 等 user space = `c-stage3`、cloud = `c-cloud`、LAN = `c-lan`、WAN = `c-wan`。**實作狀態用框線表示**：實線＝已實作、虛線＝還沒實作。
- 講稿標「**推算**」「**推論**」「**沒有量**」「**沒有查**」「**沒有找到**」「**還沒決定**」「**還沒找到**」「**還沒查**」「**還沒量**」的地方，講的時候要把這幾個字講出來。


## 3. 頁序

| 頁 | 標題 | 章節 |
|---|---|---|
| 封面 | Security Gateway 專案進度 | |
| 1 | 本次進度 | |
| — | 章節頁：trust 搬到 TC | ① |
| 2 | fast path：packet 怎麼走 | ① |
| 3 | 每個 trusted packet 省多少（Pi） | ① |
| — | 章節頁：`[trust] backend` | ② |
| 4 | `tc` 與 `ctmark` | ② |
| — | 章節頁：特徵 | ③ |
| 5 | 特徵框架 | ③ |
| 6 | eBPF 和 user space 怎麼溝通 | ③ |
| 7 | 設定檔與 definition | ③ |
| 8 | 載入前的檢查 | ③ |
| 9 | 主流 AI 要的特徵 | ③ |
| 10 | 特徵要多花多久 | ③ |
| — | ~~待決與下一步~~（已從投影片拿掉，內容在逐字稿補充「沒有投影片：待決與下一步」） | |
| Q&A | | |

投影片共 15 頁（封面、章節頁、Q&A 不編號），編號第 1–10 頁。沒有投影片、只在講稿補充的：第 10 頁之後的「待決與下一步」和最後的五節：「idle sweep 與長 connection、`tc` 的四個問題」「現在的三個 hook」「沒有投影片的新東西」「套到 dataset」「讀取特徵的成本與優化」（見第 4 節最後）。

## 4. 每頁規格

### 封面

- title：`Security Gateway 專案進度`；date：`2026-11-23`。
- 當場講：今天報告 11/09 之後的進度，兩件事：trust 從 netfilter 搬到 TC（包括 trust 的兩種 backend 和數據比較），和 eBPF 的特徵框架（自訂 eBPF 算特徵給 user space 用，和設定檔）。

### 第 1 頁　本次進度

**投影片**
- 整頁：架構圖，改自 11/09 第 2 頁（`../20261109_security_gateway_專案介紹_Demo/src/main.typ` 的架構圖），只改這幾處：
  - 兩個 port 的 TCX ingress 上的「core eBPF program」變成實線（已實作），框裡只寫名稱；箭頭標 `fast path`，直接連到另一個 port。
  - 「feature program」實線，框裡只寫名稱；它到 wnc-gw 的箭頭實線（wnc-gw 讀 map）。
  - core eBPF program 和 feature program 用 `c-stage1` 綠色細線外框包在一起，兩框中間標綠色粗體「eBPF」（fletcher `node(enclose: (<core>, <feat>), snap: -1)`）。
  - netfilter 的框裡只寫名稱。
  - wnc-gw 的兩條 trust 箭頭標明 backend：到 core eBPF program 的標「trust（`tc`）」，到 netfilter 的標「trust（`ctmark`）」。
  - edge AI、cloud 照舊虛線；wnc-gw 和它們之間的雙向箭頭虛線，都標「特徵」。core eBPF program 到 netfilter 的箭頭不標字。

**當場講**
這頁是現在的架構，實線是已經做好的，虛線還沒做。packet 從 LAN 或 WAN 進來，先經過 wnc-gw 在兩個 port 的 TC 掛的 eBPF 程式，我們叫 core eBPF program。已經 trust 的 connection，packet 在這裡就直接送到另一個 port，這就是 fast path；其他 packet 交回 kernel，經過 netfilter 送 Suricata 做 inspection。trust 有兩種 backend，在設定檔選一種：`tc` 時 wnc-gw 把 trust 寫進 core eBPF program 的 trust map，`ctmark` 時寫進 conntrack 的 ct mark、由 netfilter 放行，圖上兩條 trust 箭頭就是這兩種。下面是特徵：使用者自己寫 eBPF 程式算特徵，我們叫 feature program，它和 core eBPF program 一樣是掛在 port 上的 eBPF，所以圖上用一個外框包在一起；wnc-gw 負責載入、讀資料。把特徵送到 edge AI 和 cloud 還沒做，所以是虛線。今天就講這兩部分：trust 搬到 TC 和數據比較，以及特徵框架。

**補充**
- 這兩週的日期：11/14 core eBPF program、trust 搬到 TC；11/14 idle sweep、`routed` 的 next hop；11/17 `[trust] backend = tc／ctmark`；11/18–19 特徵框架（`[[features]]`）；11/20 稽核實驗資料（`tests/ANOMALIES.md`）、Docker 確認 `tc` 的四個問題（講稿補充最後一節）。
- wnc-gw 和 cloud 之間的虛線雙向箭頭（還沒做，標「特徵」）：往 cloud 送特徵；cloud 回 trust、block、observe 三種動作之一（11/09 講過，圖上不標回來的方向）。
- core eBPF program 到 netfilter 的箭頭（圖上沒有標）：交回 kernel 的 packet，回傳值是 `TCX_NEXT`。
- 被問「為什麼先做 eBPF、不是先接 cloud」（11/09 說先接 cloud 迴路）：研究主軸是用 trust 節省資源，trust 搬到 TC 之後才量得到真正省下的地端成本；算特徵最後和 edge AI、cloud 一起做，代價是送 cloud 的成本要比較晚才量得到。
- 順序的決定：decisions.md O13（10/25 決定先接 cloud 迴路；11/14 改順序）。
- core eBPF program 用 Rust（aya-ebpf），授權 `Dual MIT/GPL`，嵌在 wnc-gw 裡，不 pin：wnc-gw 結束或被 `kill -9` 時 kernel 自動卸下（Pi 驗過）。排在 TCX 第一位；run 每 10 秒確認還在第一位，被別的程式插隊就 warning（D002、D003），doctor 會列出 port 上別人的 TCX 程式（D006）。
- 為什麼 fast path 在 TC 不在 XDP：XDP 只有 ingress、有些硬體不支援；Pi 4 的 `bcmgenet` 和常見的 USB 網卡都沒有 native XDP。XDP 只留給 feature program（看得到 GRO 合併前的原始 frame）（DECISIONS §17）。
- 掛 core eBPF program 本身的成本（Pi、veth、10 kpps，步驟 A3）：進 TCX 約 0.52 µs／packet，這個數字穩定；加上解析 header、查一次 trust map，整支約 1.0 µs／packet，每個 packet 都要付（沒有 trust 的 packet 約多 2%），但這是 5 輪的平均，單輪是 0.2–2.1 µs，整台 CPU 的雜訊比兩個版本的差還大（`tests/ANOMALIES.md` ebpf-A3-2）。

### 章節頁　trust 搬到 TC

### 第 2 頁　fast path：packet 怎麼走

**投影片**
- 一張 packet 路徑圖（左到右）：port A 的 TCX ingress → core eBPF program →
  - 查到 trust map（而且不是 SYN／FIN／RST）→ `redirect` → port B（綠色，標 `fast path`）
  - 其他 → `TCX_NEXT` → bridge／routing → netfilter → Suricata（11/09 的路徑，灰色或淡色）；箭頭標「沒 trust、SYN／FIN／RST：`TCX_NEXT`」
  - core eBPF program 和 trust map 之間一條雙向箭頭，標「查詢／純 SYN 刪除」
  - fast path 箭頭下方、靠 port B 一行灰色小字：「`routed`：TTL −1、修 checksum」
- 不放表格；圖放大到填滿這頁。

**當場講**
packet 從一個 port 進來，在 TC 先經過 core eBPF program。它用 5-tuple 查 trust map，查到就直接 redirect 到另一個 port，不經過 bridge、netfilter 和 conntrack，也不進 Suricata。SYN、FIN、RST、分片和廣播、多播 packet 照樣交回 kernel，走 11/09 講的那條路：SYN／FIN／RST 一律進 Suricata；看到純 SYN，也就是同一個 5-tuple 有新的 connection，就把兩個方向的 trust 刪掉。
`bridge` 直接 redirect；`routed` 要自己把 TTL 減 1、修 IPv4 checksum。wnc-gw 在 trust 的時候先查好每個方向的 next hop 寫進 map，kernel 就不用每個 packet 查路由；路由一有變動就先不用 next hop，改回每個 packet 查。

**補充**
- 圖上沒有標的：分片、廣播／多播也交回 kernel；netfilter 裡是 forward chain → `ids` chain；純 SYN 會刪掉兩個方向的 trust（trust map 的雙向箭頭）。redirect 用的 helper：`bridge` 用 `bpf_redirect`；`routed` 用 `bpf_redirect_neigh`＋next hop，TTL ≤ 1 交回 kernel。
- 為什麼不能在 TC 直接看 ct mark：TC 執行的時候 conntrack 還沒查表；`__sk_buff` 沒有 ct mark 的欄位；kfunc `bpf_skb_ct_lookup` 要 vmlinux BTF（Pi OS 沒有），而且只給 GPL 程式（我們之後可能閉源）。所以 fast path 一定要自己的 map（decisions.md O17）。
- trust map：BPF hash map，32,768 筆，每個方向一筆，所以最多 16,384 條 connection；滿的時候 `trust add` 回錯誤、不會留半筆。value 是 packet 數、bytes、最後時間、方向、next hop，另外預留 TCP 序號的欄位（第 5 頁）。
- 誰寫 trust map：auto trust（每 5 秒讀 conntrack，條件和 11/09 一樣）和 `wnc-gw trust add／del`（經 `/run/wnc-gw/control.sock` 請 `run` 寫，只收 root 或 run 的帳號）。寫一筆 2.8 µs，ctnetlink 設 ct mark 一筆 14.5 µs（E2；這是不批次的比較，批次時 ctnetlink 一筆 2.4 µs；各跑 1 次）。
- next hop 的安全：訂閱 kernel 的路由變更，任何變更都讓所有 next hop 失效（kernel 端改回每個 packet 查路由），路由安靜 10 秒後才重新填；持續變動 60 秒記 WARN D007。Docker：每 0.5 秒改一次路由持續 70 秒，999／999 個都在 TC 送出。沒有排除的：路由改變到 wnc-gw 收到通知的幾 ms 內仍用舊的 next hop。
- next hop 省多少（Pi 實體網卡、120 kpps，實驗 10、12）：`routed` 的 trusted packet 9.16 → 8.28 µs；`bridge` 7.79 µs。
- `mode` 的預設：11/15 開發者決定維持 `bridge`（部署透明）。有 fast path 之後 trusted packet `bridge` 比 `routed` 少約 0.5 µs，沒 trust 的 packet `routed` 少 3.1–3.9 µs（實驗 10、12，Pi）。
- 驗證：Docker（`routed`，只測 IPv4 TCP、UDP）、Pi（`bridge`、`routed`，含 IPv6 TCP）上，trust 期間 forward chain 的 counter 停住、`trust del` 後恢復，160／160 個都收到；Pi `bridge` 的 TCP 多 2 個 IPv6 多播 packet，交回 kernel；port 重用時 trust 被刪（`tests/ebpf/README.md`）。

### 第 3 頁　每個 trusted packet 省多少（Pi）

**投影片**
- 一行條件（小字）：Pi 4、1000 MHz、實體網卡、`ips`、50 kpps；整台 Pi 的 CPU 時間 ÷ packet 數（µs／packet）；2 輪平均。
- 表（實驗 13，C → T）：

  | slice | `bridge` ct mark → TC | `routed` ct mark → TC |
  |---|---|---|
  | IoT-23 60-1 (Gafgyt) | 14.2 → 8.8（−38%） | 11.1 → 9.2（−17%） |
  | IoT-23 Honeypot-5-1 (Amazon Echo) | 30.5 → 24.7（−19%） | 29.4 → 25.2（−14%） |
  | CIC-IDS2017 Benign | 30.8 → 26.4（−15%） | 28.6 → 26.9（−6%） |
  | CIC-IDS2017 FTP-Patator | 30.1 → 22.6（−25%） | 27.2 → 23.2（−15%） |
  | CIC-DDoS2019 Benign | 29.5 → 26.6（−10%） | 27.3 → 25.3（−7%） |
  | CICIoT2023 Benign | 29.6 → 25.7（−13%） | 27.3 → 29.5（**+8%**） |

- 表下一行：throughput（全部 trusted、丟包 ≤ 0.1%，`bridge`）：ct mark 50–80 → TC 50–197 kpps。

**當場講**
先說資料怎麼選。我們從四個 dataset 切出很多段、每段 20 萬個 packet 的 slice：CIC 的攻擊取攻擊發生的時段，Benign 取沒有攻擊的時段，再依流量型態歸類，同一類只留一個。這頁再從裡面挑模擬時會被 trust 比例高的 6 個，因為攻擊為主的流量幾乎不會被 trust，兩種做法量起來沒有差別。所以挑的依據是「會被 trust 的流量多」，不是良性或惡意；表上 Benign 多，是因為背景流量最容易被 trust。
再說怎麼量。每個 slice 先完整送一次暖身，讓 connection 都進 conntrack；接著把全部 connection 都 trust，ct mark 的做法用 conntrack 一次設好 mark，TC 的做法用 `wnc-gw trust add`；之後只送 trust 後會走 fast path 的 packet，拿掉 SYN、FIN、RST、多播、分片，每段實際送 10 到 20 萬個。所以量到的是 trust 之後、每個 trusted packet 的成本，不含 trust 之前送 inspection 的那段。
這張表是每個 trusted packet，整台 Pi 用掉多少 CPU 時間，單位 µs，不是延遲。實驗在 Pi 的實體網卡上做，筆電從兩張網卡以每秒 5 萬個 packet 重播；兩欄是兩種 `mode`，每格是 ct mark 的做法到 TC 的做法。
結果：括號是 TC 比 ct mark 省了幾 %。`bridge` 下 6 個 slice TC 都比較省，每個 packet 少 10% 到 38%，也就是 2.9 到 7.5 µs。`routed` 少得比較少，6% 到 17%，1.7 到 4.2 µs，因為 ct mark 在 `routed` 本來就比較便宜，沒有 bridge 和 `br_netfilter`。只有一個例外：`routed` 的 CICIoT2023 Benign，TC 反而貴 8%，2.3 µs；多出來的不在轉送路徑上，是另外的背景 task 的 CPU，是哪個 task **還沒查**。
最下面是 throughput，也就是全部 connection 都 trust 的時候，丟掉的 packet 不超過 0.1% 的最高速率，單位是每秒幾千個 packet，不是 bits：ct mark 大多是每秒 8 萬個，TC 多數 slice 更高，掃到 19.7 萬個都還沒丟，那是我們掃描的上限。但不是每個 slice 都比較高：CIC-IDS2017 Benign 兩種都是 8 萬，CIC-DDoS2019 Benign 的 TC 有一輪只有 5 萬。這裡的丟包發生在 Pi 的 USB 網卡，是測試平台的限制，不代表正式設備。

**補充**
- slice：每個 20 萬個 packet（`../tests/ids_throughput/` 實驗 5 的 slice）。60-1 (Gafgyt) 是一條 UDP connection 佔大部分、小 packet；Honeypot-5-1 (Amazon Echo) 是 TLS 下載；CIC-IDS2017 Benign 是辦公室背景流量，443 為主；FTP-Patator 是大 packet，但超過 1,514 B 的幀送不出去，實際送出 74.6%、平均 659 B；CIC-DDoS2019、CICIoT2023 Benign 是背景流量，CICIoT2023 Benign 實際送出的平均 201 B（`tests/ANOMALIES.md` cpu14-4）。怎麼挑的分兩步：(1) 實驗 5（10/31，`tests/ids_throughput/README.md`）切候選：CIC-IDS2017、CIC-DDoS2019 每種攻擊從「label 的 start ts 的 0.5% 分位」開始取 20 萬個 packet（含同時段的背景流量），Benign 取沒有攻擊的時段（CIC-IDS2017 Monday 14:00 UTC 起、CIC-DDoS2019 01-12 13:20 UTC 起）；CICIoT2023 取檔案開頭 20 萬個；IoT-23 的 60-1、Honeypot-5-1 沿用實驗 2 的 slice；71 個候選依流量型態歸類、同一類只量一個，留 41 個。(2) 實驗 13 從裡面挑 trust_sim 模擬時 trust 比例高的 7 個（攻擊為主的 slice 幾乎不 trust，兩種做法沒有差別），再拿掉 DNS Spoofing（下一點），剩 6 個。connection 數 31–8,362 條。
- 沒放在表上的第 7 個 slice：實驗 13 原本還有 CICIoT2023 DNS Spoofing（`bridge` 28.3 → 25.7、`routed` 26.4 → 25.8）。拿掉是因為不是對等比較：這個 slice 的 pcap 檔頭 snaplen 是 1500，有 29,018 個幀被截斷；ct mark 的路徑（kernel）把它們丟掉，丟 20.88%，TC 的 fast path 照樣轉送，兩邊送出去的 packet 不一樣（`tests/ANOMALIES.md` cpu14-3，驗證過）。kernel 是在哪裡丟的**還沒驗證**。
- 兩種做法：C 是 eBPF 之前的 wnc-gw（commit `16137e0`），暖身之後用 `conntrack -U` 一次把所有 connection 設 mark；T 是現在的 wnc-gw，暖身之後 `wnc-gw trust add` 逐條 trust，`routed` 等每條都有 next hop 才開始量。
- 為什麼各 slice 的絕對值差很多（60-1 只有 8.8，其他 22–27）：packet 大小、connection 數不同，wnc-gw 本身也可能有固定成本（下下一點，只在一個 slice 量過），**沒有拆開量**。
- 「50 kpps」是設定的重播速率：量測窗含重播後的 `sleep 2` 和 ssh 快照，流量只佔窗的一部分，實際收到的速率比設定的低，和速率無關的 CPU 被放大約 1.5 倍。兩種做法都有的背景相減後抵銷；但 T 在 connection 多的 slice 多了 wnc-gw 的固定成本（下一點），這一項也被放大，所以那些 slice TC 省的量可能被少算（`tests/ANOMALIES.md` cpu14-8）。
- wnc-gw 的固定成本：只在 CICIoT2023 Benign（8,360 條 connection）量過：trust 之後 wnc-gw 程序一直用約 130 ms／s（一顆 core 的 13%），沒有流量時也一樣，`bridge`、`routed` 兩種 `mode` 都量到 130–160 ms／s；換成每個 packet 約 3.6–4.1 µs（**推算**：130 ms／s ÷ 窗內實際速率約 3.2–3.6 萬 pps，不是 5 萬，見上一點）。其他 slice connection 比較少，固定成本和 connection 數的關係**沒有量**。是哪一段程式**沒有查**（idle sweep 每 10 秒讀整個 trust map、next hop、control socket 都有可能）。
- 例外（`routed` 的 CICIoT2023 Benign）：查過的：99.96% 的 packet 都有 redirect、Suricata 的 CPU 是 0、沒有 IPv6。多出來的不在 CPU1 的網卡中斷（原本以為在那裡），是 CPU2、CPU3 上和速率無關、隨 trust connection 數增加的背景 task CPU（驗證過）；轉送路徑（CPU0＋1）上 TC 仍比較省。是哪個 task **還沒查**（`tests/ANOMALIES.md` cpu13-1、cpu13-2、cpu14-1）：wnc-gw 在兩種 `mode` 都用 130–160 ms／s，解釋不了 `routed` 比 `bridge` 多的部分，是不是 wnc-gw 自己**還沒驗證**。它是 connection 最多（8,360）、實際送出平均 packet 最小（201 B）的 slice。Pi 的 `perf_event_paranoid=4`，沒有用 perf。
- `ids` 的結果和 `ips` 幾乎一樣（trusted packet 兩種做法都不送 Suricata），所以只放 `ips`。完整的表在 `tests/cpu_alloc/README.md` 實驗 13。
- throughput（`bridge` ips，兩輪）：60-1 80 → 180、Honeypot-5-1 50–80 → 127 以上、CIC-IDS2017 Benign 80 → 80、FTP-Patator 80 → 193 以上、CIC-DDoS2019 Benign 80 → 50–80、CICIoT2023 Benign 80 → 100。CIC-IDS2017 Benign 兩種做法都是 80，CIC-DDoS2019 Benign 的 TC 只有 50–80；TC 在 100 kpps 丟 0.1% 以上：丟在 Pi 的 USB 網卡 eth1 的收包 backlog，更深的原因**還沒驗證**。ct mark 的 80 kpps 上限也是同一個機制，所以這裡的 throughput 代表測試平台（USB 網卡）的限制，不是正式設備，也不是 trust 機制本身的上限（`tests/ANOMALIES.md` cpu13-3）。throughput 的 0.1% 實際約 0.05%：腳本把 USB 側的 backlog drop 算了兩次；修正後實驗 13 的 throughput 都不變（cpu13-4）。
- 先前只用 60-1 一個 slice 的 bench（E1，11/14）：TC 比 ct mark 少 5–6 µs、IRQ 搬到 CPU1 時 throughput 80 → 150 kpps，和這張表的 60-1 一致。
- 被問「不 trust、全部 inspection 的時候是多少」：這次量到的數字被 Suricata 的 drop-flow 拉低（重播的 slice 有超過 MTU 的幀、兩張網卡到 Pi 的順序和 pcap 不同），**不能當成 inspection 的成本**，要另外重量。11/09 第 5 頁的數字：全部進 Suricata 79.6–106.2 µs、trusted 40.0–97.1 µs（SYN／FIN／RST 照樣進 Suricata）；當時是 Pi 的 veth、10 kpps、Suricata 直接跑 NFQ（不是經過 wnc-gw）、含 tcpreplay，量法不同，不能和這頁直接比。

### 章節頁　`[trust] backend`

### 第 4 頁　`tc` 與 `ctmark`

**投影片**
- 一行設定：`[trust] backend = "tc"`（default）／`"ctmark"`，二選一，不自動切換。
- 比較表：

  | | `tc`（default） | `ctmark` |
  |---|---|---|
  | trust 存在 | trust map（5-tuple，每個方向一筆） | conntrack entry 的 ct mark |
  | port 重用 | 純 SYN 刪 trust | 純 SYN 清 mark |
  | TCX 不能用 | 沒有 trust | 不影響 |

**當場講**
trust 有兩種 backend，在 `[trust] backend` 選一種，預設 `tc`；`ctmark` 就是 11/09 講的做法。兩種的 trust 條件、什麼時候撤銷、哪些 packet 一律送 inspection 都一樣，差別只在 trust 記在哪裡、怎麼放行，就是這張表。為什麼要留 ct mark：TC 的做法要 kernel 有 TCX（6.6 以上）、wnc-gw 要有 `CAP_BPF` 和 `CAP_NET_ADMIN`；掛不上的時候（kernel 太舊、缺權限、port 不存在，D001），`tc` 就沒有 trust，所有 packet 都進 Suricata。port 上有別人的 TCX 程式不會讓 trust 消失，只是 warning（D002、D006），trust 照常。我們不自動切換，doctor（D005）和 log（D001、T014）會提示，建議改成 `ctmark`，讓使用者知道現在是哪一種。
表上幾個差別：
11/09 說 trust 不用 5-tuple，其中一個原因是 port 重用。`tc` 的 trust map 就是 5-tuple：port 重用時會先看到純 SYN，TC 就把兩個方向的 trust 刪掉，效果和 ct mark 一樣；FIN、RST 之後 `tc` 的 trust 還在，是最後一頁待決的問題之一。
成本：用現在的程式在 Pi 上同樣的 slice 重量，`ips` 時 `ctmark` 每個 trusted packet 比 `tc` 貴，`bridge` 4.2 到 8.5 µs，`routed` 2.0 到 4.4 µs。所以 `tc` 維持 default。

**補充**
- 表上的「TCX 不能用」：啟動時 `tc` 掛不上 core eBPF program（D001）：kernel 沒有 TCX（6.6 以前）、wnc-gw 缺 `CAP_BPF`／`CAP_NET_ADMIN`，或 port 不存在。port 上有別人的 TCX 程式不算，只是 warning（D002、D006），trust 照常；執行中 core eBPF program 被別人 detach、或網卡被拔掉（D003）時，那個 port 的 trust 也會失效。
- 表上沒有的兩個差別：trusted packet 怎麼放行，`tc` 是 TC redirect（第 2 頁），`ctmark` 是 netfilter forward chain accept（11/09 的做法）；idle sweep 和 next hop，`tc` 都有，`ctmark` 沒有 idle sweep（跟著 conntrack 逾時），next hop 是 kernel 自己查。
- 每個 trusted packet 的成本（Pi，`ips`，50 kpps，`ctmark` 比 `tc` 貴）：`bridge` +4.23–8.46 µs、`routed` +1.98–4.38 µs（不含 `routed` 的 CICIoT2023 Benign 這個例外）；`ids` 時 `bridge` +4.15–8.54 µs、`routed` +1.79–4.50 µs。這是實驗 14 的 K（現在程式的 `ctmark` backend）對 T（`tc`），6 個 slice，不含 CICIoT2023 DNS Spoofing（理由見第 3 頁補充）。`ips` 舊的下界（`bridge` 3.72、`routed` 0.83）來自 DNS Spoofing slice：K 在那裡比較便宜只是因為它把截斷的幀丟掉了 21%（`tests/ANOMALIES.md` cpu14-3）；`ids` 的範圍去掉 DNS 之後不變（用 `alloc.py trust14` 對 `trust14.kvl` 重算）。
- 和第 3 頁的差別：第 3 頁是 eBPF 之前的舊 ct mark（實驗 13 的 C，commit `16137e0`，沒有 core eBPF program）對 TC；上一條是現在程式的 `ctmark` backend（實驗 14 的 K）對 `tc`，所以數字不同；K 比 C 多一支掛著的 core eBPF program（見下面「`ctmark` 時 core eBPF program 照樣掛」那一條：`bridge` 約 +1 µs、`routed` 約 +0.3 µs），所以這裡的差比第 3 頁大。
- 為什麼放在 `[trust]` 裡：最上層寫 `trust = "tc"` 會和既有的 `[trust]` 區塊在 TOML 裡衝突（DECISIONS §22）。
- port 重用只講純 SYN：純 SYN 時 `tc` 刪 trust、`ctmark` 清 mark；FIN、RST 之後 `tc` 的 trust 還在、`ctmark` 跟著 conntrack entry 消失，見講稿補充最後一節「`tc` 的四個問題」。
- 被問「偽造 5-tuple 相同的 packet」（投影片上不放，11/21 使用者決定先不講）：`tc` 沒有 conntrack 的 TCP 序號檢查，窗外的偽造 packet 也會走 fast path、不經 inspection；`ctmark` 時序號不在窗內的 packet conntrack 不會接到原本的 entry，沒有 mark，送 Suricata；序號在窗內的偽造 packet 兩種都擋不住。都是**推論**（設計上的差別），還沒有實驗；是論文 RQ3 第 4 項的實驗條件。在 TC 自己檢查序號是候選的緩解，**還沒決定**：要先量偽造的影響和檢查的成本（每個 trusted packet 多讀序號、比對、查反方向的 entry，可能要 `bpf_spin_lock`；**沒有量**），可能做成選項；map 已經預留了欄位。
- `ctmark` 時 core eBPF program 照樣掛（feature program 和之後的特徵要用），trust map 是空的，每個 packet 多一次查不到的 lookup：和沒有 core eBPF program 的舊 ct mark 比，`bridge` 約 +1 µs、`routed` 約 +0.3 µs。`bridge` 比 `routed` 多的原因**沒有查**。
- `ctmark` 啟動時先清掉上一次留下的 mark（`kill -9` 之後 mark 留在 conntrack；Docker 驗過）。
- 加了 backend 這個選項之後 `tc` 有沒有變慢（實驗 14，Pi，7 slice × 2 種 `mode` × `ips`／`ids`，2 輪）：28 格裡 21 格差在 ±0.2 µs 內，沒有兩輪都變慢的格子。設定只在啟動時選一次，每個 packet 的路徑都在 kernel。
- throughput：`ctmark` 在 `bridge` 50–80 kpps、`routed` 50–120 kpps；`tc` 50–197 kpps（throughput 的 0.1% 實際約 0.05%，見第 3 頁補充）。例外同第 3 頁：`routed` 的 CICIoT2023 Benign `ctmark` 便宜 1.5 µs。
- 驗證：Docker 的 fast path 測試全部用 `BACKEND=ctmark` 重跑一次，trust 期間 `ids` chain 的 counter 停住、`del` 後恢復、port 重用清 mark（`tests/ebpf/README.md`）。

### 章節頁　特徵

### 第 5 頁　特徵框架

**投影片**
- 一張流程圖（左到右）：
  - 使用者提供（左邊一欄）：`flows.o`（feature program，標「在 hook 上算」）、`flows.json`（definition）
  - wnc-gw：檢查格式 → 載入、掛到 hook → 讀 map（批次）或 ring buffer → 照 definition 解碼 → `features/<name>.jsonl`（實線：現在）
  - 虛線：從「照 definition 解碼」直接 → edge AI、cloud（之後；不經過 JSONL 檔）
- 下面一行兩個原則（短句）：
  - 不提供 feature program
  - definition 描述 map 的格式

**當場講**
特徵的部分，草稿寫的是「eBPF 算特徵的程式」，但我們決定 wnc-gw 不提供 feature program：要算什麼特徵由使用者自己寫 eBPF 決定，例如之後的 edge AI 或 cloud 的模型要什麼特徵。wnc-gw 只做框架：使用者給一支 eBPF 程式和一個 JSON 的 definition，說明 map 裡每個欄位的格式；wnc-gw 先檢查格式對不對，載入、掛到指定的 hook，feature program 就在這個 hook 上算；wnc-gw 定期把 map 一批一批讀出來，ring buffer 則是有資料就讀，再照 definition 解碼。現在先寫成 JSON lines 的檔案，用來驗證解碼對不對；之後解碼完的記錄直接送 edge AI、cloud，不經過檔案，檔案只留給 debug，送出這段還沒做。
definition 不用 JSON Schema，因為 JSON Schema 沒有整數寬度、byte order、欄位順序這些我們需要的東西，它其他的功能也用不到。

**補充**
- 圖上沒有標的：檢查格式是 `doctor`、`run` 都會做；hash／array map 每 `interval` 秒用 `BPF_MAP_LOOKUP_BATCH` 一批一批讀，ring buffer 是有資料就讀、不看 `interval`。第三個原則是 definition 用自己的簡單 JSON，不用 JSON Schema（當場講最後一段）。
- 設定檔（`setting.toml` 的 `[[features]]`）：見第 7 頁。
- 輸出：`<log 目錄>/features/<name>.jsonl`，每筆一行，64 MiB 時改名成 `.jsonl.1`（只留一份舊的）。
- 支援的 map：hash、per-CPU hash、array、per-CPU array、LRU hash、LRU per-CPU hash、ring buffer；per-CPU 的 map 依 `merge`（sum、min、max、or、first）合併每個 CPU 的值。
- 安全：檔案路徑必須是絕對路徑，doctor 檢查非 root 改不改得了 ELF 和 definition；簽章**還沒做**。
- 成本：feature program 每個 packet 多多少、讀 map 每筆多少，見第 8、9 頁；connection 多時一次讀多久**還沒量**。
- 測試用的 feature program（`tests/features/prog/`）是我們為了驗證框架寫的，不是要交付的特徵。

### 第 6 頁　eBPF 和 user space 怎麼溝通

**投影片**
- 上半一張圖：kernel 框（feature program「每個 packet 跑一次」→「更新（累加）」→ map「累計狀態」；→「送一筆」→ ring buffer「一筆一筆的事件」）→ user space 的 wnc-gw「照 definition 解碼」（map →「每 `interval` 秒讀快照」；ring buffer →「kernel 通知就取走」）。
- 下半一張表（0.7em，左右兩半各兩欄：`op`｜user space 怎麼算）：wnc-gw 現在支援的 13 種 derived。11/22 使用者：「p7 應該寫目前支援的操作然後範例可以在 p8 介紹就好」，原本四個 definition 寫法的範例拿掉，寫法看第 7 頁的 `flows.json`：

  | `op` | user space 怎麼算 | `op` | user space 怎麼算 |
  |---|---|---|---|
  | `add`、`sub`、`mul`、`div` | 兩個欄位加減乘除 | `delta` | 這次 − 上次（同一個 key） |
  | `scale` | 欄位 × 常數（例如 ns → s） | `rate` | （這次 − 上次）÷ 兩次讀的間隔 |
  | `mean` | sum ÷ count | `bucket` | 落在第幾個 bin |
  | `var`、`std` | sumsq ÷ n − mean²；std 再開根號 | `percentile` | histogram 累加到 p%，取那個 bin 的上界 |
  | | | `enum` | 數值換成名稱（例如 6 → tcp） |

- 表下一行：「eBPF 只累加 sum、sumsq、count、histogram（verifier 不允許浮點）」。
- 來源：`src/features/derive.rs`（std 是母體版，已確認）、`definition.rs`、`elf.rs`、`runtime.rs`（map 定時讀、ring buffer epoll、一次最多 10,000 筆）；definition 寫法照 `tests/features/flows.json`。使用者 11/21：「user space 算 mean／std、rate、percentile… 這個也順便說明怎麼算好了（definition 要寫範例進去）」。

**當場講**、**補充**：見逐字稿第 6 頁。

### 第 7 頁　設定檔與 definition

**投影片**
- 兩欄。左欄：`setting.toml` 的 `[[features]]`（code block，13pt；欄位照 `security_gateway/DECISIONS.md` §23「設定」，不放 `xdp_mode`，`hook = "tc-ingress"`，11/21 使用者改的）：`name`、`program`、`entry`、`definition`、`hook`、`interval`。
- 右欄：`flows.json`（definition）（code block，12pt；`tests/features/flows.json` 的 `map`、`key`、`value` 全部欄位，加上 `derived` 的 `len_mean`（`mean`，`bytes`／`packets`）和 `pps`（`rate`，`packets`），7 個裡的 2 個）。
- 原本左下的「載入前的檢查」表 11/22 移到第 8 頁（使用者要求 definition 的檢查獨立一頁）；加 `derived` 是使用者：「p8 的 flows.json 應該也要寫怎麼附加 derived」。

**當場講**、**補充**：見逐字稿第 7 頁（key／value 是 BPF map 的兩個 struct、名稱由 definition 取、key 不一定是 5-tuple、derived 的引用規則、輸出攤平、載入後固定要重啟）。

### 第 8 頁　載入前的檢查

**投影片**
- 只有一張表（0.7em，三欄：分組｜檢查｜不合的情況；分組用 rowspan）。11/22 使用者：「p9 只留表格，然後可以寫細節一點」，原本下半的 doctor 範例拿掉（留在逐字稿補充）：

  | | 檢查 | 不合的情況 |
  |---|---|---|
  | definition（G001） | 檔案 | 不存在、超過 64 KiB、不是合法 JSON |
  | | 欄位的 `type` | 不是 `u8`–`u64`、`i8`–`i64`、`ipv4`、`ipv6` |
  | | 欄位的設定 | `len` 不在 1–1024；位址寫了 `endian` 或做成陣列；`merge` 寫在 key |
  | | 名稱 | 不是小寫英文、數字、底線或超過 64 字；key、value、derived 之間重複 |
  | | 數量 | `key`／`value` 是空的；欄位、derived 超過 128 個 |
  | | `op` | 不在 13 種裡；這種 `op` 要寫的 key 多寫或少寫 |
  | | derived 的引用 | 不是 key、value 或 derived；型別不合；互相引用 |
  | | 參數 | `p` 不是大於 0、最多 100；`bounds` 個數和陣列長度不同；`by` 不是有限的數 |
  | | `delta`、`rate` | definition 沒有 key（ring buffer） |
  | 和 `.o` 對照 | 程式（G002） | 不存在、不是 eBPF 的 ELF |
  | | entry（G003） | 沒有這個函式，或和 hook 不合（`xdp` 要 XDP 程式，`tc-*` 要 TC 程式） |
  | | map（G004） | ELF 裡沒有這個 map，或不是支援的種類 |
  | | 長度（G005） | key／value 長度和 map 不同；ring buffer 寫了 key；per-CPU 沒寫 `merge` |
  | | BTF（G006） | 欄位名稱、offset、大小、有無號和程式的 struct 不同（例如順序寫反） |
  | | 沒有 BTF（G007） | 只能比長度（warning） |

- 來源：`src/features/definition.rs:7-42`（`MAX_*`、`DefinitionError`）、`:238-251`、`:310-330`（欄位設定）、`:398-440`（參數）；`src/features/check.rs:168-201`（BTF 用名稱比對成員、offset、大小）；`src/issue.rs` 的 G001–G007 說明。原本的範例（2026-11-22 筆電實跑，`error[G001]: feature flows: derived field "len_mean" refers to "byts", ...`）放在逐字稿補充。

**當場講**、**補充**：見逐字稿第 8 頁。

### 第 9 頁　主流 AI 要的特徵

**投影片**
- 一張表（0.8em，四欄：granularity｜代表｜特徵｜user space 讀）。11/22 使用者：「p6 要移到 p10 的前／後這樣排序比較合理」「可能要說明一下特徵是根據哪些代表 AI 會需要的特徵」，選了「放在成本頁前面」「換掉 eBPF 怎麼做欄」（eBPF 怎麼做改用講的）：

  | granularity | 代表 | 特徵 | user space 讀 |
  |---|---|---|---|
  | per packet | Whisper | length、protocol、IAT | ring buffer |
  | first N packets | nPrint | 前 5 個 packet 的 header bytes | ring buffer |
  | 2^k-th packet | NetBeacon | length mean／variance、histogram | ring buffer |
  | every N packets | CICIoT2023 | flag count、protocol ratio 等 39 個 | ring buffer |
  | flow end | CIC-IDS2017、CIC-DDoS2019、IoT-23 | CICFlowMeter 76 個；Zeek `conn.log` | ring buffer＋map |
  | every T seconds | host aggregation | 每個 host 的 IP、port、length count | map（每 T 秒讀） |

- 表下小字：「都在 Docker 上和官方 CSV／log、參考實作逐筆比對過」。
- 不放「目前能不能做到」欄（使用者：「理論上應該都做的到，如果都可以算的出來那就不要寫這欄用口頭講解」；六種都做得到）。
- 來源：`research/literature/ai-features/`（7 份 Sonnet 報告＋`SYNTHESIS.md`，主 agent 抽查 3 項）；範例程式與對齊結果 `tests/features/examples/`（各目錄 README）。衰減統計、頻域、kernel 內推論不放表，講稿補充「被問到時」。

**當場講**、**補充**：見逐字稿第 9 頁。對齊數字：CICFlowMeter 76 個特徵 73 個 ≥ 99.6%（3 段、56,738 條 flow；不一致 3 個是 CICFlowMeter 的 header 長度 bug）；CICIoT2023 39 欄 37 欄 100%（`Rate`、`IAT` 是 float64 捨入，`Std`、`Variance` 是樣本／母體版）；IoT-23 各欄 ≥ 99.98%；perpacket、firstn、ladder、timewindow 試跑逐筆相同；`run` 時 ladder 因為 map 滿少 22%、timewindow 每窗 98.57%。

### 第 10 頁　特徵要多花多久

**投影片**
- 上方小字（條件）：Pi 4、1000 MHz、`bridge`、`ids`、`tc-egress`、20 kpps、全部 trusted；整台 Pi 的 CPU 時間 ÷ packet 數（µs／packet）；2 輪平均。
- 一張表（0.85em），三欄：粒度｜CIC-IDS2017 Benign（5,079 條 connection）｜IoT-23 60-1 (Gafgyt)（59 條 connection）：

  | | CIC-IDS2017 Benign | IoT-23 60-1 (Gafgyt) |
  |---|---|---|
  | 只有 trust 轉送 | 36.5 | 15.4 |
  | ＋per packet | +31.3（+86%） | +12.3（+80%） |
  | ＋first N packets | +1.2（+3%） | +0.9（+6%） |
  | ＋2^k-th packet | +0.9（+2%） | ≈ 0 |
  | ＋every N packets | +9.0（+25%） | +7.3（+47%） |
  | ＋flow end | +14.5（+40%） | +2.5（+16%） |
  | ＋every T seconds | +3.7（+10%） | +1.3（+9%） |

- 表下小字：「括號：比只有 trust 轉送多幾 %；同一段 pcap 重複送，first N、2^k-th、flow end 很少送出」。
- 使用者 11/21：「不用說明特徵優化，只需要說特徵要多花多久的時間，與其他處理的時間做比較」；用 20 kpps（50 kpps 的雜訊大，T 兩輪差 1.8 µs）。「其他處理」用同一次量測的只有 trust 轉送（T）；第 3 頁是 50 kpps、`ips`，條件不同，不放同一張表。
- 來源：`tests/features/examples/pi/README.md`（2026-11-21，`feat_run.sh all`，`summary.py`）；原始資料 `~/datasets/throughput/cpu_alloc/feat_examples.kvl`、`feat_examples_stats.kvl`（sha256 在 `feat_examples.sha256`）。% 由兩位小數的原始值算（例如 31.34 ÷ 36.46）。flow 結束時一筆用 `flowend`（CICFlowMeter），`connend`（Zeek）+10.1／+2.3 只放講稿。IoT-23 60-1 的第 2^k 個兩輪 −2.22／+0.80，寫「≈ 0」。

**當場講**、**補充**：見逐字稿第 10 頁。`routed`、送出的遺失、flow 結束時一筆的兩份程式與兩點估計（每秒固定 0.20 秒、每個 packet 4.5 µs）只在補充。

### （已拿掉）原第 11 頁　待決與下一步

投影片已經沒有這頁（`main.typ` 第 10 頁之後直接是 Q&A）；下面保留原本的規格，內容在逐字稿補充「沒有投影片：待決與下一步」。

**投影片**
- 待決（三點，短句）：
  - trust 之後的 alert Suricata 看不到
  - `tc` 在 trust 結束後與 connection 關閉時的處理（Docker 確認 4 個問題）
  - `ips` 從中途接手後 FIN 可能被丟
- 下一步（三點）：
  - 特徵送 edge AI、cloud（先做模擬的 cloud）
  - timer 對齊：Suricata 的 `flow-timeouts`、TTL、idle sweep、conntrack
  - eBPF 的順序（**還沒設計**）：撤銷用的特徵 → forwarding → 給 AI 的特徵（「還沒設計」用 `c-warn` 橘色粗體）

**當場講**
還沒決定的有三件：第一，trust 之後才出現的 alert Suricata 看不到，要不要對 trusted connection 做部分 inspection，或調整 trust 的條件；第二，`tc` 在 trust 結束後與 connection 關閉時的處理：11/20 稽核實驗資料時發現四個問題，今天在 Docker 上確認了，其中 trust 結束後 `tc` 不會再 trust，讓實際省下的比模擬的少；FIN、RST 之後 trust 還在、截斷的 packet 照樣轉送，是安全問題。修法我們有候選，都**還沒決定**，這次不逐項講，細節在補充最後一節；第三，`ips` 從中途接手 connection 之後關 connection 的 FIN 可能被丟，原因**還沒查**。
下一步有三件。第一，把特徵送到 edge AI 和 cloud，先用我們自己做的模擬 cloud。第二，幾個 timer 的對齊：Suricata 忘掉 connection 的時間、TTL、idle sweep 和 conntrack 的逾時，誰先到期決定 connection 回到 Suricata 時是 gap（Suricata 還記得這條 connection，中間少了一段資料）還是從中途接手（Suricata 已經忘了）。timer 的實驗要先修好 `tc` 在 trust 結束後不再 trust 的問題，再做。
第三，eBPF 的順序，這是開發者 11/21 的方向，**還沒設計**：撤銷用的特徵 → forwarding → 給 AI 的特徵。forwarding 要和 hook 的位置一起處理、保證在最前面，這樣 trust 了就不用浪費時間算給 AI 的特徵；另一方面，為了讓 trust 能被撤銷，判斷撤銷用的特徵要排在 forwarding 前面。

**補充**
- 部分 inspection 的先前實驗（DECISIONS §20 O20，Docker）：只 inspection 每段開頭可以抓到後段的攻擊，約送 5–8% 的 packet；固定長度會被「先塞資料再攻擊」繞過，隨機長度 83–90% 抓得到。tc eBPF 的實作成本、Pi 上的量測**沒有做**。
- `ids` 的 alert 比 `min_age` 晚到（11/09 補充講過）：還沒處理。
- 不 trust 的 inspection 成本要重量：用沒有大幀、低速率或單一網卡的流量（第 3 頁補充）。
- 沒解釋的量測：CICIoT2023 Benign 的 8,360 條 trust 之後 wnc-gw 固定約 130 ms／s（只在這個 slice 量過）；`routed` 的 CICIoT2023 Benign TC 比 ct mark 貴；wnc-gw 比同樣送法的 bench 每個 packet 貴 0.3–0.6 µs，大部分是兩邊條件不同（bench 遇到純 SYN 不刪 trust，所以 wnc-gw 每輪多送 0.79% 的 packet 去 inspection），`routed` 剩下的 0.1–0.35 µs **還沒驗證**（`tests/ANOMALIES.md` rt-1）。
- 每次讀 conntrack 會停住事件迴圈（約 7 ms＋每條 9.4 µs）；改法**還沒決定**：讀表放到另一個執行緒，或改用 conntrack 的 NEW／DESTROY 事件（DECISIONS §19）。
- `tc` 的四個問題的修法（講稿補充最後一節列出候選）：都是**建議**，**還沒決定**；最後一節的第 1、2 列的兩個做法各有代價，要實驗比較。
- timer 對齊：全部設成一樣會變成競賽（誰先到期不確定），要實驗決定順序；**還沒跑**。要先修好 `tc` 的前兩個問題（tls-1、ts-1：trust 結束後 `tc` 不再 trust；補充最後一節），再做 timer 的實驗。
- eBPF 的順序（開發者 11/21 的方向，**還沒設計**）：撤銷用的特徵 → forwarding → 給 AI 的特徵。forwarding 要和 hook 的位置一起處理、保證在最前面，這樣 trust 了就不用浪費時間算給 AI 的特徵；為了讓 trust 能被撤銷，判斷撤銷用的特徵要排在 forwarding 前面。現在的三個 hook 是暫時的做法（見講稿補充最後一節「現在的三個 hook」）。
- 待釐清一（**還沒決定**）：給 AI 的特徵排在 forwarding 之後，trusted packet 被 redirect 後就算不到（機制和現在 `tc-ingress` 看不到 trusted packet 一樣）。
- 待釐清二（**還沒決定**）：撤銷用的特徵排在 forwarding 前面，使用者程式的回傳值可以跳過 forwarding（和現在 `xdp` 的風險同一級：`xdp` 的 feature program 排在 core eBPF program 前面）；可以考慮由 core eBPF program 呼叫使用者的程式、回傳值由 core 解讀。

### Q&A

- 投影片：`Q&A`。
- 當場講：以上是這次的報告，謝謝，歡迎提問。

### 講稿補充最後：沒有投影片：idle sweep 與長 connection、`tc` 的四個問題（被問到再講）

這兩頁（原第 4、7 頁）從投影片拿掉，講稿「一、當場講」刪除，「二、補充」合併成講稿補充最後的一節「沒有投影片：idle sweep 與長 connection、`tc` 的四個問題（被問到再講）」，內容照原文保留（實驗數據、flowtable 的比較、修法候選）。原本投影片上的兩個表（idle sweep 的模擬表、TLS 長 connection 的表）和 `tc` 四個問題的表，在講稿裡改成「怎麼讀」裡的文字整理；原當場講裡才有的內容（idle sweep 的作用與對齊的逾時、開發者擔心的事、idle／gap 的定義、四個問題的共同原因與影響）放在「怎麼講」。以下的原規格保留作為資料來源；其中的頁碼已改成新頁碼。

#### idle sweep 與長 connection（原第 4 頁）

**原本的投影片（已拿掉）**
- 左：idle sweep（`tc` backend，模擬）
  - 一行：每 10 秒看一次，packet 數沒變超過 UDP 120 s、TCP 600 s → 刪掉 trust
  - 小表（trust_sim）：

    | dataset | idle sweep | 之後又有流量 | 之後送 inspection 的 packet（上限） |
    |---|---|---|---|
    | IoT-23 | 1,950 | 27 | 0.000% |
    | CIC-IDS2017 | 100,703 | 146 | 0.019% |
    | CIC-DDoS2019 | 5,351 | 23 | 0.006% |
    | CICIoT2023 | 76,844 | 7,541 | 0.020% |

- 右：TLS 長 connection 回到 Suricata 會不會斷（Docker、Pi；`tc`、`ctmark` 結果相同）

  | | `ids` | `ips`＋`accept` | `ips`＋`drop` |
  |---|---|---|---|
  | idle：閒置 640 s 後恢復 | 不斷 | 不斷 | 不斷 |
  | gap：`trust del` 後繼續傳 | 不斷 | 不斷 | **斷** |

**補充**
- idle sweep 用 packet 數有沒有變來判斷，精度 10 秒；不讀 kernel 的時間（`bpf_ktime_get_ns` 是 CLOCK_MONOTONIC，Rust std 拿不到）。`ctmark` 沒有 idle sweep，conntrack 的 entry 逾時 mark 就跟著消失。
- trust 結束之後會不會再 trust：實測 `tc` 在 trust 結束（idle sweep 或 TTL 到期）後不會再 trust（講稿補充最後一節「`tc` 的四個問題」），之後這條 connection 的 packet 都送 inspection；`ctmark` 5–10 秒內就重新 trust。左表是模擬值，trust_sim 假設會重新 trust，所以和實測不同，**沒有重算**。做法**還沒決定**（第 10 頁）。
- 「之後送 inspection 的 packet（上限）」是這些 connection 從恢復到再次被 trust（或 connection 結束、port 重用）之前送去 inspection 的 packet，占全部 packet 的比例。它是上限：這段計數也包含原本 TTL 到期之後的 packet、以及空檔超過 120 秒的 UDP connection（conntrack 的 entry 在 `ctmark` 下也會過期），這兩種 `ctmark` 也會送 inspection，所以不是 `tc` 比 `ctmark` 多送的量（`tests/ANOMALIES.md` ts-3）。左表是模擬值：trust_sim 假設 idle sweep 或 TTL 到期之後會重新 trust，實測 `tc` 不會（講稿補充最後一節「`tc` 的四個問題」），所以實際送 inspection 的 packet 比這欄多（**推論**，**沒有重算**）。
- 被刪掉的 trust 之後又有流量的比例：CICIoT2023 約 10%（7,541／76,844）；其他三個 dataset 是 0.14%（CIC-IDS2017，146／100,703）、0.43%（CIC-DDoS2019，23／5,351）、1.4%（IoT-23，27／1,950）。被刪掉之後幾乎不會再有流量，只在這三個 dataset 成立（`tests/ANOMALIES.md` ts-4）。
- 之後又有流量的 connection 大多是 NTP、NetBIOS、LDAP 和 CICIoT2023 裝置的長 connection（port 55444、10001），443 很少（CIC-IDS2017 19 條、107 個 packet）。
- 實測的做法（`tests/ebpf/README.md`）：用戶端每送一行等伺服器回音，5 秒沒回就算斷；auto trust 用預設值。idle：忙 20 秒 → 閒置 640 秒 → 每秒一行 330 秒。gap：忙 20 秒 → `trust del` → 忙 30 秒。
- 斷的原因（抓包＋Suricata 計數）：`trust del` 之後第一個資料段觸發 `tcp.reassembly_gap`、`app_layer.error.tls.gap`；`ips`＋`drop` 時 wnc-gw 把 `app-layer.error-policy` 設成 `drop-flow`（11/09 的 `when_unavailable` 跟著 exception policy），之後兩個方向的資料都被丟。`accept` 時只記數。
- `ips` 從中途接手之後，關 connection 的 FIN 可能被丟（`stream.fin_invalid_ack`）：Docker 兩種 backend、Pi 的 `ctmark` 都有，資料一個都沒丟，但伺服器那端要等逾時才關。為什麼 ACK 對不上**沒有查**。
- 什麼時候會發生 gap：之後 cloud 或 alert revoke 一條還在傳的 connection 時。

#### `tc` 的四個問題（Docker 確認）（原第 7 頁）

**原本的投影片（已拿掉）**
- 一張表，四列，欄位：問題｜`tc`｜`ctmark`（`tc` 欄的結論用 `bad` 紅字；括號裡的原因放第二行、小一點的灰字）：

  | 問題 | `tc` | `ctmark` |
  |---|---|---|
  | trust 結束後的 TCP connection | **不再 trust**（conntrack 判 INVALID） | 5–10 秒內重新 trust |
  | 週期性 UDP（週期 30–120 秒） | **只 trust 一次** | 重新 trust |
  | FIN、RST 之後 | **trust 還在**（到 idle sweep） | 跟著 conntrack entry 消失 |
  | 截斷的 packet | **fast path 照樣轉送** | kernel 丟掉 |

- 表下一行小字：筆電 Docker、routed、各跑 1 次；FIN、RST 的 `ctmark` 沒測。

**補充**（出處：第 9 節複製的 Docker 實驗結果，四張表的數字照抄）
- 怎麼讀：每列一個問題；第 3 列 `ctmark` 那格設計上的行為、**沒有測**，其他格都是這次在 Docker 量到的；小字是條件（筆電 Docker 的 `routed` testbed、wnc-gw d8b8a4a 的 debug build、`protection = "ids"`、各跑 1 次）；gw 容器的 conntrack 設定 `nf_conntrack_acct = 1`、`nf_conntrack_tcp_be_liberal = 0`、`nf_conntrack_udp_timeout = 30`、`udp_timeout_stream = 120`；四列對應 ANOMALIES 的 tls-1、ts-1、ts-2、cpu14-3。
- 實驗怎麼做（四個實驗的設定和每格的數字）：照逐字稿補充最後一節「`tc` 的四個問題」。
- 確認的和推論的分開：INVALID 的原因（trust 期間 conntrack 沒看到兩邊的資料，seq／ack 超出窗，`be_liberal = 0`）是**推論**，想設 `be_liberal = 1` 驗證但容器沒有權限（要 host 的 sudo），**沒做**；影響裡的 fw4 `ct state invalid drop`、entry 停在 ESTABLISHED（FIN 也是 INVALID 的話要 5 天才逾時）是**推論**。
- 第 1 列不需要閒置，TTL 到期就會發生：比稽核原本說的（只發生在 idle sweep 之後）範圍大。
- 修法的候選（**建議**，**還沒決定**，第 10 頁）：FIN、RST 也刪 trust；core eBPF program 檢查 IP 總長度、不合就交回 kernel；trust 結束時判斷改看 trust map 的計數而不是 conntrack，或 trust 期間定期讓 conntrack 更新，各有代價、要實驗比較。

### 講稿補充最後：沒有投影片：現在的三個 hook（被問到再講）

整頁（原第 10 頁）從投影片拿掉，講稿移到補充最後的一節「沒有投影片：現在的三個 hook（被問到再講）」，原文保留，開頭加一句：hook 的位置和 forwarding 要一起重新設計（見第 10 頁待決與下一步），現在的三個 hook 是暫時的做法。講稿裡原「當場講」的內容改成這一節開頭的幾條說明。以下的原規格保留作為資料來源。

#### 現在的三個 hook（原第 10 頁）

**原本的投影片（已拿掉）**
- 表：

  | `hook` | trusted packet（`tc`） | 被丟掉的 packet |
  |---|---|---|
  | `xdp` | 看得到 | 看得到 |
  | `tc-ingress` | **看不到** | 看得到 |
  | `tc-egress` | 看得到 | **看不到** |

**當場講**
feature program 掛在哪裡，使用者一定要自己選，沒有預設，因為三個位置看到的 packet 不一樣，沒有一個全部看得到。
`xdp` 在最前面，什麼都看得到，而且看到的是 GRO 合併之前的原始 frame，大小和間隔比較準；但 Pi 的網卡沒有 native XDP。
`tc-ingress` 排在我們的 core eBPF program 後面，`tc` backend 的 trusted packet 已經被 redirect 走了，所以看不到。
`tc-egress` 是另一個 port 的出口，trusted packet 看得到，但被 Suricata 丟掉的 packet 不會到這裡。
驗證過這個結果：先送 20 個沒 trust 的、再送 20 個 trusted 的，數每個 hook 數到的 packet 數；`tc` backend 時 `tc-ingress` 只數到 20，`tc-egress` 和 `xdp` 是 40；`ctmark` 時 trusted packet 不在 TC redirect，三個都是 40。Docker 和 Pi 的結果一樣。

**補充**
- GRO：看到的 packet 是 GRO 合併前還是合併後；`xdp` 是合併前（native XDP 時），`tc-ingress`、`tc-egress` 是合併後。
- 驗證的設定：20 個不 trust ＋ 20 個 trusted 的 UDP，數字是每個 hook 數到的 packet 數；Docker、Pi 相同（結果在上面當場講的最後一段）。
- 驗證的範圍：表上三個 hook 的 trusted packet 欄都數過：Docker（`run_docker.sh`，`routed`、UDP、單向，`xdp` 是 veth 的 native）和 Pi（`features_pi.sh`，`bridge`，`xdp` 是 veth 的 native、generic 各跑一次）；`tc` backend 時 `xdp` 都是 40（DECISIONS §23、`tests/features/README.md`），`ctmark` 時三個 hook 都是 40。沒留輸出檔（`tests/ANOMALIES.md` hook-1、feat-7）。「被丟掉的 packet」那欄（`ips` 在 `tc-egress` 丟的 packet）是依 kernel 路徑的推論，**還沒測**。
- 為什麼 `tc-ingress` 看不到：core eBPF program 對沒 trust 的 packet 回傳 `TCX_NEXT`、trusted 的回傳 redirect，TCX 的鏈就結束（`gw-ebpf/src/main.rs`）。
- 沒有做的另一種做法：freplace（core eBPF program 在 redirect 前呼叫使用者的函式）：每個 packet 都多一次呼叫，沒用特徵的人也要付。
- 一張網卡只能掛一個 XDP 程式（Pi 上驗證：第二個回 `EEXIST`），所以兩個以上 `hook = "xdp"`，或 port 上已經有別的 XDP 程式，doctor 是 error（G015）。`xdp_mode` 預設 native，port 沒有 native XDP 是 error（G009）；generic 要明寫，給 warning（G010），generic 會讓整張網卡不做 GRO。
- Pi 的功能確認（11/19，veth、`bridge`）：`bridge` 的 `bpf_redirect` 出去的 packet 也經過另一個 port 的 egress；BTF 宣告的 map 在沒有 vmlinux BTF 的 Pi kernel 上照樣載入；`features test` 和 Docker 一樣。
- 寫 feature program 的限制：wnc-gw 之後以沒有 `CAP_PERFMON` 的權限載入，verifier 會拒絕某些寫法（小陣列清零、map value 用變數索引、XDP 用 `data_end - data`），`tests/features/README.md` 有改法。

### 講稿補充最後：沒有投影片的新東西（被問到再講）

- doctor 和 run 的每個訊息都有代碼（例如 D001、T014、G006），`wnc-gw explain <代碼>` 印出原因和修法。
- 設定只保留相關的欄位：例如 `protection = "ids"` 卻寫了 `suricata.queue`、`trust.auto = false` 卻寫了 `min_packets`，直接報錯（C004），避免使用者以為設定生效了。
- `wnc-gw trust add／del／list` 改經 `/run/wnc-gw/control.sock` 請 `run` 寫 trust map（權限 0600，只收 root 或 run 的帳號）；`add` 先確認 connection 存在、而且是經過 gateway 轉送的。

### 講稿補充最後：沒有投影片：套到 dataset（被問到再講）

原本的第 4 頁，11/21 使用者決定拿掉（「推算就不用說明了這對他們來說不算數據」「直接移除這一頁，因為看起來不太重要」）。表格和講稿移到講稿補充最後一節；第 10 頁待決「trust 之後的 alert Suricata 看不到」的數字在這裡。以下是原本的規格，留作講稿內容的來源。

**投影片**
- 一行條件（小字）：照 wnc-gw 的 auto trust 條件離線重演 4 個 dataset 的全部 pcap。
- 表：

  | dataset | fast path 的 packet | 平均每個 packet（推算） | trust 之後才出現的 alert |
  |---|---|---|---|
  | IoT-23 | 0.14% | < 0.03 µs | 3／14,770,158 |
  | CIC-IDS2017 | 43.1% | −1.9 µs | 5／41,861 |
  | CIC-DDoS2019 | 0.07% | < 0.03 µs | 12／39,962 |
  | CICIoT2023 | 0.39% | < 0.03 µs | 43／596,012 |
  | 　其中 Benign | 55.5% | −2.2 µs | — |

**當場講**
上一頁是每個 trusted packet 省多少，整體省多少要看真實流量裡有多少 packet 會被 trust。我們寫了一個模擬器，照 wnc-gw 的 auto trust 條件，用 pcap 的時間戳重演四個 dataset 的全部 pcap，算出有多少 packet 會走 fast path。
正常流量多的 dataset 大約一半：CIC-IDS2017 43%、CICIoT2023 的 Benign 約 55%。攻擊為主的都不到 1%，因為 flood、scan 大多是單向、很短，夠不到兩個方向各 10 個 packet。
把比例乘上一頁的差，**推算**平均每個 packet 省 1.9 到 2.2 µs；攻擊為主的 dataset 幾乎沒有差別。
最右邊一欄是 trust 的風險：connection 被 trust 之後才出現的 alert，Suricata 看不到。數量很少，但 CIC-IDS2017 裡有 reverse shell、cmd.exe 這類 alert。這和用 TC 還是 ct mark 無關，兩種完全一樣，是 trust 的條件本身的問題。

**補充**
- 模擬器叫 trust_sim。各 dataset 的全部 packet 數（M 是百萬）：IoT-23 770 M、CIC-IDS2017 56 M、CIC-DDoS2019 312 M、CICIoT2023 4,482 M（其中 Benign 11 M）。
- 模擬了什麼（`tests/trust_sim/README.md`）：每 5 秒看一次 connection、≥ 5 秒且兩個方向各多 ≥ 10 個 packet、TCP 要 ESTABLISHED 才 trust；TTL 900 秒；trust 前有 alert 就不 trust、trust 後有 alert 就 revoke；SYN／FIN／RST、分片、多播交回 kernel、純 SYN 刪 trust；idle sweep；conntrack 的逾時照 kernel 預設。alert 用 10/30–11/01 離線跑 full rule set（11/02 報告）的結果，以 `pcap_cnt` 對到 packet。單元測試 37 個；alert 對錯的計數全部是 0。
- 近似：假設 pcap 裡每個 packet 都經過 gateway（pcap 是在某台主機或交換器上錄的，實際不一定）；alert 一出來就生效（沒有讀 EVE 的延遲；`ids` 的 alert 會晚到）；不模擬 conntrack 表滿（Pi 上 65,536 條；CICIoT2023 107 個檔的峰值超過）。trust_sim 假設 TTL 到期後會重新 trust，實測 `tc` 不會（講稿補充最後一節「`tc` 的四個問題」），所以 `tc` 的 fast path 比例對長 connection、週期性 UDP 是高估（**沒有重算**）；第 3 頁每個 trusted packet 的成本不受影響。
- 推算的算式：CIC-IDS2017 43.1% × −4.5（CIC-IDS2017 Benign 的 `bridge`）≈ −1.9；CICIoT2023 Benign 55.5% × −3.9 ≈ −2.2。只用 `bridge` 的差；`routed` 在 CICIoT2023 Benign 反而變貴（第 3 頁）。這個推算假設一個 20 萬 packet 的 slice 能代表整個 dataset（**沒有驗證**）。和全部 inspection 的成本比是百分之幾，要等 inspection 的成本重量（第 3 頁補充），**沒有算**。
- ct mark 和 TC 的 fast path 比例幾乎一樣（差最多 0.48 個百分點，CICIoT2023 BruteForce）。
- 漏掉的 alert 舉例：CIC-IDS2017 Thursday 的 `ET MALWARE Win32/Suspected Reverse Shell Connection`（2034945）、`GPL EXPLOIT Microsoft cmd.exe banner`（2102123）；Friday 的 HTTP 下載 EXE（2014519、2018959）；CICIoT2023 BrowserHijacking 的 BeEF（2018090、2038614–2038616）。其他是 P2P、DNS、爬蟲 User-Agent。做法**還沒決定**（第 10 頁）。
- IoT-23 另外有 487,051 次拒絕 trust（trust 之前就有 alert；數的是拒絕的事件，同一條 connection 可能重複算，不是 connection 數）。

### 講稿補充最後：沒有投影片：讀取特徵的成本與優化（被問到再講）

原本的第 8、9 頁，11/21 使用者決定拿掉（「不用說明特徵優化，只需要說特徵要多花多久的時間，與其他處理的時間做比較」）。講稿移到補充最後的這一節；以下是原本的規格（頁碼是當時的），留作講稿內容的來源。

#### 原本的做法與問題（原第 8 頁）

**投影片**
- 上半：原本的流程圖（左到右，每筆 entry 一輪；框外上方標題「原本的流程（每筆 entry 一輪）」，同一行旁邊用 `c-bad` 紅色粗體標「每筆約 76 次記憶體配置」）：一筆一筆跟 kernel 拿（每筆 2 次 syscall）→ 轉成通用的 JSON 物件，再轉成字串 → 寫檔。節點都是 user space，用 `c-stage3`。API 名稱（`BPF_MAP_GET_NEXT_KEY` 等）只放講稿。
- 下半：小標「發現的問題」。左邊一張小表（上面一行說明：掛 feature program 後多用的 CPU（一顆 core 的 %））：

  | 每秒 2 萬個 packet | 每秒 5 萬個 packet |
  |---|---|
  | 86% | 102% |

  右邊一段話（字級和左邊說明一致，0.85em）：「流量變 2.5 倍，CPU 只多約 2 成：大部分是 user space 每秒固定的成本，約一顆 core 的 75%」；「每秒固定」「75%」用 `c-bad` 紅色粗體。
- 最下面小字（條件）：CIC-IDS2017 Benign，每秒讀 9,741 筆；`bridge`；Pi 4（4 顆 core）、1000 MHz、`ids`、2 輪；feature program 掛在 `tc-egress`。
- 來源：實驗 15 第一次跑（改之前）的 CIC-IDS2017 Benign `bridge` Fe−T 的括號數字（20 kpps +42.79、50 kpps +20.35 µs／packet），× 每秒 packet 數換算：0.856、1.0175 秒／秒 → 86%、102%；每秒固定 0.74–0.78 秒／秒、每筆約 76 次記憶體配置、musl 的 malloc、mimalloc 2.05 倍：實驗 15「怎麼讀」和 DECISIONS §23「讀取的成本」。

**當場講**
特徵的成本，這次只講 user space 讀 map 的部分，分兩頁：這頁是原本的做法和我們發現的問題，下一頁是怎麼改進和實驗數據。
上面是原本讀 map 的流程，每一筆 entry 做一輪：先一筆一筆跟 kernel 拿，每筆要 2 次 syscall；拿回來的 bytes 先轉成通用的 JSON 物件，每個欄位都要配置一次記憶體，再轉成字串；最後寫檔。算下來每一筆約 76 次記憶體配置。
下面是發現的問題。實驗用 CIC-IDS2017 Benign，每秒讀一次 map，每次讀 9,741 筆。表上是掛了測試用的 feature program（掛在 `tc-egress`）之後，整台 Pi 每秒多用了多少 CPU，用一顆 core 的百分比表示；Pi 4 有 4 顆 core，所以可以超過 100%。`bridge`、每秒 2 萬個 packet 時多用 86%；流量提高到每秒 5 萬個，變成 2.5 倍，多用的只到 102%，約多 2 成。如果成本是跟著 packet 數走，流量變 2.5 倍，多用的 CPU 也應該接近 2.5 倍；只多 2 成，代表大部分跟流量無關：每秒讀一次 map，不管流量多少都要做。拆開來，約一顆 core 的 75% 是 user space 每秒固定的成本，剩下的才是 eBPF 每個 packet 的成本，每秒 2 萬個時約 11%、5 萬個時約 27%。要說清楚的是，這個拆法是用兩個流量的數字解出來的**估計**，而且只有 2 輪，不是精確值。
為什麼這麼貴：我們把每筆的處理拆開量，主要是記憶體配置，不是 JSON 本身。而且 Pi 上 musl 的 malloc 特別慢，原本的做法只換成 mimalloc 就快 2.05 倍。所以下一頁的改法，目標就是讓每一筆都不用配置記憶體。

**補充**
- 上半是原本的流程（左到右，每筆 entry 一輪）：一筆一筆跟 kernel 拿（每筆 2 次 syscall）→ 轉成通用的 JSON 物件、再轉成字串 → 寫檔；框上標「每筆 entry 一輪」「每筆約 76 次記憶體配置」。程式裡實際的做法（被問再講）：跟 kernel 拿是 `BPF_MAP_GET_NEXT_KEY` 拿下一個 key、再 `BPF_MAP_LOOKUP_ELEM` 讀 value；轉換是先解碼成 `serde_json` 的動態型別 `Value`（每欄配置記憶體），再用 `serde_json` 組物件、`format!` 成字串。
- 下半是發現的問題：表的每格是 CIC-IDS2017 Benign（每秒讀 9,741 筆）、`bridge`，掛 feature program 後整台 Pi 每秒多用的 CPU，用一顆 core 的 % 表示（1 秒／秒＝一顆 core 的 100%；Pi 4 有 4 顆 core）：每秒 2 萬個 packet 多 86%、5 萬個多 102%。這是從實驗 15 的「每個 packet 多的 CPU」換算的：+42.79 µs × 20,000 ≈ 0.86 秒／秒、+20.35 µs × 50,000 ≈ 1.02 秒／秒。右邊一句是結論：流量變 2.5 倍、CPU 只多約 2 成，所以大部分是 user space 每秒固定的成本，約一顆 core 的 75%（實驗 15 估計 0.74–0.78 秒／秒）。
- 小字是條件：Pi 4（4 顆 core）、1000 MHz、`ids`、2 輪；feature program 是測試用的，掛在 `tc-egress`，每秒讀一次。
- 為什麼流量變 2.5 倍、CPU 只多 2 成就是固定成本，和兩點法（**估計**）：每秒多用的 CPU＝每秒固定＋每個 packet 的 eBPF 成本 × 速率。如果全部是每個 packet 的成本，流量變 2.5 倍，CPU 也會變 2.5 倍。用兩個點解兩個未知數：0.856＝固定＋每個 packet × 20,000、1.0175＝固定＋每個 packet × 50,000，解出固定約 0.75 秒／秒（一顆 core 的 75%）、每個 packet 約 5.4 µs（2 萬個時約 11%、5 萬個時約 27%）。只有 2 輪，不是精確值。

- 實驗 15（2026-11-19，`tests/cpu_alloc/README.md`）：Pi 4、鎖 1000 MHz、`ids`、`bridge` 和 `routed` 兩種 `mode`、2 輪，每個差是兩輪各自相減再平均。T 是 `tc` backend、沒有 feature program；Fe、Fi、Fx 是分別把測試用的 feature program（`tests/features/prog/`）掛在 `tc-egress`、`tc-ingress`、`xdp`（generic）；definition 是 `tests/features/flows.json`，每秒讀一次，輸出寫到 tmpfs。slice 是 60-1 (Gafgyt)（59 條 connection）和 CIC-IDS2017 Benign（5,079 條 connection，`bridge` 兩個方向各一筆，每次讀 9,741 筆）。這頁的 +42.79、+20.35 是 Fe−T，`bridge`，改之前。
- 跑了兩次：改之前（讀 map 用 next_key＋lookup、每筆約 76 次記憶體配置）和改之後（definition 編譯成步驟＋`BPF_MAP_LOOKUP_BATCH`），同一天、同一台 Pi、其他都一樣。這頁是第一次（改之前），改之後在第 8 頁。

- 舊做法慢的原因：主要是每筆約 76 次記憶體配置，不是 JSON 本身（DECISIONS §23「讀取的成本」）；Pi 上 musl 的 malloc 特別慢：原本的做法只換 mimalloc 就快 2.05 倍，現在的做法每筆不配置，換不換一樣。每筆 57.8 µs 包含測試 definition 的計算和寫 JSON（被問再講，不展開運算）。
- 2 次 syscall 的成本：next_key＋lookup 兩次 syscall 約 3.8 µs（Pi 最簡單的 syscall 0.8 µs，筆電 0.1 µs）。
- 被問「為什麼每秒 2 萬個 packet 時，每個 packet 反而比較貴」（實驗 15 原本的單位是每個 packet 多幾 µs：2 萬個 +42.79 µs、5 萬個 +20.35 µs）：每秒固定的 0.75 秒被更多 packet 分攤，0.75 ÷ 20,000 ≈ 37.4 µs、0.75 ÷ 50,000 ≈ 15 µs，再加上 eBPF 每個 packet 約 5.4 µs。總共多用的 CPU 其實是 5 萬個比較多（86% 對 102%），所以投影片改用每秒多用的 CPU。
- 改之前的 0.74–0.78 秒／秒（這頁的 75%）裡，bench 解釋了 0.56 秒／秒（57.8 µs × 9,741 筆，也就是第 8 頁左表合計的 564 ms），其餘約 0.2 秒／秒**沒有拆開量**；取樣顯示不在 wnc-gw 的主執行緒裡，原因**沒有驗證**（`tests/ANOMALIES.md` feat-5）。
- 一次一個 key 讀 hash map 時有 entry 被刪，kernel 會從第一個 key 重來；同一個 key 出現第二次就停，每次最多讀 `max_entries` 筆。batch 是一個 bucket 一個 bucket 讀，沒有這個問題（DECISIONS §23）。
- 實驗 15 的限制（USB 2.0、測試程式多做事）見第 8 頁補充的限制一、二；這頁的數字也只能看實驗 15 內部的差。

#### 改進與結果（原第 9 頁）

**投影片**
- 上半：改之後的流程（兩個框，框外上方各有標題）：左「啟動時」：依 definition 先算好每一欄在哪裡、什麼型別；右「每次讀」（同一行旁邊用 `c-good` 綠色粗體標「每筆 0 次記憶體配置」）：一次跟 kernel 拿 256 筆 → 直接寫成 JSON 字串 → 寫檔。API 名稱只放講稿。
- 左下：讀完 9,741 筆要多久（bench 換算，ms；bench 每筆成本 × 9,741；「改之後」欄用 `c-good` 綠色）：

  | 階段 | 改之前 | 改之後 |
  |---|---|---|
  | 讀 map | 64 | 6.3 |
  | 解讀欄位、計算 | 165 | 19.7 |
  | 寫 JSON | 297 | 20.3 |
  | 寫檔、釋放記憶體 | 38 | 3.5 |
  | **合計** | **564** | **49.8** |

  原始 ns／筆：6,578→648、16,935→2,022、30,472→2,085、3,864→360、57,849→5,115（只放講稿）。「解讀欄位、計算」改之前＝4,543＋12,392；改之後的 2,022 是現在的 wnc-gw 解碼和計算合在一起量的值（只放講稿）。
- 右下：每秒 2 萬個 packet 時多用的 CPU（一顆 core 的 %，整台 Pi，改之前 → 改之後；改之後用 `c-good` 綠色粗體；µs／packet × 20,000 換算）：

  | | CIC-IDS2017 Benign（每秒讀 9,741 筆） | IoT-23 60-1 (Gafgyt)（每秒讀 117 筆） |
  |---|---|---|
  | `bridge` | 86% → 14% | 3.5% → 3.0% |
  | `routed` | 84% → 15% | 3.8% → 3.4% |

  表下一行：每秒固定成本（CIC-IDS2017 Benign 的估計）：一顆 core 的 74–78% → 7–10%。
- 最下面小字（條件）：Pi 4、1000 MHz、`ids`、2 輪；feature program 掛在 `tc-egress`；bench：hash map 5,079 筆、20 輪中位數，× 9,741 筆換算。
- 表格字級 0.76em（不小於 0.7em）。每個 hook 的 eBPF 成本那張表不放投影片，在這頁講稿補充（數字照原樣）。
- 來源：左表是 DECISIONS §23「讀取的成本」bench 表（原本 4,543＋12,392＝16,935；現在的 wnc-gw 2,022）；右表是 `tests/cpu_alloc/README.md` 實驗 15 的 Fe−T（C17_Benign @20k、S_m60 @20k；括號是改之前）和兩點法的每秒固定表。

**當場講**
改法有兩個。第一，啟動的時候就依 definition 先算好每一欄在 bytes 裡的哪裡、是什麼型別，讀的時候照著做就好；第二，跟 kernel 拿資料改成一次拿 256 筆，不再每一筆兩個 syscall。所以每次讀就是：一次拿回一批 bytes、直接寫成 JSON 字串、寫檔，每筆 0 次記憶體配置。
左下是拆開量的結果，叫 bench，在 Pi 上量，hash map 5,079 筆、20 輪中位數；表上是把量到的每筆成本乘上 9,741 筆，**換算**成讀完一次要多久。合計從 564 ms 降到 49.8 ms，大約從 0.56 秒降到 0.05 秒；四個階段都降，寫 JSON 降最多，從 297 降到 20.3 ms。「解讀欄位、計算」那列包含 definition 的計算。
右邊是實驗 15 的結果：每秒 2 萬個 packet 時，掛了 feature program 多用的 CPU，一樣用一顆 core 的百分比，格子是改之前到改之後，兩個 slice、兩種 `mode`。CIC-IDS2017 Benign，`bridge` 從 86% 降到 14%，`routed` 從 84% 降到 15%。下面一行是每秒固定成本，同樣是 CIC-IDS2017 Benign 的估計，從一顆 core 的 74–78% 降到 7–10%。
這兩個 slice 是依 map 裡的筆數挑的，因為讀取的成本跟筆數成正比，不是依良性或惡意：CIC-IDS2017 Benign 有 5,079 條 connection，每秒讀 9,741 筆；60-1 (Gafgyt) 只有 59 條，每秒只讀 117 筆。60-1 每秒讀得少，舊做法讀取本來就只佔一顆 core 不到 1%，所以改進後也只差這麼多：`bridge` 從 3.5% 到 3.0%，`routed` 從 3.8% 到 3.4%。bench 換算一次讀完約 0.05 秒，實測的固定成本是 0.07 到 0.10 秒，多出來的部分**沒有拆開量**。
正確性：新舊兩版的輸出逐字比對相同。
限制有三個：第一，實驗 15 的時候筆電的 USB 網卡跑在 USB 2.0，所以只能看這次實驗裡改之前和改之後的差，不能和第 3 頁的數字比；第二，測試的 feature program 每個 packet 更新 3 個 map 再寫一筆 ring buffer，比一般只更新一個 map 的程式做得多，會高估這種程式的成本；第三，connection 多的時候一次讀要多久、讀的期間事件迴圈停住，**還沒量**。feature program 本身在每個 hook 上每個 packet 多花多少，放在補充，被問到再講。

**補充**
- 上半是改之後的流程：左邊「啟動時」：依 definition 先算好每一欄在哪裡、什麼型別；右邊「每次讀」：一次跟 kernel 拿 256 筆 → 直接寫成 JSON 字串 → 寫檔；標「每筆 0 次記憶體配置」。程式裡實際的做法（被問再講）：啟動時把 definition 編譯成步驟（每欄的 offset、型別）；讀 map 用 `BPF_MAP_LOOKUP_BATCH`（kernel 不支援時退回一次一個 key）；照步驟直接從 bytes 寫 JSON。
- 左下的表是 bench（`tests/features/bench/`；Pi 1000 MHz、hash map 5,079 筆、20 輪中位數）量到的每筆成本，乘上 CIC-IDS2017 Benign 每次讀的 9,741 筆，換算成讀完一次要多久（ms）。這是**換算**：假設每筆成本和 map 大小無關，和 `tests/cpu_alloc/README.md` 實驗 15 的算法相同。原始的每筆成本（ns／筆，改之前 → 改之後）：讀 map 6,578 → 648、解讀欄位與計算 16,935 → 2,022、寫 JSON 30,472 → 2,085、寫檔＋釋放 3,864 → 360、合計 57,849 → 5,115（57.8 → 5.1 µs）。「解讀欄位、計算」改之前＝4,543＋12,392（原本的解碼和 definition 的計算分開量，合起來 16,935；換算成 44＋121 ms）；改之後的 2,022 是現在的 wnc-gw 把解碼和計算合在一起量的值。definition 的計算不展開。
- 右下的表是實驗 15（2 輪），每格是「改之前 → 改之後」，每秒 2 萬個 packet 時掛 feature program 後整台 Pi 多用的 CPU（一顆 core 的 %），由實驗 15 的每個 packet 多的 CPU（µs）× 20,000 換算。原始值（µs／packet）：CIC-IDS2017 Benign `bridge` +42.79 → +6.82、`routed` +41.88 → +7.59；60-1 (Gafgyt) `bridge` +1.77 → +1.49、`routed` +1.88 → +1.69。兩個 slice 是依 map 裡的筆數挑的（讀取成本跟筆數成正比），不是依良性或惡意。表下一行是每秒固定成本，CIC-IDS2017 Benign 的估計（0.74–0.78 → 0.07–0.10 秒／秒；兩點法見第 7 頁補充）。
- 小字是條件：Pi 4、1000 MHz、`ids`、2 輪；feature program 掛在 `tc-egress`、每秒讀一次；bench 的 hash map 5,079 筆、20 輪中位數，× 9,741 筆換算。

- 每個 hook 的 eBPF 成本（沒有放在投影片上）：

  每個 packet 多多少（eBPF，µs／packet，整台 Pi）；來源：`tests/cpu_alloc/README.md` 實驗 15 的 Fe−T、Fi−T、Fx−T，`bridge`／`routed`。

  | `hook` | 60-1 (Gafgyt)（59 條 connection）`bridge` | 60-1 (Gafgyt) `routed` | CIC-IDS2017 Benign（估計）`bridge` | CIC-IDS2017 Benign（估計）`routed` |
  |---|---|---|---|---|
  | `tc-egress` | +1.49 | +1.69 | +3.0 | +2.6 |
  | `tc-ingress` | +0.08 | +0.03 | +0.1 | +0.5 |
  | `xdp`（generic） | +2.33 | +2.30 | +4.3 | +3.5 |

- 每格是掛了 feature program 的整台 Pi CPU 時間減掉沒掛的（`tc` backend，其他條件相同），µs／packet。三列是 feature program 的三個 hook（見最後的「現在的三個 hook」）；`xdp` 是 generic，因為 USB 網卡沒有 native XDP。`tc-ingress` 在 `tc` backend 時看不到 trusted packet，所以幾乎是 0。
- 左邊兩欄：60-1 (Gafgyt)（59 條 connection）20 kpps 時的差，兩種 `mode`。右邊兩欄：CIC-IDS2017 Benign（5,079 條 connection，每次讀 9,741 筆）每個 packet 的 eBPF 成本，是**估計**：用 20 kpps 和 50 kpps 兩個點的差，解「每秒固定」（讀 map 的 user space 成本）和「每個 packet」（eBPF）兩個未知數（差＝每個 packet 的 eBPF 成本＋每秒固定÷速率，見第 7 頁補充）。60-1 (Gafgyt) 每秒只讀 117 筆，讀取的成本很小（改之前約 0.3 µs／packet，改之後更小），所以直接看 20 kpps 的差。

- bench（`tests/features/bench/`）：Pi 1000 MHz、hash map 5,079 筆、20 輪中位數，把每筆的處理拆成讀 map、解碼、寫 JSON、寫檔＋釋放，不經過 packet；原本的程式留一份（`legacy.rs`）當對照。
- 實驗 15 的第二次跑（改之後）：definition 編譯成步驟＋`BPF_MAP_LOOKUP_BATCH`，同一天、同一台 Pi，其他條件和第一次（第 7 頁）一樣。
- 正確性（DECISIONS §23）：bench 每次執行前用同一次讀取、同一個時間點跑新舊兩邊，中間打 packet 讓 rate 變動，比 3 輪：hash 和 per-CPU 都逐字相同，batch 和一次一個 key（強制走退路）也一樣。原本的單元測試預期值保留。Pi 上 bench 的 `gw` 模式（batch 和一次一個 key）和舊程式比對逐字相同，新舊兩版 `features test` 的輸出（去掉時間欄位、排序後）相同；實驗 15 的 run 沒有 G011–G014，60-1 (Gafgyt) 每次讀 117 筆、`bad_records=0`。

- 每一步各改了多少（bench，ns／筆，合計；每筆記憶體配置）：原本 57,849（76 次）；definition 編譯成步驟、直接寫 JSON 11,236（6 次）；再加 batch 256 4,982（0 次）；現在的 wnc-gw 5,115（0 次，解碼和計算合在一起量）；現在的 wnc-gw 強制一次一個 key（kernel 不支援 batch 時）8,381（0 次）。
- batch 的大小：64、256、1024 只差 6%，選 256；1,000 筆（map 上限 16,384）時 batch 每筆 0.79 µs，空的 bucket 也要掃，影響不大。
- per-CPU hash（4 核心）：原本 64.5 µs，現在的 wnc-gw 6.9 µs（一次一個 key 10.4 µs）。
- 輸出格式：二進位輸出（每格一個型別 byte）寫出來每筆 0.47 µs，比 JSON 少 1.6 µs；格式等讀取端（edge AI、cloud）定了再決定，到時把讀取端解析的成本一起量。
- 每秒固定成本和每個 packet 成本是用 20k、50k 兩點解出來的**估計**，只有 2 輪，同一種組合兩輪的固定成本可以差到約 2 倍（例如 `tc-egress`、`bridge` 的 0.101 和 0.053 秒／秒），所以 0.07–0.10 秒／秒是範圍，不是精確值（`tests/ANOMALIES.md` feat-4）。
- 改之後的 0.07–0.10 秒／秒（一顆 core 的 7–10%）比 bench 換算的 0.050 秒／秒（5.1 µs × 9,741 筆，左表的 49.8 ms）多 0.015–0.055 秒／秒，**沒有拆開量**（有流量時的 cache、tokio 的喚醒、每秒 3.6 MB 的 tmpfs 寫入都可能）；大部分在雜訊內（feat-4）。
- 60-1 (Gafgyt) 改之後的差也小了 0.2–0.3 µs／packet（一顆 core 的約 0.5%）：每秒只讀 117 筆，舊做法約 0.007 秒／秒（一顆 core 的 0.7%），20 kpps 時約 0.3 µs／packet，對得上。
- 每個 packet 的 eBPF 成本：60-1 (Gafgyt) 的 `tc-egress` 約 1.5–1.7 µs、`tc-ingress` 約 0.03–0.08 µs、`xdp`（generic）約 2.3 µs；CIC-IDS2017 Benign 的估計比較大（`tc-egress` 2.6–3.0、`xdp` 3.5–4.3 µs）。為什麼大，候選是 map 大、每個 packet 查表 cache miss 多，以及測試程式的 `LEGACY` map 上限 1,024 筆、CIC-IDS2017 Benign 有 90.5% 的 packet 的 key 在它滿了之後才出現，每個 packet 都查不到再插入失敗（比例驗證過，成本**沒有驗證**，feat-3）。`xdp`（generic）比 `tc-egress` 貴約 1 µs。
- 限制一：實驗 15 那次開機，筆電的 USB 網卡以 USB 2.0 列舉（實驗 13、14 是 USB 3，從筆電的 journald 確認）；相關性驗證過，機制**沒有驗證**（猜測是 cdc_ncm 把 packet 批成大塊送出，爆發讓 Pi 的網卡 ring 溢出）。所以實驗 15 的 T 基準、throughput、中斷次數都和實驗 13、14 不同，只能看實驗 15 內部的差，不能和第 3 頁的數字比；實驗 15 內部兩次的 Fe、Fi、Fx − T 是一致的。60-1 (Gafgyt) 在 50 kpps 時四種工作負載都丟超過 0.1%，所以取 20 kpps（`tests/ANOMALIES.md` feat-1）。
- 限制二：測試的 feature program 每個 IPv4 TCP／UDP packet 都更新 `FLOWS`（hash）、`PFLOWS`（per-CPU hash）、`LEGACY` 三個 map，再呼叫一次 ring buffer output（實驗 15 沒人讀 ring buffer，滿了之後每次都失敗），所以高估只更新一個 map 的使用者程式；「`xdp`（generic）比 `tc-egress` 貴約 1 µs」也是在這支程式上量的（feat-3）。
- 還沒量的：connection 多的時候一次讀要多久、讀的期間事件迴圈停住。用 bench 的每筆 5.1 µs 推算，9,741 筆一次約 50 ms（**推算**），wnc-gw 裡沒量過。另外 Pi 的 live run 沒量過 ring buffer 的特徵、per-CPU map 的讀取、`ips` 模式（實驗 15 只跑 `ids`）。
- 「每筆 0 次記憶體配置」是 hash map 的讀取（bench 的 hash map）；ring buffer 每筆記錄還是各自配置一次（aya 的 `RingBuf` 給的是借用，現在複製成 `Vec`）。

## 5. 給製作的 subagent

- 原始碼：`src/main.typ`，`#import "../../template.typ": *`。版面、小工具（`m()`、`sn()`、`frame()`、`small-tbl()`、`note()`）和架構圖直接參考 `../20261109_security_gateway_專案介紹_Demo/src/main.typ`；第 1 頁的架構圖從那份的第 2 頁改。第 7 頁的 code block 用 14pt，左 TOML、右 JSON；第 6、7、9 頁的表格字級不小於 0.7em。
- 編譯：在報告資料夾跑 `../build.sh -p`，逐頁 PNG 在 `/tmp/<資料夾名>/`，每一頁都要看過：沒有超出頁面、沒有被截斷、表格沒有換行換得很難看、圖的箭頭標籤沒有和節點重疊。
- 輸出：`Security_Gateway_專案進度.pdf`（build.sh 依 title 產生，資料夾裡只能有這一個 PDF）。
- 講稿：`逐字稿.md`，格式照 `../20261109_security_gateway_專案介紹_Demo/逐字稿.md`：檔頭（日期、對應投影片、頁碼說明）、使用方式（含用詞與單位的定義）、**一、當場講**（封面到 Q&A 連著讀，只放要講的話）、**二、補充**（每頁的怎麼讀、實驗怎麼做、被問到時，頁碼對應，不用 `>`）。內容照本文件每頁的「當場講」「補充」，可以順句子，但數字、名詞、推算／推論／沒有量的標記不能改。不要寫改動紀錄。
- 本文件沒寫到的數字不要自己加；需要的話先查 `../../security_gateway/DECISIONS.md`、`../../tests/ebpf/README.md`、`../../tests/cpu_alloc/README.md`、`../../tests/trust_sim/README.md`、`../../tests/features/README.md`，並在回報裡列出加了什麼、出處在哪。

## 6. 查證後的修正（2026-11-19）

依 `驗證報告.md`「需要修改」的 24 項，改了 `src/main.typ`、`逐字稿.md` 和本文件（本文件裡規格本身錯的地方，本文直接改成正確的）。

**有誤**
1. 第 3 頁補充的 11/09 數字：「71–106、33–40」改成 11/09 第 5 頁實際的數字：全部進 Suricata 79.6–106.2 µs、trusted 40.0–97.1 µs（SYN／FIN／RST 照樣進 Suricata），並註明當時是 Pi 的 veth、10 kpps、Suricata 直接跑 NFQ、含 tcpreplay，條件不同、不能和這頁直接比。
2. 第 6 頁「port 上有別人的 TC 程式 → `tc` 沒有 trust」：當場講和補充改成：沒有 trust 的原因是 D001（kernel 沒有 TCX〔6.6 以前〕、缺 `CAP_BPF`／`CAP_NET_ADMIN`、port 不存在）；別人的 TCX 程式只是 warning（D002、D006），trust 照常；執行中被 detach 或網卡被拔掉是 D003。
3. 逐字稿「trust 搬到 TC」章節頁移到第 1 頁之後；使用方式裡的順序說明一併改。

**誤導**
4. 第 10 頁補充：「11/04 建議移到別的執行緒，還沒做」改成「改法**還沒決定**：讀表放到另一個執行緒，或改用 conntrack 的 NEW／DESTROY 事件（DECISIONS §19）」。
5. 第 8 頁 code block：key 寫出全部五個欄位（`saddr`、`daddr`、`sport`、`dport`、`proto`，順序同 `flows.json`）；value、derived 仍各留前三個，用 `…` 標省略。字級 13pt 改 12pt 才放得進一頁。
6. 第 3 頁補充：2.6 µs／packet 標成**推算**（130 ms／s ÷ 5 萬），註明 130 ms／s 只在 CICIoT2023 Benign（8,360 條 connection）量過，固定成本和 connection 數的關係**沒有量**；第 10 頁補充的 130 ms／s 同樣註明；「各 slice 絕對值差很多」那段改成「可能也有固定成本」。
7. 第 6 頁表最後一列加 `ips`；當場講「`ips` 時」；`ids` 的範圍（`bridge` +4.2–8.5、`routed` +1.8–4.5，不含 `routed` 的 CICIoT2023 Benign 例外）放補充。
8. 第 1 頁當場講：「ct mark 的做法沒有拿掉」改成 11/14 改成 TC 時拿掉、11/17 拿回來。

**輕微**
9. 第 2 頁補充：next hop 省多少的實驗編號 11、12 改 10、12。
10. 第 2 頁補充的驗證：Docker 只測 IPv4（testbed 的 gw 不轉送 IPv6）；Pi 含 IPv6 TCP；Pi `bridge` 的 TCP 多 2 個 IPv6 多播 packet 交回 kernel。
11. 第 3 頁補充容量：「CIC-IDS2017、CIC-DDoS2019 Benign 兩者都是 80」改成 CIC-IDS2017 Benign 兩種做法都是 80、CIC-DDoS2019 Benign 的 TC 只有 50–80。
12. 第 3 頁補充：「Pi 上不能用 perf」改成 `perf_event_paranoid=4`、沒有用 perf。
13. 第 4 頁當場講：Benign「56%」改「約 55%」（表上 55.5%）。
14. 第 4 頁補充：alert 的日期「11/02 離線跑」改成 10/30–11/01 離線跑、11/02 報告。
15. 第 3 頁當場講：改成只留經過 gateway、會走 fast path 的 packet（拿掉 SYN、FIN、RST、多播、分片），每段實際送 10 到 20 萬個。
16. 第 3 頁當場講：「TC 最高到 19.7 萬個」改成掃到 19.7 萬個都還沒丟（掃描的上限）。
17. 第 6 頁當場講：「doctor 和 log 會給 warning」改成 doctor（D005）和 log（D001、T014）會提示。
18. 第 7 頁圖與補充：「每 `interval` 秒讀 map（或 ring buffer）」改成 ring buffer 有資料就讀、不看 `interval`。
19. 第 7 頁補充：支援的 map 補 per-CPU array、LRU hash、LRU per-CPU hash。
20. 第 8 頁補充：「四種 map 都得到 20／5 兩條」改成 hash、per-CPU hash、XDP 的 hash 得到 20／5 兩條，ring buffer 25 筆。
21. 第 10 頁當場講：「FIN 會被丟」改「FIN 可能被丟」；投影片上的短句同步改成「FIN 可能被丟」。
22. 逐字稿檔頭：next hop 的定義改成「路由有 gateway 時是那個 router 的位址，直接相連時是目的地本身」。
23. 名詞：「auto trust 規則」「trust 規則本身」改成「auto trust 條件」「trust 的條件」（投影片第 4 頁、逐字稿、本文件）；逐字稿檔頭「check 只用在 doctor 的檢查項目」改成 Suricata 的檢查一律寫 inspection、不寫成「檢查」。
24. 標記：逐字稿「還沒找到」「還沒查」「還沒量」加粗，並加進使用方式列的標記清單（第 10 頁補充的「還沒做」已隨第 4 項改成「還沒決定」）。

## 7. 審稿後的刪減（2026-11-19）

審稿後從投影片拿掉下列內容。投影片拿掉之後，講稿（`逐字稿.md`）裡還沒有的內容補進對應頁的「二、補充」，講稿裡已經有的不重複；第 4 節各頁的規格、「當場講」「補充」同步改成拿掉之後的樣子。本節以下的頁碼，除了標「原」的以外都是新頁碼。

**頁碼對應**（整頁刪掉大綱，之後每頁往前移一號；本文件第 0–6 節和 `逐字稿.md` 的頁碼已全部改成新頁碼，指向 11/09 那份簡報的頁碼不動）

| 原頁碼 | 標題 | 新頁碼 |
|---|---|---|
| 1 | 大綱 | 刪除 |
| 2 | 11/09 之後做了什麼 | 1 |
| 3 | fast path：packet 怎麼走 | 2 |
| 4 | 每個 trusted packet 省多少（Pi） | 3 |
| 5 | 套到 dataset | 4 |
| 6 | idle sweep 與長 connection | 5 |
| 7 | `tc` 與 `ctmark` | 6 |
| 8 | 特徵框架 | 7 |
| 9 | definition | 8 |
| 10 | hook：看得到哪些 packet | 9 |
| 11 | 待決與下一步 | 10 |

投影片共 15 頁（封面、章節頁、Q&A 不編號），編號第 1–10 頁。

**1. 原第 1 頁「大綱」整頁刪除**
- 逐字稿「一、當場講」的「第 1 頁　大綱」整節刪掉（內容是三個部分加待決與下一步的順序，封面和各章節頁已經講出）；檔頭的頁數、頁碼說明、使用方式裡的順序同步改。

**2. 原第 2 頁（新第 1 頁）**
- 刪：core eBPF program → netfilter 箭頭的 `TCX_NEXT` 標籤；wnc-gw → cloud 箭頭的「特徵／trust／block／observe」標籤；下方的時間軸（四個日期點）。
- 版面：時間軸拿掉後，架構圖的節點、字級、上下間距放大，圖和圖例在頁面上置中。
- 講稿：`TCX_NEXT`（交回 kernel 的 packet）本來就在補充的怎麼讀，改成「圖上沒有標」；補充「被問到時」新增兩條：四個日期（11/14 core eBPF program、trust 搬到 TC；11/14 idle sweep、`routed` 的 next hop；11/17 `[trust] backend`；11/18–19 特徵框架）、wnc-gw 和 cloud 之間的箭頭內容（往 cloud 送特徵；cloud 回 trust、block、observe）。當場講沒有提到時間軸，不動（已經口頭講 11/14、11/17 兩個日期）。

**3. 原第 3 頁（新第 2 頁）**
- 刪：netfilter 框內的「forward chain → `ids` chain」；fast path 條件小字裡的「分片、廣播／多播」（保留 SYN／FIN／RST）；「純 SYN：刪兩個方向的 trust」標籤（trust map 的雙向箭頭保留）；表格的「redirect」欄；「（TTL ≤ 1 交回 kernel）」。
- 講稿：這幾項本來都在補充的怎麼讀和當場講；怎麼讀的文字改成「圖上只標 SYN／FIN／RST」「netfilter 裡是 forward chain → `ids` chain」「trust map 的雙向箭頭是查詢和刪除」，並把 redirect 的 helper（`bridge` 用 `bpf_redirect`、`routed` 用 `bpf_redirect_neigh`＋next hop）和 TTL ≤ 1 交回 kernel 寫成「不在投影片上」。

**4. 原第 5 頁（新第 4 頁）**
- 刪：副標的「（trust_sim）」；表格的「packet」欄。
- 講稿：補充的怎麼讀新增一條各 dataset 的全部 packet 數（IoT-23 770 M、CIC-IDS2017 56 M、CIC-DDoS2019 312 M、CICIoT2023 4,482 M、其中 Benign 11 M），並寫明模擬器叫 trust_sim；欄位說明拿掉「packet」欄。

**5. 原第 7 頁（新第 6 頁）**
- 刪：比較表的「trusted packet」列、「idle sweep／next hop」列、最後一列「每個 trusted packet（Pi，`ips`，50 kpps）」。
- 講稿（補充「被問到時」）：
  - 「trusted packet」「idle sweep／next hop」兩列：`tc` 是 TC redirect、`ctmark` 是 netfilter forward chain accept；idle sweep 和 next hop，`tc` 都有，`ctmark` 沒有 idle sweep（跟著 conntrack 逾時），next hop 是 kernel 自己查。
  - 成本那列：`ctmark` 比 `tc` 貴，`bridge` +3.7–8.5 µs、`routed` +0.8–4.4 µs（`ids` 時的範圍沿用原有的一條）。補充一條和第 3 頁的差別：第 3 頁是 eBPF 之前的舊 ct mark（實驗 13 的 C，commit `16137e0`）對 TC；這列是現在程式的 `ctmark` backend（實驗 14 的 K）對 `tc`，所以數字不同；K 比 C 多一支掛著的 core eBPF program，差距多約 1 µs（`bridge`）、0.3 µs（`routed`）。
  - 當場講關於成本的那句（「所以 `tc` 維持 default」）保留口頭講，不動。
  - 補充原有的「表上 `tc` 那格的『—』」一句因為該列已刪，一併拿掉。

**6. 原第 8 頁（新第 7 頁）**
- 刪：「檢查格式」框內的 `doctor／run`；「（ring buffer：有資料就讀）」；第三個原則「definition 用自己的簡單 JSON」（投影片剩兩個原則）。
- 講稿：`doctor`／`run`、ring buffer 有資料就讀本來就在補充的怎麼讀；第三個原則改寫成「投影片上沒有的第三個原則是 definition 用自己的簡單 JSON，不用 JSON Schema（當場講最後一段）」，當場講本來就有。

**7. 原第 9 頁（新第 8 頁）**
- 刪：右上「運算」只留標題一行「運算：13 種」，逐一列出的運算名稱拿掉。
- 講稿：13 種運算的四行名稱本來就在補充的怎麼讀，改成「右上只標『運算：13 種』，沒有列名稱」。

**8. 原第 10 頁（新第 9 頁）**
- 刪：上表的「GRO」欄；下方驗證的小字與 20／40／40 小表。
- 講稿：補充「被問到時」新增 GRO（`xdp` 合併前〔native XDP 時〕、`tc-ingress`／`tc-egress` 合併後）和驗證的設定（20 個不 trust ＋ 20 個 trusted 的 UDP、數字是每個 hook 數到的 packet 數、Docker 和 Pi 相同）；驗證的數字（`tc` 是 20／40／40、`ctmark` 是 40／40／40）本來就在當場講，只把「下面是驗證」「表上的數字」改成不指向投影片的說法。

**版面**
- 拿掉內容後，第 1、2、4、6、7、8、9 頁的圖、表、字級各放大一點，內容在頁面上置中，沒有留下大片空白。

## 8. 11/20：特徵範圍縮小與稽核修正

依 `tests/ANOMALIES.md`（2026-11-20 稽核）和使用者的決定，改了 `src/main.typ`、`逐字稿.md` 和本文件（第 0–5 節已改成改完之後的樣子）。投影片共 16 頁（封面、章節頁、Q&A 不編號），編號第 1–11 頁。

**頁碼對應**（新增一頁「特徵的成本（Pi）」，待決與下一步往後移；第 1–9 頁不變）

| 原頁碼 | 標題 | 新頁碼 |
|---|---|---|
| 1–9 | （不變） | 1–9 |
| — | 特徵的成本（Pi） | 10（新增） |
| 10 | 待決與下一步 | 11 |

**A. 特徵章節縮小範圍**（使用者決定：只講到「eBPF 算出特徵、user space 拿得到資料」，不講 user space 可以定義的運算）
1. 第 7 頁：流程改成 feature program（使用者提供，在 hook 上算）→ 檢查格式 → 載入、掛到 hook → 讀 map（批次）或 ring buffer → 照 definition 解碼 → `features/<name>.jsonl`；拿掉 derived 那一步；原則改成「不提供 feature program」「definition 描述 map 的格式」。講稿同步，不講 derived、不講運算（第 1 頁當場講、封面補充、第 7 頁補充也一併改）。
2. 第 8 頁：JSON 只留 `map`、`key`、`value`，照 `tests/features/flows.json` 的欄位順序，key、value 的欄位全部列出（拿掉 derived 之後放得下，不再用 `…` 省略 value）；拿掉「運算：13 種」和檢查表的「derived 的引用」列；講稿的運算內容（13 種運算、運算的細節、enum、mean／std／pps 的手算驗證）全部刪掉。詞彙表的 derived 一併拿掉。
3. 第 9 頁：投影片不變。講稿補充加一句驗證範圍：`tc-ingress`、`tc-egress` 的 trusted 欄在 Docker（`routed`、UDP、單向）數過一次、Pi 確認過，沒留輸出檔；`xdp` 列和「被丟掉的 packet」欄是依 kernel 路徑的推論，還沒測（ANOMALIES hook-1、feat-7）。當場講的驗證句同步改成只講有數過的兩個 hook（`tc-ingress` 20、`tc-egress` 40；`ctmark` 兩個都是 40），不再說「其他兩個是 40」「三個都是 40」。
4. 新第 10 頁「特徵的成本（Pi）」：上表 hook × slice（實驗 15 的 S_m60 @20k Fe−T、Fi−T、Fx−T，和 C17_Benign 的每個 packet（eBPF）估計）、下表 user space 讀取改之前 → 改之後、改法一句、小字條件。講稿含怎麼讀、估計的算法、舊做法慢的原因、限制（USB 2.0、測試程式多做事）和還沒量的部分。
5. 待決頁拿掉「特徵的成本（Pi）」；講稿「還沒決定的有四件」改成三件。

**B. 稽核修正**（使用者同意）
1. 第 3 頁拿掉 CICIoT2023 DNS Spoofing 一列（pcap snaplen 1500、29,018 個幀被截斷，ct mark 的路徑丟 20.88%、TC 照樣轉送，不是對等比較，cpu14-3）。講稿範圍：`bridge` 少 2.9–7.5 µs、`routed` 少 1.7–4.2 µs，「7 個 slice」改「6 個」；容量兩個範圍（ct mark 50–80、TC 50–197）去掉 DNS 之後不變，只把補充的容量清單拿掉 DNS 那項。第 6 頁補充的 `ctmark` 對 `tc` 範圍改成不含 DNS：`ips` `bridge` 4.23–8.46、`routed` 1.98–4.38；`ids` 去掉 DNS 重算（見下）後 `bridge` 4.15–8.54、`routed` 1.79–4.50，和原本的 4.2–8.5、1.8–4.5 相同（DNS 不是 `ids` 的下界）。第 6 頁當場講同步改成 `bridge` 4.2 到 8.5 µs、`routed` 2.0 到 4.4 µs。
2. 逐字稿的修正（照 ANOMALIES 的對應項目）：
   - `routed` CICIoT2023 Benign 例外：多出來的不在 CPU1 網卡中斷，是 CPU2／3 上和速率無關、隨 trust connection 數增加的背景 task CPU；轉送路徑（CPU0＋1）上 TC 仍比較省；哪個 task 還沒查（cpu13-1、cpu13-2、cpu14-1）；拿掉「wnc-gw 本身的 CPU 兩種 mode 一樣」。當場講同步（不再說「原因還沒找到」，改成「多出來的不在轉送路徑上，是另外的背景 task 的 CPU，是哪個 task 還沒查」）。
   - 「50 kpps」：補充加註量測窗含 `sleep 2` 和 ssh 快照、和速率無關的 CPU 被放大約 1.5 倍（cpu14-8）。130 ms／s 換算成每個 packet 改成約 3.6–4.1 µs（推算：130 ms／s ÷ 窗內實際速率 3.2–3.6 萬 pps）。
   - 容量：丟在 Pi 的 USB 網卡 eth1 的收包 backlog，代表測試平台的限制（cpu13-3）；「原因沒有查」改成「丟在 USB 網卡的 backlog，更深的原因還沒驗證」；0.1% 實際約 0.05%，補充和詞彙說明加一句（cpu13-4）。當場講的容量段加一句「丟包發生在 Pi 的 USB 網卡，是測試平台的限制，不代表正式設備」。
   - slice 大小：FTP-Patator 實際送出 74.6%、平均 659 B；CICIoT2023 Benign 實際送出平均 201 B（cpu14-4）；拿掉「1,289 bytes」「301 bytes」。
   - 「487,051 條 connection 在 trust 之前就有 alert」改成「487,051 次拒絕 trust（同一條 connection 可能重複算）」。
   - 第 5 頁左表欄名改成「之後送 inspection 的 packet（上限）」（投影片、講稿都改），講稿說明是上限、`ctmark` 也會檢查其中一部分（ts-3）；補充加 CICIoT2023 約 10% 被刪掉的會回來（ts-4）。當場講「被刪掉的 connection 之後又有流量的很少」同步改成「不多……CICIoT2023 比較多，約 10%」。
   - 「ct mark 和 TC 的 fast path 比例幾乎一樣」：數字保留；這句本來就沒有原因說明，維持原樣。
   - E2：加註「不批次時；批次時 ctnetlink 2.4 µs；各跑 1 次」。A3：加註 TCX 0.5 µs 穩定，整支約 1 µs 是 5 輪平均、單輪 0.2–2.1 µs（ebpf-A3-2）。
   - 「wnc-gw 比同樣送法的 bench 貴 0.3–0.6 µs」：改成大部分是條件不同（bench 不刪 trust，多送 0.79%），`routed` 剩 0.1–0.35 µs 還沒驗證（rt-1）。
   - 推算 −1.9／−2.2：補「假設一個 20 萬 packet 的 slice 能代表整個 dataset（沒有驗證）」，「routed 的差比較小」改成「`routed` 在 CICIoT2023 Benign 反而變貴」。

**不處理**（可能是 wnc-gw 的 bug，另外做實驗確認，相關句子沒動）：ANOMALIES 的 tls-1、ts-1、ts-2、ct-1、tls-2。

**這次查的數字與出處**
- 第 10 頁上表：S_m60 @20k 的 Fe−T／Fi−T／Fx−T（bridge、routed）和 C17_Benign 每個 packet（eBPF）估計（Fe 3.0／2.6、Fi 0.1／0.5、Fx 4.3／3.5）：`tests/cpu_alloc/README.md` 實驗 15 的兩張表。「59 條 connection」「5,079 條 connection」「每次讀 9,741 筆」「S_m60 每秒讀 117 筆」：同一節的做法。
- 第 10 頁下表：每筆 57.8 → 5.1 µs：DECISIONS §23「讀取的成本」的 bench 表（57,849 ns、現在的 wnc-gw 5,115 ns；bench 的 hash map 5,079 筆、20 輪中位數）；每秒固定 0.74–0.78 → 0.07–0.10 秒／秒、C17 `bridge` 20k 的 Fe−T +42.8 → +6.8 µs：實驗 15 的表與說明；0.56、0.2、0.015–0.055 秒／秒：實驗 15 的「怎麼讀」。
- 第 6 頁 `ids` 範圍：`python3 -I tests/cpu_alloc/alloc.py trust14 ~/datasets/throughput/cpu_alloc/trust14.kvl 50 120` 的 bridge ids、routed ids 兩張表，去掉 I23_DNS_Spoofing（routed 另外去掉 I23_Benign_Final 的例外）：bridge 最小 D12_Benign 4.15、最大 C17_FTP-Patator 8.54；routed 最小 C17_Benign 1.79、最大 S_h5 4.50。`ips` 的 4.23–8.46、1.98–4.38 從實驗 14 表重算也相同。
- 第 5 頁補充的 0.14%、0.43%、1.4%：投影片表的 146／100,703、23／5,351、27／1,950 相除；CICIoT2023 的 7,541／76,844 ≈ 9.8%（和 ts-4 的 90.2% 不再有流量一致）。
- 3.6–4.1 µs：130 ms／s ÷ 32–36 kpps（cpu14-8 的窗內實際速率）。
- 第 10 頁補充的 90.5%（LEGACY map 滿了之後的 key）、`tc-egress`／`bridge` 的 0.101 與 0.053 秒／秒、「約 50 ms」（9,741 × 5.1 µs，推算）：ANOMALIES feat-3、feat-4 及 bench 每筆值。

**和指示不同的地方（講稿或投影片照查證結果寫，已回報）**
- cpu14-8 的「差值不受影響」：ANOMALIES 的影響欄寫的是「所有幾千條連線的 slice 上 T 對 K 的數字」會受影響（T 多的每條連線背景被放大），所以補充寫成「兩種做法都有的背景相減後抵銷，但 T 在 connection 多的 slice 多的固定成本也被放大，TC 省的量可能被少算」。
- 第 10 頁條件小字原本是「每個 packet 更新一個 5-tuple hash map」，`tests/features/prog/src/main.rs` 的 `record()` 實際更新 FLOWS、PFLOWS、LEGACY 三個 map 並寫一筆 ring buffer（feat-3），改成「更新 3 個 map（含 5-tuple 的 hash map）並寫一筆 ring buffer」。
- 第 9 頁當場講的驗證句：DECISIONS §23 寫 Docker 的 `run_docker.sh` 數到 `xdp` 40，但 ANOMALIES feat-7 指出功能測試沒有留輸出檔、使用者指示 `xdp` 列視為還沒測，所以當場講不再引用 `xdp` 的數字。

## 9. 11/20：Docker 確認 `tc` 的四個問題

依 2026-11-20 在筆電 Docker 上確認 ANOMALIES 的 tls-1、ts-1、ts-2、cpu14-3 的實驗結果，改了 `src/main.typ`、`逐字稿.md` 和本文件（第 0–5 節已改成改完之後的樣子；第 6–8 節是當時的紀錄，頁碼維持當時的編號）。這次所有新內容的唯一來源是本節最後複製的結果檔，數字照抄，沒有加結果檔以外的數字；「確認」和「推論」的區分照結果檔。投影片共 17 頁（封面、章節頁、Q&A 不編號），編號第 1–12 頁。

**頁碼對應**（第 6 頁之後新增一頁，後面各頁往後移一號；第 1–6 頁不變）

| 原頁碼 | 標題 | 新頁碼 |
|---|---|---|
| 1–6 | （不變） | 1–6 |
| — | `tc` 的四個問題（Docker 確認） | 7（新增） |
| 7 | 特徵框架 | 8 |
| 8 | definition | 9 |
| 9 | hook：看得到哪些 packet | 10 |
| 10 | 特徵的成本（Pi） | 11 |
| 11 | 待決與下一步 | 12 |

**改了什麼**
1. 新增第 7 頁「`tc` 的四個問題（Docker 確認）」：一張表（問題｜`tc`｜`ctmark`）四列、表下小字條件；當場講（發現的經過、四個問題、共同原因、影響、修法還沒決定）和補充（怎麼讀、四個實驗的做法和數字、確認／推論的分開、修法候選）見第 4 節。
2. 第 5 頁：左表標題加「模擬」；當場講加「左邊是模擬值，模擬假設 trust 結束之後會重新 trust；實測 `tc` 在 trust 結束（idle sweep 或 TTL 到期）之後不會再 trust，見第 7 頁」；補充「被刪掉的 trust 要等 TTL 到期才會重新觀察」那條改成實測 `tc` 不會再 trust、模擬是假設會重新 trust；怎麼讀裡「之後送 inspection 的 packet（上限）」加註左表是模擬值。右表「斷／不斷」不變。
3. 第 4 頁：補充的「近似」加 trust_sim 假設 TTL 到期後會重新 trust、實測 `tc` 不會，所以 `tc` 的 fast path 比例對長 connection、週期性 UDP 是高估（沒有重算）。
4. 第 6 頁：比較表的「port 重用」列本來就只寫純 SYN，投影片不變；當場講加「FIN、RST 之後的差別見下一頁」，補充加一條 FIN、RST 的差別見第 7 頁。
5. 第 10 頁（hook）：§8 A.3 和該節「和指示不同的地方」最後一條把 `xdp` 的 40 拿掉，是依當時錯誤的指示。依 `security_gateway/DECISIONS.md` §23 和 `tests/features/README.md`：`run_docker.sh`（Docker，`routed`，veth native）與 `features_pi.sh`（Pi，`bridge`，veth native、generic 各跑一次）都數到 `xdp` 40（`ctmark` 時三個 hook 都是 40）。當場講的驗證句加回 `xdp`（`tc` backend 時 `tc-ingress` 20、`tc-egress` 和 `xdp` 40；`ctmark` 三個都是 40）；補充的驗證範圍改成三個 hook 的 trusted packet 欄都數過，「還沒測」只留「被丟掉的 packet」欄。
6. 第 12 頁（待決與下一步）：待決加「`tc` 的四個問題的修法」（投影片四點）；當場講「三件」改「四件」並講修法的建議和候選（還沒決定）；下一步的 timer 對齊補一句要先修第 7 頁的前兩個問題，再做 timer 的實驗（當場講和補充；投影片上的 timer 那一點沒有改）。
7. 第 1 頁：補充的日期列表加「11/20 稽核實驗資料、Docker 確認 `tc` 的四個問題」。
8. 頁碼同步：逐字稿和本文件第 0–5 節的頁碼、檔頭（17 頁、第 1–12 頁、各章節的頁碼範圍）、使用方式的順序；逐字稿新增名詞 INVALID；數字的範圍加第 7 頁。本文件第 4 節第 4 頁補充原本指向待決頁的「第 10 頁」是舊的，改成第 12 頁。

**和指示不同或指示沒寫的地方**
- 第 7 頁投影片：`tc` 欄的結論用紅字（`bad`），括號裡的原因（conntrack 判 INVALID、到 idle sweep）放第二行、灰色小字，避免欄寬不夠換行；表下小字在「筆電 Docker、routed、各跑 1 次」之後加「FIN、RST 的 `ctmark` 沒測」，避免設計上的行為被當成量到的。
- 第 5 頁左表標題加「模擬」：投影片上沒有和實測矛盾的字，但左表是模擬值，加標示讓它和右邊的實測分開。
- 第 5 頁當場講和補充「實際送 inspection 的比例／packet 比這欄多」標成**推論**：模擬假設重新 trust 後就不再計數，實測 `tc` 不再 trust，所以只會更多，但沒有重算。
- 第 7 頁當場講的影響：指示寫「第 3、4 頁的數字是每個 trusted packet 的成本不受影響」，但第 4 頁的 fast path 比例和推算的平均是模擬值；講稿寫成「第 3 頁每個 trusted packet 的成本不受影響，第 4 頁推算用的差也是這個；但第 4 頁 fast path 的比例對長 connection 和週期性 UDP 是高估」。
- 第 3 頁補充「kernel 是在哪裡丟的**還沒驗證**」沒改：這次 Docker 看到 gw 的 `InTruncatedPkts` +20，但那是另一個實驗（Docker、UDP、手動 `trust add`），不是 Pi 的 slice；只在第 7 頁補充寫「這次只在 Docker 看到」。

**出處：結果檔（完整複製）**

### 出處：2026-11-20 Docker 確認 ANOMALIES 的四個可能 wnc-gw 問題

環境：筆電 Docker routed testbed（cli 10.0.1.2 — gw — srv 10.0.2.2），wnc-gw d8b8a4a 的 debug build，`protection = "ids"`。
gw 容器 `nf_conntrack_acct = 1`、`nf_conntrack_tcp_be_liberal = 0`、`nf_conntrack_udp_timeout = 30`、`udp_timeout_stream = 120`。
腳本都在 scratchpad（tls1_quick.sh、ts1.sh、ts2.sh、trunc.sh），每種各跑 1 次。

#### tls-1：`tc` 的 trust 結束後，TCP connection 再也不會被 trust（確認）

設定：auto trust，`ttl = 30`，一條 TLS 1.3 connection 每 0.2 秒送一行、等回音，持續 150 秒（**沒有閒置**，只有 TTL 到期）。每 5 秒記錄。

| | `tc` | `ctmark` |
|---|---|---|
| trust | 第 15 秒 trust，第 52 秒 TTL 到期後**再也沒有 trust**（看到第 146 秒） | 第 11 秒 trust，之後每次 TTL 到期 5–10 秒內就重新 trust（150 秒內 trust 4 次） |
| conntrack 這條 entry 的計數 | trust 期間停在 146／75（trusted packet 不經過 conntrack），**trust 結束後也一直停在 146／75** | 一直增加（到 1,468／736） |
| conntrack 的 invalid 計數 | trust 結束後每 5 秒 +78（和這條 connection 的 packet 速率相同；第 146 秒 1,461） | 不變 |
| ids chain | trust 結束後每個 packet 都進 Suricata（221 → 1,682） | 只有 trust 間隔時增加（146 → 518） |
| connection | 沒斷（748／748） | 沒斷（748／748） |

- 確認的：`tc` 時 trust 結束後，conntrack 把這條 connection 的每個 packet 都判成 INVALID、計數不再增加，auto trust 永遠等不到 `min_packets`，所以不再 trust。不需要閒置，TTL 到期就會發生；ANOMALIES 原本以為只發生在 idle sweep 之後。
- **推論**（沒驗證）：INVALID 的原因是 trust 期間 conntrack 沒看到兩邊的資料，trust 結束後的 seq／ack 超出 conntrack 記得的窗（`be_liberal = 0`）。想在 gw 的 netns 設 `be_liberal = 1` 驗證，容器沒有權限（要 host 的 sudo），沒做。
- 影響（**推論**）：`tc` 下任何 trust 過的 TCP connection，trust 結束後整個剩下的壽命都送 inspection；有 `ct state invalid drop` 的防火牆（例如 OpenWrt fw4）會把這種 connection 切斷；conntrack entry 停在 ESTABLISHED（FIN 也是 INVALID 的話，entry 要 5 天才逾時）。trust_sim 假設 TTL 到期後會重新 trust，所以高估了 `tc` 的 fast path 比例（長 connection）。

#### ts-1：週期性的 UDP 在 `tc` 下只會被 trust 一次（確認）

設定：auto trust，`ttl = 150`、`min_packets = 3`；UDP request／reply：前 10 秒每 0.5 秒一對，之後每 40 秒一對，到第 370 秒。

| | `tc` | `ctmark` |
|---|---|---|
| trust 期間的 conntrack entry | 計數停在 16／16、沒有刷新，第 122 秒剩 5 秒、第 132 秒消失 | 每 40 秒一對刷新回 120 秒，計數一直累積 |
| TTL 到期（第 160 秒左右）之後 | 每一對都建新 entry（逾時 30 秒、計數 1／1），30 秒後消失；**到第 365 秒都沒有再 trust** | 第 254 秒重新 trust（`packets_original=3`） |
| 回音 | 29／29 | 29／29 |

- 確認的機制：trusted packet 不經過 conntrack，entry 不刷新而逾時；之後每次只看到一對、單一 entry 只活 30 秒，永遠到不了 `min_packets`。週期比 30 秒長、比 120 秒短的 UDP（NTP、IoT 心跳）都會這樣。

#### ts-2：`tc` 的 trust 在 FIN、RST 之後還在（確認）

設定：`tc` backend，手動 `trust add` 一條 TCP connection，用 FIN（一般 close）或 RST（`SO_LINGER 0`）關掉；關閉後 3 秒、133 秒各從 cli 用 raw socket 送 20 個同 5-tuple 的 ACK+PSH packet（seq 任意）。

| | FIN | RST |
|---|---|---|
| 關閉後 `trust list` | 還在 | 還在 |
| 3 秒後 20 個 packet | trust map 計數 41 → 61（全部走 fast path） | 40 → 60 |
| 133 秒後（conntrack entry 已經消失） | 61 → 81 | 60 → 80 |

- ids chain 每次 +20 是 srv 回的 RST（RST 一律交回 kernel、送 Suricata，也不會刪 trust）。
- 只有純 SYN 會刪 trust；FIN／RST 之後同一個 5-tuple 的非 SYN packet（序號任意）在 idle sweep（TCP 600 秒）或 TTL 之前都不經 inspection。`ctmark` 沒有測（mark 跟著 conntrack entry，entry 消失就沒有 mark）。

#### cpu14-3：`tc` 的 fast path 會轉送 kernel 會丟的截斷 packet（確認）

設定：手動 `trust add` 一條 UDP；從 cli 用 AF_PACKET 送 20 個正常的、20 個截斷的幀（IPv4 tot_len 寫 1500，實際只有 100 bytes）。

| | `tc` | `ctmark` |
|---|---|---|
| 20 個正常的 | srv 收到 20、trust map +20 | srv 收到 20 |
| 20 個截斷的 | **srv 收到 20**、trust map +20、gw 的 `InTruncatedPkts` 0 | srv 收到 0、gw 的 `InTruncatedPkts` +20 |

- 確認：core eBPF program 不檢查 IP 長度，截斷（畸形）的 packet 照樣 redirect。Pi 實驗 14 的 I23_DNS_Spoofing 結果（ctmark 丟 20.88%、tc 0%）就是這個。


## 10. 11/21：只講 TC 與特徵框架

使用者的決定（原文）：「我想可以先說明 ct mark 移到 TC 與相關的數據比較；與可以自訂eBPF封包並算出特徵給user space做使用，和設定檔。其他的我覺得還沒完整做好，像是forwarding應該根據hook的地方一起處理，保證在程式最前面這樣只要trust就不用浪費時間算特徵。另一個是為了讓trust可以被撤銷，所以有一些特徵判斷會在forwarding前面，所以eBPF的順序應該是: 撤銷特徵eBPF -> forwarding -> 給 ai 的特徵」。

依此改了 `src/main.typ`、`逐字稿.md` 和本文件（第 0–5 節已改成改完之後的樣子；第 6–9 節是當時的紀錄，頁碼維持當時的編號）。投影片共 15 頁（封面、章節頁、Q&A 不編號），編號第 1–10 頁。這次所有內容都是既有的，沒有新增數字；被拿掉的內容都移到講稿補充，沒有讓資訊消失。

**新頁序與頁碼對照**（第 1–4 頁不變；拿掉三頁，後面的往前移）

| 原頁碼（11/20） | 標題 | 新頁碼 |
|---|---|---|
| 1 | 11/09 之後做了什麼 | 1 |
| 2 | fast path：packet 怎麼走 | 2 |
| 3 | 每個 trusted packet 省多少（Pi） | 3 |
| 4 | 套到 dataset | 4 |
| 5 | idle sweep 與長 connection | 拿掉（講稿補充最後一節） |
| 6 | `tc` 與 `ctmark` | 5 |
| 7 | `tc` 的四個問題（Docker 確認） | 拿掉（講稿補充最後一節） |
| 8 | 特徵框架 | 6 |
| 9 | definition | 7（標題改成「設定檔與 definition」） |
| 10 | hook：看得到哪些 packet | 拿掉（講稿補充最後一節） |
| 11 | 特徵的成本（Pi） | 8（標題改成「user space 讀取特徵的成本（Pi）」） |
| 12 | 待決與下一步 | 9 |

章節頁不變：「trust 搬到 TC」（第 2–4 頁）、「`[trust] backend`」（第 5 頁）、「特徵」（第 6–8 頁）。

**改了什麼**
1. 原第 5 頁（idle sweep 與長 connection）、原第 7 頁（`tc` 的四個問題）整頁拿掉。講稿「一、當場講」刪除；「二、補充」合併成補充最後的一節「沒有投影片：idle sweep 與長 connection、`tc` 的四個問題（被問到再講）」，內容照原文保留（idle sweep 的實驗、TLS 長 connection 的實測、四個實驗的數字、flowtable 的比較、修法候選）。其他頁講稿指向這兩頁的地方改成指向這一節（第 1 頁補充的日期列表、第 4 頁補充、第 5 頁補充和當場講、第 9 頁補充、詞彙裡的 INVALID）或改寫成不需要那一頁也通順（第 5 頁當場講的 FIN、RST 那句、第 9 頁當場講的 gap／從中途接手）。
2. 原第 10 頁（hook）整頁拿掉。講稿移到補充最後的一節「沒有投影片：現在的三個 hook（被問到再講）」，原文保留（表、當場講、補充），開頭加一句：hook 的位置和 forwarding 要一起重新設計（見第 9 頁待決與下一步），現在的三個 hook 是暫時的做法。詞彙裡的 hook 一併改。
3. 原第 11 頁只留 user space 讀取的改進：每筆 57.8 → 5.1 µs（bench）、每秒固定 0.74–0.78 → 0.07–0.10 秒／秒、C17 `bridge` @20k 每個 packet 多的成本 +42.8 → +6.8 µs，加改法一句。每個 hook 的 eBPF 成本那張表移到講稿第 8 頁補充（數字照原樣，含左兩欄、右兩欄的說明）。標題改成「user space 讀取特徵的成本（Pi）」；當場講拿掉每個 hook 的那一段。
4. 原第 9 頁（新第 7 頁）加設定檔：左邊 `setting.toml` 的 `[[features]]`（`name`、`program`、`entry`、`definition`、`hook = "tc-egress"`、`interval`，欄位照 DECISIONS §23「設定」，不放 `xdp_mode`），右邊 `flows.json`；載入前的檢查表放在左下（版面放得下，沒有移到講稿）。標題改成「設定檔與 definition」。當場講加設定檔怎麼對應（`program` 是使用者編好的 eBPF ELF、`entry` 是程式名稱、`definition` 是 JSON、`interval` 是每幾秒讀一次 map；`hook` 只說掛在哪、之後和 forwarding 一起重新設計）；補充保留 `[[features]]` 的限制（最多 16 個、`name` 規則、`interval` 1–3600 預設 1），搬到這頁。
5. 原第 8 頁（新第 6 頁，特徵框架）：圖和文字本來就只寫「hook」、沒有列 xdp／tc-ingress／tc-egress，投影片沒有改。補充裡的設定欄位清單搬到第 7 頁，這頁留一條指向第 7 頁。詞彙裡的 hook 改成只寫「掛在哪」，三個位置指向補充最後一節。
6. 待決與下一步（新第 9 頁）：待決第三條改成一句帶過 `tc` 的問題（「`tc` 在 trust 結束後與 connection 關閉時的處理（Docker 確認 4 個問題）」）；當場講用三句說明並指向補充最後一節、不逐項唸。下一步加第三條「eBPF 的順序（還沒設計）：撤銷用的特徵 → forwarding → 給 AI 的特徵」；當場講說明 forwarding 要和 hook 的位置一起處理、保證在最前面，為了讓 trust 能被撤銷、判斷撤銷用的特徵要在 forwarding 前面；補充加兩個待釐清（標還沒決定）：給 AI 的特徵排在 forwarding 之後、trusted packet 被 redirect 後就算不到；撤銷用的特徵排在 forwarding 前面、使用者程式的回傳值可以跳過 forwarding（和現在 `xdp` 的風險同一級）、可以考慮由 core eBPF program 呼叫、回傳值由 core 解讀。「先修 tls-1、ts-1 再做 timer 實驗」那句保留在講稿（當場講、補充）。
7. 頁碼同步：逐字稿檔頭（14 頁、第 1–9 頁）、使用方式的順序與「補充最後三節沒有投影片」、詞彙（INVALID、多多少、CPU 秒／秒）、數字的範圍、封面補充（第 5 頁、第 1–4 頁、第 6–8 頁、沒有放投影片的清單）、各頁補充裡的頁碼；本文件第 0–5 節同步（頁序表、每頁規格、§1 查證表的頁碼、§2 詞彙）。第 1 頁補充的日期列表保留。封面當場講改成「兩件事」。

**版面**
- 新第 7 頁：左欄 TOML＋載入前的檢查表、右欄 JSON，code block 14pt；新第 8 頁：表格放大（字級 1.05em、列距加大），「改之後」欄綠色粗體；新第 9 頁：字級 0.95em、兩欄比例 0.9：1.1，「還沒設計」橘色粗體；新第 5 頁（`tc` 與 `ctmark`）表格列距加大、設定行放大。沒有大片空白。

**和指示不同或指示沒寫的地方**
- 新第 8 頁最後一列的標籤寫「每個 packet 多的成本（`bridge`，20 kpps）」，條件小字加「掛在 `tc-egress`」：這個數字是 feature program 掛在 `tc-egress` 時的整台 Pi CPU 差（含 eBPF 成本和 user space 讀取），hook 頁拿掉之後保留量測條件，不然數字沒有出處；沒有列 hook 的選項。
- 原第 5、7 頁當場講刪除，但當場講裡才有的內容（idle sweep 的作用與對齊的逾時、開發者擔心的事、idle／gap 的定義與結果、四個問題的共同原因與影響）在補充最後一節以「怎麼講」保留，兩個表的數字以「怎麼讀」裡的文字保留；原本的 `tc` 四列表改成編號 1–4 的整理。
- 原第 12 頁當場講 timer 那句「也就是第 5 頁那兩種情況」：第 5 頁拿掉，改成就地說明 gap（Suricata 還記得，中間少了一段資料）和從中途接手（Suricata 已經忘了）。
- 詞彙「forwarding」「撤銷用的特徵」「給 AI 的特徵」是依開發者的決定原文寫的解讀：forwarding ＝ 查 trust map、trusted packet 直接 redirect 的那一段（fast path）；撤銷用的特徵 ＝ 用來判斷要不要撤銷 trust 的特徵；給 AI 的特徵 ＝ edge AI、cloud 的模型要的特徵。需要使用者確認。
- 待釐清二裡「`xdp` 的 feature program 排在 core eBPF program 前面」是補的說明，依據 DECISIONS §23 掛點表（XDP 在核心程式之前）；待釐清一的「機制和現在 `tc-ingress` 看不到 trusted packet 一樣」依據同一張表。
- `name` 的規則寫「小寫英文、數字、底線，以英文字母開頭」：DECISIONS §23 只寫「小寫英文、數字、底線」，「以英文字母開頭」來自 `src/config/mod.rs`（錯誤訊息）和 `src/features/definition.rs`。
- 當場講的 eBPF 順序，「forwarding 保證在最前面」和「撤銷用的特徵在 forwarding 前面」照開發者原話並列，中間用「另一方面」連接；兩者的關係（撤銷用的特徵是例外）還沒設計。

## 11. 11/21：讀取特徵改成問題→改進→數據

使用者的意見（原文）：「我覺得先寫原本架構，然後發現的問題，在寫怎麼改進，最後給實驗數據」。

依此把原第 8 頁（user space 讀取特徵的成本（Pi））拆成兩頁，改了 `src/main.typ`、`逐字稿.md` 和本文件（第 0–5 節已改成改完之後的樣子；第 6–10 節是當時的紀錄，頁碼維持當時的編號）。這次沒有新增數字：所有數字來自 `security_gateway/DECISIONS.md` §23「讀取的成本」和 `tests/cpu_alloc/README.md` 實驗 15，照抄。投影片共 15 頁（封面、章節頁、Q&A 不編號），編號第 1–10 頁。

**新頁序與頁碼對照**（第 1–7 頁不變；原第 8 頁拆成兩頁，待決與下一步往後移一號）

| 原頁碼（11/21 §10） | 標題 | 新頁碼 |
|---|---|---|
| 1–7 | （不變） | 1–7 |
| 8 | user space 讀取特徵的成本（Pi） | 8「讀取特徵：原本的做法與問題」、9「讀取特徵：改進與結果」 |
| 9 | 待決與下一步 | 10 |

**改了什麼**
1. 第 8 頁「讀取特徵：原本的做法與問題」：上半是原本的流程圖（每筆 entry 一輪：`BPF_MAP_GET_NEXT_KEY`＋`BPF_MAP_LOOKUP_ELEM` 2 次 syscall → 解碼成 `Value` → `serde_json`、`format!` → 寫檔，標每筆約 76 次記憶體配置）；下半是發現的問題（實驗 15 第一次跑：CIC-IDS2017 Benign `bridge`，20 kpps +42.79 µs、50 kpps +20.35 µs，幾乎都是每秒固定的成本，約 0.75 秒／秒）。
2. 第 9 頁「讀取特徵：改進與結果」：左上是改之後的流程（啟動時把 definition 編譯成步驟 → 每次讀 `BPF_MAP_LOOKUP_BATCH` 一次 256 筆 → 直接從 bytes 寫 JSON → 寫檔，標每筆 0 次記憶體配置）；下半左是 bench 的每筆成本表（讀 map、解碼〔含 definition 的計算〕、寫 JSON、寫檔＋釋放、合計），右是實驗 15 的每個 packet 多的 CPU（兩個 slice × 兩種 `mode`，改之前 → 改之後）和每秒固定成本一行。每個 hook 的 eBPF 成本表仍只在講稿補充（移到第 9 頁補充）。
3. 原第 8 頁的講稿內容整合進這兩頁，沒有遺失：當場講的限制三點（USB 2.0、測試程式多做事、還沒量的）放第 9 頁；補充的表格說明、實驗 15 的做法、舊做法慢的原因、每秒固定成本的範圍與 bench 的差、每個 packet 的 eBPF 成本、限制一、二、還沒量的，分別放第 8、9 頁的補充；兩點法的算法移到第 8 頁補充（說明為什麼「速率變高、差變小」是固定成本）。
4. 講稿新增（都在第 8 頁或第 9 頁，來源只有 DECISIONS §23 和實驗 15）：第 8 頁當場講：「速率變高、差反而變小」推出是固定成本的推理、固定／每個 packet 是兩點估計、主要是記憶體配置而不是 JSON、Pi 上 musl 的 malloc 慢、只換 mimalloc 就快 2.05 倍；第 9 頁當場講：兩個 slice 依 map 的筆數挑（不是依良性或惡意）、60-1 (Gafgyt) 每秒只讀 117 筆、舊做法本來只多約 0.3 µs、bench 推算 0.050 秒／秒對實測 0.07–0.10 沒拆開量、新舊輸出逐字比對相同、「解碼」列改之前＝4,543＋12,392。補充新增：bench 每一步各改了多少、batch 大小、per-CPU hash、二進位輸出、正確性的做法、2 次 syscall 約 3.8 µs、一次一個 key 讀 hash map 時 entry 被刪的行為（DECISIONS §23）。
5. 頁碼同步：逐字稿檔頭（15 頁、第 1–10 頁）、使用方式的順序、詞彙（新增改之前／改之後、每秒固定成本、bench；多多少、CPU 秒／秒改成第 8、9 頁）、數字的範圍、封面補充的頁碼、第 4／6／5 頁補充指向待決頁（第 10 頁）或讀取成本頁（第 8、9 頁）的地方；本文件第 1、3、4、5 節同步。

**版面**
- 第 8 頁：流程圖用 user space 的 `c-stage3` 節點，框外上方標題和紅色粗體的 76 次配置；下半左小表、右一段話。第 9 頁：兩個框（啟動時、每次讀）的流程圖不縮成一行，放得下；兩張表字級 0.76em（不小於 0.7em），「改之後」綠色；左表的「解碼（含 definition 的計算）」不換行。
- 流程圖的框用 fletcher 的 `node(enclose: (<名稱>, …))`（節點加 `name:`），不用範本裡的 `frame()`：`frame()` 把標籤節點也圈進去時框的大小不對。這個只改了 `src/main.typ`，沒有動 `template.typ`。
- 投影片本文的下緣約在頁面高度的 88%（底邊距 2 cm），多出來的小字會被擠到下一頁，所以兩頁的間距都縮到剛好放得下。

**和指示不同或指示沒寫的地方**
- 第 8 頁表格只放 `bridge`（指示的數字是 `bridge`），條件小字寫在表下；「實驗 15」這個編號只在講稿，投影片上沒有。
- 第 8 頁小表的數字寫 +42.79、+20.35（實驗 15 表格括號內的原值），當場講提到的 42.8 是同一個數字取到一位小數。
- 「0.75 秒／秒」：實驗 15 量到 0.74–0.78，投影片用「約 0.75」（指示的寫法）、講稿補充保留 0.74–0.78。
- 第 9 頁「每秒固定成本」一行只標 CIC-IDS2017 Benign 的估計；60-1 (Gafgyt) 沒有估計值（只看 20 kpps 的差，講稿有說）。
- 「每筆 0 次記憶體配置」是 hash map 的讀取（bench 的 hash map）；ring buffer 每筆記錄仍各自配置一次（DECISIONS §23 待決），補充加一條避免被問到時混淆。

## 12. 11/21：第 8、9 頁改用好懂的單位與名詞

使用者的意見（原文）：「p8 跑版了，"速率變高，差反而變小："這句變大了跟左邊不一致，然後為什麼20kpps花的時間反而比較多？」「我覺得要用比較好理解的單位來敘述 然後有些太細節的名詞可能換一個比較好理解的詞」。

**改了什麼**（第 4 節第 8、9 頁已改成改完之後的樣子；只改 `src/main.typ`、`逐字稿.md`、本文件，沒有新數字，全部由實驗 15 和 DECISIONS §23 的原值換算）
1. 單位：「每個 packet 多幾 µs」改成「每秒多用的 CPU（一顆 core 的 %）」＝µs／packet × 每秒 packet 數。原因：讀 map 是每秒固定的成本，用每個 packet 表示會隨速率變，20 kpps 反而看起來比較貴。第 8 頁 +42.79／+20.35 µs → 86%／102%；第 9 頁 CIC-IDS2017 Benign 86→14%（`bridge`）、84→15%（`routed`），60-1 (Gafgyt) 3.5→3.0%、3.8→3.4%；每秒固定成本 0.74–0.78 → 0.07–0.10 秒／秒寫成一顆 core 的 74–78% → 7–10%；「速率」寫成「每秒 N 萬個 packet」。
2. 第 9 頁 bench 表：ns／筆 × 9,741 筆換算成讀完一次幾 ms（564 → 49.8 ms），頁尾標「× 9,741 筆換算」；原始 ns 放講稿補充。
3. 名詞：API 名稱（`BPF_MAP_GET_NEXT_KEY`、`BPF_MAP_LOOKUP_ELEM`、`BPF_MAP_LOOKUP_BATCH`）、`Value`、`serde_json`、`format!`、「編譯成步驟」、「從 bytes」從投影片移到講稿補充，投影片改成「一筆一筆跟 kernel 拿」「轉成通用的 JSON 物件，再轉成字串」「依 definition 先算好每一欄在哪裡、什麼型別」「一次跟 kernel 拿 256 筆」「直接寫成 JSON 字串」；bench 的階段「解碼（含 definition 的計算）」→「解讀欄位、計算」、「寫檔＋釋放」→「寫檔、釋放記憶體」。第 8 頁流程圖原本「解碼」「serde_json／format!」兩格合成一格。
4. 版面：第 8 頁右邊那句字級從 0.95em 改成和左邊一致；左右欄改 1.15fr／0.85fr，表頭不斷行；第 9 頁頁尾縮短成一行（原本兩行被擠到下一頁）。
5. 講稿：第 8 頁當場講改用 % 說明「流量 2.5 倍、CPU 只多 2 成 → 固定成本」，拆成固定 75%＋eBPF 每個 packet 約 5.4 µs（2 萬個時約 11%、5 萬個時約 27%，兩點估計）；補充新增「為什麼 20 kpps 每個 packet 反而比較貴」的回答，以及第 9 頁 564 ms（0.56 秒）和第 8 頁 75% 差約 0.2 秒沒有拆開量的對照；詞彙同步。

## 13. 11/21：第 1 頁校稿

使用者的意見（原文）：「p1 標題不要用11/09後做了什麼 改成本次進度」「逐字搞不用說這段期間做了什麼，他們沒有興趣」「表格我覺得不用寫誰提供把trust map, ct mark (ctmark 時), 使用者提供移除」「兩個 trust 應該標明是不同模式」。

**改了什麼**（第 4 節第 1 頁已改成改完之後的樣子；`src/main.typ`、`逐字稿.md`、本文件）
1. 標題「11/09 之後做了什麼」→「本次進度」（投影片、逐字稿檔頭與標題、本文件第 3、4 節）。
2. 架構圖的框只留名稱：拿掉 core eBPF program 的「trust map」、netfilter 的「ct mark（`ctmark` 時）」、feature program 的「使用者提供」。
3. 兩條 trust 箭頭標 backend：「trust（`tc`）」到 core eBPF program、「trust（`ctmark`）」到 netfilter；`alert` 的標籤移到靠 Suricata 那端（label-pos 25%），避免和「trust（`ctmark`）」擠在一起。
4. 逐字稿：封面「11/09 之後的進度」→「本次進度」；第 1 頁當場講改成說明現在的架構（不講時間經過、不講 11/09 之後的順序調整），trust map、ct mark、使用者提供這些拿掉的字改成用講的；「為什麼先做 eBPF、不是先接 cloud」移到補充的被問到時。
5. 使用者問 core eBPF program 和 feature program 的關係（「這樣畫會很像獨立，但是feature program也是eBPF program不是嗎？」）、到 cloud 的箭頭是不是也給特徵；回答後使用者同意（「1. 好 2. 特徵就好」）：兩個框用綠色外框包起來標「eBPF」（不畫先後順序，順序是第 10 頁的下一步）；wnc-gw 與 cloud 的箭頭標「特徵」（回來的 trust／block／observe 不標，講稿補充有）。逐字稿第 1 頁當場講和補充同步。
6. 第 2 頁：使用者問下方表格是什麼（「這是我們自己要操作的改動？」）——是 fast path 對 packet 自動做的修改，表頭容易誤會。拿掉表格後頁面太空，使用者選「把講稿的重點畫進圖裡、圖放大」：往 kernel 的箭頭標「沒 trust、SYN／FIN／RST：`TCX_NEXT`」，trust map 的雙向箭頭標「查詢／純 SYN 刪除」，fast path 下方小字「`routed`：TTL −1、修 checksum」，間距和字級加大。當場講是使用者自己改的版本，沒有動；補充的怎麼讀同步。
7. 第 3 頁：使用者要求括號裡改成百分比（「數據的()裡面改成percent比較能體現優化了多少」）。用 `python3 -I tests/cpu_alloc/alloc.py trust ~/datasets/throughput/cpu_alloc/trust.kvl 50` 從原始值重算（不是用表上取一位的數字算）：`bridge` −38、−19、−15、−25、−10、−13%；`routed` −17、−14、−6、−15、−7、+8%。當場講改成 % 和 µs 一起講，補充的怎麼讀寫算法和原本的 µs 差。
8. 第 3 頁當場講：使用者要求先說明 slice 怎麼選（「那逐字搞要先說明怎麼選的」）。開頭加兩段：怎麼選（實驗 5 切候選、依流量型態歸類；實驗 13 挑 trust 比例高的）和怎麼量（暖身 → 全部 trust → 只送會走 fast path 的 packet，所以是 trust 之後每個 trusted packet 的成本），再接表的讀法。補充「實驗怎麼做」的 slice 那條補上兩步挑選的細節（來源 `tests/ids_throughput/README.md` 實驗 5、`tests/cpu_alloc/README.md` 實驗 13）。
9. 全份把「切片」換成 slice（使用者：「全份換」）：`src/main.typ`（第 3 頁表頭）、`逐字稿.md`、本文件（含第 6 節之後的紀錄）；`驗證報告.md` 是當時的驗證紀錄，沒有改。逐字稿名詞表加 slice。
10. 第 3 頁「容量」改成 throughput，並標條件（使用者問「容量是不是說流量比較好？是表示都是信任的情況下可以處理的量嗎？」，回答後同意）：投影片「throughput（全部 trusted、丟包 ≤ 0.1%，`bridge`）：ct mark 50–80 → TC 50–197 kpps」；不用「流量」，因為容易被理解成 bytes／bits。當場講加「全部 connection 都 trust 時」「單位是 packet 不是 bits」「不是每個 slice 都比較高（CIC-IDS2017 Benign 都是 80、CIC-DDoS2019 Benign 的 TC 有一輪 50）」。逐字稿和本文件第 0–5 節的「容量」全部改成 throughput。
11. 拿掉原第 4 頁「套到 dataset」（使用者：「推算就不用說明了這對他們來說不算數據」「我的建議是直接移除這一頁，因為看起來不太重要」；之前說明 dataset 以攻擊為主、比例低是預期的，使用者認為 dataset 提供者都知道，不用說明）。表格（fast path 比例、trust 之後才出現的 alert）和講稿移到講稿補充最後的「沒有投影片：套到 dataset」，補上 IoT-23 honeypot／malware 分開的比例（`tests/trust_sim/results/files.tsv`：honeypot 973,018 個 packet 90.39%、malware 769,340,771 個 0.025%）和右欄的算法；本文件第 4 節的規格移到「講稿補充最後」。第 3 頁講稿拿掉「下一頁再乘上 trust 的比例」。第 5–10 頁往前移一號（投影片 14 頁、編號第 1–9 頁），逐字稿和本文件第 0–5 節的頁碼同步（「11/09 第 X 頁」是舊投影片的頁碼，沒有動）；第 6 節之後的紀錄維持當時的頁碼。
12. 第 4 頁當場講開頭：使用者問「p4 的說明是不是聚焦在 setting 選項和 tc, ctmark 在這些狀況的差別，其他部份都是相同的？」，回答後同意改。「11/17 把 ct mark 拿回來當選項」（時間經過）改成先講設定、再講「兩種的 trust 條件、什麼時候撤銷、哪些 packet 一律送 inspection 都一樣，差別只在 trust 記在哪裡、怎麼放行，就是這張表」；逐字稿補充加一條「兩種都一樣的」清單。
13. 第 4 頁拿掉表的第三列「偽造同 5-tuple 的 packet」（使用者：「那先不用說第三列」；之前問「之後 TC 會實現 TCP 序號檢查？」「做了這些是不是時間上就會變慢」，回答是候選的緩解、要量影響和成本再決定）。當場講拿掉偽造那句，「11/09 說不用 5-tuple」改成「其中一個原因是 port 重用」；補充改成「被問到偽造時」的回答（推論、RQ3 第 4 項、候選緩解與可能的成本、還沒決定）。第 9 頁待決的「`tc` 沒有 TCP 序號檢查」沒有動。
14. 第 9 頁待決拿掉「`tc` 沒有 TCP 序號檢查」（使用者：「先拿掉」「拿掉然後放進note」）：投影片、當場講（四件 → 三件）、補充的怎麼讀；記進 `../../note.md`。被問到偽造時的回答留在第 4 頁補充。
15. 第 5 頁：使用者指出「計畫上應該是在讀到 map 資料就根據 definition 給 AI」，第 5 頁把虛線從 JSONL 畫到 edge AI、cloud 不對（查證：DECISIONS §23「處理完的記錄之後送 edge AI、雲端；現在只寫本機檔案」）。改成虛線從「照 definition 解碼」直接分出去到 edge AI、cloud，JSONL 是現在的實線輸出；當場講補「現在先寫檔驗證解碼，之後直接送、檔案只留給 debug」。
16. 新增第 6 頁「feature program 能怎麼給特徵」（使用者：「可以在介紹細節一些 eBPF 目前可以設定什麼，也就是要讓大家知道 eBPF 的功能與可以怎麼跟 user space 溝通」「是不是還可以說明是要做每個封包的特徵都給 ai 或是累積到特定值給 ai 都可以做到」；回答後同意「可以」）：四種用法 × eBPF 怎麼做 × map／ring buffer，表下 map 和 ring buffer 的差別、eBPF 只累加；小字標只有統計測過。原第 6–9 頁往後移一號（投影片 15 頁、編號第 1–10 頁），逐字稿和本文件第 0–5 節的頁碼同步。
17. 第 6 頁加上「eBPF 和 user space 怎麼溝通」的圖（使用者：「p6 寫的太簡略了 應該還要eBPF 和 user space 怎麼溝通」）：上半圖、下半表（字級縮到 0.76em），拿掉表下「map／ring buffer」那行（圖已表示）；當場講開頭改成先講圖。
18. 第 6 頁改成「主流 AI 要的特徵」、原本的圖獨立成第 7 頁（使用者：「應該先看是不是有這些 ai 的案例然後嘗試分析他們要的特徵這樣比較貼近實際情況」「寫法會是目前主流 ai 需要的特徵 然後加上我們的系統算不算的出來」）。先派 Sonnet subagent 讀 7 份資料（`research/literature/ai-features/`，主 agent 抽查 CIC-DDoS2019 `UDPLag.csv`、`derive.rs` 的 std、NetBeacon 的 2 的冪次），整理成六種粒度；再依使用者選的「A＋B＋C 全做」寫範例程式、在 Docker 上和官方 CSV／log、參考實作逐筆比對（`tests/features/examples/`）。使用者：「"算不算得出來" 改成目前能不能做到，理論上應該都做的到，如果都可以算的出來那就不要寫這欄用口頭講解」→ 六種都做得到，表上不放這欄。
19. 第 7 頁「eBPF 和 user space 怎麼溝通」：上半是原第 6 頁的圖；下半新增 derived 的表（使用者：「user space 算 mean／std、rate、percentile… 這個也順便說明怎麼算好了（definition 要寫範例進去）」），definition 寫法照 `tests/features/flows.json`，算法照 `derive.rs`。
20. 拿掉原第 8、9 頁（讀取特徵的問題、改進）（使用者：「這樣的話我想篇幅應該夠不用說明特徵優化，只需要說特徵要多花多久的時間，與其他處理的時間做比較」）。規格移到第 4 節「講稿補充最後：讀取特徵的成本與優化」，講稿移到逐字稿補充最後同名一節。
21. 新增第 9 頁「特徵要多花多久」（使用者：「實驗可以跑多一點盡量對齊，我可以開 pi 跟接 nas」）：Pi 上六種範例各掛一個（flow 結束時一筆兩份），2 個 slice × `bridge`／`routed` × 2 輪（`tests/features/examples/pi/`，2026-11-21，約 5 小時）。投影片只放 `bridge`、20 kpps，括號是比只有 trust 轉送多幾 %；`routed`、50 kpps、遺失、容量放講稿補充和 README。
22. 第 8 頁 `hook` 範例改成 `tc-ingress`（使用者在 `main.typ` 改的），本文件第 4 節和逐字稿補充同步。
23. Opus 驗證（`驗證報告.md` 2026-11-22 一節）後的修正：第 7 頁 derived 的四個 definition 例子補上必填的 `"name"`（`definition.rs` 有 `deny_unknown_fields`，沒有 name 會報 missing field；名稱照 `tests/features/flows.json`：`len_mean`、`len_std`、`pps`、`len_p50`），表的 JSON 變成兩行。逐字稿：第 9 頁當場講「上一頁」→「第 6 頁」；第 6 頁當場講 CICIoT2023 改成 37／39 完全相同、其他四種的時間類欄位用 `run` 比、閒置過期不在第 10 頁（改成「還沒決定，被問到再講」）、Kitsune 和 Whisper 分開講；「成本主要看兩件事」標**推論**並加上每筆要處理多少；補充的 120 秒（原地重開、不刪）、timewindow 的間隔類、`xdp` 也看得到 trusted packet、`tc-ingress` 範例被問到時的回答、ladder 的送出頻率（**推算**）、firstn 25,395–25,400、drops 計數的範圍、bench 名詞說明。`tests/features/examples/pi/README.md` 同步。

24. 11/22 使用者的三項（「那根據這部份應該也要一頁說明，然後下面附上一個範例就好」「p8 的 flows.json 應該也要寫怎麼附加 derived」「p6 的粒度用英文描述，不需要誰用」）：新增第 9 頁「載入前的檢查」（definition 本身＋和 `.o` 對照，下面是實際跑出來的 doctor G001 範例），原第 8 頁左下的檢查表移過去；第 8 頁 `flows.json` 加上 `derived` 的 `len_mean`、`pps`，code block 縮成 13／12pt；第 6 頁拿掉「誰用」、粒度改英文（per packet、first N packets、2^k-th packet、every N packets、flow end、every T seconds），表字級 0.82 → 0.95em，第 10 頁的列名同步。原第 9、10 頁往後一號（16 頁、編號第 1–11 頁），逐字稿頁碼、第 6、8 頁講稿與補充同步（第 8 頁講稿原本講檢查的那段移到第 9 頁）；第 14 節的頁碼是當時的。

25. 第 7 頁下半的表改成 wnc-gw 支援的 13 種 derived 與算法（使用者：「p7 應該寫目前支援的操作然後範例可以在 p8 介紹就好」），拿掉四個 definition 寫法的範例（第 23 項補的 `name` 跟著拿掉）；寫法只在第 8 頁。逐字稿第 7 頁當場講改成「表上是支援的運算、寫法看下一頁」，補充加每種 op 的細節（`derive.rs` 的 `eval`）。

26. 第 9 頁只留表格、寫細一點（使用者：「p9 只留表格，然後可以寫細節一點」）：表從 6 列擴成 15 列，每列標 doctor 的代碼（G001–G007），doctor 範例拿掉、移到逐字稿補充。查 `check.rs` 時發現 BTF 比對是用名稱找 struct 成員，所以有 BTF 時 definition 的欄位名稱要和程式的 struct 一樣（G006 也比名稱），逐字稿第 9 頁改正：抓不到的是「意思」（例如單位），不是「名稱」。

27. 「主流 AI 要的特徵」移到成本頁前面（原第 6 頁 → 第 9 頁；溝通、設定檔、載入前的檢查各往前一號成為第 6、7、8 頁），表改成 granularity｜代表｜特徵｜user space 讀（拿掉 eBPF 怎麼做，改用講的）。使用者原話：「我感覺 p6 要移到 p10 的前／後這樣排序比較合理」「可能要說明一下特徵是根據哪些代表 AI 會需要的特徵」；位置與欄位用 AskUserQuestion 確認（放在成本頁前面、換掉 eBPF 怎麼做欄）。起因是使用者問「per packet 對每個 packet 分析了哪些欄位」「都分析不一樣的值還能比較嗎」：每一列照原系統的特徵集合，欄位數 12–110 不等，所以第 10 頁的列之間不是粒度的公平比較，逐字稿第 9 頁補充列出每一列實際算的欄位，第 10 頁當場講加一句說明。逐字稿與本文件第 0–5 節的頁碼、銜接句（溝通頁「後面會看到」、AI 頁「前面是框架怎麼用」、成本頁「上一頁的六種」）同步；第 6 節之後的紀錄維持當時的頁碼。

28. 「直方圖」全份換成 histogram（使用者：「全換，然後其他的數據也統一用英文」），一格改成 bin；投影片上的統計術語也換成英文：第 6 頁 `bucket`「落在第幾個 bin」、`percentile`「histogram 累加到 p%，取那個 bin 的上界」、表下「sum、sumsq、count、histogram」；第 9 頁特徵欄 length、IAT、mean／variance、min IAT、flag count、protocol ratio、length count。逐字稿第 6 頁當場講的 sum、sumsq、count、mean、std、rate、percentile 同步；本文件第 0–5 節同步，第 6 節之後的紀錄沒改。

29. 第 9 頁 flow end 那列的「代表」改成 dataset（CIC-IDS2017、CIC-DDoS2019、IoT-23），特徵欄寫算特徵的工具（CICFlowMeter 76 個；Zeek `conn.log`）。使用者指出講稿說「整理了我們評估用的四個 dataset」但表上沒有全部寫出；用 AskUserQuestion 選了這個做法，四個 dataset 都出現在表上，講稿不用改。

30. 逐字稿第 9 頁「一、當場講」縮短成只講 granularity：六種各一句定義（多久給 AI 一筆），代表與特徵讓聽眾看表；Whisper、nPrint 等的細節、每種 eBPF 怎麼做、對齊的數字（CICFlowMeter 73／76、CICIoT2023 37／39、Zeek ≥ 99.98%、98.57%）和上線前要補的，留在「二、補充」的「每一種怎麼做、對齊結果」與「被問到時」。使用者原話：「p9 我覺得在講的時候可以簡單帶過，可以講一下 granularity 其他的應該自己看就可以」。投影片沒改。

31. 逐字稿第 10 頁「一、當場講」簡化成兩段：怎麼量（全部 trusted、feature program 掛 `tc-egress` 所以 trusted packet 也會算特徵）與結果（per packet 最貴、first N／2^k 很少送出、60-1 的 ≈ 0 是量不出來、flow end 貴在每秒讀整張 map、推論）。各列的 µs、`routed`、「列之間不是公平比較」移到「二、補充」；補充加了「為什麼全部 trusted 還要算特徵」和 ≈ 0 的原因（S_m60 的 ladder 整次掃描只送 499 筆，`feat_examples_stats.kvl`）。使用者原話：「p10 是就算trusted了還是會算特徵對嗎？不然實驗感覺有點奇怪 然後為什麼會有0 逐字搞的講解應該簡化」。投影片沒改。

32. 逐字稿第 10 頁當場講加一句為什麼用這兩個 slice（一個 connection 多、一個很少，因為讀整張 map 的成本跟 connection 數走）；補充加「為什麼用這兩個 slice」：沿用實驗 15、好處與限制。查證時發現兩個 slice 不是實驗 13 裡 connection 數的兩端（31–8,362），實驗 15 沒記錄為什麼不用 8,360 條的 CICIoT2023 Benign，補充照實寫。使用者原話：「應該加一小段為什麼用這兩個slice」。投影片沒改。

33. 逐字稿依使用者 11/23 改過的當場講修正（使用者：「p3,7 不用改」「其他的都改」）：第 1 頁「ct mark 的 fast path 移到 kernel」改成「從 netfilter 移到 TC」（ct mark 本來就在 kernel 的 netfilter）、錯字「實做」；第 4 頁補回「`ctmark` 就是 11/09 講的做法」、刪掉沒有下文的「表上幾個差別：」；第 6 頁「整數運算（加法或乘法）」改成「（加減乘除）」（eBPF 的整數加減乘除、取餘數、位元運算都可以）；第 10 頁開頭改成「上一頁的六種，我們各寫了一個範例程式放到 Pi 上量，量法和第 3 頁一樣」（第 9 頁的當場講已經沒提範例程式；第 3、10 頁只有量法一樣）、句尾句號。投影片第 11 頁已經不在 `main.typ` 裡（PDF 15 頁），使用者也刪了當場講的第 11 頁：補充的「第 11 頁　待決與下一步」改成「沒有投影片：待決與下一步（被問到再講）」，其他 10 處「第 11 頁」改指向它，檔頭頁數改成 15 頁、編號 1–10。第 3、7 頁沒動。

34. 第 8 頁「derived 的引用」那格拿掉「前面的」，改成「不是 key、value 或 derived；型別不合；互相引用」：wnc-gw 載入時依依賴關係排序（`definition.rs` 的 `resolve`，測試 `derived_fields_are_ordered_by_what_they_use`），寫在後面的 derived 也能引用，只有不存在或循環才報錯。逐字稿第 8 頁補充的「不存在或寫在後面的欄位」同步改成「不存在的欄位」；補充引用的 doctor 錯誤訊息（`which is not a field or an earlier derived field`）是程式實際的輸出，照原文保留。使用者原話：「那改一下p8的投引片，應該只要移除前面的就好對嗎」。

## 14. 11/22：審稿建議（只判斷刪減，**等使用者決定，沒有改**）

兩個 Sonnet 審稿（公司 WNC 工程師／PM、指導教授）。和使用者之前明確要求或同意的內容衝突的，標「衝突」。

| 頁 | 建議刪的 | 誰提 | 備註 |
|---|---|---|---|
| 2 | `routed：TTL −1、修 checksum`；「沒 trust：`TCX_NEXT`」的 `TCX_NEXT` | 兩者 | 衝突：§13-6 使用者同意把這些畫進圖 |
| 3 | 表下 throughput 那行（ct mark 50–80 → TC 50–197 kpps） | 兩者 | 理由：範圍受 USB 網卡與掃描上下限影響，容易被當成 gateway 的轉送能力 |
| 3、9 | 條件小字的「2 輪平均」 | 公司（低把握） | |
| 4 | 「port 重用」整列（兩欄行為一樣）；「每個方向一筆」 | 兩者／老師 | 使用者 §13-13 只拿掉第三列，這列留著 |
| 6 | 「eBPF 怎麼做」整欄 | 兩者 | 衝突：使用者要求「eBPF 怎麼做哪邊實際怎麼做到要寫清楚」 |
| 7 | 「definition 的寫法」整欄 | 兩者 | 衝突：使用者要求「definition 要寫範例進去」 |
| 8 | 「載入前的檢查」表（或其中 BTF 那列）；`flows.json` 只留幾行 | 兩者（老師把握較高） | |
| 9 | 條件小字的 `tc-egress` | 老師 | |
| 10 | 待決「`ips` 從中途接手後 FIN 可能被丟」；下一步 timer 對齊括號裡的四個名稱 | 老師／兩者 | |
| 章節頁 | 「`[trust] backend`」章節頁（只有一頁） | 老師 | |
| 5 | 圖裡的檔名 `flows.o`、`flows.json`、`<name>.jsonl` | 老師（低把握） | |

驗證報告另外的建議（沒有改投影片）：第 7 頁表下「verifier 不允許浮點」較精確是「BPF 指令集沒有浮點」，而且 eBPF 也存 min／max、時間、TCP 狀態；CICFlowMeter 的 73 個裡真正由 eBPF＋definition 算的是 63 個（4 個 Subflow 重複、6 個 Bulk 常數 0）；補充最後「可以這樣講」還在用「這頁、左下」指已拿掉的投影片。

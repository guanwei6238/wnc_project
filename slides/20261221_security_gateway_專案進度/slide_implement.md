# slide_implement.md — Security Gateway 專案進度（2026-12-21）

> 投影片的規格：每一頁放什麼、數據從哪個檔案來、講稿要講什麼。
> 與 `src/main.typ` 同步；兩者不一致時以 `main.typ` 為準。講稿：`逐字稿.md`；草稿：`user_draft.md`。
> 頁碼一律是投影片右下角顯示的頁碼（封面、章節頁、Q&A 不編號）。
> 「當場講」「補充」的內容不印到投影片上。

---

## 0. 這次報告的定位

- 日期 2026-12-21。對象：計畫方（公司）和老師（**假設**：使用者沒有指定，沿用 11/23）。
- 草稿（`user_draft.md`，使用者 12/12 的原話）：把特徵都包進 eBPF（core）的優缺點，以效能為主；統一成一個 eBPF、之後有 native XDP 時一起掛；寫兩份 core 依 setting 載入；「一定要算的特徵」先不支援；先做「每個 packet 都算」，之後做「只算沒被 trust 的」再量。
- 上一次的專案報告是 11/23。12/11 是 group meeting 的論文報告（NetBeacon），和這次無關。
- 11/23 已經講過、這次不重講的：trust 搬到 TC 與 fast path、`[trust] backend`、特徵框架（feature program＋definition、ring buffer／map、載入前的檢查）、六種 granularity 和代表的 AI、每種特徵單獨的成本。需要時一句帶過。
- 11/23 講過、這次**要接上**的：
  1. 11/23 第 5 頁：「wnc-gw 不預先提供特徵，使用者自己寫 feature program」。這次多了 built-in feature：11/23 第 9 頁的六種 granularity 編進 core eBPF program，使用者在 setting 列名稱就能用，不用寫 eBPF。feature program（`[[features]]`）照樣保留。這是 11/23 會議上被問到的做法（「特徵寫進 core、由設定開關」）。
  2. 11/23 講稿說「hook 的三個位置是暫時的，eBPF 的順序還沒設計」。這次的答案：built-in feature 在 core eBPF program 裡、查 trust map 之前算，只掛一次，每個 packet 都算。
  3. 11/23 第 10 頁的成本是每種特徵單獨掛在 `tc-egress` 量的。這次比的是同一組特徵「分開掛」和「built-in」差多少。
- 這次的主軸是 built-in feature（為什麼、怎麼做、效能比較、代價）。12/13 加了第二件：feature spec（DECISIONS §26，使用者用 JSON 描述特徵、wnc-gw 產生 eBPF），放在「怎麼用」之後兩頁（第 5–6 頁），不另開章節頁；它的真實流量數字（A 的 batch SGa、SGu）12/13 還在跑，投影片上是標明的佔位。11/23 之後做的其他修改（trust 的正確性修正、definition 的 `expire`、sample 版的 std、feature program 共用載入、測試機制）沒有投影片，寫在講稿補充最後一節。

## 1. 查證結果（製作前）

對照的來源：`security_gateway/DECISIONS.md` §25、§23；`tests/features/builtin/README.md`（對齊、batch W／Y／Ys／Zu／Zt／V／Zn／Zns／Zi）；branch `incore-features` 的 `tests/features/incore/results_bench.md`（E7–E9，worktree `~/wnc_incore`）；`security_gateway/gw-ebpf/src/features/mod.rs`；`security_gateway/setting.example.toml`；`tests/features/examples/pi/README.md`；原始資料 `~/datasets/throughput/builtin/`（分析輸出在 `analysis/`）。

| 草稿的說法／要講的點 | 查證 | 結果與處理 |
|---|---|---|
| 「缺點是沒有的特徵就需要重改 eBPF」 | DECISIONS §25：`[[features]]` 保留，目錄裡沒有的特徵照 11/23 的方式自己寫 feature program | 缺點要講精確：新的 built-in feature 要改 core、重編 wnc-gw；但使用者不用等，可以先用 feature program（第 16 頁） |
| 「優點是客戶不用自己寫 eBPF」 | `builtin_features` 是頂層設定，列 output 名稱（12 個）；definition 內嵌在 wnc-gw | 成立（第 3–4 頁） |
| 「CPU time 相同」 | 12/05 的 batch X（in-core 原型對分開掛）量不出差別。12/12 正式版加上 map sharing 之後，batch W、Y、Zt：有 trust 時 9 個 output 每個 packet 少 0.3–3.1 µs；沒有 trust 時（Zu、Zn、Zi）少 0.4–16 µs（主要來自 hook 的位置，Zi） | **草稿的說法要更新**：不是相同，是 built-in 比較省；有 trust 時省的量小（9 個 output 成本的 1–10%）（第 12–14 頁） |
| 「記憶體也一樣」／「記憶體也可以一起優化」 | E7：沒開的 map 縮小之後，built-in 和「每個 feature 一個 ELF」的分開掛相同（差 0.1–0.5 MB）；map sharing 再少 11 MB；現在的範例（四種 feature 同一個 ELF）分開掛是 375 MB | 三個數字都放（第 11 頁） |
| 「統一成一個 eBPF…之後有 native XDP 時一起掛進 XDP」「寫兩份 core 根據 setting 載入」 | DECISIONS §25：現在的兩份 ELF 是「只有 core」和「有 built-in feature 的 core」；XDP 版的 core **還沒做** | 投影片上的「兩份」指現在這兩份；XDP 版放下一步，標還沒做（第 8、17 頁） |
| 「一定要算的特徵先不支援」「先做 a 之後做 b」 | §25：現在每個 packet 都算（trusted 也算）；`features::handed_back` 是留給 (b) 的呼叫點，目前是空的 | 第 7 頁講現況，第 17 頁列為下一步 |
| 沒開的不花成本 | §25：沒列 output 時載入的 core 和之前逐行相同（verified 1,323 insns、xlated 695、JIT 3,101 bytes）；有 feature 的 core 全關時每個 packet 多 17–19 ns（Pi、root、test_run） | 第 8 頁 |
| 輸出相同 | `tests/features/builtin/README.md`：12 個 output 和範例 feature program 逐筆相同（Docker，C17、IoT-23；時間相關欄位不比，timewindow 的 kind 5 不比） | 第 9 頁；講稿要講不比的部分 |
| 載入時間 | §25：Pi、只給 CAP_BPF：只有 core 整體 45 ms；有 feature 的 core 全關 0.71 s、7 種全開 0.84 s（1800 MHz、map 沒縮、各 3 次的中位數） | 第 16 頁（代價） |
| feature spec 是什麼、怎麼寫（12/13 加） | DECISIONS §26 決定與設計；README「feature spec」段落；`src/features/spec.rs` 的 `TEMPLATE_TABLE`（`features init --table` 的範本）；`builtin_features/{perpacket,firstn,timewindow}/spec.json` | setting 是 `[[features]]` 的 `name`＋`spec`；`table`（依 key 累加 value）或 `ring`（每個 packet 一筆）；投影片的 JSON 用 `TEMPLATE_TABLE`（拿掉 `$schema` 那行）；name `per_src` 是為了投影片取的（第 5 頁） |
| feature spec 怎麼跑 | §26 步驟 3：wnc-gw 自己產生 eBPF 指令（A2），用 `BPF_PROG_LOAD` 直接載入；core 先解析 packet、tail call 產生的程式，它再 tail call 回 core 的其餘部分；不用 freplace（要 vmlinux BTF，Pi 沒有）；`research/literature/ebpf-codegen/SYNTHESIS.md` | run 用 A；B 只在 `features test` 和比較時用（第 5–6 頁） |
| feature spec 的成本與驗證 | §26 步驟 3 的成本表（test_run、載入）；B 的真實流量 batch SPa、SPu（`tests/features/builtin/pi/spec_batch.py` 印出，`~/datasets/throughput/builtin/`）；A 的冒煙 `smoke_A.kvl`、手寫與 B 的冒煙 `smoke_spec.kvl`；驗證見 §26 步驟 2、3、README | 數字照抄；B 的真實流量是「相同的 state 只算一次」（§26 步驟 3 對 compile 的改動）之前的版本（12/13 製作時被告知；沒有從原始資料另外確認），投影片加註；A 的真實流量 batch SGa、SGu **12/13 還沒跑完**，放佔位（第 6 頁） |

## 2. 共通規則

沿用 11/23 的 `slide_implement.md` §2（只放重點、先定義再放數據、直接標 µs／packet、技術名詞英文、dataset 的 slice 帶 dataset 或 malware 名稱、配色、實線＝已實作／虛線＝還沒實作、講稿的「推論」「沒有量」「還沒查」「還沒做」要講出來）。名詞沿用 11/09、11/23 的表（packet、connection、trust、core eBPF program、feature program、definition、hook、fast path、trust map…）。

這次新增的：

| 用這個 | 意思 | 不要寫成 |
|---|---|---|
| built-in feature | 編進 core eBPF program 的特徵，共 7 種；setting 是 `builtin_features` | 內建特徵、in-core |
| output | 一種 built-in feature 的一個輸出：一個 map、一個 `features/<name>.jsonl`；共 12 個，setting 裡列的就是 output 名稱 | 輸出 |
| feature program（分開掛） | 11/23 的做法：使用者的 eBPF 程式，各自掛在 hook 上 | 分開的程式、外掛 |
| map sharing | 兩種 built-in feature 用同一個 map，同一個值只查、只算一次 | 共用 map |
| subprogram | BPF-to-BPF function；每種 built-in feature 一個 | 子程式 |
| verifier | kernel 載入 eBPF 時的檢查 | 驗證器 |
| feature spec | 使用者描述特徵的 JSON 檔（setting 是 `[[features]]` 的 `name`＋`spec`）；wnc-gw 依它建 map、產生 eBPF | 宣告式特徵、特徵檔 |
| 通用程式（B） | 預先編好、照 JSON 轉成的指令一條一條執行的 eBPF 程式 | 直譯器、VM |
| 產生的程式（A） | wnc-gw 依 JSON 直接產生的專用 eBPF 指令，由 core eBPF program 用 tail call 接上 | codegen、JIT |
| built-in feature（手寫 eBPF） | 第 6 頁比較表裡的 built-in feature：就是第 3 頁那些手寫、編進 core 的程式 | 手寫內建特徵 |
| 參考模型 | 只在測試用的 user space 程式：照 spec 一個 packet 一個 packet 算出 eBPF 應該給的記錄和 table | oracle（oracle 是拿它來比對的測試） |
| tail call | 一支 eBPF 程式跳到另一支執行，不回來；回到 core 是產生的程式再 tail call 一次 | 尾呼叫 |

- 表格裡三種比較對象的名稱固定：`feature program`（分開掛）、`built-in（no map sharing）`、`built-in`。沒有特徵的對照寫「只有 trust 轉送」（和 11/23 第 10 頁一樣）。
- slice 名稱：CIC-IDS2017 Benign、IoT-23 60-1 (Gafgyt)、CIC-IDS2017 FTP-Patator、CICIoT2023 Benign（原始資料裡是 `C17_Benign`、`S_m60`、`C17_FTP-Patator`、`I23_Benign_Final`）。
- 「省」一律寫成 built-in − feature program 的差（負的是 built-in 比較省），單位 µs／packet；括號放兩輪的值或佔 9 個 output 成本的比例時要標明。

## 3. 頁序

| 頁 | 標題 | 章節 |
|---|---|---|
| 封面 | Security Gateway 專案進度 | |
| 1 | 本次進度 | |
| — | 章節頁：built-in feature | ① |
| 2 | feature program 分開掛的問題 | ① |
| 3 | built-in feature 有哪些 | ① |
| 4 | 怎麼用 | ① |
| 5 | feature spec：用 JSON 描述特徵 | ① |
| 6 | feature spec 的成本 | ① |
| 7 | 在 core eBPF program 裡怎麼跑 | ① |
| 8 | 沒開的不花成本 | ① |
| 9 | output 和 feature program 相同 | ① |
| — | 章節頁：效能比較 | ② |
| 10 | 怎麼比 | ② |
| 11 | map 的記憶體 | ② |
| 12 | 每個 packet 的 CPU：有 trust | ② |
| 13 | 差在哪裡 | ② |
| 14 | 每個 packet 的 CPU：沒有 trust | ② |
| 15 | 每種 feature 單獨 | ② |
| — | 章節頁：代價與下一步 | ③ |
| 16 | 代價 | ③ |
| 17 | 下一步 | ③ |
| Q&A | | |

## 4. 每頁規格

### 封面

- title：`Security Gateway 專案進度`；date：`2026-12-21`。
- 當場講：今天報告 11/23 之後的進度。上次講到使用者自己寫 eBPF 的 feature program 算特徵；會議上被問到能不能把特徵直接寫進我們自己的 eBPF、用設定開關。這次就是這件事：做了、量了，今天講為什麼要這樣做、怎麼做、效能差多少、代價是什麼。

### 第 1 頁　本次進度

**投影片**
- 整頁：架構圖，改自 11/23 第 1 頁（`../20261123_security_gateway_專案進度/src/main.typ` 的第 1 頁），只改這幾處：
  - core eBPF program 的框裡並排兩個小框「built-in feature」「feature spec」（各兩行），兩個一起到 wnc-gw 有一條實線箭頭，標「特徵」。
  - **這次新增的用綠底白字標**（`c-stage1` 實心填色、白色粗體字）：built-in feature、feature spec 兩個小框。其他框照 11/23 的淡色底。
  - feature program 照舊實線，旁邊不加字（它還在）。
  - 其他（netfilter、Suricata、兩條 trust 箭頭、edge AI、cloud 的虛線）照 11/23。
- 圖下的圖例多一項，放最前面：「■ 綠底：這次新增」，後面照舊「實線：已實作、虛線：還沒實作」。
- 圖上不放說明文字。

**當場講**
這是現在的架構，和上次一樣，實線是做好的，虛線還沒做。上次特徵這一塊只有 feature program：使用者自己寫 eBPF 程式，wnc-gw 負責載入、讀資料。這次新增的是圖上綠底的兩塊，都在 core eBPF program 裡面。第一塊是 built-in feature：我們把上次介紹的六種 granularity 的特徵直接編進 core eBPF program，使用者在 setting 裡列出要哪些，就會算出來，不用寫 eBPF。第二塊是 feature spec：built-in 沒有的特徵，使用者寫一份 JSON 描述要什麼，wnc-gw 自己產生 eBPF。feature program 還在，要自己寫 eBPF 的還是可以照上次的方式。今天分三段：第一段是 built-in feature 為什麼做、怎麼做，中間會用兩頁介紹 feature spec；第二段是在 Pi 上和 feature program 比效能；第三段是代價和下一步。

**補充**
- 日期：11/23 會議提問；11/29–12/05 在 branch `incore-features` 做原型和評估（12/05 當時的結論是 CPU 量不出差別、不 merge）；12/12 重新評估（記憶體縮小、connend 拆成 subprogram、map sharing 三個實驗）後決定放進 core，當天在 main 上實作（DECISIONS §25；12/13 寫這份講稿時還沒 commit）；12/12–13 在 Pi 上做這次的效能比較。
- 12/05 為什麼說不 merge、12/12 為什麼改：12/05 的原型沒有 map sharing，CPU 和記憶體都和分開掛一樣，只多了載入時間，所以沒有理由換。12/12 補了三件事：沒開的 map 縮小（記憶體和分開掛一樣）、connend 拆成 subprogram（Pi 上只給 CAP_BPF 也能載入）、map sharing（只有放在同一支程式裡才做得到，Pi 上 map 少 11 MB）。再加上只掛一次、之後可以整份搬到 XDP 這兩個設計上的理由。
- feature spec 的日期：12/13 開發者決定方向（DECISIONS §26），同一天做完參考模型與測試、通用程式（B）、產生的程式（A），run 用 A；12/13 寫這份講稿時還沒 commit。
- 綠底的意思：只標「這次新增」。綠色本來就是 eBPF 的顏色（11/23 第 1 頁的 core eBPF program、feature program 也是綠的，因為那次新增的剛好都是 eBPF），所以這次用實心的綠底白字和舊的淡綠底分開。
- 11/23 之後、這次沒有投影片的修改：見講稿補充最後一節。

### 章節頁　built-in feature

### 第 2 頁　feature program 分開掛的問題

**投影片**
- 標題下一句：「feature program 掛在哪個 hook 都有缺點」。
- 一張表（三欄：hook｜看不到的 packet｜其他問題）：

  | hook | 看不到的 packet | 其他問題 |
  |---|---|---|
  | `xdp` | — | Pi 4 的兩個 port 都沒有 native XDP |
  | `tc-ingress`（排在 core eBPF program 後面） | trusted packet（已經被 redirect） | |
  | `tc-ingress`（排在 core eBPF program 前面） | — | 它的回傳值可以繞過 core eBPF program |
  | `tc-egress` | 被 drop 的 packet | 也會看到 gateway 自己送出的 packet |

- 表下兩點（短）：
  - 使用者要自己寫 eBPF
  - 每支程式各自的 map，同一個值算好幾次

**當場講**
先講上次的做法有什麼問題。feature program 是分開的 eBPF 程式，要選一個 hook 掛上去，但是每個位置都有缺點。掛 XDP 什麼都看得到，可是 Pi 4 的兩個 port 都沒有 native XDP。掛 TC ingress 的話，要決定排在 core eBPF program 的前面還是後面：排後面，trusted packet 已經被 core eBPF program redirect 走了，feature program 看不到；排前面，feature program 的回傳值就可以決定 packet 要不要往下走，等於可以繞過 core eBPF program。掛 TC egress，被 drop 的 packet 不會到那裡，而且會多看到 gateway 自己送出去的 packet。另外還有兩個問題：使用者要自己寫 eBPF；每支程式有自己的 map，例如兩種特徵都要「同一個來源 IP 上一個 packet 的時間」，就會各存一份、各查一次。

**補充**
- 「回傳值可以繞過 core」：TCX 上排在前面的程式回傳 `TCX_PASS`／`TCX_DROP`／`TCX_REDIRECT` 時，後面的程式不會執行；只有回傳 `TCX_NEXT` 才會交給下一支。wnc-gw 現在不檢查 feature program 的回傳值和用到的 helper（note.md §7 O1）。
- `tc-egress` 看到 gateway 自己的 packet：SSH、之後上傳 cloud 的流量（note.md §7 O5）。
- 11/23 的成本表是掛 `tc-egress` 量的；這次分開掛的對照組也是 `tc-egress`（這三個 TC 位置裡唯一能看到 trusted packet、又不會繞過 core 的）。
- 被問「XDP 不是最好嗎」：有 native XDP 的硬體上是，看得到 GRO 合併前的原始 frame。Pi 4 的 `bcmgenet` 和 USB 網卡都沒有；generic XDP 會關掉那個 port 的 GRO，影響整台。所以 built-in feature 先做在 TC 的 core 裡，之後正式硬體有 native XDP 時再寫 XDP 版的 core（第 17 頁）。

### 第 3 頁　built-in feature 有哪些

**投影片**
- 標題下一句：「11/23 介紹的常用特徵，現在都編進 core eBPF program」。
- 一張表（三欄：built-in feature｜對應的特徵（dataset／模型）｜output）：

  | built-in feature | 對應的特徵 | output |
  |---|---|---|
  | `flowend` | CICFlowMeter 的 76 個特徵（CIC-IDS2017、CIC-DDoS2019） | `flowend_ended`、`flowend_open`、`flowend_lost` |
  | `connend` | Zeek `conn.log`（IoT-23） | `connend_ended`、`connend_conns`、`connend_stats` |
  | `window` | CICIoT2023 的 39 個特徵（每 10 個 packet） | `window`、`window_partial` |
  | `perpacket` | Whisper（每個 packet） | `perpacket` |
  | `firstn` | nPrint（前 5 個 packet） | `firstn` |
  | `ladder` | NetBeacon（第 2^k 個 packet） | `ladder` |
  | `timewindow` | host aggregation（每 10 秒） | `timewindow` |

- 表下小字：「7 種 built-in feature、12 個 output。沒有的：entropy、衰減統計（Kitsune）、payload／應用層欄位」。
- output 欄：三個 output 的那兩列，第三個換到第二行。

**當場講**
上次介紹過主流 AI 用的幾種特徵，我們各寫了一支範例 feature program。這次把它們全部編進 core eBPF program，叫 built-in feature。表上照常用的程度排：最上面三個是我們評估用的四個 dataset 的特徵：`flowend` 算 CICFlowMeter 的 76 個特徵，就是 CIC-IDS2017、CIC-DDoS2019 用的那一套；`connend` 算 Zeek `conn.log` 的欄位，IoT-23 用的；`window` 是 CICIoT2023 每 10 個 packet 一窗的 39 個特徵。下面四個是個別模型用的：Whisper 每個 packet 的欄位、nPrint 前 5 個 packet 的 header、NetBeacon 在第 2、4、8 個 packet 各輸出一次的統計、以及每 10 秒每個 host 的計數。和官方工具的對齊上次報告過，算法沒有改。最右邊是 output：一種 feature 可能有不只一種輸出，下一頁講怎麼用。表下面是沒有內建的：entropy、Kitsune 這類衰減統計，以及要看 payload 的應用層欄位。這些要用的話，還是要自己寫 feature program。

**補充**
- 三個 `*_lost`／`*_stats`／`window_partial`：`flowend_lost` 是 ring buffer 滿、hash map 滿各掉了幾筆的計數；`connend_stats` 是 connend 的計數器；`window_partial` 是結束時還沒滿 N 個 packet 的那一窗。
- 和官方工具的對齊（範例 feature program，Docker，11/21–12/06；built-in 和範例逐筆相同，第 9 頁）：CICFlowMeter 76 個特徵 73 個在三個片段都 ≥ 99.9% 相同（對不上的 3 個是 header 長度類，官方 CSV 對 UDP 用了前一個 TCP packet 的 header 長度）；Zeek `conn.log` 10 個欄位 ≥ 99.98%（6 個 IoT-23 scenario）；CICIoT2023 39 欄裡 37 欄完全相同，`Rate`、`IAT` 的差距在 float64 的精度以內。出處 `tests/features/examples/{flowend,connend,window}/README.md`。
- 沒有內建的為什麼沒做：entropy 是 12/06 決定先不做（常用的 dataset 都沒有，只有個別論文用；derived 只能在一筆記錄裡算，entropy 要跨記錄分組）；衰減統計每個 packet 要算 2^(−λΔt)，eBPF 沒有浮點；頻域（Whisper 的 DFT）本來就在 user space 算，可以用 `perpacket` 的輸出；payload／應用層（TLS SNI、DNS、HTTP）built-in 不看 payload，目前靠 Suricata 的 EVE。出處 `research/literature/ai-features/SYNTHESIS.md`。
- 每種算的是什麼（11/23 第 9 頁）：Whisper 每個 packet 的 length、protocol、IAT；nPrint 前 5 個 packet 的 header bytes；NetBeacon 第 2、4、8… 個 packet 的 length mean／variance、histogram；host aggregation 每個 host 的 IP、port、length 計數。
- `firstn` 的 N＝5、`window` 的 N＝10、`timewindow` 的 10 秒是固定的（`gw-ebpf/src/features/`），要不同的值目前只能自己寫 feature program。

### 第 4 頁　怎麼用

**投影片**
- 左（約 45%）：code block（TOML，14pt）：

  ```toml
  # setting.toml
  builtin_features = [
    "flowend_ended",
    "connend_ended",
  ]

  # 沒有內建的特徵：照舊
  [[features]]
  name = "my_feature"
  ...
  ```

- 右（約 55%）：三步（編號，每步一行指令＋一行說明）：
  1. `wnc-gw doctor`：列出每個 output 的欄位
  2. `wnc-gw features test <output> <pcap>`：用 pcap 試跑
  3. `wnc-gw run`：寫到 `/var/log/wnc-gw/features/<output>.jsonl`
- 下方（整列）：一筆輸出的節錄（code block，小字，一行），上面一行小字「`flowend_ended` 的一筆（節錄，CIC-IDS2017 Benign）」：

  ```json
  {"ts_ms":1797062048756,"feature":"flowend_ended","saddr":"72.5.205.26","daddr":"192.168.10.5","fwd_pkts":6,"bwd_pkts":6,"sport":443,"dport":55989,"proto":6,"duration_s":0.000098,"pkts":12,"bytes":5321, …}
  ```

**當場講**
用法是這樣。setting 裡加一行 `builtin_features`，列出要的 output，例如只要 connection 結束時的那一筆，就列 `flowend_ended` 和 `connend_ended`。為什麼列 output 不列 feature：像 `flowend` 有兩種輸出，connection 結束時一筆是 `flowend_ended`，還沒結束的每秒整張輸出一次是 `flowend_open`，兩個成本差很多，所以可以只開需要的。built-in 沒有的特徵，照上次的方式在下面寫 `[[features]]`，兩種可以同時用。接著三個指令：`wnc-gw doctor` 會列出每個 output 有哪些欄位；`wnc-gw features test` 可以拿一個 pcap 試跑，看算出來的值；`wnc-gw run` 正式跑的時候，每個 output 寫成一個 JSONL 檔，一行一筆。下面是 `flowend_ended` 的一筆，節錄了幾個欄位：這條 connection 的 5-tuple、兩個方向的 packet 數、duration、bytes。definition 已經內建，使用者不用寫 eBPF，也不用寫 JSON。

**補充**
- 名稱不能重複，也不能和 `[[features]]` 的 name 一樣（doctor、run 都會擋，C002）。打錯名稱時錯誤訊息會列出 12 個可用的名稱。
- 為什麼列 output 而不是列 feature：`flowend_open`、`connend_conns` 每秒把還沒結束的 connection 整張輸出；`flowend`、`connend` 這樣輸出時，5,079 條 connection 下 wnc-gw 每秒要花 0.09–0.27 秒（branch `incore-features` 的 batch C，11/23 之後量的）；只要結束時那一筆的人不用付這個成本。只要某種 feature 有任何一個 output 被列出來，那種 feature 的 eBPF 就會打開。
- 讀取頻率目前固定：`timewindow`、`flowend_lost`、`connend_stats` 10 秒，其他 map 1 秒，ring buffer 有資料就讀。map 的大小也固定。這兩項之後要不要開放設定**還沒決定**（第 17 頁）。
- `builtin_features` 要寫在所有 `[表格]` 前面（TOML 的規則：頂層的 key 要在第一個表格之前）。
- `features test` 試跑的是 setting 裡有列的 output：用同一份 setting 載入有 built-in feature 的 core（不掛上），把 pcap 的每個 packet 用 `BPF_PROG_TEST_RUN` 跑一次，輸出印在 stdout。要 CAP_BPF。時間欄位用的是試跑當下 kernel 的時間，不是 pcap 裡的時間。
- doctor 印的內容（筆電上用目前的 wnc-gw 跑過）：例如「built-in feature flowend_ended: in the core ebpf program (tcx ingress, before the trust lookup), read as records arrive」，下面是 map 的種類與大小、每個欄位的 offset 和型別、每個 derived 欄位的算式（例如 `duration = last_us - first_us`）。
- JSONL 的那一筆：一筆完整的 `flowend_ended` 有 112 個欄位（eBPF 累加的原始值，加上 definition 算出來的 CICFlowMeter 特徵，例如 `flow_bytes_s`、`fiat_std`）。節錄的這筆是 Docker 上用 `features test` 跑 CIC-IDS2017 Benign 的輸出（`~/datasets/feature_align/builtin/flowend.C17_Benign.flowend_ended.builtin.jsonl` 第 1 行）；`duration_s` 很小是因為試跑時 packet 是連續送進去的，不是 pcap 的時間。
- 「使用者不用寫 JSON」：built-in 的 definition 是編譯時嵌進 wnc-gw 的，使用者不能改。要在既有欄位上加自己的衍生運算（`add`、`div`、`mean`、`std`、`delta`、`rate`、`bucket`、`percentile` 等），目前要用 `[[features]]` 自己寫 eBPF＋definition。要不要讓 built-in 也接受使用者的 definition，**還沒討論**。
- 兩種同時用：同一份 setting 寫兩種的載入與名稱檢查有測（`tests/features/builtin/align_docker.sh`、`src/config/tests.rs`）；兩種同時以 `wnc-gw run` 跑在真的流量上**沒有專門測過**。
- 這個設定的格式（頂層 `builtin_features`、列 output）是實作時先選的，**開發者還沒確認**。

### 第 5 頁　feature spec：用 JSON 描述特徵

**投影片**
- 標題下一句：「built-in 沒有的特徵：不用寫 eBPF，寫一份 JSON」。
- 左（約 50%）：兩段 code block（12pt），上面是 setting，下面是 JSON（`wnc-gw features init --table` 的範本，拿掉 `$schema` 那行）：

  ```toml
  # setting.toml
  [[features]]
  name = "per_src"
  spec = "/etc/wnc-gw/features/per_src.json"
  ```

  ```json
  {
    "table": {},
    "key": [{"name": "saddr", "from": "ip.src"}],
    "value": [
      {"name": "pkts", "add": 1},
      {"name": "bytes", "add": "ip.total_len"}
    ]
  }
  ```

- 右（約 50%）：三點（編號，每點一行＋一行灰字）：
  1. wnc-gw 定義好每個欄位怎麼從 packet 取得（灰字：`ip.src`、`l4.dst_port`、`tcp.flags`…）
  2. 使用者選哪些當 key、哪些當 value 累加（灰字：或每個 packet 送一筆（`ring`））
  3. wnc-gw 依此建 map、產生 eBPF（灰字：輸出一樣寫到 `features/<name>.jsonl`）
- 下方：一條橫向流程圖（fletcher）：`JSON` → `wnc-gw 產生 eBPF 指令` →（載入）`產生的程式` ⇄（tail call）`core eBPF program`。JSON、wnc-gw 用 `c-stage3`，兩支 eBPF 程式用 `c-stage1`。框外不加說明。

**當場講**
上一頁最後講到，built-in 沒有的特徵可以照舊寫 feature program，但那要自己寫 eBPF。這兩頁介紹這次另外做的 feature spec，讓使用者不用寫 eBPF 也能加特徵。做法是：wnc-gw 先定義好每個欄位怎麼從 packet 取得，例如 `ip.src` 是來源 IP、`l4.dst_port` 是目的 port、`tcp.flags` 是 TCP 的 flag；使用者寫一份 JSON，選哪些欄位當 key、哪些當 value 累加。左邊這份就是一個例子：key 是來源 IP，每個來源 IP 累加 packet 數和 bytes。如果不要累加、要每個 packet 送一筆，就改寫成 `ring`。setting 裡和 feature program 一樣寫在 `[[features]]`，只是不用給 eBPF 程式，改成用 `spec` 指到這份 JSON。wnc-gw 讀了之後自己建 map、產生 eBPF，輸出和 built-in 一樣，一個特徵一個 JSONL 檔。下面是怎麼跑：wnc-gw 把 JSON 直接轉成 eBPF 指令載入 kernel；core eBPF program 解析完 packet 之後，用 tail call 跳到產生的程式，它算完再跳回 core eBPF program，繼續查 trust map。中間不經過編譯器，所以 gateway 上不用裝 clang 這類工具鏈。業界有在目標機器上用 clang 編的做法，像 BCC、Cilium，要上百 MB 的工具鏈，這幾年都在往預先編好的方向改；libpcap 和 Cloudflare 的工具是直接產生指令，我們用的是這一種。目標是七種 built-in feature 都能寫成這種 JSON，現在做到三種：`perpacket`、`firstn`、`timewindow`。

**補充**
- JSON 裡可以寫的值：16 個 packet 欄位（`wnc-gw features sources` 列出，例如 `ip.src`、`l4.dst_port`、`tcp.flags`、`bytes.ip`、`time.ns`、`ring.seq`、`ring.drops`）、`state`（每個 key 在 packet 之間留的值：`count` 是這個 key 之前幾個 packet、`since` 是距離上一個同 key 的 packet 幾 ns；key 可以是 `"flow"`〔5-tuple，兩個方向算同一條〕）、數字、IPv4 位址、運算（四則、位元、比較、`all`／`any`／`not`、`bit_length`、`default`、`present`）和 `case`。任何一個值缺了（state 滿了、header 不完整），那一筆就不送。
- 格式沿用 11/23 講的 definition（`map`、`key`、`value`、`derived`），只是欄位多寫「值從哪裡來」；所以 definition 的衍生運算（`delta`、`mean`、`std`…）照樣可以加在 `derived`。
- 使用者不用寫的部分 wnc-gw 自己補，`wnc-gw features check` 會列出補了什麼：欄位的型別和長度、ring 4 MiB（沒寫 `ring.drops` 時自動加一欄 `drops`）、table 65,536 筆、per-CPU、value `u64`、state 65,536 筆、map 名稱。
- 怎麼開始寫：`wnc-gw features init <檔案> --ring|--table|--from <built-in feature>` 寫一份可以直接用的起始檔，旁邊放 JSON Schema（編輯器會自動完成、標出打錯的欄位名稱）。投影片上的 JSON 就是 `--table` 的範本（拿掉 `$schema` 那行）；`per_src` 是為了投影片取的名稱。doctor 會讀每個 spec、印出補完的結果、像 run 一樣產生一次指令；`wnc-gw features test <name> <pcap>` 也接受 spec。
- 寫成 spec 的 built-in feature：`builtin_features/{perpacket,firstn,timewindow}/spec.json`；這三份的輸出和手寫的 built-in feature 逐筆相同（下一頁的參考模型）。其餘四種要的機制（第 2^k 個 packet 才送、全部 packet 共用一個窗、每個方向各自的 state、connection 結束的規則、TCP 狀態機）、一份 spec 有好幾個 output、XDP **還沒做**。
- 上限：ring、table 的 spec 各 4 份；有 key 的 state 8 個、沒有 key 的 8 個；一筆記錄最多 16 個欄位、512 bytes；table 的 key、value 各最多 8 個欄位、64 bytes；全部 spec 合起來 1,023 條中間指令。超過時 `features check`、doctor 會說明。
- 怎麼接到 core eBPF program：有 built-in feature 的那份 core 每個 packet 先解析 header、放進 `__sk_buff.cb`，tail call 產生的程式，它做完再 tail call 回 core 的其餘部分（built-in feature、查 trust map）。所以和 built-in feature 一樣在查 trust map 之前算，trusted packet 也算。沒有寫 spec 時載入的 core 和之前相同。為什麼不用 freplace：要 kernel 的 vmlinux BTF，Pi 的 kernel 沒有。
- 好幾份 spec 有相同的 state（種類、key、條件、大小都一樣）時只算一次、共用一個 map；`perpacket` 和 `timewindow` 都要「同一個來源 IP 上一個 packet 的時間」，就是第 7 頁的 map sharing 在 spec 上的版本。
- 被問「為什麼不在 gateway 上編譯」（`research/literature/ebpf-codegen/SYNTHESIS.md`）：在目標機器上產生原始碼、用 clang／LLVM 編是 BCC 和 Cilium 的做法，Cilium v1.20 的映像裡 clang 85 MB、llc 40 MB，Cilium 正在拿掉執行時編譯（PR #50467，12/13 還沒合併），Calico 2020 年把 clang 從映像拿掉；libpcap、Cloudflare cbpfc（為了拿掉 clang 改成直接產生 eBPF）是直接產生指令。wnc-gw 選直接產生：Pi／OpenWrt 上不放編譯器、改 JSON 就生效、不連 GPL 的東西。
- 和 `builtin_features` 的關係：開發者決定 built-in feature 之後只以起始檔的形式提供（`features init --from`），不另外支援在 setting 直接寫 built-in feature 名稱的 spec。七種都寫成 spec 之後 `builtin_features` 要不要拿掉，**還沒決定**（DECISIONS §26 記的是推論，開發者沒有明說）；現在兩種都能用。

### 第 6 頁　feature spec 的成本

**投影片**
- 上方小字：「Pi 4、1000 MHz、只給 CAP_BPF；`perpacket`＋`firstn`＋`timewindow` 三種，feature spec 是把它們寫成 JSON」。
- 一張表（四欄：做法｜eBPF 每個 packet（`BPF_PROG_TEST_RUN`）｜整台 CPU（µs／packet）− built-in feature｜載入）：

  | 做法 | eBPF 每個 packet | 整台 CPU − built-in feature | 載入 |
  |---|---|---|---|
  | built-in feature（手寫 eBPF） | 2.26–2.43 µs | — | 1.7 s |
  | 通用程式照 JSON 執行（B） | 11.6–11.7 µs | 有 trust +7.1…+20.4；沒有 trust +11.3…+17.4 \* | 4.2 s |
  | wnc-gw 依 JSON 產生專用程式（A） | 2.20–2.33 µs | 有 trust −2.7…+2.2；沒有 trust +0.3…+2.0 | 5.2 s |

- 表下小字：「\* 改成「相同的 state 只算一次」之前的版本」。
- 表下兩點（短）：
  - wnc-gw 用的是 A：packet 處理和手寫一樣快，代價是載入比較久
  - A、B 都和參考模型逐筆相同；只給 CAP_BPF＋CAP_NET_ADMIN 在筆電、Pi 都通過
- 數字來源：A 的整台 CPU 由 batch SGa（有 trust）、SGu（沒有 trust）用 `tests/features/builtin/pi/spec_batch.py` 印出的 P3 − B3（各點兩輪平均）取最小到最大。

**當場講**
這頁比成本。比的是同一組特徵：`perpacket`、`firstn`、`timewindow` 三種。第一列是第 3 頁手寫的 built-in feature；下面兩列是把這三種寫成 JSON 之後的兩種跑法。第二列 B 是我們先做的：一支預先編好的通用 eBPF 程式，把 JSON 轉成的指令一條一條照著做。第三列 A 是現在用的：wnc-gw 依 JSON 直接產生專用的 eBPF 指令。第一欄是在 Pi 上單獨跑 eBPF 程式、每個 packet 的時間：手寫是 2.3 到 2.4 µs；B 要 11.6 µs，大約慢 5 倍，因為每一條指令都要多付一次直譯的成本；A 是 2.2 到 2.3 µs，和手寫一樣快。第二欄是真實流量下整台 Pi 每個 packet 的 CPU，減掉手寫的 built-in feature：B 在有 trust 的時候多 7 到 20 µs，沒有 trust 的時候多 11 到 17 µs；這是 B 後來又改過一次之前量的，表下有註明。A 和手寫的差在正負 2 µs 以內，有 trust 時從少 2.7 到多 2.2，沒有 trust 時多 0.3 到 2.0，能撐的流量也大多和手寫一樣。第三欄是載入時間：手寫 1.7 秒，B 4.2 秒，A 5.2 秒，A 最久，這是它的代價，只在 wnc-gw 啟動時發生一次。所以 wnc-gw 用 A：每個 packet 的處理和手寫一樣快，多付的是啟動時間。正確性方面，我們寫了一個只在測試用的參考模型，照 JSON 一個 packet 一個 packet 算出應該輸出什麼；A 和 B 的輸出都和它逐筆相同。而且只給 CAP_BPF 和 CAP_NET_ADMIN 這兩個權限，筆電和 Pi 都能載入、都通過。

**補充**
- eBPF 每個 packet（§26 步驟 3）：`BPF_PROG_TEST_RUN` 重複跑同一個沒被 trust 的 TCP packet，Pi 4、鎖 1000 MHz、只給 CAP_BPF，兩輪：手寫 2.43／2.26、B 11.6／11.7、A 2.33／2.20 µs。單獨一種（`perpacket`／`firstn`／`timewindow`）：手寫 1.26–1.32／0.52／1.12、B 5.1–5.2／2.0／4.9、A 1.34–1.37／0.60／1.14–1.22 µs。三種一起時 A 比手寫略快，因為相同的 state 只算一次。這和第 8 頁的 4,712 ns 一樣是只有 eBPF 程式本身的時間，不是整台 Pi 的 CPU。
- 筆電上（x86）：手寫 527、B 3,085、A 812 ns，A 是手寫的 1.5 倍，其中約 110 ns 是固定的（兩次 tail call、交接）。這個差在 Pi 上看不到，**推論**是和 CPU 的間接跳躍成本有關，**沒有量**。
- B 為什麼慢、怎麼做的（給被問到時）：B 每個 packet 先算好 packet 欄位，再用 `bpf_loop` 一次執行一條中間指令（每條指令一次 callback，暫存器和指令都在記憶體）。為了在沒有 CAP_PERFMON 的 verifier 下通過，碰到的限制有：同一條「指標加偏移」的指令每次走到的偏移要是同一種（所以不能把迴圈展開）、同一條指令不能移動到大小不同的 map（每個 map slot 一份程式）、ring buffer reserve 的大小要是常數（改用 `bpf_ringbuf_output`）、map value 上的未知偏移要直接和「value 大小 − 寬度」比、atomic 運算要對齊、LLVM 重用存過指標的 stack 位置會被拒絕（拆成不 inline 的 subprogram）、程式太複雜（結果寫進 scratch 記憶體，71 萬條降到 21 萬條）。A 沒有這些問題，因為偏移、大小、map 在產生時就是常數。
- A 怎麼產生：從 B 的同一段中間指令產生，每個暫存器一個 stack 位置；常數折疊、同一個運算式只算一次、比較和邏輯運算不用分支、刪掉到不了的指令（verifier 不接受死碼）。300 組隨機 spec 產生的程式，verifier 處理的指令數中位數 988、最大 38,483（上限 100 萬）。
- 整台 CPU：量法和第 10 頁相同（整台 Pi 的 CPU 時間 ÷ packet 數），比較對象是手寫的三種（B3）和寫成 spec 的三種（P3），對照只有 trust 轉送。B 是 batch SPa、SPu（12/13，`~/datasets/throughput/builtin/batchSPa.kvl`、`batchSPu.kvl`，`python3 -I tests/features/builtin/pi/spec_batch.py <kvl>` 印出）：
  - 有 trust（SPa，2 輪平均；`bridge` CIC-IDS2017 Benign／`bridge` IoT-23 60-1 (Gafgyt)／`routed` CIC-IDS2017 Benign／`routed` IoT-23 60-1 (Gafgyt)）：B − built-in 20 kpps +12.6／+15.9／+12.4／+18.1，50 kpps +8.8／+18.3／+7.1／+20.4。三種 built-in feature 自己的成本（built-in − 只有 trust 轉送）50 kpps 是 +20.0／+11.9／+20.2／+11.3，B 多出的量和它同一個大小。容量（丟 ≤ 0.1%）：B 四種情境都是 50 kpps，built-in 50／100／80／100 kpps。
  - 沒有 trust（SPu，CIC-IDS2017 Benign，5／10／20 kpps，2 輪平均）：`bridge` +14.9／+17.4／+13.4，`routed` +16.9／+14.9／+11.3。`routed` 這一段每個點都少收超過 0.1%（和第 14 頁補充的固定約 375 個 packet 是同一件事，各比較對象都一樣），照第 14 頁的做法照樣列出（`--all`）。
  - 這兩批是 B 改成「相同的 state 只算一次」之前量的（12/13 製作時被告知）；改了之後的 B 沒有重量真實流量。
- A 的整台 CPU（batch SGa、SGu，12/13，跑法和 SPa、SPu 相同，`~/datasets/throughput/builtin/run_spec_gen.sh`；P3 − B3，2 輪平均，µs／packet）：
  - 有 trust（SGa，20／50 kpps，S_m60 到 120 kpps）：`bridge` C17_Benign +0.5／+0.6，S_m60 +1.0／+1.6（80–120 kpps +1.1、+0.5、+0.4）；`routed` C17_Benign +1.0／+1.8（80 kpps −0.2），S_m60 −0.1／−2.7（80、100 kpps +2.2、+0.6）。單輪從 −2.9 到 +2.8，同一點兩輪常差 1 µs 以上，所以只說「在 ±2 µs 內」。
  - 沒有 trust（SGu，5／10／20 kpps）：`bridge` +1.6／+1.8／+1.3，`routed` +2.0／+1.1／+0.3（`routed` 一樣每點少收超過 0.1%，照樣列出）。
  - 能撐的流量（≤ 0.1% 漏收，兩輪）：`bridge` C17_Benign A 50／50、手寫 80／50；`bridge` S_m60 A 120／100、手寫 120／120；`routed` 兩份都和手寫相同（80／80、100／100）。B 在四種情境都是 50 kpps（SPa）。
- 冒煙測試：（`bridge`、IoT-23 60-1 (Gafgyt)、20 kpps、packet 全部 trusted，整台 Pi 每個 packet）：A 30.9 µs（**只量 1 次**，`smoke_A.kvl`），手寫 29.8、B 47.4 µs（`smoke_spec.kvl` 的第 1 輪；那份檔案手寫 3 輪 29.8–30.1、B 4 輪 46.8–47.5，B 是改動之前的版本）。A 只有一個值，**不能單獨當證據**。
- 載入時間（§26 步驟 3，Pi、只給 CAP_BPF）：A 的 5.2 s 包含 core（verifier 處理約 36 萬條）和產生的程式（2,356 條）。A 比 B 還久，是因為 Pi 的 kernel 沒有 CAP_PERFMON 時 verifier 會走過 `.rodata` 關掉的程式碼（已驗證：JIT 後的大小和 root 相同，關掉的程式碼最後還是被拿掉、不會執行），所以 A 的載入也包含 B 的程式碼（關著）和 core 的第二個入口。要不要把 B 從正式的 wnc-gw 拿掉（只留給測試），**還沒決定**。
- 和第 16 頁「0.71–0.84 s」不同：那是 §25 量的（1800 MHz、那時 core 還沒有 feature spec 的程式碼），這頁的 1.7 s 是 1000 MHz、現在的 core；差多少來自哪一項**沒有拆開量**。
- 驗證的細節（§26、README）：參考模型照 spec 算出 eBPF 該給的每一筆記錄和 table；比對用約 1,220 個 packet（IPv6、VLAN、分片、IP option、截斷、TCP header 太短、port 0，加上 37 條 flow 雙向輪流送）。比的 spec 有三份 built-in feature 的 spec、每種運算各一欄的 spec、隨機產生的 spec（每次 48 組，跑過 300 組 × 3 次）。故意改壞 spec 9 種、B 6 處、A 10 處（其中 2 處改了結果不變），其餘都讓測試失敗；隨機測試抓到 A 最佳化的兩個錯，已改並加成固定測試。權限：只給 CAP_BPF＋CAP_NET_ADMIN，筆電 kernel 7.0（容器）和 Pi kernel 6.18。另有整合測試：`features init --from` 的兩份 spec 掛在 `wnc-gw run` 上，UDP 流量的每個 packet 都有記錄、停止時乾淨卸下。
- B 現在用在哪：`wnc-gw features test` 試跑 spec 時用 B（輸出和 A 相同，由上面的比對保證）。

### 第 7 頁　在 core eBPF program 裡怎麼跑

**投影片**
- 上半：一條橫向流程圖（fletcher，`c-stage1`）：

  `packet` → `built-in feature`（框內列小標籤：perpacket、ladder、firstn、timewindow、window、flowend、connend） → `trust map` → 分兩路：`fast path（redirect）`／`交回 kernel`

  「built-in feature」那一框用實線；框外不加說明。
- 下半三點（短）：
  - 只掛一次：兩個 port 的 TCX ingress
  - 查 trust map 之前算：trusted packet、之後被 drop 的 packet 都算得到
  - map sharing：`perpacket`＋`timewindow`、`firstn`＋`ladder`

**當場講**
built-in feature 在 core eBPF program 裡的位置是這樣：packet 進來，core eBPF program 本來是查 trust map，決定走 fast path 還是交回 kernel。built-in feature 放在這之前：先依序跑有開的 feature，然後才查 trust map。這樣第 2 頁的問題就沒有了：只掛一次，不用選 hook、不用排順序；因為在查 trust map 之前，trusted packet 和之後會被 drop 的 packet 都算得到。現在的做法是每個 packet 都算，trusted 的也算。第三點是 map sharing：`perpacket` 和 `timewindow` 都需要同一個來源 IP 上一個 packet 的時間，放在同一支程式裡就可以只存一份、只查一次；`firstn` 和 `ladder` 都要數這條 connection 第幾個 packet，也只數一次。這件事分開的 feature program 做不到，後面效能的部分會看到它的效果。

**補充**
- 每種 feature 現在各自 parse 一次 header（程式是從範例 feature program 搬過來的），core 的 fast path 再 parse 一次。合成只 parse 一次可以再省一點，**還沒做、沒有量**。
- 每種 feature 是一個 subprogram（BPF-to-BPF function）。為什麼：verifier 限制一條呼叫鏈的 stack 512 bytes，寫成 subprogram 之後各自的 stack 不會全部加在一起。
- 順序：`perpacket` → `ladder`、`firstn` → `timewindow` → `window` → `flowend` → `connend`（`gw-ebpf/src/features/mod.rs` 的 `every_packet`）。`perpacket` 開著時由它查上一個 packet 的時間、把間隔交給 `timewindow`；`firstn` 和 `ladder` 都開時先跑 `ladder`，`firstn` 用它回傳的 packet 數。
- 不能 share 的：`flowend` 和 `connend` 各有自己的 connection 表，因為兩邊「flow 什麼時候結束」的規則和 key 的方向不同（CICFlowMeter 和 Zeek 的定義不同），合在一起輸出就會和官方工具對不上。
- 「每個 packet 都算」是現在的做法。只算沒被 trust 的 packet（trusted 走 fast path 時不算）可以省 CPU，程式裡已經留了位置，**還沒做、還沒量**（第 17 頁）。
- 被問「feature 放在 fast path 前面，不是讓 trusted packet 變慢嗎」：是，現在 trusted packet 也付特徵的成本，和分開掛在 `tc-egress` 一樣（那邊也是每個 packet 都算）。所以這次的比較是公平的；要不要對 trusted packet 省下這個成本是下一步。

### 第 8 頁　沒開的不花成本

**投影片**
- 標題下一句：「wnc-gw 內嵌兩份 core eBPF program，依 setting 載入其中一份」。
- 一張表（三欄；數字是 Pi 4、每個 packet 的 eBPF 執行時間）：

  | `builtin_features` | 載入的程式 | eBPF 每個 packet |
  |---|---|---|
  | 沒有列 | 原本的 core eBPF program（和之前逐行相同） | 252 ns |
  | 有列、但那種 feature 沒開 | 有 built-in feature 的 core | 270 ns（+18） |
  | 7 種全開 | 同上 | 4,712 ns |

- 表下小字：「`BPF_PROG_TEST_RUN`、root、`bridge`、沒被 trust 的 packet、1000 MHz」。
- 表下兩點（短）：
  - 開關寫在 `.rodata`，載入前設定：verifier 會刪掉沒開的 feature 的程式碼
  - 沒開的 feature 的 map 縮到最小

**當場講**
放進 core 之後第一個要回答的問題是：不用特徵的人，會不會因此變慢、多佔記憶體。我們的做法是 wnc-gw 裡面放兩份 core eBPF program：一份是原本的，一份是有 built-in feature 的。setting 沒有列任何 output 時，載入的是原本那一份，和加這個功能之前逐行相同，所以完全沒有成本。有列的時候才載入第二份。第二份裡面每種 feature 有一個開關，載入之前就設定好，kernel 的 verifier 在載入時會把沒開的 feature 的程式碼整段刪掉；沒開的 feature 的 map 也縮到最小，不佔記憶體。表上的數字是在 Pi 上單獨跑 eBPF 程式量的每個 packet 的時間：原本的 core 是 252 ns；第二份全部關掉是 270 ns，多 18 ns；七種全開是 4.7 µs。載入會比較久，這是代價，後面會再講。

**補充**
- 「逐行相同」怎麼確認：沒列 output 時載入的程式，verifier 處理 1,323 個 instruction、xlated 695、JIT 後 3,101 bytes，和改之前相同，JIT 的反組譯逐行比對相同（Docker）。
- 表上每個 packet 的數字：Pi 4、鎖 1000 MHz、root、`BPF_PROG_TEST_RUN` 重複跑、5 輪 p50 的平均（`~/datasets/throughput/incore/e89/pi_main/e1_main2.kvl`）。四種 packet（`bridge`／`routed` × trusted／沒被 trust）全關比原本多 17–19 ns（`routed` trusted 那一格是 −2）。這是只有 eBPF 程式本身的時間，不含 kernel 其他處理和 user space，和後面「整台 Pi 的 CPU」不是同一種數字。
- 7 種全開 4,712 ns 是 7 種都算、但不含 user space 讀資料的成本。
- 為什麼要兩份、不是一份加開關：有 feature 的那一份要用比較新的 eBPF instruction set 編（`-Ctarget-cpu=v3`，atomic fetch-add 要用），而且全關時仍然多 18 ns、載入多約 0.7 秒。不用特徵的人不應該付這些。
- 載入時間的條件：Pi 4、1800 MHz、只給 CAP_BPF 和 CAP_NET_ADMIN（之後 wnc-gw 降權後的權限）、各 3 次的中位數、map 沒縮。root 時分別是 40 ms、0.28 s、0.41 s。差別主要在 verifier：沒有 CAP_PERFMON 時 verifier 檢查得比較嚴、要走的路徑比較多。
- 沒開的 feature 的 map 縮到多小：hash map、array 1 筆，ring buffer 64 KiB。
- 只給 CAP_BPF 時（wnc-gw 之後降權的條件）每個 packet 是 278／257／6,283 ns：只有 core 那一列在這個條件下量到兩群值，全關的差被蓋過。
- ring buffer 為什麼是 64 KiB 不是更小：ring buffer 的大小要是 page size 的倍數，64 KiB 是 arm64、x86 這些常見平台上最大的 page size。

### 第 9 頁　output 和 feature program 相同

**投影片**
- 標題下一句：「12 個 output 和範例 feature program 逐筆比對（Docker、同一個 pcap）」。
- 一張表（三欄：output｜pcap｜筆數（兩邊相同））：

  | output | pcap | 筆數 |
  |---|---|---|
  | `perpacket` | CIC-IDS2017 Benign | 198,361 |
  | `firstn` | CIC-IDS2017 Benign | 48,799 |
  | `ladder` | CIC-IDS2017 Benign | 31,693 |
  | `timewindow` | CIC-IDS2017 Portscan | 33,667 |
  | `window`／`window_partial` | CIC-IDS2017 Benign | 19,932／1 |
  | `flowend_ended`／`open`／`lost` | CIC-IDS2017 Benign | 8,392／11,185／0 |
  | `connend_ended`／`conns`／`stats` | CIC-IDS2017 Benign | 4,848／11,287／4 |

- 表下小字：「時間相關的欄位（timestamp、IAT、duration、rate）每次跑都不同，不比；其他欄位和筆數完全相同」。

**當場講**
第二個要確認的是算出來的東西有沒有變。上次講過範例 feature program 的輸出和官方的 CSV、log 逐筆比對過。這次再把 built-in 的 12 個 output 和範例 feature program 比：同一個 pcap 各跑一次，逐筆比較。結果是筆數相同，欄位的值也相同。有一類欄位沒有比：和時間有關的，像 timestamp、IAT、duration、rate，因為兩邊都是讀 kernel 當下的時間，每次跑都不一樣，範例自己跑兩次也不一樣，所以這些欄位比不出來。它們的算法沒有改，這是讀程式得到的**推論**，不是量出來的。

**補充**
- 比的是範例 feature program 現在的版本（11/23 之後 `connend` 拆成 subprogram、加了 `expire`、`flowend` 改成 sample 版的 std）。
- 怎麼決定哪些欄位不比：範例自己跑兩次，值的分布不同的欄位就當成和時間有關、不比（`tests/features/builtin/compare3.py`）。不是手動挑的。
- `timewindow` 有一種記錄（到上一個 packet 的間隔落在哪個 bucket）連筆數都和時間有關（範例自己兩次是 35,495 和 35,498 筆），這種記錄不比；表上的 33,667 是其他種類的筆數。
- IoT-23 8-1 也比了 `flowend`（0／2,064／0）和 `connend`（0／2,064／2），相同。
- 12 個 output 全開（會走 map sharing 的路徑）再比一次 `perpacket`、`firstn`、`ladder`、`timewindow`：筆數和不跟時間有關的欄位都和範例相同。
- 和官方 CSV／`conn.log` 的對齊是範例做的（11/23 第 9 頁：CICFlowMeter 76 個特徵 73 個 ≥ 99.6% 等），用的是 pcap 裡的時間。built-in 沒有讀 pcap 時間的路徑（wnc-gw 正式執行時用 kernel 的時間），所以時間相關欄位對官方 CSV 的對齊是「範例對過、built-in 的算法相同」，**built-in 本身沒有直接對過**。
- 在 Pi 上：12 個 output 全開，`wnc-gw run` 啟動、寫出 12 個 JSONL、停止時乾淨卸下；只給 CAP_BPF＋CAP_NET_ADMIN 的 test_run 全過（12 種 packet 的回傳值和送出的 packet 都和只有 core 時相同）。
- 原始資料：`~/datasets/feature_align/builtin/`。

### 章節頁　效能比較

### 第 10 頁　怎麼比

**投影片**
- 上方小字（條件）：Pi 4 Model B（4 GB）、1000 MHz、`ids`、同一段 pcap 重複送；整台 Pi 的 CPU 時間 ÷ packet 數（µs／packet）；每個值 2 輪。
- 一張表（三欄：比較對象｜9 個 output 在哪裡算｜每個 packet 跑幾支 eBPF 程式）：

  | 比較對象 | 9 個 output 在哪裡算 | 每個 packet 的 eBPF 程式 |
  |---|---|---|
  | 只有 trust 轉送 | 不算 | 1 支 |
  | feature program | 7 支 feature program，掛 `tc-egress` | 8 支 |
  | built-in（no map sharing） | core eBPF program 裡，每種 feature 用自己的 map | 1 支 |
  | built-in | core eBPF program 裡 | 1 支 |

- 表下小字：「9 個 output：`perpacket`、`firstn`、`ladder`、`timewindow`、`window`、`flowend_ended`＋`open`、`connend_ended`＋`conns`」。
- 表下小字第二行：「流量：CIC-IDS2017 Benign（5,079 條 connection）、IoT-23 60-1 (Gafgyt)（59 條 connection）；`bridge`、`routed`」。

**當場講**
接下來是效能。先講怎麼比。量的方法和上次一樣：在 Pi 4 上，把同一段 pcap 用固定的速率重複送，量整台 Pi 花掉的 CPU 時間，除以 packet 數，單位是每個 packet 幾 µs。這個數字包含 kernel、eBPF、wnc-gw 讀資料寫檔全部，所以是使用者實際要付的成本。比較對象有四個。第一個是只有 trust 轉送、不算特徵，當基準。第二個是 feature program，就是上次的做法：七種特徵各一支 feature program，掛在 TC egress，所以每個 packet 會跑 core eBPF program 加七支 feature program，一共八支。第四個是這次的 built-in。中間第三個是為了拆原因做的對照：一樣放在 core eBPF program 裡，但是把 map sharing 關掉，每種 feature 用自己的 map。這樣第二和第三個只差「有沒有放進 core」，第三和第四個只差「有沒有 map sharing」。三種算的是同樣的 9 個 output。流量用兩段：CIC-IDS2017 的 Benign，五千多條 connection；IoT-23 的 60-1，是 Gafgyt 的流量，59 條 connection、幾乎都是同一條 UDP。兩段差在 connection 的數量。

**補充**
- 指標的細節：整台 Pi 四個 core 的 `/proc/schedstat` 執行時間 ÷ Pi 收到的 packet 數；每個速率點同一輪減掉「只有 trust 轉送」；每個速率點至少 5 秒。slice 是 20 萬個 packet。
- feature program 那一組怎麼掛：每種 feature 一個 ELF（這是分開掛能做到的最好情況；11/23 的範例把四種 feature 編在同一個 ELF，記憶體會多很多，第 11 頁），掛 `tc-egress`、排在最後，definition 兩邊相同。
- 12 個 output 裡沒放進這 9 個的：`window_partial`、`flowend_lost`、`connend_stats`（計數器或很少輸出，不影響成本）。
- 這一段（第 12–13 頁）的 packet 全部是 trusted，走 fast path。沒有 trust 的情況在第 14 頁。
- built-in（no map sharing）是只為了實驗做的版本（`tests/features/builtin/pi/noshare.patch`），正式的 wnc-gw 沒有這個選項。
- 量測日期 12/12–12/13（batch W、Y、Ys、Zu、Zt、V、Zn、Zns、Zi），全部的點 Pi 沒有降頻（throttled 0x0）、沒有用到 swap。原始資料 `~/datasets/throughput/builtin/`，說明在 `tests/features/builtin/README.md`。

### 第 11 頁　map 的記憶體

**投影片**
- 一張表（兩欄：比較對象｜map 佔的 kernel 記憶體（MB），9 個 output、CIC-IDS2017 Benign）：

  | 比較對象 | map 的記憶體 |
  |---|---|
  | 只有 trust 轉送 | 5.8 MB |
  | feature program | 198.4 MB |
  | built-in（no map sharing） | 198.0 MB |
  | built-in | 186.9 MB（比上一列 −11.1） |

- 可以畫成橫條圖（四條，數字標在條的右邊）取代表格；二選一，不要兩個都放。
- 表下小字：「feature program 如果照 11/23 的範例把四種 feature 編在同一個 ELF：375 MB（每載入一次就建一整份 map）」。

**當場講**
先看記憶體，這是 map 佔的 kernel 記憶體。只有 trust 轉送是 5.8 MB。算 9 個 output 的時候，feature program 分開掛是 198 MB；放進 core、不做 map sharing 也是 198 MB，一樣。所以單純放進 core，記憶體沒有變多也沒有變少，前提是前面講的沒開的 map 會縮小。做了 map sharing 之後是 187 MB，少 11 MB，因為有兩個 map 不用了。下面小字是一個要注意的地方：feature program 的寫法會影響記憶體。上次的範例裡有四種 feature 是寫在同一個 ELF 檔裡，wnc-gw 每載入一次，就會把檔案裡所有的 map 都建出來，四種各載入一次就建了四份，總共是 375 MB。要每種 feature 各自一個 ELF 才會降到兩百 MB 左右。built-in 沒有這個問題。

**補充**
- 數字是 `wnc-gw run` 執行中每個 map 的 `memlock`（`/proc/<pid>/fdinfo`）加總，batch Y。IoT-23 60-1 (Gafgyt) 是 195.9／195.5／184.5 MB。hash map 預設先配置好全部 entry，所以和 connection 數幾乎無關。
- 少的 11 MB 是哪兩個 map：`timewindow` 自己的「上一個 packet 時間」表（改用 `perpacket` 的）和 `firstn` 自己的 packet 計數表（改用 `ladder` 的）。
- 375 MB 的出處：branch `incore-features` 的實驗 E7（`incore-bench`，7 種全開）：照範例原樣分開掛 375.2 MB、每種 feature 一個 ELF 195.9 MB、放進 core 195.5 MB。
- 只開一種 feature 時，built-in 比 feature program 多 0.1–0.5 MB：沒開的 feature 的 map 縮到最小之後還在（ring buffer 每個 64 KiB）。
- 佔最多的是哪種：只開 `connend` 115 MB、`timewindow` 31 MB、`flowend` 29 MB、`ladder` 21 MB、`firstn` 16 MB、`perpacket` 15 MB、`window` 6 MB（batch V，含 core 自己的 5.8 MB）。map 的大小目前是固定的，之後要不要開放設定**還沒決定**。

### 第 12 頁　每個 packet 的 CPU：有 trust

**投影片**
- 上方小字：50 kpps、packet 全部 trusted；µs／packet，2 輪平均。
- 一張表（五欄）：

  | | `bridge` CIC-IDS2017 Benign | `bridge` IoT-23 60-1 (Gafgyt) | `routed` CIC-IDS2017 Benign | `routed` IoT-23 60-1 (Gafgyt) |
  |---|---|---|---|---|
  | 只有 trust 轉送 | 28.3 | 10.2 | 29.2 | 10.6 |
  | feature program | 58.5 | 32.8 | 57.8 | 34.5 |
  | built-in | 56.6 | 31.1 | 57.2 | 32.6 |
  | **built-in − feature program** | **−1.9** | **−1.7** | **−0.6** | **−1.9** |

- 表下兩點（短）：
  - 前後兩批量測、20 與 50 kpps、共 32 個值：built-in 全部比較省（−0.3…−3.1）
  - 省的量是 9 個 output 成本的 1–10%

**當場講**
這是每個 packet 的 CPU，50 kpps、packet 全部是 trusted 的情況。第一列只有 trust 轉送，CIC-IDS2017 是 28 µs、IoT-23 是 10 µs。第二列加上 9 個 output 的 feature program，變成 58 和 33，也就是 9 個 output 一共要多花二、三十 µs。第三列 built-in 是 56.6 和 31.1。最後一列是兩個的差：built-in 每個 packet 少 0.6 到 1.9 µs。這個差不大，9 個 output 本身要二、三十 µs，省下來的是其中的百分之一到十。但是它是穩定的：我們前後量了兩批，每批 20 和 50 kpps、四種情境、各兩輪，一共 32 個值，每一個都是 built-in 比較省。所以結論是：有 trust 的時候，built-in 的 CPU 比 feature program 少一點，不會比較貴。

**補充**
- 20 kpps（batch Y）：只有 trust 轉送 40.1／15.7／41.5／16.2；feature program 94.4／41.1／95.2／42.8；built-in 93.7／39.1／93.9／40.2；差 −0.7／−2.0／−1.2／−2.6。
- 32 個值：batch W（12/12 08:09–10:45 UTC）16 個 −0.44…−3.06；batch Y（11:12–14:56 UTC）16 個 −0.29…−2.80。表上是 batch Y。batch W 的 50 kpps 是 −0.96／−1.45／−1.21／−2.36。
- 9 個 output 的成本（feature program − 只有 trust 轉送）：50 kpps +22.6…+30.2，20 kpps +25.4…+54.3。速率低的時候每個 packet 比較貴，因為 wnc-gw 每秒固定要讀幾次 map，速率低時分攤到的 packet 比較少。
- 這二、三十 µs 花在哪：大部分在 user space。`bridge` CIC-IDS2017 Benign 20 kpps（開 eBPF 計時的那一批）：9 個 output 多 56.9 µs，其中 wnc-gw 自己（讀 map、寫 JSONL）36.0 µs，eBPF 13.3 µs。Pi 的 kernel 沒有開 IRQ 時間的分開記帳，wnc-gw 的執行時間會包含打斷它的 softirq，所以 36.0 是上限。最貴的是 `perpacket`（每個 packet 一筆，單獨開就 +32 µs）。
- 容量（丟 ≤ 0.1% 的最高速率，kpps，兩輪）：built-in 不比 feature program 低。`bridge` IoT-23 60-1：50／80 對 80／80；`routed` IoT-23 60-1：50／50 對 80／80；CIC-IDS2017 Benign 都是 50／50。速率點是 20、50、80…，間隔大，只有 2 輪，只能說「不比較低」。
- 其他 slice（batch Zt，有 trust）：CIC-IDS2017 FTP-Patator 20／50 kpps：`bridge` −1.3／−0.9、`routed` −2.2／−0.8，8 個單輪值都是負的。CICIoT2023 Benign：`bridge` −0.2／−1.3、`routed` 20 kpps −4.7；這一段的雜訊比差距大（`bridge` 20 kpps 兩輪是 −3.9／+3.6），**不能單獨當證據**。
- 和 12/05 的結論（量不出差別）為什麼不同：12/05 的原型沒有 map sharing；下一頁。

### 第 13 頁　差在哪裡

**投影片**
- 上方小字：9 個 output、packet 全部 trusted、4 種情境 × 20／50 kpps × 2 輪＝16 個值。
- 一張表（三欄、兩列）：

  | | 放進 core（built-in（no map sharing）− feature program） | map sharing（built-in − built-in（no map sharing）） |
  |---|---|---|
  | 整台 CPU（µs／packet） | −1.8…+2.1；16 個值 12 個省 | −2.6…+0.4；16 個值 15 個省 |
  | eBPF 執行時間（µs／packet） | 分不出來 | −0.2…−0.8；16 個值都省 |

- 表下一句（粗體）：「有 trust 時，穩定省下來的是 map sharing；它只有放在同一支程式裡才做得到」。

**當場講**
前一頁省下來的那一點，是從哪裡來的？用第三個對照組拆成兩步。第一步，從 feature program 換成放進 core、但不做 map sharing：整台 CPU 的差從少 1.8 到多 2.1 都有，16 個值裡 12 個是省、4 個是比較貴，不一致。也就是說，單純把 feature program 搬進 core，有 trust 的時候 CPU 量不出穩定的差別。第二步，再加上 map sharing：16 個值裡 15 個是省，最多省 2.6 µs。第二列是另外一批實驗，打開 kernel 對每支 eBPF 程式的計時，只看 eBPF 自己的執行時間：map sharing 讓 eBPF 的時間每個 packet 少 0.2 到 0.8 µs，16 個值全部都是省。放進 core 那一格寫「分不出來」，我們的**推論**是計時本身有成本，feature program 那邊每個 packet 跑八支程式、被計時八次，放進 core 只有一次，兩邊不公平，所以這個方法分不出來。結論就是下面這一句：有 trust 的時候，穩定省下來的是 map sharing，而 map sharing 只有把特徵放在同一支程式裡才做得到。分開的 feature program 各有各的 map，沒辦法共用。

**補充**
- map 的記憶體（第 11 頁）：放進 core −0.4 MB，map sharing −11.1 MB。
- 整台 CPU 是 batch Y（沒有開計時）。各情境的平均（`bridge` CIC-IDS2017／`bridge` IoT-23／`routed` CIC-IDS2017／`routed` IoT-23）：放進 core 20 kpps −0.30／−1.14／+0.81／−0.58，50 kpps −0.96／−0.99／+0.22／−1.39；map sharing 20 kpps −0.44／−0.81／−2.02／−1.97，50 kpps −0.92／−0.70／−0.81／−0.53。放進 core 比較貴的 4 個值裡 3 個在 `routed` CIC-IDS2017 Benign。
- eBPF 執行時間是 batch Ys（`kernel.bpf_stats_enabled=1`，每支程式的 `run_time_ns` 總和 ÷ packet 數）。µs／packet，20／50 kpps：`bridge` CIC-IDS2017 Benign：只有 trust 轉送 1.01／1.05、feature program 14.28／12.56、built-in（no map sharing）12.94／11.51、built-in 12.27／10.84。map sharing 的差：CIC-IDS2017 Benign −0.6…−0.7，IoT-23 60-1 −0.3…−0.4（connection 多的時候查 map 比較貴，省得比較多）。
- 「分不出來」的依據（**推論**）：放進 core 的 eBPF 時間少 0.75–1.34 µs；但是 feature program 每個 packet 被計時 8 次（實際量到 7.99 次）、放進 core 1 次。IoT-23 那一段只有 trust 轉送時，core 被計時到的時間是 0.65／0.86 µs（`bridge`／`routed`），單獨跑同一支程式量到的是 0.48／0.59 µs，差 0.17–0.27 µs 當成每次計時的成本，多 7 次就是 1.2–1.9 µs，和 0.75–1.34 同一個大小。
- 開計時的那一批，整台 CPU 的差被放大（built-in − feature program −0.6…−5.9），不能拿來和第 12 頁比。
- map sharing 省的是什麼：`perpacket` 和 `timewindow` 各查一次「上一個 packet 時間」的 hash map 變成查一次；`firstn` 和 `ladder` 各更新一次 packet 計數變成一次。單獨跑 eBPF 程式（`BPF_PROG_TEST_RUN`，12/12 的 E9）：`perpacket`＋`timewindow` 每個 packet 少 7–8%，`firstn`＋`ladder` 少 12–14%。
- 只開兩種的時候（batch Y）：`firstn`＋`ladder` built-in − feature program 兩輪平均 +0.04…−0.73，16 個單輪值 15 個省（+0.14…−0.77）；`perpacket`＋`timewindow` 兩輪平均 +0.15…−1.67，單輪正負都有（+0.68…−3.13），量不準。
- 被問「那不是只要 map sharing、不一定要放進 core？」：map sharing 的前提是兩種 feature 在同一支程式的同一次執行裡，才能把查到的值直接交給下一個。分開的 feature program 可以 pin 同一個 map，但是每支還是要各查一次，省不到查表的時間；而且兩支程式要約定誰寫、誰讀、順序，使用者自己寫的程式做不到這個保證（這是從機制推的，**沒有實作來量**）。

### 第 14 頁　每個 packet 的 CPU：沒有 trust

**投影片**
- 上方小字：9 個 output、不 trust 任何 connection（每個 packet 都交回 kernel、送 Suricata）；built-in − feature program，µs／packet，2 輪平均。
- 一張表（四欄）：

  | | 5 kpps | 10 kpps | 20 kpps |
  |---|---|---|---|
  | `bridge` CIC-IDS2017 Benign | −9.7 | −4.9 | −3.0 |
  | `bridge` CIC-IDS2017 FTP-Patator | −4.5 | −6.0 | −2.4 |
  | `routed` CIC-IDS2017 Benign | −15.6 | −11.8 | −8.9 |
  | `routed` CIC-IDS2017 FTP-Patator | −16.0 | −10.5 | −6.6 |

- 表下兩點（短）：
  - 3 次量測、48 個值：built-in 全部比較省（9 個 output 成本的 4–18%）
  - `routed` 的差大部分來自 hook 的位置：feature program 改掛 `tc-ingress` 就少 5–13 µs，但那裡看不到 trusted packet

**當場講**
前面兩頁是 packet 全部 trusted 的情況。這頁是反過來：完全不 trust，每個 packet 都交回 kernel、送 Suricata，這是 gateway 剛啟動、或是流量都還在觀察期的情況。速率用 5、10、20 kpps：每個 packet 都進 Suricata，20 kpps 的時候 Suricata 已經開始漏收，所以沒有再往上量。流量是 CIC-IDS2017 的 Benign，和同一個 dataset 裡 FTP-Patator 那一段（對 FTP 猜密碼的攻擊流量）。表上一樣是 built-in 減 feature program。可以看到差比有 trust 的時候大：`bridge` 是少 2 到 10 µs，`routed` 是少 7 到 16 µs。這個實驗做了三次，48 個值全部是 built-in 比較省，佔 9 個 output 成本的百分之 4 到 18。為什麼比有 trust 的時候省得多？我們加了一個對照：把 feature program 從 TC egress 改掛到 TC ingress。在 `routed` 的時候，光是換這個位置，每個 packet 就少 5 到 13 µs，幾乎就是全部的差。也就是說，`routed`、沒有 trust 的時候，主要的差別是特徵在哪裡算：在 ingress 算比在 egress 算便宜。`bridge` 的時候這個對照的結果不一致，分不出來。但是第 2 頁講過，feature program 掛在 TC ingress、排在 core eBPF program 後面，是看不到 trusted packet 的，所以實際要用 trust 的時候，feature program 只能掛 egress；built-in 在 core eBPF program 裡、查 trust map 之前，所以兩邊都拿得到：位置在 ingress，又看得到每一個 packet。至於為什麼沒被 trust 的 packet 在 egress 算比較貴，這個原因還沒查。

**補充**
- 表上是 batch Zu（12/12 16:25–17:24 UTC；T、feature program、built-in）。兩輪的值：`bridge` CIC-IDS2017 Benign −8.7／−10.8、−6.4／−3.5、−3.1／−3.0；`routed` CIC-IDS2017 Benign −15.5／−15.6、−12.1／−11.6、−8.2／−9.5。
- 重做兩次（只有 CIC-IDS2017 Benign；batch Zn、Zi）：`bridge` −6.7／−5.8／−2.8 和 −5.8／−3.2／−1.3；`routed` −15.2／−11.2／−8.1 和 −14.2／−9.8／−7.5。48 個單輪值的範圍是 −0.4…−16.0。
- 絕對值（batch Zu、`bridge` CIC-IDS2017 Benign，5／10／20 kpps）：只有 trust 轉送（這裡其實沒有 packet 被 trust）102.4／93.5／85.5；feature program 223.4／187.9／157.8；built-in 213.6／183.0／154.7。9 個 output 的成本是 +61…+121 µs（四種情境），速率越低越貴，因為 wnc-gw 每秒固定要讀 map、分攤到的 packet 比較少。比例：`bridge` 4–8%，`routed` 11–18%。
- 拆開（batch Zi，CIC-IDS2017 Benign，5／10／20 kpps）：
  - hook 的位置（feature program 掛 `tc-ingress` − 掛 `tc-egress`）：`routed` −12.8／−8.8／−5.2，6 個單輪值都是負的；`bridge` −5.8／+2.2／+1.0，不一致，**分不出來**。
  - 放進 core（built-in（no map sharing）− 掛 `tc-ingress` 的 feature program，位置相同）：`bridge` +0.6／−3.7／−1.3，`routed` +1.8／−1.3／−1.1；12 個單輪值 9 個省、3 個比較貴，和有 trust 時一樣沒有穩定的差。
  - map sharing（built-in − built-in（no map sharing））：batch Zn 12 個單輪值都省（−1.1…−3.5），batch Zi 12 個裡 10 個省（−4.8…+1.1）；eBPF 執行時間（batch Zns）兩輪平均每個 packet 少 0.6–1.0 µs，12 個單輪值都省（−0.3…−1.0）。和有 trust 時同一個大小。
- 所以三個來源的結論：map sharing 有 trust、沒有 trust 都穩定省一點；單純放進 core 沒有穩定的差；沒有 trust 時多出來的差是 hook 的位置。有 trust 的時候位置為什麼沒差（**推論**，沒有另外做實驗）：trusted packet 由 core eBPF program 直接 redirect 到另一個 port 的 egress，中間沒有經過 kernel 的 bridge／routing、netfilter，ingress 和 egress 是緊接著的。
- 為什麼沒被 trust 的 packet 在 `tc-egress` 算比較貴：**還沒查**。
- 被問「那 feature program 掛 `tc-ingress` 不就好了」：沒有 trust 的時候可以，成本就和 built-in（no map sharing）差不多。但是只要有 connection 被 trust，排在 core eBPF program 後面的 `tc-ingress` 就看不到那些 packet（第 2 頁）；排在前面可以繞過 core。
- `routed` CIC-IDS2017 Benign 這一段，每個速率、每個比較對象（包含不算特徵的）都固定少收約 375 個 packet（0.235%），超過我們平常「丟 ≤ 0.1%」的條件；因為三個比較對象都一樣、和特徵無關，這一格照樣列出。少收的原因**還沒查**。
- 20 kpps 有一部分的點 Suricata 漏收 0.5–2.6% 的複本（NFLOG 的 buffer 滿），各比較對象都有；5、10 kpps 沒有。
- 沒有 trust 的實驗沒有做 IoT-23 60-1 (Gafgyt) 和 CICIoT2023 Benign。

### 第 15 頁　每種 feature 單獨

**投影片**
- 上方小字：`bridge`、20 kpps、packet 全部 trusted；µs／packet，2 輪平均。
- 一張表（三欄）：

  | 只開一種 | CIC-IDS2017 Benign：built-in − feature program | IoT-23 60-1 (Gafgyt)：built-in − feature program |
  |---|---|---|
  | `perpacket` | −0.6 | −0.5 |
  | `firstn` | −0.3 | −0.3 |
  | `ladder` | −0.4 | −0.3 |
  | `timewindow` | −0.2 | −0.1 |
  | `window` | −0.6 | +0.2 |
  | `flowend` | −0.8 | −0.3 |
  | `connend` | −0.0 | −0.3 |

- 表下一句：「只開一種時沒有 map 可以 share：差都在 1 µs 左右以內，built-in 沒有比較貴」。

**當場講**
前面是 9 個 output 一起開。使用者也可能只開一種，所以七種各自單獨開也量了。表上每一格是 built-in 減 feature program。只開一種的時候沒有 map 可以 share，所以差很小，都在 1 µs 左右以內，而且幾乎都是 built-in 少一點。這頁要說的只有一件事：不管開哪一種，built-in 都沒有比 feature program 貴。

**補充**
- batch V。50 kpps：CIC-IDS2017 Benign −0.17／−0.11／−0.08／−0.04／−0.35／−0.65／−0.20（照表的順序），IoT-23 60-1 −1.06／−0.24／−0.01／−0.10／−0.99／−0.22／−0.26。兩段 × 兩個速率 × 七種＝28 個平均值，27 個是負的；56 個單輪值 47 個負、6 個正、3 個是 0（−2.13…+0.81）。
- 單輪正負都有的：CIC-IDS2017 Benign 的 `timewindow`、`flowend`、50 kpps 的 `ladder`，IoT-23 60-1 20 kpps 的 `window`（−0.40／+0.81）。這些差比雜訊小，只能說「沒有比較貴」，不能說「省多少」。
- 這裡的差從哪來（**推論**）：feature program 那邊每個 packet 要多進一次 `tc-egress` 上的程式；built-in 是同一支程式裡的 subprogram。兩邊 parse header 的次數相同。
- `flowend` 開的是 `flowend_ended`＋`flowend_open`，`connend` 開的是 `connend_ended`＋`connend_conns`。
- 每種 feature 自己的成本（feature program − 只有 trust 轉送，20 kpps，照表的順序）：CIC-IDS2017 Benign +32.4／+0.9／+2.9／+3.6／+9.4／+15.9／+3.1，IoT-23 60-1 +12.1／+0.3／+0.5／+0.9／+6.9／+1.3／+0.9。
- 這些成本和 11/23 第 10 頁的差別：11/23 是 11/21 量的（`perpacket` +31.3、`flowend` +14.5、`window` +9.0）；這次 `connend` +3.1 比 11/23 講稿的 +10.1 少，因為 12/05 加了 `expire`（connection 結束、過期後輸出一次就刪，不用每秒整張輸出）。
- 容量相同或 built-in 高一格。

### 章節頁　代價與下一步

### 第 16 頁　代價

**投影片**
- 一張表（兩欄：代價｜現況）：

  | 代價 | 現況 |
  |---|---|
  | 載入比較久 | 45 ms → 0.71–0.84 s（Pi、只給 CAP_BPF）；只在啟動時一次 |
  | 新的 built-in feature 要改 core、重編 wnc-gw | 沒有的特徵先用 `[[features]]`：feature program 或 feature spec |
  | trusted packet 也算特徵 | 和 feature program 掛 `tc-egress` 相同；只算沒被 trust 的還沒做 |
  | map 的大小、讀取頻率固定 | 還不能設定 |

**當場講**
講完好處，這頁是代價。第一，載入比較久。只有 core 的時候，Pi 上載入是 45 ms；有 built-in feature 的 core 要 0.7 到 0.84 秒，多出來的大部分是 kernel 的 verifier 要檢查的程式變大，另外一部分是建 map。這只在 wnc-gw 啟動的時候發生一次，啟動之後沒有影響。第二，也是最主要的缺點：要加一種新的 built-in feature，就要改 core eBPF program、重新編 wnc-gw，使用者自己做不到。所以 `[[features]]` 還留著：built-in 沒有的特徵，使用者可以先自己寫 feature program，之後常用的再收進 built-in。第三，現在 trusted packet 也會算特徵，所以 fast path 上的 packet 也要付特徵的成本。這和 feature program 掛在 TC egress 是一樣的，不是變差，但是放進 core 之後有機會做得更好，下一頁會講。第四，map 的大小和多久讀一次現在是固定的，還不能在 setting 裡改。

**補充**
- 載入時間的條件同第 8 頁補充（Pi 4、1800 MHz、只給 CAP_BPF＋CAP_NET_ADMIN、3 次的中位數）。0.71 s 是全關、0.84 s 是 7 種全開。root 時 0.28–0.41 s。
- 時間花在哪（`~/datasets/throughput/incore/e89/pi_main/load_times.txt`）：全關的 0.71 s 裡 verifier 0.44 s、建 map 0.23 s；7 種全開的 0.84 s 裡 verifier 0.58 s、建 map 0.23 s。量的時候 map 沒縮；正式的 wnc-gw 會把沒開的 map 縮小，縮小之後建 map 要多久**沒有量**。
- 載入的時候 packet 會不會斷：載入發生在 wnc-gw 啟動、Suricata 還沒就緒之前，這段時間 packet 本來就照 `when_unavailable` 的設定處理；多的 0.7 秒是加在啟動時間上。
- 另一個實作上的代價：有 built-in feature 的 core 要通過「只給 CAP_BPF」時比較嚴的 verifier，開發時遇到兩次被拒絕（`connend` 太大，拆成 subprogram 解決；用新 instruction set 編的時候 IPv6 位址的寫法被拒絕，改寫法解決）。之後每加一種 feature 都要在 Pi 的 kernel、只給 CAP_BPF 的條件下重新確認能載入。
- 風險的方向：built-in feature 和 fast path 在同一支程式裡，feature 的 bug 可能影響轉送。現在的確認方式：feature 的 subprogram 在查 trust map 之前執行，它們不寫 packet、不決定 core 的回傳值（讀程式）；12 種 packet 在 12 個 output 全開時，回傳值和送出的 packet 都和只有 core 時相同（test_run，Docker 和 Pi）。
- 第二列的「feature spec」：第 5–6 頁。寫成 spec 就不用改 core、不用重編 wnc-gw；但其餘四種 built-in feature 要的機制（第 5 頁補充）JSON 還寫不出來，**還沒做**，需要這些機制的特徵目前還是要 feature program。
- 被問「那 feature program 是不是可以拿掉」：**還沒決定**，現在兩種都留著。

### 第 17 頁　下一步

**投影片**
- 四點（每點一行，前面用虛線框的小標表示還沒做）：
  - 只算沒被 trust 的 packet：trusted packet 走 fast path 時不算特徵
  - 「一定要算」的特徵：trusted packet 也要算，用來發現先正常、後攻擊的 connection
  - XDP 版的 core eBPF program：有 native XDP 的硬體
  - map 的大小、讀取頻率的設定
- 不放日期。

**當場講**
最後是下一步，這四件都還沒做。第一，只算沒被 trust 的 packet。現在每個 packet 都算；放進 core 之後，特徵和 trust 的判斷在同一支程式裡，就可以做到 trusted 的 packet 直接走 fast path、不算特徵，把特徵的成本也省下來。程式裡位置已經留好了，還沒做，做完會量能省多少。第二，和第一點相反的需求：有些特徵是 trusted 之後也一定要算的，因為要用它來發現一條 connection 前面正常、被 trust 之後才開始攻擊。哪些特徵屬於這一類、怎麼用來撤銷 trust，還沒有研究，所以這次先不支援。第三，XDP 版的 core。Pi 4 沒有 native XDP，所以現在都在 TC；之後正式的硬體如果有，會再寫一份 XDP 版的 core，依 setting 載入，特徵可以看到 GRO 合併之前的原始 packet。第四，map 的大小和讀取頻率開放設定。

**補充**
- 第一點為什麼放進 core 才做得到：feature program 掛在 `tc-egress` 時，它不知道這個 packet 是不是 trusted（要自己再查一次 trust map，或由 core 在 packet 上做記號）。在 core 裡，查完 trust map 就知道。程式裡留的位置是 `features::handed_back`（交回 kernel 的 packet 會經過），現在是空的。
- 第一、二點合起來就是 11/23 講稿說的「eBPF 的順序：撤銷用的特徵 → forwarding → 給 AI 的特徵」：一定要算的排在查 trust map 之前，其他的排在之後、只有沒被 trust 的 packet 會走到。兩類放在同一支程式裡就可以做到。
- XDP 版的 core 要不要也做 forwarding（現在的決定是 forwarding 和 trust 一律在 TC，XDP 只算特徵）：**還沒決定**。
- 特徵送到 edge AI、cloud 的部分和上次一樣還沒做（第 1 頁的虛線）。
- 被問時程：沒有排。

### Q&A

- 一頁，只寫「Q&A」。

### 講稿補充最後：沒有投影片的修改（11/23 之後，被問到再講）

- **trust 的正確性修正**（12/07，commit 53a3751）：review 找到的 9 個問題都修了。FIN／RST 會結束 trust；fast path 會檢查 IP 長度；trust map 的 key 帶 address family；寫入失敗會重試；trust 要等到比決定更新的 alert 都讀完才寫入；NAT 過的 connection 在 `tc` backend 不 trust；只有 LAN–WAN 的 connection 才會被標記；trusted 的 TCP connection 在 conntrack 設成 liberal。Pi 上 fast path 的成本沒有變慢（實驗 16）。其中「trust 在 FIN／RST 之後還在」「fast path 會轉送長度不對的 packet」是 11/23 講稿補充提過的 `tc` 的問題。
- **definition 的 `expire`**（12/05，91e2126）：definition 可以指定一個欄位當到期時間，wnc-gw 每次只輸出到期的 entry、輸出後刪掉。解決「map 沒人刪」和「每秒整張輸出」。Pi 上 `connend` 在 CIC-IDS2017 Benign 的成本從 +5.6…+9.5 降到 +1.9…+4.1 µs／packet。
- **sample 版的 variance／std**（12/07，fd4e038）：definition 的 `var`、`std` 可以選 sample 的公式（11/23 提到 CICIoT2023 的 `Std`、`Variance` 兩欄對不上就是這個原因）。
- **feature program 共用載入**（11/30，a545c79）：同一支 feature program 的多個 output 只載入、只掛一次。
- **`connend` 拆成 subprogram**（12/05，80c4e77）：原本在 Pi 上只給 CAP_BPF 時 verifier 不過。
- **definition 的 JSON Schema**（11/29，8304520）。
- **測試**（12/01，0825436）：加了在 privileged container 裡用 network namespace 跑 wnc-gw＋Suricata 的整合測試。

## 5. 給製作的 subagent

- 原始碼：`src/main.typ`，`#import "../../template.typ": *`。版面、小工具（`m()`、`sn()`、`frame()`、`small-tbl()`、`note()`、`tbl`）和架構圖直接參考 `../20261123_security_gateway_專案進度/src/main.typ`；第 1 頁的架構圖從那份的第 1 頁改。第 7 頁的流程圖用 fletcher（`diagram`／`node`／`edge`），配色 `c-stage1`。第 4 頁的 code block 用 14pt。表格字級不小於 0.7em。
- 表格裡的負號用 U+2212（−），範圍用「…」。粗體只用在規格標了粗體的地方。
- 編譯：在 repo 的 `slides/` 下跑 `bash build.sh -p 20261221_security_gateway_專案進度`（用法以 `build.sh` 開頭的說明為準），逐頁 PNG 每一頁都要看過：沒有超出頁面、沒有被截斷、表格沒有換行換得很難看、圖的箭頭標籤沒有和節點重疊。
- 輸出：`Security_Gateway_專案進度.pdf`（build.sh 依 title 產生，資料夾裡只能有這一個 PDF）。
- 講稿由 `../make_transcript.py` 從本文件 §4 的「當場講」「補充」逐字抽出（`python3 make_transcript.py 20261221_security_gateway_專案進度`，在 `slides/` 下跑；檔頭保留 `逐字稿.md` 原有的）。改講稿請改本文件再重新產生。
- 講稿：`逐字稿.md`，格式照 `../20261123_security_gateway_專案進度/逐字稿.md`：檔頭（日期、對應投影片、頁碼說明）、使用方式（含用詞與單位的定義）、**一、當場講**（封面到 Q&A 連著讀，只放要講的話）、**二、補充**（每頁的怎麼讀、實驗怎麼做、被問到時，頁碼對應，不用 `>`）。內容照本文件每頁的「當場講」「補充」，可以順句子，但數字、名詞、推論／沒有量／還沒做／還沒決定的標記不能改。不要寫改動紀錄。
- 本文件沒寫到的數字不要自己加；需要的話先查 `../../security_gateway/DECISIONS.md` §25、`../../tests/features/builtin/README.md`，並在回報裡列出加了什麼、出處在哪。

## 6. 驗證與審稿的處理（2026-12-13）

**第 4 步（opus 驗證，`驗證報告.md`）**：F1–F14、N1–N7 和兩項版面都照報告修正了（修正後的文字就是本文件現在的內容；逐項對照在 `驗證報告.md` 最後一節）。0.85 s → 0.84 s、「2–10%」→「1–10%」同時改了 `security_gateway/DECISIONS.md` §25、`security_gateway/README.md`、`tests/features/builtin/README.md`。

**第 5 步（審稿，只判斷需不需要看；計畫方、老師兩個角度各一個 subagent）**

兩邊都建議、已經套用的：

| 頁 | 移除的 | 內容移到 |
|---|---|---|
| 第 2 頁當場講 | 「上次我講過 hook 的三個位置是暫時的做法，這頁就是原因」（11/23 只在補充出現，聽眾沒聽過） | 移除 |
| 第 8 頁投影片 | 「載入」欄（45 ms／0.71 s／0.84 s，和第 16 頁重複）；「（hash／array 1 筆、ring buffer 64 KiB）」 | 第 16 頁、第 8 頁補充 |
| 第 13 頁投影片、當場講 | 「map 的記憶體」那一列（和第 11 頁重複）；「這和我們 12 月初的結論一樣」（沒對聽眾報告過） | 第 13 頁補充 |
| 第 15 頁投影片 | 每格括號裡那種 feature 自己的成本（11/23 第 10 頁講過） | 第 15 頁補充 |

沒有套用、**等開發者決定**的（括號是誰提的）：

- 第 8 頁：「7 種全開 4,712 ns」那一列（兩邊：不屬於「沒開的不花成本」，容易被拿去和整台的 µs 比）；表下小字的量測條件、「開關寫在 `.rodata`」（計畫方：術語）。
- 第 9 頁：整張筆數的表移到補充，只留結論（老師：明顯；計畫方：可以考慮，至少拿掉 pcap 欄）。
- 第 10 頁：當場講重述量測方法和兩段流量的那幾句（兩邊：11/23 講過）；「9 個 output」逐一列名的小字（老師）。
- 第 11 頁：375 MB 的小字和當場講那一段（老師：明顯；計畫方：可以考慮）。沒套用的原因：這是草稿裡「記憶體」那個問題的直接回答之一。
- 第 13 頁：「eBPF 執行時間」那一列和當場講的計時說明（計畫方：是量測方法的限制、不是結果）。
- 第 14 頁：兩列 CIC-IDS2017 FTP-Patator（計畫方：第 10 頁沒介紹過這段流量）。已在當場講補一句介紹；要不要拿掉等決定（拿掉的話「少 2 到 10」「少 7 到 16」「4–18%」要重算）。
- 第 15 頁：整頁移到補充，只留一句結論（兩邊：可以考慮）。
- 第 16、17 頁：「map 的大小、讀取頻率」兩頁各出現一次，留一處（兩邊）；第 16 頁第三列的「只算沒被 trust 的還沒做」和第 17 頁第一點重複（老師）。
- 第 17 頁：XDP 版的 core（老師：和這次的量測、trust 主軸關係遠）。沒套用的原因：草稿明確提到 native XDP。

**12/13 開發者的修改要求**（「要然後要介紹用法」，回應「要不要用常用特徵說明有哪些」）：第 3 頁的 granularity 欄改成「對應的特徵（dataset／模型）」，並列出沒有內建的；新增第 4 頁「怎麼用」（setting、`doctor`、`features test`、`run`、JSONL 的一筆）。原本第 3 頁的 TOML 移到第 4 頁；後面的頁碼都加 1（共 20 頁，編號 1–15）。上面審稿清單裡的頁碼已經換成新的頁碼；老師提的「第 3 頁 granularity 欄、JSONL 路徑」因為這次改版已經處理，從清單拿掉。`驗證報告.md` 用的是改版前的頁碼。

**12/13 加 feature spec 一節、第 1 頁標出這次新增的**（開發者問「p1 是不是用特別的顏色標記這次做的？上次的報告就是以綠色當作新的功能」；feature spec 是 DECISIONS §26 當天的新方向）：
- 第 1 頁：core eBPF program 裡的小框從一個（built-in feature）變成兩個並排（built-in feature、feature spec），兩個一起一條「特徵」箭頭到 wnc-gw；這兩個新增的框改成 `c-stage1` 實心綠底白字，圖例最前面加「綠底：這次新增」。查證：11/23 第 1 頁沒有專門標「新增」的顏色，那次新增的 core eBPF program、feature program 是綠的，是因為綠色是 eBPF（`c-stage1`）的語意色；改之前這份第 1 頁的 built-in feature 也是淡綠底，和舊的 core eBPF program、feature program 分不出來，所以算「還沒標」。做法是保留綠色＝eBPF，用實心綠底區分「這次新增」（template 規定語意色全份共用，沒有把舊的框改成別的顏色）。12/11 的 group meeting 用綠色（`c-good`）標的是論文的好結果，和這裡無關。
- 新增第 5 頁「feature spec：用 JSON 描述特徵」、第 6 頁「feature spec 的成本」，放在第 4 頁「怎麼用」之後，不另開章節頁（開章節頁會把第 7–9 頁的 built-in feature 內容切到 feature spec 章節底下）。原第 5–15 頁往後兩號，變成第 7–17 頁（共 22 頁，編號 1–17）；§0–§5 和上面審稿清單的頁碼都換成新的頁碼；「12/13 開發者的修改要求」那段是當時的紀錄，頁碼維持當時的編號；`驗證報告.md` 仍是更早的頁碼。
- 第 6 頁 A 的整台 CPU 先放佔位，batch SGa、SGu 跑完後（12/13）填入「有 trust −2.7…+2.2；沒有 trust +0.3…+2.0」，當場講、補充同步；冒煙測試的數字只放補充（A 只量 1 次）。B 的真實流量（SPa、SPu）是「相同的 state 只算一次」之前的版本，投影片加註。
- 第 16 頁（代價）第二列的現況改成「沒有的特徵先用 `[[features]]`：feature program 或 feature spec」，補充加一條說明 feature spec 還做不到的部分。
- 第 1 頁的當場講、補充改成講兩塊綠底；§0、§1（三列查證）、§2（六個名詞）、§3 同步。逐字稿檔頭（頁數、章節頁碼、名詞、數字的範圍）手動同步，內文用 `make_transcript.py` 重新產生。
- 這兩頁沒有經過第 4 步（opus 驗證）和第 5 步（審稿）。

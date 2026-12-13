# slide_implement.md — Security Gateway 專案進度（2026-12-21）

> 投影片的規格：每一頁放什麼、數據從哪個檔案來、講稿要講什麼。
> 與 `src/main.typ` 同步；兩者不一致時以 `main.typ` 為準。講稿：`逐字稿.md`；草稿：`user_draft.md`。
> 頁碼一律是投影片右下角顯示的頁碼（封面、章節頁、Q&A 不編號）。
> 「當場講」「補充」的內容不印到投影片上。

---

## 0. 這次報告的定位

- 日期 2026-12-21。對象：計畫方（公司）和老師（**假設**：使用者沒有指定，沿用 11/23）。
- 草稿（`user_draft.md`，使用者 12/12 的原話）是「把特徵都包進 eBPF（core）」的優缺點。12/13 方向變了：開發者改成 feature spec（DECISIONS §26：使用者用 JSON 描述特徵、wnc-gw 產生 eBPF），量完之後把 built-in feature（§25）和通用程式（B）都移除了（commit `d74db19`；移除前的版本 `0425683`）。所以**這次的主軸是 feature spec**；built-in feature 不再是要交出去的東西，只以「決策過程的一步」出現：它的實驗回答了「特徵放進 core、查 trust map 之前算值不值得」，feature spec 放在同一個位置，所以這部分結果照樣用（第 7–9 頁），決策的來龍去脈整理在第 11 頁。
- 上一次的專案報告是 11/23。12/11 是 group meeting 的論文報告（NetBeacon），和這次無關。
- 11/23 已經講過、這次不重講的：trust 搬到 TC 與 fast path、`[trust] backend`、特徵框架（feature program＋definition、ring buffer／map、載入前的檢查）、六種 granularity 和代表的 AI、每種特徵單獨的成本。需要時一句帶過。
- 11/23 講過、這次**要接上**的：
  1. 11/23 第 5 頁：「wnc-gw 不預先提供特徵，使用者自己寫 feature program」。這次多了 feature spec：使用者寫 JSON，不用寫 eBPF；11/23 的七種範例特徵裡三種已經寫成範例 spec，另外四種照舊用範例 feature program。feature program（`[[features]]` 的 `program`）照樣保留。這是 11/23 會議上被問到的「特徵寫進 core、由設定開關」再往前一步：不是整組開關，而是使用者寫要哪些欄位。
  2. 11/23 講稿說「hook 的三個位置是暫時的，eBPF 的順序還沒設計」。這次的答案：feature spec 產生的程式由 core eBPF program 在查 trust map 之前 tail call，只掛一次，每個 packet 都算。
  3. 11/23 第 10 頁的成本是每種特徵單獨掛在 `tc-egress` 量的。這次比的是同一組特徵「分開掛」和「放進 core」差多少，以及 feature spec 和手寫的差多少。
- 11/23 之後做的其他修改（trust 的正確性修正、definition 的 `expire`、sample 版的 std、feature program 共用載入、測試機制）沒有投影片，寫在講稿補充最後一節。

## 1. 查證結果（製作前）

對照的來源：`security_gateway/DECISIONS.md` §26（決定、設計、步驟 1–3、「B 移除」「審查」）、§25（開頭的「移除」和當時的紀錄）、§23；`security_gateway/README.md` 的 feature spec 段落；`tests/features/builtin/README.md`（batch W／Y／Ys／Zu／Zt／V／Zn／Zns／Zi，以及最後一節的 SPa／SPu／SGa／SGu）；`research/literature/ebpf-codegen/SYNTHESIS.md`；`security_gateway/src/features/spec.rs`、`spec_examples/`；branch `incore-features` 的 `tests/features/incore/results_bench.md`（E7–E9）；原始資料 `~/datasets/throughput/builtin/`、`~/datasets/feature_align/builtin/`。

| 要講的點 | 查證 | 結果與處理 |
|---|---|---|
| built-in feature 已移除 | §25 開頭「移除」：12/13 刪掉七種手寫特徵、頂層 `builtin_features`；設定裡還寫時讀設定就報錯並說明怎麼改；commit `d74db19`（最後的版本 `0425683`） | 投影片不再把 built-in feature 當功能介紹；第 1 頁圖上拿掉；第 7–8、10–11 頁以實驗、決策出現，標「已移除」或「移除前量的」 |
| B 已移除 | §26「B 移除」：`spec_vm.rs` 等刪掉，`features test` 改用 A | 第 10 頁 B 那列標「移除前量的」；第 11 頁列為「不採用，已移除」 |
| feature spec 是什麼、怎麼寫 | §26 決定與設計；README；`src/features/spec.rs` 的 `TEMPLATE_TABLE`（`features init --table`）；`spec_examples/{perpacket,firstn,timewindow}.json` | 第 3 頁的 JSON 用 `TEMPLATE_TABLE`（拿掉 `$schema` 那行），name `per_src` 是為了投影片取的 |
| 範例 spec 和另外四種 | README：`spec_examples/` 三份，`features init --from perpacket|firstn|timewindow`；另外四種用 `tests/features/examples/` 的程式照 `[[features]]` 掛；§26「還沒做」列出缺的機制 | 第 4 頁 |
| 怎麼用 | `src/cli/features.rs`：`features init <path> --ring|--table|--from`、`features check <path>`、`features test <name> <pcap>`、`features sources` | 第 5 頁；JSONL 那一筆取自移除前 built-in `perpacket` 的輸出（spec 版的欄位和值和它逐筆相同），補充裡寫明 |
| 怎麼跑 | §26 步驟 3：core 解析 header 放進 `__sk_buff.cb`、tail call 產生的程式、再 tail call 回 core 查 trust；不用 freplace；沒有 spec 的 core 和之前相同（筆電 verified 1,323、JIT 3,101 bytes，「B 移除」那條） | 第 3、6 頁 |
| 放進 core 值不值得 | §25 當時的紀錄、`tests/features/builtin/README.md`：有 trust 32 個值全省 −0.29…−3.06；拆開：放進 core 本身沒有穩定的差、map sharing 穩定省；沒有 trust 48 個值全省 −0.4…−16.0，多出來的來自掛點 | 第 7–9 頁沿用原本的投影片和數字，只改說法（built-in feature 是已移除的做法） |
| feature spec 的成本 | §26 步驟 3 的成本表、「B 移除」：移除後 A eBPF 2.17–2.23 µs、載入 0.24 s（core verifier 360,231 → 3,403 條）；真實流量 README 最後一節（SGa／SGu、SPa／SPu） | 第 10 頁；同表混了移除前後的量測，用 † 標移除前（`0425683`） |
| 決策紀錄 | §25 移除的理由、§26 步驟 2–3（B 的成本、A 的最佳化、verifier 76 萬 → 3.8 萬、Pi 上 verifier 走過關掉的程式碼）、「B 移除」 | 第 11 頁。主 agent 建議的「A 第一版仍是手寫 2 倍、case 運算式占 200 ns」在 DECISIONS、README、`tests/features/builtin/README.md` 都找不到，**沒有放** |
| 審查 | §26「審查」：8 個問題都已修 | 第 10、12 頁補充各一句 |

## 2. 共通規則

沿用 11/23 的 `slide_implement.md` §2（只放重點、先定義再放數據、直接標 µs／packet、技術名詞英文、dataset 的 slice 帶 dataset 或 malware 名稱、配色、實線＝已實作／虛線＝還沒實作、講稿的「推論」「沒有量」「還沒查」「還沒做」要講出來）。名詞沿用 11/09、11/23 的表（packet、connection、trust、core eBPF program、feature program、definition、hook、fast path、trust map…）。

這次新增的：

| 用這個 | 意思 | 不要寫成 |
|---|---|---|
| feature spec | 使用者描述特徵的 JSON 檔（setting 是 `[[features]]` 的 `name`＋`spec`）；wnc-gw 依它建 map、產生 eBPF | 宣告式特徵、特徵檔 |
| 範例 spec | wnc-gw 附的三份 feature spec（`perpacket`、`firstn`、`timewindow`），`features init --from` 複製 | 內建 spec |
| 產生的程式（A） | wnc-gw 依 JSON 直接產生的專用 eBPF 指令，由 core eBPF program 用 tail call 接上；wnc-gw 用的是這個 | codegen、JIT |
| 通用程式（B） | 預先編好、照 JSON 轉成的指令一條一條執行的 eBPF 程式；**已移除** | 直譯器、VM |
| built-in feature | 12/12 的做法：七種範例特徵用手寫 eBPF 編進 core eBPF program，setting 是 `builtin_features`；**已移除**（第 7–8、10–11 頁以實驗出現） | 內建特徵、in-core |
| built-in feature（手寫 eBPF） | 第 10 頁比較表裡的第一列：built-in feature 的 `perpacket`、`firstn`、`timewindow` | 手寫內建特徵 |
| output | built-in feature 的一個輸出（一個 map、一個 JSONL）；只在第 7–8 頁的「9 個 output」用 | 輸出 |
| feature program（分開掛） | 11/23 的做法：使用者的 eBPF 程式，各自掛在 hook 上 | 分開的程式、外掛 |
| map sharing | 兩種特徵用同一個 map，同一個值只查、只算一次；feature spec 上是「相同的 state 只算一次」 | 共用 map |
| 參考模型 | 只在測試用的 user space 程式：照 spec 一個 packet 一個 packet 算出 eBPF 應該給的記錄和 table | oracle（oracle 是拿它來比對的測試） |
| tail call | 一支 eBPF 程式跳到另一支執行，不回來；回到 core 是產生的程式再 tail call 一次 | 尾呼叫 |
| verifier | kernel 載入 eBPF 時的檢查 | 驗證器 |

- 第 7–8 頁表格裡三種比較對象的名稱固定：`feature program`（分開掛）、`built-in（no map sharing）`、`built-in`。沒有特徵的對照寫「只有 trust 轉送」（和 11/23 第 10 頁一樣）。
- slice 名稱：CIC-IDS2017 Benign、IoT-23 60-1 (Gafgyt)、CIC-IDS2017 FTP-Patator、CICIoT2023 Benign（原始資料裡是 `C17_Benign`、`S_m60`、`C17_FTP-Patator`、`I23_Benign_Final`）。
- 「省」一律寫成前者 − 後者的差（負的是前者比較省），單位 µs／packet；括號放兩輪的值或佔 9 個 output 成本的比例時要標明。
- 移除前量的數字（built-in feature、B，以及 A 在移除前量的真實流量）要標明是移除前（commit `0425683`）。

## 3. 頁序

| 頁 | 標題 | 章節 |
|---|---|---|
| 封面 | Security Gateway 專案進度 | |
| 1 | 本次進度 | |
| — | 章節頁：feature spec | ① |
| 2 | feature program 分開掛的問題 | ① |
| 3 | feature spec：用 JSON 描述特徵 | ① |
| 4 | 範例 spec | ① |
| 5 | 怎麼用 | ① |
| 6 | 在 core eBPF program 裡怎麼跑 | ① |
| — | 章節頁：效能比較 | ② |
| 7 | 怎麼比 | ② |
| 8 | 有 trust：省在哪裡 | ② |
| 9 | 每個 packet 的 CPU：沒有 trust | ② |
| 10 | feature spec 的成本 | ② |
| — | 章節頁：決策與下一步 | ③ |
| 11 | 這兩週的決策與實驗 | ③ |
| 12 | 代價 | ③ |
| 13 | 下一步 | ③ |
| Q&A | | |

## 4. 每頁規格

### 封面

- title：`Security Gateway 專案進度`；date：`2026-12-21`。
- 當場講：今天報告 11/23 之後的進度。上次講到使用者自己寫 eBPF 的 feature program 算特徵；會議上被問到能不能把特徵直接寫進我們自己的 eBPF、用設定開關。這兩週我們先照這個方向做了一版、在 Pi 上量了效能，接著再往前一步：讓使用者用 JSON 描述要什麼特徵，由 wnc-gw 自己產生 eBPF，叫 feature spec。今天講 feature spec 是什麼、怎麼用、效能，以及中間每一步是怎麼決定的。

### 第 1 頁　本次進度

**投影片**
- 整頁：架構圖，改自 11/23 第 1 頁（`../20261123_security_gateway_專案進度/src/main.typ` 的第 1 頁），只改這幾處：
  - core eBPF program 的框裡多一個小框「feature spec（產生的程式）」，它到 wnc-gw 有一條實線箭頭，標「特徵」。
  - **這次新增的用綠底白字標**（`c-stage1` 實心填色、白色粗體字）：只有 feature spec 這個小框。其他框照 11/23 的淡色底。
  - feature program 照舊實線，旁邊不加字（它還在）。
  - 其他（netfilter、Suricata、兩條 trust 箭頭、edge AI、cloud 的虛線）照 11/23。
- 圖下的圖例多一項，放最前面：「■ 綠底：這次新增」，後面照舊「實線：已實作、虛線：還沒實作」。
- 圖上不放說明文字。

**當場講**
這是現在的架構，和上次一樣，實線是做好的，虛線還沒做；這次新增的用綠底標。上次特徵這一塊只有 feature program：使用者自己寫 eBPF 程式，wnc-gw 負責載入、讀資料。這次新增的是 core eBPF program 裡面的 feature spec：使用者寫一份 JSON 描述要什麼特徵，wnc-gw 依它產生一支 eBPF 程式，由 core eBPF program 在查 trust map 之前呼叫。feature program 還在，JSON 寫不出來的特徵照上次的方式自己寫。今天分三段：第一段是 feature spec 是什麼、怎麼用、怎麼跑；第二段是在 Pi 上量的效能，包括特徵放進 core 和分開掛的比較，以及 feature spec 和手寫的比較；第三段整理這兩週的決策，以及代價和下一步。

**補充**
- 日期：11/23 會議提問；11/29–12/05 在 branch `incore-features` 做原型和評估（12/05 當時的結論是 CPU 量不出差別、不 merge）；12/12 重新評估後把七種範例特徵用手寫 eBPF 編進 core（built-in feature，DECISIONS §25），在 Pi 上和分開掛比較；12/13 開發者改成 feature spec（§26），當天做完參考模型與測試、通用程式（B）、產生的程式（A），量完之後移除 built-in feature 和 B（commit `d74db19`；移除前的版本 `0425683`）。12/13 寫這份講稿時兩個 commit 都還沒 push。
- 圖上為什麼沒有 built-in feature：已經移除了，第 7–8、10–11 頁以實驗和決策的身分出現。
- 綠底的意思：只標「這次新增」。綠色本來就是 eBPF 的顏色（11/23 第 1 頁的 core eBPF program、feature program 也是綠的，因為那次新增的剛好都是 eBPF），所以這次用實心的綠底白字和舊的淡綠底分開。
- feature spec 畫在 core eBPF program 的框裡：產生的程式是另一支 eBPF 程式，但只由 core eBPF program 用 tail call 呼叫，不自己掛在 hook 上（第 6 頁）。
- 11/23 之後、這次沒有投影片的修改：見講稿補充最後一節。

### 章節頁　feature spec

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
- 被問「XDP 不是最好嗎」：有 native XDP 的硬體上是，看得到 GRO 合併前的原始 frame。Pi 4 的 `bcmgenet` 和 USB 網卡都沒有；generic XDP 會關掉那個 port 的 GRO，影響整台。所以特徵先放在 TC 的 core eBPF program 裡（feature spec 產生的程式也是），之後正式硬體有 native XDP 時再看 XDP（第 13 頁）。

### 第 3 頁　feature spec：用 JSON 描述特徵


**投影片**
- 標題下一句：「不用寫 eBPF：寫一份 JSON，wnc-gw 建 map、產生 eBPF」。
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
上一頁的問題之一是使用者要自己寫 eBPF。feature spec 讓使用者不用寫 eBPF 也能加特徵。做法是：wnc-gw 先定義好每個欄位怎麼從 packet 取得，例如 `ip.src` 是來源 IP、`l4.dst_port` 是目的 port、`tcp.flags` 是 TCP 的 flag；使用者寫一份 JSON，選哪些欄位當 key、哪些當 value 累加。左邊這份就是一個例子：key 是來源 IP，每個來源 IP 累加 packet 數和 bytes。如果不要累加、要每個 packet 送一筆，就改寫成 `ring`。setting 裡和 feature program 一樣寫在 `[[features]]`，只是不用給 eBPF 程式，改成用 `spec` 指到這份 JSON。wnc-gw 讀了之後自己建 map、產生 eBPF，輸出和 feature program 一樣，一個特徵一個 JSONL 檔。下面是怎麼跑：wnc-gw 把 JSON 直接轉成 eBPF 指令載入 kernel；core eBPF program 解析完 packet 之後，用 tail call 跳到產生的程式，它算完再跳回 core eBPF program，繼續查 trust map。中間不經過編譯器，所以 gateway 上不用裝 clang 這類工具鏈。業界有在目標機器上用 clang 編的做法，像 BCC、Cilium，要上百 MB 的工具鏈，這幾年都在往預先編好的方向改；libpcap 和 Cloudflare 的工具是直接產生指令，我們用的是這一種。11/23 的七種範例特徵，現在有三種能寫成這種 JSON，下一頁講。

**補充**
- JSON 裡可以寫的值：16 個 packet 欄位（`wnc-gw features sources` 列出，例如 `ip.src`、`l4.dst_port`、`tcp.flags`、`bytes.ip`、`time.ns`、`ring.seq`、`ring.drops`）、`state`（每個 key 在 packet 之間留的值：`count` 是這個 key 之前幾個 packet、`since` 是距離上一個同 key 的 packet 幾 ns；key 可以是 `"flow"`〔5-tuple，兩個方向算同一條〕）、數字、IPv4 位址、運算（四則、位元、比較、`all`／`any`／`not`、`bit_length`、`default`、`present`）和 `case`。任何一個值缺了（state 滿了、header 不完整），那一筆就不送。
- 格式沿用 11/23 講的 definition（`map`、`key`、`value`、`derived`），只是欄位多寫「值從哪裡來」；所以 definition 的衍生運算（`delta`、`mean`、`std`…）照樣可以加在 `derived`。
- 使用者不用寫的部分 wnc-gw 自己補，`wnc-gw features check` 會列出補了什麼：欄位的型別和長度、ring 4 MiB（沒寫 `ring.drops` 時自動加一欄 `drops`）、table 65,536 筆、per-CPU、value `u64`、state 65,536 筆、map 名稱。
- 怎麼開始寫：`wnc-gw features init <檔案> --ring|--table|--from <範例 spec>` 寫一份可以直接用的起始檔，旁邊放 JSON Schema（第 5 頁）。投影片上的 JSON 就是 `--table` 的範本（拿掉 `$schema` 那行）；`per_src` 是為了投影片取的名稱。
- 下面的流程圖、上限、接法：第 6 頁。
- 被問「為什麼不在 gateway 上編譯」（`research/literature/ebpf-codegen/SYNTHESIS.md`）：在目標機器上產生原始碼、用 clang／LLVM 編是 BCC 和 Cilium 的做法，Cilium v1.20 的映像裡 clang 85 MB、llc 40 MB，Cilium 正在拿掉執行時編譯（PR #50467，12/13 還沒合併），Calico 2020 年把 clang 從映像拿掉；libpcap、Cloudflare cbpfc（為了拿掉 clang 改成直接產生 eBPF）是直接產生指令。wnc-gw 選直接產生：Pi／OpenWrt 上不放編譯器、改 JSON 就生效、不連 GPL 的東西。
- 開發者定的格式原則（DECISIONS §26 決定）：沿用 `[[features]]` 的 definition、不另起一套；模式決定的東西框架自己補；提供 JSON Schema 和填好固定部分的起始檔；不另外支援在 setting 直接寫範例特徵名稱的寫法（「這都可以寫在 spec 裡面，不要讓程式太複雜」）。

### 第 4 頁　範例 spec

**投影片**
- 標題下一句：「11/23 的範例特徵：三種改寫成 spec，另外四種照舊用 feature program」。
- 一張表（三欄：特徵｜對應的特徵｜現在怎麼用）：

  | 特徵 | 對應的特徵 | 現在怎麼用 |
  |---|---|---|
  | `perpacket` | Whisper（每個 packet 一筆） | 範例 spec（`ring`） |
  | `firstn` | nPrint（每條 connection 前 5 個 packet） | 範例 spec（`ring`） |
  | `timewindow` | host aggregation（每個來源 IP 的計數） | 範例 spec（`table`） |
  | `ladder` | NetBeacon（第 2^k 個 packet） | feature program |
  | `window` | CICIoT2023 的 39 個特徵（每 10 個 packet） | feature program |
  | `flowend` | CICFlowMeter 的 76 個特徵（CIC-IDS2017） | feature program |
  | `connend` | Zeek `conn.log`（IoT-23） | feature program |

- 表下兩點（短）：
  - 範例 spec：`wnc-gw features init <檔案> --from perpacket`
  - 下面四種：JSON 還寫不出，用 `tests/features/examples/` 的 feature program

**當場講**
11/23 我們為主流 AI 用的特徵各寫了一支範例 feature program。現在其中三種已經改寫成 spec，放在 wnc-gw 裡當範例：`perpacket` 是 Whisper 用的，每個 packet 送一筆；`firstn` 是 nPrint 用的，每條 connection 前 5 個 packet 的 header；`timewindow` 是每個來源 IP 的計數，依目的地、port、packet 大小、間隔分組。用 `features init` 加 `--from` 就會複製一份出來，使用者可以照自己的需要刪欄位、改條件，沒用到的就不算。下面四種：NetBeacon 的第 2^k 個 packet、CICIoT2023 每 10 個 packet 一窗、CICFlowMeter、Zeek 的 `conn.log`，它們要的機制 JSON 還寫不出來，例如 connection 什麼時候算結束、TCP 的狀態機。這四種照上次的方式，用 repo 裡的範例 feature program 掛在 `[[features]]`。

**補充**
- 三份範例 spec 對不對：移除之前，三份範例 spec 由參考模型算出的記錄和手寫的 built-in feature 逐筆相同；手寫的 built-in feature 又和 11/23 的範例 feature program 逐筆相同（Docker、同一個 pcap；時間相關的欄位每次跑都不同，不比）。範例 feature program 和官方工具的對齊是 11/23 報告過的。所以「範例 spec 和官方工具對齊」是把這三段接起來的**推論**，範例 spec 本身沒有直接對過官方 CSV。
- 和官方工具的對齊（範例 feature program，Docker，11/21–12/06）：CICFlowMeter 76 個特徵 73 個在三個片段都 ≥ 99.9% 相同（對不上的 3 個是 header 長度類，官方 CSV 對 UDP 用了前一個 TCP packet 的 header 長度）；Zeek `conn.log` 10 個欄位 ≥ 99.98%（6 個 IoT-23 scenario）；CICIoT2023 39 欄裡 37 欄完全相同，`Rate`、`IAT` 的差距在 float64 的精度以內。出處 `tests/features/examples/{flowend,connend,window}/README.md`。
- 每種算的是什麼（11/23 第 9 頁）：Whisper 每個 packet 的 length、protocol、IAT；nPrint 前 5 個 packet 的 header bytes；NetBeacon 第 2、4、8… 個 packet 的 length mean／variance、histogram；host aggregation 每個 host 的 IP、port、length 計數。`timewindow` 的範例 spec 分成 total、dst、sport、dport、len、gap 六組；`table` 多久讀一次由 setting 的 `interval` 決定（預設 1 秒）。
- 另外四種缺的機制（DECISIONS §26「還沒做」）：第 2^k 個才送、全部 packet 共用一個窗、每個方向各自的 state、connection 結束的規則、TCP 狀態機，以及一份 spec 帶好幾個 output（例如 `flowend` 的 ended／open／lost 共用一份 state）。這四種的範例 feature program 在 `tests/features/examples/{ladder,window,flowend,connend}/`，掛法照 11/23（`program`＋`definition`＋`hook`）。
- 範例特徵本來就沒有的：entropy、衰減統計（Kitsune）、payload／應用層欄位（TLS SNI、DNS、HTTP）。entropy 是 12/06 決定先不做（常用的 dataset 都沒有）；衰減統計每個 packet 要算 2^(−λΔt)，eBPF 沒有浮點；payload 目前靠 Suricata 的 EVE。出處 `research/literature/ai-features/SYNTHESIS.md`。
- `firstn` 的 N＝5 在範例 spec 裡是 `when` 的條件（`index < 5`），使用者可以直接改。

### 第 5 頁　怎麼用

**投影片**
- 左（約 45%）：code block（TOML，14pt）：

  ```toml
  # setting.toml
  [[features]]
  name = "perpacket"
  spec = "/etc/wnc-gw/features/perpacket.json"
  ```

- 右（約 55%）：四步（編號，每步一行指令＋一行灰字）：
  1. `wnc-gw features init <檔案> --from perpacket`：寫起始檔和 JSON Schema（也有 `--ring`、`--table`）
  2. `wnc-gw features check <檔案>`：列出 wnc-gw 補了什麼
  3. `wnc-gw features test <name> <pcap>`：用 pcap 試跑
  4. `wnc-gw run`：寫到 `/var/log/wnc-gw/features/<name>.jsonl`
- 下方（整列）：一筆輸出（code block，小字，兩行），上面一行小字「`perpacket` 的一筆（CIC-IDS2017 Benign）」：

  ```json
  {"ts_ms":1797062006770,"feature":"perpacket","saddr":"192.33.31.192","total_len":78,"proto":6,"tcp_flags":24,"proto_code":1000,"seq":1,"ts_ns":17383007373078,"ipd_ns":8790,"skb_tstamp":0,"drops":0,"ipd_s":8.79e-6,"proto_name":"tcp"}
  ```

**當場講**
用法是這樣。setting 裡寫一個 `[[features]]`，`name` 是名稱，`spec` 指到 JSON 檔。JSON 不用從零開始寫：`features init` 加 `--from perpacket` 會複製一份範例，或用 `--ring`、`--table` 拿空白的起始檔，旁邊會放一份 JSON Schema，編輯器會自動完成、標出打錯的欄位名稱。寫好之後，`features check` 會列出 wnc-gw 自己補了什麼，例如 map 多大、每個欄位的型別；`features test` 拿一個 pcap 試跑，看算出來的值；`wnc-gw run` 正式跑的時候，每個特徵寫成一個 JSONL 檔，一行一筆。下面是 `perpacket` 的一筆：來源 IP、packet 長度、protocol、TCP flags、序號，以及距離同一個來源 IP 上一個 packet 的時間。

**補充**
- `table` 的讀取間隔寫在同一個 `[[features]]` 的 `interval`（秒，預設 1）。
- 寫 `spec` 的時候不寫 `program`、`entry`、`definition`、`hook`、`xdp_mode`（寫了是 C004）；名稱不能重複（C002）。
- `wnc-gw doctor` 也會讀每個 spec、印出補完的結果，並像 run 一樣把全部 spec 一起產生一次指令（印出指令數）；spec 檔也列進「非 root 能不能改」的檢查。
- `features test`：只產生這一份，載入 core eBPF program 和產生的程式（不掛上），把 pcap 的每個 packet 用 `BPF_PROG_TEST_RUN` 跑一次，輸出印在 stdout。要 CAP_BPF。時間欄位用的是試跑當下 kernel 的時間，不是 pcap 裡的時間。
- JSONL 那一筆的出處：`~/datasets/feature_align/builtin/perpacket.C17_Benign.perpacket.builtin.jsonl` 第 2 行，是移除前在 Docker 用 `features test` 跑 built-in feature 的 `perpacket` 的輸出。範例 spec 的 `perpacket` 和它的欄位排列、值逐筆相同（參考模型；`ts_ns`、`ipd_ns` 這類時間欄位每次跑都不同），所以格式就是這樣；**這一筆本身不是 spec 跑出來的**。`ts_ms`、`feature` 是 wnc-gw 加的，`drops` 是 ring 塞不下的筆數，`ipd_s`、`proto_name` 是 `derived` 算的。
- 設定裡還寫 `builtin_features` 時，讀設定就報錯，並說明改用 feature spec 或範例 feature program。

### 第 6 頁　在 core eBPF program 裡怎麼跑

**投影片**
- 上半：一條橫向流程圖（fletcher，`c-stage1`）：

  `packet` → `core eBPF program（解析 header）` →（tail call）`產生的程式（feature spec）` →（tail call）`core eBPF program（查 trust map）` → 分兩路：`fast path（redirect）`／`交回 kernel`

  框外不加說明。
- 下半四點（短）：
  - 只掛一次：兩個 port 的 TCX ingress
  - 查 trust map 之前算：trusted packet、之後被 drop 的 packet 都算得到
  - 好幾份 spec 有相同的 state 時只算一次（例：`perpacket`、`timewindow` 的「上一個 packet 的時間」）
  - 沒有寫 spec：載入的 core eBPF program 和之前相同

**當場講**
產生的程式在 core eBPF program 裡的位置是這樣：packet 進來，core eBPF program 先解析 header，用 tail call 跳到產生的程式，它算完再用 tail call 跳回 core eBPF program，查 trust map，決定走 fast path 還是交回 kernel。這樣第 2 頁的問題就沒有了：只掛一次，不用選 hook、不用排順序；因為在查 trust map 之前，trusted packet 和之後會被 drop 的 packet 都算得到。現在的做法是每個 packet 都算，trusted 的也算。第三點：好幾份 spec 需要同一個值的時候只算一次，例如 `perpacket` 和 `timewindow` 都要同一個來源 IP 上一個 packet 的時間，就只存一份、只查一次。這件事分開的 feature program 做不到，後面效能的部分會看到它的效果。最後，沒有寫 spec 的時候，載入的 core eBPF program 和之前一樣，不付任何成本。

**補充**
- 接法：有 spec 時載入的那份 core 多一個入口（core 的其餘部分）和一個 program array；core 先把解析結果放進 `__sk_buff.cb`（IPv4 header 沒有 option 時直接讀 packet），tail call 產生的程式，它最後 tail call 回 core。為什麼不用 freplace：freplace 要 kernel 的 vmlinux BTF，Pi 的 kernel 沒有。
- 「和之前相同」：沒有 spec 時載入的 core，筆電上 verifier 處理 1,323 條、JIT 後 3,101 bytes，和加特徵之前相同（DECISIONS §26「B 移除」）。有 spec 的那份只多了交接和第二個入口。
- 「相同的 state」的條件：種類、key、條件、大小都一樣，而且不讀別的 state；這種 state 放在所有 spec 之前算一次、共用一個 map。這是第 8 頁 map sharing 在 feature spec 上的版本；built-in feature 的另一種 map sharing（`firstn`＋`ladder` 共用 packet 計數）在 spec 上沒有，因為 `ladder` 還不是 spec。
- 輸出用 core eBPF program 裡預先宣告的通用 map：state 8 個、ring 4 個、table 4 個（shared 和 per-CPU 各一份），沒用到的建成最小；key、value 的大小在載入前改寫進 ELF 的 map 定義。上限：ring、table 的 spec 各 4 份；有 key 的 state 8 個、沒有 key 的 8 個；一筆記錄最多 16 個欄位、512 bytes；table 的 key、value 各最多 8 個欄位、64 bytes；全部 spec 合起來 1,023 條中間指令；`entries` 最多 2^24、ring 最多 2^30。超過時 `features check`、doctor 會說明。
- 帶 spec 的 core 掛不上時（例如記憶體不夠建 map），run 記 ERROR G011，改掛沒有 spec 的 core，trust 照常。這條退路沒有測試觸發得到，是讀程式確認的。
- 被問「放在 fast path 前面，不是讓 trusted packet 變慢嗎」：是，現在 trusted packet 也付特徵的成本，和分開掛在 `tc-egress` 一樣（那邊也是每個 packet 都算）。只算沒被 trust 的 packet 是下一步（第 13 頁）。

### 章節頁　效能比較

### 第 7 頁　怎麼比


**投影片**
- 標題下一句：「特徵放進 core 值不值得：用 12/12 的 built-in feature（已移除）和分開掛比」。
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
接下來是效能。先講一個背景：在做 feature spec 之前，12/12 我們先做了一版 built-in feature，把 11/23 的七種範例特徵用手寫 eBPF 直接編進 core eBPF program。這一版已經移除了，但是用它量到的結果回答了「特徵放進 core、在查 trust map 之前算，值不值得」，而 feature spec 產生的程式就放在同一個位置，所以這段先看它。怎麼比：量的方法和上次一樣：在 Pi 4 上，把同一段 pcap 用固定的速率重複送，量整台 Pi 花掉的 CPU 時間，除以 packet 數，單位是每個 packet 幾 µs。這個數字包含 kernel、eBPF、wnc-gw 讀資料寫檔全部，所以是使用者實際要付的成本。比較對象有四個。第一個是只有 trust 轉送、不算特徵，當基準。第二個是 feature program，就是上次的做法：七種特徵各一支 feature program，掛在 TC egress，所以每個 packet 會跑 core eBPF program 加七支 feature program，一共八支。第四個是 built-in feature。中間第三個是為了拆原因做的對照：一樣放在 core eBPF program 裡，但是把 map sharing 關掉，每種 feature 用自己的 map。這樣第二和第三個只差「有沒有放進 core」，第三和第四個只差「有沒有 map sharing」。三種算的是同樣的 9 個 output。流量用兩段：CIC-IDS2017 的 Benign，五千多條 connection；IoT-23 的 60-1，是 Gafgyt 的流量，59 條 connection、幾乎都是同一條 UDP。兩段差在 connection 的數量。

**補充**
- 指標的細節：整台 Pi 四個 core 的 `/proc/schedstat` 執行時間 ÷ Pi 收到的 packet 數；每個速率點同一輪減掉「只有 trust 轉送」；每個速率點至少 5 秒。slice 是 20 萬個 packet。
- feature program 那一組怎麼掛：每種 feature 一個 ELF（這是分開掛能做到的最好情況；11/23 的範例把四種 feature 編在同一個 ELF，記憶體會多很多，第 8 頁補充），掛 `tc-egress`、排在最後，definition 兩邊相同。
- 12 個 output 裡沒放進這 9 個的：`window_partial`、`flowend_lost`、`connend_stats`（計數器或很少輸出，不影響成本）。
- 第 8 頁的 packet 全部是 trusted，走 fast path。沒有 trust 的情況在第 9 頁。
- built-in（no map sharing）是只為了實驗做的版本（`tests/features/builtin/pi/noshare.patch`），正式的 wnc-gw 從來沒有這個選項（built-in feature 本身也已移除）。
- 量測日期 12/12–12/13（batch W、Y、Ys、Zu、Zt、V、Zn、Zns、Zi），全部的點 Pi 沒有降頻（throttled 0x0）、沒有用到 swap。原始資料 `~/datasets/throughput/builtin/`，說明在 `tests/features/builtin/README.md`。

### 第 8 頁　有 trust：省在哪裡

**投影片**
- 上方小字：「9 個 output、packet 全部 trusted；µs／packet」。
- 標題下一句：「built-in − feature program：前後兩批、20 與 50 kpps、共 32 個值全部省（−0.3…−3.1）」。
- 一張表（三欄、兩列）：

  | | 放進 core（built-in（no map sharing）− feature program） | map sharing（built-in − built-in（no map sharing）） |
  |---|---|---|
  | 整台 CPU（µs／packet） | −1.8…+2.1；16 個值 12 個省 | −2.6…+0.4；16 個值 15 個省 |
  | eBPF 執行時間（µs／packet） | 分不出來 | −0.2…−0.8；16 個值都省 |

- 表下小字：「拆開的兩欄：4 種情境 × 20／50 kpps × 2 輪＝16 個值」。
- 表下一句（粗體）：「有 trust 時，穩定省下來的是 map sharing；它只有放在同一支程式裡才做得到」。

**當場講**
這是 packet 全部 trusted 的情況，9 個 output 一起開。先看上面這一行：built-in 減 feature program，我們前後量了兩批，每批 20 和 50 kpps、四種情境、各兩輪，一共 32 個值，每一個都是 built-in 比較省，省 0.3 到 3.1 µs。這個差不大，9 個 output 本身要二、三十 µs，省下來的是其中的百分之一到十，但它是穩定的。省下來的是從哪裡來？用第三個對照組拆成兩步。第一步，從 feature program 換成放進 core、但不做 map sharing：整台 CPU 的差從少 1.8 到多 2.1 都有，16 個值裡 12 個是省、4 個是比較貴，不一致。也就是說，單純把特徵搬進 core，有 trust 的時候 CPU 量不出穩定的差別。第二步，再加上 map sharing：16 個值裡 15 個是省，最多省 2.6 µs。第二列是另外一批實驗，打開 kernel 對每支 eBPF 程式的計時，只看 eBPF 自己的執行時間：map sharing 讓 eBPF 的時間每個 packet 少 0.2 到 0.8 µs，16 個值全部都是省。放進 core 那一格寫「分不出來」，我們的**推論**是計時本身有成本，feature program 那邊每個 packet 跑八支程式、被計時八次，放進 core 只有一次，兩邊不公平，所以這個方法分不出來。結論就是下面這一句：有 trust 的時候，穩定省下來的是 map sharing，而 map sharing 只有把特徵放在同一支程式裡才做得到。feature spec 也是這樣：好幾份 spec 有相同的 state 時只算一次，第 6 頁講過。

**補充**
- 絕對值（batch Y，50 kpps，2 輪平均；`bridge` CIC-IDS2017 Benign／`bridge` IoT-23 60-1 (Gafgyt)／`routed` CIC-IDS2017 Benign／`routed` IoT-23 60-1 (Gafgyt)）：只有 trust 轉送 28.3／10.2／29.2／10.6；feature program 58.5／32.8／57.8／34.5；built-in 56.6／31.1／57.2／32.6；差 −1.9／−1.7／−0.6／−1.9。20 kpps：只有 trust 轉送 40.1／15.7／41.5／16.2；feature program 94.4／41.1／95.2／42.8；built-in 93.7／39.1／93.9／40.2；差 −0.7／−2.0／−1.2／−2.6。
- 32 個值：batch W（12/12 08:09–10:45 UTC）16 個 −0.44…−3.06；batch Y（11:12–14:56 UTC）16 個 −0.29…−2.80。batch W 的 50 kpps 是 −0.96／−1.45／−1.21／−2.36。
- 9 個 output 的成本（feature program − 只有 trust 轉送）：50 kpps +22.6…+30.2，20 kpps +25.4…+54.3。速率低的時候每個 packet 比較貴，因為 wnc-gw 每秒固定要讀幾次 map，速率低時分攤到的 packet 比較少。大部分在 user space：`bridge` CIC-IDS2017 Benign 20 kpps（開 eBPF 計時的那一批）9 個 output 多 56.9 µs，其中 wnc-gw 自己（讀 map、寫 JSONL）36.0 µs（含打斷它的 softirq，是上限），eBPF 13.3 µs。最貴的是 `perpacket`（每個 packet 一筆，單獨開就 +32 µs）。
- 容量（丟 ≤ 0.1% 的最高速率，kpps，兩輪）：built-in 不比 feature program 低。`bridge` IoT-23 60-1：50／80 對 80／80；`routed` IoT-23 60-1：50／50 對 80／80；CIC-IDS2017 Benign 都是 50／50。
- 其他 slice（batch Zt，有 trust）：CIC-IDS2017 FTP-Patator 20／50 kpps：`bridge` −1.3／−0.9、`routed` −2.2／−0.8，8 個單輪值都是負的。CICIoT2023 Benign：`bridge` −0.2／−1.3、`routed` 20 kpps −4.7；這一段的雜訊比差距大（`bridge` 20 kpps 兩輪是 −3.9／+3.6），**不能單獨當證據**。
- 拆開的整台 CPU 是 batch Y（沒有開計時）。各情境的平均（同上的順序）：放進 core 20 kpps −0.30／−1.14／+0.81／−0.58，50 kpps −0.96／−0.99／+0.22／−1.39；map sharing 20 kpps −0.44／−0.81／−2.02／−1.97，50 kpps −0.92／−0.70／−0.81／−0.53。放進 core 比較貴的 4 個值裡 3 個在 `routed` CIC-IDS2017 Benign。
- eBPF 執行時間是 batch Ys（`kernel.bpf_stats_enabled=1`，每支程式的 `run_time_ns` 總和 ÷ packet 數）。µs／packet，20／50 kpps：`bridge` CIC-IDS2017 Benign：只有 trust 轉送 1.01／1.05、feature program 14.28／12.56、built-in（no map sharing）12.94／11.51、built-in 12.27／10.84。map sharing 的差：CIC-IDS2017 Benign −0.6…−0.7，IoT-23 60-1 −0.3…−0.4（connection 多的時候查 map 比較貴，省得比較多）。開計時的那一批，整台 CPU 的差被放大（built-in − feature program −0.6…−5.9），不能拿來和上面的 32 個值比。
- 「分不出來」的依據（**推論**）：放進 core 的 eBPF 時間少 0.75–1.34 µs；但是 feature program 每個 packet 被計時 8 次（實際量到 7.99 次）、放進 core 1 次。IoT-23 那一段只有 trust 轉送時，core 被計時到的時間是 0.65／0.86 µs（`bridge`／`routed`），單獨跑同一支程式量到的是 0.48／0.59 µs，差 0.17–0.27 µs 當成每次計時的成本，多 7 次就是 1.2–1.9 µs，和 0.75–1.34 同一個大小。
- map sharing 省的是什麼：`perpacket` 和 `timewindow` 各查一次「上一個 packet 時間」的 hash map 變成查一次；`firstn` 和 `ladder` 各更新一次 packet 計數變成一次。單獨跑 eBPF 程式（`BPF_PROG_TEST_RUN`，12/12 的 E9）：`perpacket`＋`timewindow` 每個 packet 少 7–8%，`firstn`＋`ladder` 少 12–14%。feature spec 只有前一種（「相同的 state 只算一次」）；它在真實流量上的效果沒有單獨拆開量，第 10 頁三種一起時 A 的 eBPF 比手寫略快，是同一個方向。
- map 的記憶體（原本一頁，這次拿掉；batch Y，CIC-IDS2017 Benign，`memlock` 加總）：只有 trust 轉送 5.8 MB、feature program 198.4 MB、built-in（no map sharing）198.0 MB、built-in 186.9 MB（map sharing −11.1 MB：`timewindow` 自己的「上一個 packet 時間」表和 `firstn` 自己的 packet 計數表不用了）。11/23 的範例把四種 feature 編在同一個 ELF 時，每載入一次就建一整份 map，分開掛是 375 MB（branch `incore-features` 的 E7）。feature spec 的記憶體**沒有量**：它的 map 大小由 spec 決定（預設 65,536 筆、ring 4 MiB），和 built-in 的固定大小不同，這些數字不能直接套用。
- 每種 feature 單獨開（原本一頁，這次拿掉；batch V，`bridge`、20 kpps）：built-in − feature program 都在 1 µs 左右以內（28 個平均值 27 個是負的，56 個單輪值 −2.13…+0.81），只能說 built-in 沒有比較貴。只開一種時沒有 map 可以 share。
- 被問「那不是只要 map sharing、不一定要放進 core？」：map sharing 的前提是兩種特徵在同一支程式的同一次執行裡，才能把查到的值直接交給下一個。分開的 feature program 可以 pin 同一個 map，但是每支還是要各查一次，省不到查表的時間；而且兩支程式要約定誰寫、誰讀、順序，使用者自己寫的程式做不到這個保證（這是從機制推的，**沒有實作來量**）。
- 和 12/05 的結論（量不出差別）為什麼不同：12/05 的原型沒有 map sharing。

### 第 9 頁　每個 packet 的 CPU：沒有 trust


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
前面兩頁是 packet 全部 trusted 的情況。這頁是反過來：完全不 trust，每個 packet 都交回 kernel、送 Suricata，這是 gateway 剛啟動、或是流量都還在觀察期的情況。速率用 5、10、20 kpps：每個 packet 都進 Suricata，20 kpps 的時候 Suricata 已經開始漏收，所以沒有再往上量。流量是 CIC-IDS2017 的 Benign，和同一個 dataset 裡 FTP-Patator 那一段（對 FTP 猜密碼的攻擊流量）。表上一樣是 built-in 減 feature program。可以看到差比有 trust 的時候大：`bridge` 是少 2 到 10 µs，`routed` 是少 7 到 16 µs。這個實驗做了三次，48 個值全部是 built-in 比較省，佔 9 個 output 成本的百分之 4 到 18。為什麼比有 trust 的時候省得多？我們加了一個對照：把 feature program 從 TC egress 改掛到 TC ingress。在 `routed` 的時候，光是換這個位置，每個 packet 就少 5 到 13 µs，幾乎就是全部的差。也就是說，`routed`、沒有 trust 的時候，主要的差別是特徵在哪裡算：在 ingress 算比在 egress 算便宜。`bridge` 的時候這個對照的結果不一致，分不出來。但是第 2 頁講過，feature program 掛在 TC ingress、排在 core eBPF program 後面，是看不到 trusted packet 的，所以實際要用 trust 的時候，feature program 只能掛 egress；built-in 在 core eBPF program 裡、查 trust map 之前，所以兩邊都拿得到：位置在 ingress，又看得到每一個 packet。至於為什麼沒被 trust 的 packet 在 egress 算比較貴，這個原因還沒查。feature spec 產生的程式也在 core eBPF program 裡、查 trust map 之前，下一頁會看到它和手寫的差在 2 µs 以內，所以這個掛點的好處 feature spec 也拿得到；這是把兩批實驗接起來的**推論**，沒有直接拿 feature spec 和 feature program 比。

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

### 第 10 頁　feature spec 的成本

**投影片**
- 上方小字：「Pi 4、1000 MHz、只給 CAP_BPF；`perpacket`＋`firstn`＋`timewindow`，feature spec 是把它們寫成 JSON」。
- 一張表（四欄：做法｜eBPF 每個 packet（`BPF_PROG_TEST_RUN`）｜整台 CPU（µs／packet）− built-in feature｜載入）：

  | 做法 | eBPF 每個 packet | 整台 CPU − built-in feature | 載入 |
  |---|---|---|---|
  | built-in feature（手寫 eBPF）† | 2.26–2.43 µs | — | 1.7 s |
  | 通用程式照 JSON 執行（B）† | 11.6–11.7 µs | 有 trust +7.1…+20.4；沒有 trust +11.3…+17.4 \* | 4.2 s |
  | wnc-gw 依 JSON 產生專用程式（A） | 2.17–2.23 µs | 有 trust −2.7…+2.2；沒有 trust +0.3…+2.0 † | 0.24 s |

- 表下小字：「† 移除 built-in feature 和 B 之前量的（commit `0425683`）　\* B 改成「相同的 state 只算一次」之前的版本」。
- 表下兩點（短）：
  - wnc-gw 用 A：eBPF 和手寫一樣快，整台 CPU 和手寫差在 ±2 µs 內
  - A 和參考模型逐筆相同；只給 CAP_BPF＋CAP_NET_ADMIN 在筆電、Pi 都通過
- A 那一列：eBPF 每個 packet 和載入是移除後量的；整台 CPU 是移除前量的（標 †）。

**當場講**
這頁比 feature spec 的成本。比的是同一組特徵：`perpacket`、`firstn`、`timewindow` 三種。第一列是 built-in feature 手寫的版本；下面兩列是把這三種寫成 JSON 之後的兩種跑法。第二列 B 是我們先做的：一支預先編好的通用 eBPF 程式，把 JSON 轉成的指令一條一條照著做。第三列 A 是現在用的：wnc-gw 依 JSON 直接產生專用的 eBPF 指令。第一欄是在 Pi 上單獨跑 eBPF 程式、每個 packet 的時間：手寫是 2.3 到 2.4 µs；B 要 11.6 µs，大約慢 5 倍，因為每一條指令都要多付一次直譯的成本；A 是 2.2 µs 左右，和手寫一樣快。第二欄是真實流量下整台 Pi 每個 packet 的 CPU，減掉手寫的版本：B 在有 trust 的時候多 7 到 20 µs，沒有 trust 的時候多 11 到 17 µs；A 有 trust 時從少 2.7 到多 2.2，沒有 trust 時多 0.3 到 2.0，也就是在正負 2 µs 以內，同一個點兩輪之間本來就常差 1 µs 以上。第三欄是載入時間：手寫 1.7 秒、B 4.2 秒，A 現在是 0.24 秒。表上打十字的是移除 built-in feature 和 B 之前量的。所以 wnc-gw 只留 A。正確性方面，我們寫了一個只在測試用的參考模型，照 JSON 一個 packet 一個 packet 算出應該輸出什麼；A 的輸出和它逐筆相同。而且只給 CAP_BPF 和 CAP_NET_ADMIN 這兩個權限，筆電和 Pi 都能載入、都通過。

**補充**
- eBPF 每個 packet（DECISIONS §26 步驟 3）：`BPF_PROG_TEST_RUN` 重複跑同一個沒被 trust 的 TCP packet，Pi 4、鎖 1000 MHz、只給 CAP_BPF。移除前同一天兩輪：手寫 2.43／2.26、B 11.6／11.7、A 2.33／2.20 µs。表上 A 的 2.17–2.23 µs 是移除後量的（§26「B 移除」），和移除前的 A 沒有差別；和手寫比要看移除前同一天的那組。單獨一種（`perpacket`／`firstn`／`timewindow`，移除前）：手寫 1.26–1.32／0.52／1.12、B 5.1–5.2／2.0／4.9、A 1.34–1.37／0.60／1.14–1.22 µs。三種一起時 A 比手寫略快，因為相同的 state 只算一次。這是只有 eBPF 程式本身的時間，不是整台 Pi 的 CPU。
- 筆電上（x86，移除前）：手寫 527、B 3,085、A 812 ns，A 是手寫的 1.5 倍，其中約 110 ns 是固定的（兩次 tail call、交接）。這個差在 Pi 上看不到，**推論**是和 CPU 的間接跳躍成本有關，**沒有量**。
- B 為什麼慢、怎麼做的（給被問到時）：B 每個 packet 先算好 packet 欄位，再用 `bpf_loop` 一次執行一條中間指令（每條指令一次 callback，暫存器和指令都在記憶體）。為了在沒有 CAP_PERFMON 的 verifier 下通過，碰到的限制有：同一條「指標加偏移」的指令每次走到的偏移要是同一種（所以不能把迴圈展開）、同一條指令不能移動到大小不同的 map（每個 map slot 一份程式）、ring buffer reserve 的大小要是常數（改用 `bpf_ringbuf_output`）、map value 上的未知偏移要直接和「value 大小 − 寬度」比、atomic 運算要對齊、LLVM 重用存過指標的 stack 位置會被拒絕（拆成不 inline 的 subprogram）、程式太複雜（結果寫進 scratch 記憶體，71 萬條降到 21 萬條）。A 沒有這些問題，因為偏移、大小、map 在產生時就是常數。
- A 怎麼產生：從同一段中間指令產生，每個暫存器一個 stack 位置；常數折疊、同一個運算式只算一次、比較和邏輯運算不用分支、刪掉到不了的指令（verifier 不接受死碼）。載入用 `BPF_PROG_LOAD` 直接載指令。
- 整台 CPU：量法和第 7 頁相同（整台 Pi 的 CPU 時間 ÷ packet 數），比較對象是手寫的三種（B3）和寫成 spec 的三種（P3），對照只有 trust 轉送；有 trust 是 `bridge`／`routed` × CIC-IDS2017 Benign／IoT-23 60-1 (Gafgyt)，沒有 trust 是 CIC-IDS2017 Benign 5／10／20 kpps，各 2 輪。原始資料 `~/datasets/throughput/builtin/batch{SPa,SPu,SGa,SGu}.kvl`，`python3 -I tests/features/builtin/pi/spec_batch.py <kvl> [--all]` 印出，整理在 `tests/features/builtin/README.md` 最後一節。
  - B（batch SPa、SPu，移除前、B 改成「相同的 state 只算一次」之前）：有 trust（順序 `bridge` CIC-IDS2017 Benign／`bridge` IoT-23 60-1 (Gafgyt)／`routed` CIC-IDS2017 Benign／`routed` IoT-23 60-1 (Gafgyt)）20 kpps +12.6／+15.9／+12.4／+18.1，50 kpps +8.8／+18.3／+7.1／+20.4；三種手寫特徵自己的成本（built-in − 只有 trust 轉送）50 kpps 是 +20.0／+11.9／+20.2／+11.3，B 多出的量和它同一個大小。沒有 trust：`bridge` +14.9／+17.4／+13.4，`routed` +16.9／+14.9／+11.3。容量：B 四種情境都是 50 kpps，手寫 50–100 kpps。
  - A（batch SGa、SGu，移除前）：有 trust（同上的順序，20／50 kpps）+0.5／+0.6、+1.0／+1.6、+1.0／+1.8、−0.1／−2.7；IoT-23 60-1 (Gafgyt) 和 `routed` CIC-IDS2017 Benign 更高的速率 +1.1、+0.5、+0.4（`bridge` 80–120 kpps）、−0.2（`routed` CIC-IDS2017 80 kpps）、+2.2、+0.6（`routed` IoT-23 80、100 kpps）。單輪 −2.88…+2.79，同一點兩輪常差 1 µs 以上，所以只說「在 ±2 µs 內」。沒有 trust：`bridge` +1.6／+1.8／+1.3，`routed` +2.0／+1.1／+0.3（單輪 −1.64…+3.91）。容量：`bridge` CIC-IDS2017 Benign A 50／50、手寫 80／50；`bridge` IoT-23 60-1 A 120／100、手寫 120／120；`routed` 兩段和手寫相同。
  - `routed` 沒有 trust 時每個點都少收超過 0.1%（固定約 375 個 packet，第 9 頁補充的同一件事，各比較對象都一樣），照樣列出（`--all`）。
  - A 的真實流量是移除前量的；移除之後產生的程式沒變、core 只少了關著的程式碼，整台 CPU **沒有重量**。
- 載入時間（Pi、只給 CAP_BPF）：移除後 3 份 spec 0.24 s，core 的 verifier 處理 360,231 → 3,403 條（不再有關著的 B 和 built-in feature 讓 verifier 走過）。移除前 A 是 5.2 s（core 約 36 萬條＋產生的程式 2,356 條）、手寫 1.7 s、B 4.2 s。為什麼移除前 A 最慢：第 11 頁。
- 驗證的細節（§26、README）：參考模型照 spec 算出 eBPF 該給的每一筆記錄和 table；比對用約 1,220 個 packet（IPv6、VLAN、分片、IP option、截斷、TCP header 太短、port 0，加上 37 條 flow 雙向輪流送），以及刁鑽的設定和 packet（TCP header 長度 0、立即值邊界、共用 state、所有 slot 都用上、`bridge` 和 `routed`）。比的 spec 有三份範例 spec、每種運算各一欄的 spec、隨機產生的 spec（每次 48 組，跑過 300 組 × 3 次）。故意改壞產生器 10 處（其中 2 處改了結果不變），其餘都讓測試失敗；隨機測試抓到 A 最佳化的兩個錯，已改並加成固定測試。移除前 B 也和參考模型逐筆相同。權限：只給 CAP_BPF＋CAP_NET_ADMIN，筆電 kernel 7.0（容器）和 Pi kernel 6.18。另有整合測試：`features init --from` 的兩份 spec 掛在 `wnc-gw run` 上，UDP 流量的每個 packet 都有記錄、停止時乾淨卸下。12/13 另外做了一次讀程式的審查，找到 8 個問題都已修（第 12 頁補充）。

### 章節頁　決策與下一步

### 第 11 頁　這兩週的決策與實驗

**投影片**
- 一張表（四欄：問題｜試了什麼｜量到什麼（Pi）｜決定），字級不小於 0.7em：

  | 問題 | 試了什麼 | 量到什麼（Pi） | 決定 |
  |---|---|---|---|
  | 特徵要放在哪 | built-in feature：7 種手寫 eBPF 編進 core | 比分開掛省（µs／packet）：有 trust −0.3…−3.1、沒有 trust −0.4…−16.0（map sharing、掛點） | 放進 core 對；但只能整組選 → 改 feature spec，built-in 移除 |
  | 不寫 eBPF，JSON 怎麼跑 | B：通用程式照 JSON 執行 | eBPF 11.6 µs（手寫 2.3）；整台多 7–20 µs | 不採用，已移除 |
  | （同上） | A：wnc-gw 產生專用指令 | eBPF 2.2–2.3 µs；整台和手寫差 ±2 µs | 採用 |
  | verifier 過不過得了 | A 產生的程式，300 組隨機 spec | 最多要驗 76 萬條（上限 100 萬）→ 改寫後最多 3.8 萬條 | 比較不用分支等改寫 |
  | 載入多久 | 3 份 spec，只給 CAP_BPF | 沒有 CAP_PERFMON 時 verifier 也走過關掉的程式碼：5.2 s → 移除後 0.24 s | 移除 B 和 built-in feature |

**當場講**
這頁把這兩週的決策整理在一起，每一行是一個問題、試了什麼、量到什麼、最後怎麼決定。第一行，特徵要放在哪：我們先做了 built-in feature，把七種範例特徵手寫編進 core eBPF program。量到的是比分開掛省，有 trust 時每個 packet 少 0.3 到 3.1 µs，沒有 trust 時最多少 16 µs，來源是 map sharing 和掛點。所以放進 core 是對的；但是 built-in 的單位是整組特徵，例如 `flowend` 一開就是七十幾個累加欄位，使用者不能只選要的欄位，和「只算用得到的」衝突，所以改成 feature spec，built-in feature 移除。第二、三行，使用者不寫 eBPF，JSON 要怎麼跑：先做 B，通用程式照著 JSON 執行，eBPF 每個 packet 11.6 µs，是手寫的 5 倍，整台多 7 到 20 µs，不採用。再做 A，wnc-gw 直接產生專用指令，2.2 µs 左右，整台和手寫差在正負 2 µs 內，採用。第四行，A 產生的程式要通過 kernel 的 verifier：一開始隨機產生的 spec 最多要驗 76 萬條指令，很接近 100 萬條的上限；改寫產生的方式之後，最多 3.8 萬條。第五行，載入時間：我們發現 Pi 的 kernel 在沒有 CAP_PERFMON 這個權限時，verifier 連關掉的程式碼也會走過一次，所以那時 3 份 spec 要 5.2 秒；把 B 和 built-in feature 的程式碼從 wnc-gw 拿掉之後，變成 0.24 秒。

**補充**
- 第一行（DECISIONS §25 當時的紀錄、`tests/features/builtin/README.md`）：有 trust 是 batch W、Y 的 32 個單輪值 −0.29…−3.06；沒有 trust 是 batch Zu、Zn、Zi 的 48 個單輪值 −0.4…−16.0（第 8–9 頁）。移除的理由（§25 開頭）：依 dataset 分組、整組開關的做法和「依使用者要的欄位剪枝」（§26）衝突；三種已經能寫成 spec、產生的程式在 Pi 上和手寫一樣快，另外四種可以用範例 feature program。開發者的話：「如果沒有要實驗那個數據可以把他刪除」。「`flowend` 一開就是 78 個累加欄位」出自 §26 決定。
- 第二行：B 的 eBPF 11.6–11.7 µs、手寫 2.26–2.43 µs（同一天、test_run）；整台 +7.1…+20.4（有 trust）、+11.3…+17.4（沒有 trust），容量四種情境都只到 50 kpps（第 10 頁補充）。實作順序「先 B 再 A、先把測試建起來」是開發者定的（§26 決定）。
- 第三行：A 的 eBPF 移除前 2.20–2.33 µs、移除後 2.17–2.23 µs；整台 −2.7…+2.2（有 trust）、+0.3…+2.0（沒有 trust）。做法選擇：在 gateway 上產生原始碼、用 clang 編（BCC、Cilium 的做法，要上百 MB 的工具鏈）或 wnc-gw 直接產生指令（libpcap、Cloudflare cbpfc）；選後者：不放編譯器、改 JSON 就生效、不連 GPL 的東西（`research/literature/ebpf-codegen/SYNTHESIS.md`）。主要的最佳化：常數折疊、常數當立即值、同一個運算式只算一次、比較和邏輯運算不用分支、刪掉到不了的指令。A 第一版的量測沒有記在 DECISIONS 或 README，這裡不列。
- 第四行（§26 步驟 3）：300 組隨機 spec 產生的程式，verifier 處理的指令數最初最大 763,353；暫存器 r7 在路徑合併處經過 per-CPU 記憶體後 250,794；比較不用分支後中位數 988、最大 38,483。原因：用分支時每條路徑各有常數，verifier 要把每種組合都走一遍。
- 第五行（§26 步驟 3、「B 移除」）：〔已驗證〕Pi 6.18、只給 CAP_BPF 時，只開 `firstn` 和開三種，core 的 verifier 都處理約 18 萬條（179,766／178,923；root 時 1,548／5,242），但 JIT 後的大小和 root 相同，所以關掉的程式碼最後還是被拿掉、不會執行，只是載入不會因為關掉而變快。原因**推論**是沒有 CAP_PERFMON 時 kernel 為了 Spectre v1 也檢查不會走的分支（**沒查**原始碼）。移除後 core 的 verifier 360,231 → 3,403 條、載入 5.2 → 0.24 s，eBPF 每個 packet 2.17–2.23 µs 不變；Pi 上 spec 的特權測試 12 個從約 8 分鐘變成 7 秒。移除後有特徵的 core 也不再需要用 `-Ctarget-cpu=v3` 編（原本是 built-in feature 的 atomic 要用）。
- 這頁的「決定」都是開發者 12/12–12/13 做的；移除在 commit `d74db19`（移除前的版本 `0425683`）。

### 第 12 頁　代價

**投影片**
- 一張表（兩欄：代價｜現況）：

  | 代價 | 現況 |
  |---|---|
  | JSON 還寫不出 `ladder`、`window`、`flowend`、`connend` | 先用 feature program（`tests/features/examples/`） |
  | trusted packet 也算特徵 | 和 feature program 掛 `tc-egress` 相同；只算沒被 trust 的還沒做 |
  | 產生 eBPF 的程式要自己保證正確 | 和參考模型逐筆比對、隨機 spec |
  | 啟動時要產生、載入 | 3 份 spec 0.24 s（Pi、只給 CAP_BPF）；只在啟動時一次 |

**當場講**
這頁是 feature spec 現在的代價。第一，JSON 還寫不出 `ladder`、`window`、`flowend`、`connend` 這四種，它們要的機制還沒做，這四種先用範例 feature program。第二，現在 trusted packet 也會算特徵，所以 fast path 上的 packet 也要付特徵的成本。這和 feature program 掛在 TC egress 一樣，不是變差，但是特徵和 trust 在同一支程式裡之後，有機會做得更好，下一頁講。第三，產生 eBPF 指令的程式是我們自己寫的，指令產生錯了，kernel 的 verifier 只保證程式安全，不保證算出來的值對，算錯的值會直接送給 AI。所以正確性要靠測試：和參考模型逐筆比對、隨機產生的 spec，另外做過一次讀程式的審查，找到的問題都修了。第四，啟動時要產生、載入程式，3 份 spec 在 Pi 上是 0.24 秒，只在啟動時發生一次。

**補充**
- 審查（12/13，DECISIONS §26「審查」）找到 8 個問題，都已修，例如：產生的程式超過 32,767 條時跳躍位移被截斷（改成回報錯誤）；位址放進 big-endian 欄位時 eBPF 和參考模型的位元組順序不同（spec 拒絕 `endian: big`）；TCP data offset 0 時參考模型送一筆、eBPF 不送（照參考模型送出）；ring 滿時本來就不會產生記錄的 packet 被算進 drops；`entries` 太大時 kernel 拒絕，run 原本會整個不掛 core、trust 跟著沒了（spec 加上限，run 改掛沒有 spec 的 core）。其中 4 個用修之前的程式跑特權測試確認過，最後一條的退路是讀程式確認的。
- 「verifier 只保證安全」：verifier 檢查記憶體存取、迴圈、helper 的使用，不檢查算出來的值是否符合 spec；所以才需要參考模型。
- built-in feature 時代的代價（載入 0.71–0.84 s、新特徵要改 core 重編、map 大小和讀取頻率固定）隨著移除都不在了：feature spec 的 map 大小在 spec 裡設（`entries`），讀取頻率在 setting 的 `interval`。
- 被問「那 feature program 是不是可以拿掉」：**還沒決定**；JSON 寫不出的四種現在要靠它。

### 第 13 頁　下一步

**投影片**
- 四點（每點一行，前面用虛線框的小標表示還沒做）：
  - JSON 寫得出另外四種：第 2^k 個 packet、共用一個窗、每個方向的 state、connection 結束的規則、TCP 狀態機
  - 只算沒被 trust 的 packet：trusted packet 走 fast path 時不算特徵
  - 「一定要算」的特徵：trusted packet 也要算，用來發現先正常、後攻擊的 connection
  - XDP：有 native XDP 的硬體
- 不放日期。

**當場講**
最後是下一步，這四件都還沒做。第一，讓 JSON 寫得出另外四種要的機制：第 2^k 個 packet 才送、全部 packet 共用一個窗、每個方向各自的 state、connection 結束的規則、TCP 狀態機。第二，只算沒被 trust 的 packet。現在每個 packet 都算；特徵和 trust 的判斷在同一支程式裡，就可以做到 trusted 的 packet 直接走 fast path、不算特徵，把特徵的成本也省下來，做完會量能省多少。第三，和第二點相反的需求：有些特徵是 trusted 之後也一定要算的，因為要用它來發現一條 connection 前面正常、被 trust 之後才開始攻擊。哪些特徵屬於這一類、怎麼用來撤銷 trust，還沒有研究，所以先不支援。第四，XDP。Pi 4 沒有 native XDP，所以現在都在 TC；之後正式的硬體如果有，要確認哪些欄位在 XDP 拿不到，例如 XDP 沒有 skb。

**補充**
- 第一點另外還缺：一份 spec 帶好幾個 output、counter 模式（`flowend_lost` 這種固定幾個計數）、ring 塞不下時的參考模型（DECISIONS §26「還沒做」）。
- 第二點為什麼放進 core 才做得到：feature program 掛在 `tc-egress` 時，它不知道這個 packet 是不是 trusted（要自己再查一次 trust map，或由 core 在 packet 上做記號）。在 core 裡，查完 trust map 就知道。
- 第二、三點合起來就是 11/23 講稿說的「eBPF 的順序：撤銷用的特徵 → forwarding → 給 AI 的特徵」：一定要算的排在查 trust map 之前，其他的排在之後、只有沒被 trust 的 packet 會走到。
- XDP 版要不要也做 forwarding（現在的決定是 forwarding 和 trust 一律在 TC）：**還沒決定**。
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

- 原始碼：`src/main.typ`，`#import "../../template.typ": *`。版面、小工具（`m()`、`sn()`、`frame()`、`small-tbl()`、`note()`、`tbl`）和架構圖直接參考 `../20261123_security_gateway_專案進度/src/main.typ`；第 1 頁的架構圖從那份的第 1 頁改。第 3、6 頁的流程圖用 fletcher（`diagram`／`node`／`edge`），eBPF 程式配色 `c-stage1`。第 5 頁的 code block 用 14pt。表格字級不小於 0.7em。
- 表格裡的負號用 U+2212（−），範圍用「…」。粗體只用在規格標了粗體的地方。
- 編譯：在 repo 的 `slides/` 下跑 `bash build.sh -p 20261221_security_gateway_專案進度`（用法以 `build.sh` 開頭的說明為準），逐頁 PNG 每一頁都要看過：沒有超出頁面、沒有被截斷、表格沒有換行換得很難看、圖的箭頭標籤沒有和節點重疊。
- 輸出：`Security_Gateway_專案進度.pdf`（build.sh 依 title 產生，資料夾裡只能有這一個 PDF）。
- 講稿由 `../make_transcript.py` 從本文件 §4 的「當場講」「補充」逐字抽出（`python3 make_transcript.py 20261221_security_gateway_專案進度`，在 `slides/` 下跑；檔頭保留 `逐字稿.md` 原有的）。改講稿請改本文件再重新產生。
- 講稿：`逐字稿.md`，格式照 `../20261123_security_gateway_專案進度/逐字稿.md`：檔頭（日期、對應投影片、頁碼說明）、使用方式（含用詞與單位的定義）、**一、當場講**（封面到 Q&A 連著讀，只放要講的話）、**二、補充**（每頁的怎麼讀、實驗怎麼做、被問到時，頁碼對應，不用 `>`）。內容照本文件每頁的「當場講」「補充」，可以順句子，但數字、名詞、推論／沒有量／還沒做／還沒決定的標記不能改。不要寫改動紀錄。
- 本文件沒寫到的數字不要自己加；需要的話先查 `../../security_gateway/DECISIONS.md` §26、§25、`../../tests/features/builtin/README.md`，並在回報裡列出加了什麼、出處在哪。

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

**12/13 主軸改成 feature spec**（開發者決定移除 built-in feature 和 B，commit `d74db19`，移除前的版本 `0425683`；要求更新 12/21 報告：built-in 不再是要交出去的東西，改成決策過程的一步）。以上 §6 的紀錄是當時的頁碼；§0–§5 已經整份改成現在的樣子（共 18 頁，編號 1–13）。
- 第 1 頁：core eBPF program 裡只剩一個綠底小框「feature spec（產生的程式）」，built-in feature 拿掉。
- 章節改成「feature spec」「效能比較」「決策與下一步」三段。
- 保留並改寫：
  - 原第 2 頁（分開掛的問題）→ 第 2 頁，只改補充裡的 XDP 那句。
  - 原第 5 頁 → 第 3 頁，標題下一句改成不提 built-in。
  - 原第 3 頁（built-in feature 有哪些）→ 第 4 頁「範例 spec」：三種是範例 spec，另外四種是範例 feature program。
  - 原第 4 頁（怎麼用）→ 第 5 頁：`[[features]]`＋`spec`、`features init／check／test`、`run`，JSONL 換成 `perpacket` 的一筆。
  - 原第 7 頁（在 core 裡怎麼跑）→ 第 6 頁：流程改成解析 header → tail call 產生的程式 → tail call 回 core 查 trust map。
  - 原第 10 頁（怎麼比）→ 第 7 頁：加一句說明 built-in feature 是已移除的做法、為什麼還看它。
  - 原第 12、13 頁 → 合成第 8 頁「有 trust：省在哪裡」。
  - 原第 14 頁 → 第 9 頁：當場講加一句接到 feature spec（標推論）。
  - 原第 6 頁 → 第 10 頁：A 的 eBPF 和載入改成移除後的值（2.17–2.23 µs、0.24 s），built-in、B 兩列和 A 的整台 CPU 標 †（移除前）。
- 刪掉的頁和理由：
  - 原第 8 頁「沒開的不花成本」：講的是 built-in 專屬的兩份 ELF、`.rodata` 開關；feature spec 的對應只剩一句，併進第 6 頁第四點。
  - 原第 9 頁「output 和 feature program 相同」：比的是 built-in 對範例程式；feature spec 的正確性改看參考模型（第 10 頁），這條對齊鏈放在第 4 頁補充。
  - 原第 11 頁「map 的記憶體」：feature spec 的記憶體沒有量，map 大小又由 spec 決定，built-in 的數字不能直接套；數字移到第 8 頁補充。
  - 原第 15 頁「每種 feature 單獨」：built-in 專屬的比較，結論只是「沒有比較貴」；移到第 8 頁補充。
  - 原第 16、17 頁：改寫成 feature spec 的代價和下一步（第 12、13 頁）。「map 的大小、讀取頻率固定」拿掉，因為 spec 可以設 `entries`、`interval`。
- 新增第 11 頁「這兩週的決策與實驗」：五行（特徵放在哪、B、A、verifier、載入）。主 agent 建議的「A 第一版仍是手寫 2 倍、case 運算式占 200 ns」在 DECISIONS、README 找不到，沒有放。
- 審查的 8 個問題：放在第 10、12 頁補充。
- 逐字稿：檔頭（頁數、章節、名詞、數字的範圍）手動同步。`slides/make_transcript.py` 的 `CHAPTER` 只認得舊的三個章節名稱，而那支程式在這個資料夾外面，所以這次用一份只改了 `CHAPTER` 的複本產生內文。`make_transcript.py` 本身要不要跟著改，等開發者決定。
- 這次改版沒有經過第 4 步（opus 驗證）和第 5 步（審稿）。

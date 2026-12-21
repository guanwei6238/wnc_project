# slide_implement.md — Security Gateway 專案進度（2026-12-21）

> 投影片的規格：每一頁放什麼、數據從哪個檔案來、講稿要講什麼。
> 與 `src/main.typ` 同步；兩者不一致時以 `main.typ` 為準。講稿：`逐字稿.md`；草稿：`user_draft.md`。
> 頁碼一律是投影片右下角顯示的頁碼（封面、章節頁、Q&A 不編號）。
> 「當場講」「補充」的內容不印到投影片上。

---

## 0. 這次報告的定位

- 日期 2026-12-21。對象：計畫方（公司）和老師（**假設**：使用者沒有指定，沿用 11/23）。
- 草稿（`user_draft.md`，使用者 12/12 的原話）是「把特徵都包進 eBPF（core）」的優缺點。12/13 方向變了：開發者改成 feature spec（DECISIONS §26：使用者用 JSON 描述特徵、wnc-gw 產生 eBPF），量完之後把 built-in feature（§25）和通用程式（B）都移除了（commit `d74db19`；移除前的版本 `0425683`）。所以**這次的主軸是 feature spec**；built-in feature 不再是要交出去的東西，只以「決策過程的一步」出現：它的實驗回答了「特徵放進 core、查 trust map 之前算值不值得」，feature spec 放在同一個位置，所以這部分結果照樣用（第 8–9 頁），決策的來龍去脈整理在第 11 頁。
- 使用者 12/14 定的講法：不講上次做法（分開掛）的問題；主軸是「依 11/23 會議的回饋把特徵整合進 core、測了不同方案、說明架構」；講清楚目前只做到 `perpacket`、`firstn`、`timewindow` 三種，11/23 提到的其他四種還沒實現；加上產生程式的最佳化。
- 上一次的專案報告是 11/23。12/11 是 group meeting 的論文報告（NetBeacon），和這次無關。
- 11/23 已經講過、這次不重講的：trust 搬到 TC 與 fast path、`[trust] backend`、特徵框架（feature program＋definition、ring buffer／map、載入前的檢查）、六種 granularity 和代表的 AI、每種特徵單獨的成本。需要時一句帶過。
- 11/23 講過、這次**要接上**的：
  1. 11/23 第 5 頁：「wnc-gw 不預先提供特徵，使用者自己寫 feature program」。這次多了 feature spec：使用者寫 JSON，不用寫 eBPF；11/23 的七種範例特徵裡三種已經寫成範例 spec，另外四種照舊用範例 feature program。feature program（`[[features]]` 的 `program`）照樣保留。這是 11/23 會議上被問到的「特徵寫進 core、由設定開關」再往前一步：不是整組開關，而是使用者寫要哪些欄位。
  2. 11/23 講稿說「hook 的三個位置是暫時的，eBPF 的順序還沒設計」。這次的答案：feature spec 產生的程式由 core eBPF program 在查 trust map 之前 tail call，只掛一次，每個 packet 都算。
  3. 11/23 第 10 頁的成本是每種特徵單獨掛在 `tc-egress` 量的。這次比的是同樣三種特徵用三種做法（feature program、built-in feature、feature spec）各要多少。
- 11/23 之後做的其他修改（trust 的正確性修正、definition 的 `expire`、sample 版的 std、feature program 共用載入、測試機制）沒有投影片，寫在講稿補充最後一節。

## 1. 查證結果（製作前）

對照的來源：`security_gateway/DECISIONS.md` §26（決定、設計、步驟 1–3、「B 移除」「審查」）、§25（開頭的「移除」和當時的紀錄）、§23；`security_gateway/README.md` 的 feature spec 段落；`tests/features/builtin/README.md`（batch W／Y／Ys／Zu／Zt／V／Zn／Zns／Zi，以及最後一節的 SPa／SPu／SGa／SGu）；`research/literature/ebpf-codegen/SYNTHESIS.md`；`security_gateway/src/features/spec.rs`、`spec_examples/`；branch `incore-features` 的 `tests/features/incore/results_bench.md`（E7–E9）；原始資料 `~/datasets/throughput/builtin/`、`~/datasets/feature_align/builtin/`。

| 要講的點 | 查證 | 結果與處理 |
|---|---|---|
| built-in feature 已移除 | §25 開頭「移除」：12/13 刪掉七種手寫特徵、頂層 `builtin_features`；設定裡還寫時讀設定就報錯並說明怎麼改；commit `d74db19`（最後的版本 `0425683`） | 投影片不再把 built-in feature 當功能介紹；第 1 頁圖上拿掉；第 8–11 頁以實驗、決策出現，標「已移除」或「移除前量的」 |
| B 已移除 | §26「B 移除」：`spec_vm.rs` 等刪掉，`features test` 改用 A | 第 9 頁的「通用程式」；第 11 頁圖上是灰色的框（已移除） |
| feature spec 是什麼、怎麼寫 | §26 決定與設計；README；`src/features/spec.rs` 的 `TEMPLATE_TABLE`（`features init --table`）；`spec_examples/{perpacket,firstn,timewindow}.json` | 第 2 頁的 JSON 用 `TEMPLATE_TABLE`（拿掉 `$schema` 那行），name `per_src` 是為了投影片取的 |
| 範例 spec 和另外四種 | README：`spec_examples/` 三份，`features init --from perpacket|firstn|timewindow`；另外四種用 `tests/features/examples/` 的程式照 `[[features]]` 掛；§26「還沒做」列出缺的機制 | 第 5 頁 |
| 怎麼用 | `src/cli/features.rs`：`features init <path> --ring|--table|--from`、`features check <path>`、`features test <name> <pcap>`、`features sources` | 第 6 頁；JSONL 那一筆取自移除前 built-in `perpacket` 的輸出（spec 版的欄位和值和它逐筆相同），補充裡寫明 |
| 怎麼跑 | §26 步驟 3：core 解析 header 放進 `__sk_buff.cb`、tail call 產生的程式、再 tail call 回 core 查 trust；不用 freplace；沒有 spec 的 core 和之前相同（筆電 verified 1,323、JIT 3,101 bytes，「B 移除」那條） | 第 2、7 頁 |
| 放進 core 值不值得 | §25 當時的紀錄、`tests/features/builtin/README.md`：有 trust 32 個值全省 −0.29…−3.06；拆開：放進 core 本身沒有穩定的差、map sharing 穩定省；沒有 trust 48 個值全省 −0.4…−16.0，多出來的來自掛點 | 12/15 起移到第 10 頁補充；投影片改用三種做法同一批量的數字（batch TRa、TRu） |
| feature spec 的成本 | §26 步驟 3 的成本表、「B 移除」：移除後 A eBPF 2.17–2.23 µs、載入 0.24 s（core verifier 360,231 → 3,403 條）；真實流量 README 最後一節（SGa／SGu、SPa／SPu） | 第 9 頁（eBPF 時間，移除前同一天量的）、第 10 頁（整台，batch TRa、TRu） |
| 決策紀錄 | §25 移除的理由、§26 步驟 2–3（B 的成本、A 的最佳化、verifier 76 萬 → 3.8 萬、Pi 上 verifier 走過關掉的程式碼）、「B 移除」 | 第 11 頁 |
| A 的最佳化（12/14 加） | DECISIONS §26 步驟 3「最佳化的依據」（commit `d3cb05b` 補記）；12/14 對 12/13 session 紀錄裡的原始 `COST` 輸出：第一版 1,019 ns（手寫 522）、`perpacket` 574 → 拿掉 `proto_code` 377、最佳化後 768（手寫 523）、verifier 改寫後 812（手寫 527）；`random::both` 300 組：最大 763,353 → 250,794 → 38,483（中位數 988） | 第 10 頁補充。DECISIONS 寫「加上常數折疊、立即值、CSE 後 768 ns」，但同一段時間也加了「相同的 state 只算一次」和 core 直接讀 header，投影片和補充照實際列；原始輸出 repo 沒有存 |
| 審查 | §26「審查」：8 個問題都已修 | 第 10、13 頁補充各一句 |

## 2. 共通規則

沿用 11/23 的 `slide_implement.md` §2（只放重點、先定義再放數據、直接標 µs／packet、技術名詞英文、dataset 的 slice 帶 dataset 或 malware 名稱、配色、實線＝已實作／虛線＝還沒實作、講稿的「推論」「沒有量」「還沒查」「還沒做」要講出來）。名詞沿用 11/09、11/23 的表（packet、connection、trust、core eBPF program、feature program、definition、hook、fast path、trust map…）。

這次新增的：

| 用這個 | 意思 | 不要寫成 |
|---|---|---|
| feature spec | 使用者描述特徵的 JSON 檔（setting 是 `[[features]]` 的 `name`＋`spec`）；wnc-gw 依它建 map、產生 eBPF | 宣告式特徵、特徵檔 |
| 範例 spec | wnc-gw 附的三份 feature spec（`perpacket`、`firstn`、`timewindow`），`features init --from` 複製 | 內建 spec |
| 產生的程式（A） | wnc-gw 依 JSON 直接產生的專用 eBPF 指令，由 core eBPF program 用 tail call 接上；wnc-gw 用的是這個 | codegen、JIT |
| 通用程式（B） | 預先編好、照 JSON 轉成的指令一條一條執行的 eBPF 程式；**已移除** | 直譯器、VM |
| built-in feature | 12/12 的做法：七種範例特徵用手寫 eBPF 編進 core eBPF program，setting 是 `builtin_features`；**已移除**（第 8–11 頁以實驗出現） | 內建特徵、in-core |
| 手寫 | 第 9、11 頁：built-in feature 的 `perpacket`、`firstn`、`timewindow` | 手寫內建特徵 |
| output | built-in feature 的一個輸出（一個 map、一個 JSONL）；只在第 10 頁補充的「9 個 output」用 | 輸出 |
| feature program（分開掛） | 11/23 的做法：使用者的 eBPF 程式，各自掛在 hook 上 | 分開的程式、外掛 |
| map sharing | 兩種特徵用同一個 map，同一個值只查、只算一次；feature spec 上是「相同的 state 只算一次」 | 共用 map |
| 參考模型 | 只在測試用的 user space 程式：照 spec 一個 packet 一個 packet 算出 eBPF 應該給的記錄和 table | oracle（oracle 是拿它來比對的測試） |
| tail call | 一支 eBPF 程式跳到另一支執行，不回來；回到 core 是產生的程式再 tail call 一次 | 尾呼叫 |
| verifier | kernel 載入 eBPF 時的檢查 | 驗證器 |

- 第 10 頁三種做法的名稱固定：`feature program`、`built-in feature`、`feature spec（編譯器）`。沒有特徵的對照寫「只有 trust 轉送」（和 11/23 第 10 頁一樣）。`built-in（no map sharing）` 只在補充出現。
- slice 名稱：CIC-IDS2017 Benign、IoT-23 60-1 (Gafgyt)、CIC-IDS2017 FTP-Patator、CICIoT2023 Benign（原始資料裡是 `C17_Benign`、`S_m60`、`C17_FTP-Patator`、`I23_Benign_Final`）。
- 「省」一律寫成前者 − 後者的差（負的是前者比較省），單位 µs／packet；括號放兩輪的值或佔 9 個 output 成本的比例時要標明。
- 移除前量的數字（built-in feature、B，以及 A 在移除前量的真實流量）要標明是移除前（commit `0425683`）。

## 3. 頁序

| 頁 | 標題 | 章節 |
|---|---|---|
| 封面 | Security Gateway 專案進度 | |
| 1 | 本次進度 | |
| — | 章節頁：feature spec | ① |
| 2 | feature spec：用 JSON 描述特徵 | ① |
| 3 | feature spec 能做什麼 | ① |
| 4 | feature spec 和 feature program 的差別 | ① |
| 5 | 範例 spec | ① |
| 6 | 怎麼用 | ① |
| 7 | 在 core eBPF program 裡怎麼跑 | ① |
| — | 章節頁：效能比較 | ② |
| 8 | built-in feature 怎麼做 | ② |
| 9 | 從 built-in feature 到 feature spec | ② |
| 10 | 整台 Pi 的成本 | ② |
| 11 | 結論 | |
| Q&A | | |
| 12 | 參考資料 | |

## 4. 每頁規格

### 封面

- title：`Security Gateway 專案進度`；date：`2026-12-21`。
- 當場講：今天報告這段時間的進度。上次講到使用者自己寫 eBPF 的 feature program 算特徵；會議上的回饋是：能不能把特徵直接整合進我們自己的 eBPF、用設定開關。11/23 之後我們照這個回饋把特徵整合進 core eBPF program，測了幾種做法，最後的做法是讓使用者用 JSON 描述要什麼特徵，由 wnc-gw 自己產生 eBPF，叫 feature spec。今天講現在的架構、測過的幾種做法和效能，以及目前做到哪裡：上次的範例特徵，現在有三種能用 feature spec 做到。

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
這是現在的架構，和上次一樣，實線是做好的，虛線還沒做；這次新增的用綠底標。上次特徵這一塊只有 feature program：使用者自己寫 eBPF 程式，wnc-gw 負責載入、讀資料。這次新增的是 core eBPF program 裡面的 feature spec：使用者寫一份 JSON 描述要什麼特徵，wnc-gw 依它產生一支 eBPF 程式，由 core eBPF program 在查 trust map 之前呼叫。feature program 還在，JSON 寫不出來的特徵照上次的方式自己寫。今天分兩段：第一段是 feature spec 是什麼、怎麼用、怎麼跑；第二段是測過的幾種做法和效能，包括特徵放進 core 和分開掛的比較、feature spec 和手寫的比較。最後是結論。

**補充**
- 日期：11/23 會議提問；11/29–12/05 在 branch `incore-features` 做原型和評估（12/05 當時的結論是 CPU 量不出差別、不 merge）；12/12 重新評估後把七種範例特徵用手寫 eBPF 編進 core（built-in feature，DECISIONS §25），在 Pi 上和分開掛比較；12/13 開發者改成 feature spec（§26），當天做完參考模型與測試、通用程式（B）、產生的程式（A），量完之後移除 built-in feature 和 B（commit `d74db19`；移除前的版本 `0425683`）。12/13 寫這份講稿時兩個 commit 都還沒 push。
- 圖上為什麼沒有 built-in feature：已經移除了，第 8–11 頁以實驗和決策的身分出現。
- 綠底的意思：只標「這次新增」。綠色本來就是 eBPF 的顏色（11/23 第 1 頁的 core eBPF program、feature program 也是綠的，因為那次新增的剛好都是 eBPF），所以這次用實心的綠底白字和舊的淡綠底分開。
- feature spec 畫在 core eBPF program 的框裡：產生的程式是另一支 eBPF 程式，但只由 core eBPF program 用 tail call 呼叫，不自己掛在 hook 上（第 7 頁）。
- 11/23 之後、這次沒有投影片的修改：見講稿補充最後一節。

### 章節頁　feature spec

### 第 2 頁　feature spec：用 JSON 描述特徵


**投影片**
- 標題下一句：「不用寫 eBPF：寫一份 JSON，wnc-gw 建 map、產生 eBPF」。
- 左（約 50%）：兩個檔案框（`file-box`，定義在 `../template.typ`：外框＋上方一條灰底寫檔名，框內是檔案內容，11pt），上面的檔名是 `setting.toml`，下面的檔名是 `/etc/wnc-gw/features/per_src.json`（就是 setting 裡 `spec` 指到的檔案）；JSON 是 `wnc-gw features init --table` 的範本，拿掉 `$schema` 那行。檔名不寫成檔案內的註解：

  ```toml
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
  3. wnc-gw 依此建 map、產生 eBPF（沒有灰字；輸出寫到哪裡在第 6 頁）
- 下方：一條橫向流程圖（fletcher）：`JSON` → `wnc-gw 產生 eBPF 指令` →（載入）`產生的程式` ⇄（tail call）`core eBPF program`。JSON、wnc-gw 用 `c-stage3`，兩支 eBPF 程式用 `c-stage1`。框外不加說明。

**當場講**
上次的做法，使用者要自己寫 eBPF。feature spec 讓使用者不用寫 eBPF 也能加特徵。做法是：wnc-gw 先定義好每個欄位怎麼從 packet 取得，例如 `ip.src` 是來源 IP、`l4.dst_port` 是目的 port、`tcp.flags` 是 TCP 的 flag；使用者寫一份 JSON，選哪些欄位當 key、哪些當 value 累加。左邊這份就是一個例子：key 是來源 IP，每個來源 IP 累加 packet 數和 bytes。如果不要累加、要每個 packet 送一筆，就改寫成 `ring`。setting 裡和 feature program 一樣寫在 `[[features]]`，只是不用給 eBPF 程式，改成用 `spec` 指到這份 JSON。wnc-gw 讀了之後自己建 map、產生 eBPF。下面是怎麼跑：wnc-gw 把 JSON 直接轉成 eBPF 指令載入 kernel；core eBPF program 解析完 packet 之後，用 tail call 跳到產生的程式，它算完再跳回 core eBPF program，繼續查 trust map。中間不經過 clang 這類編譯器，指令由 wnc-gw 自己產生，所以 gateway 上不用裝工具鏈。JSON 裡能寫什麼，下一頁講。

**補充**
- JSON 裡可以寫的值：16 個 packet 欄位（`wnc-gw features sources` 列出，例如 `ip.src`、`l4.dst_port`、`tcp.flags`、`bytes.ip`、`time.ns`、`ring.seq`、`ring.drops`）、`state`（每個 key 在 packet 之間留的值：`count` 是這個 key 之前幾個 packet、`since` 是距離上一個同 key 的 packet 幾 ns；key 可以是 `"flow"`〔5-tuple，兩個方向算同一條〕）、數字、IPv4 位址、運算（四則、位元、比較、`all`／`any`／`not`、`bit_length`、`default`、`present`）和 `case`。任何一個值缺了（state 滿了、header 不完整），那一筆就不送。
- 格式沿用 11/23 講的 definition（`map`、`key`、`value`、`derived`），只是欄位多寫「值從哪裡來」；所以 definition 的衍生運算（`delta`、`mean`、`std`…）照樣可以加在 `derived`。
- 使用者不用寫的部分 wnc-gw 自己補，`wnc-gw features check` 會列出補了什麼：欄位的型別和長度、ring 4 MiB（沒寫 `ring.drops` 時自動加一欄 `drops`）、table 65,536 筆、per-CPU、value `u64`、state 65,536 筆、map 名稱。
- 怎麼開始寫：`wnc-gw features init <檔案> --ring|--table|--from <範例 spec>` 寫一份可以直接用的起始檔，旁邊放 JSON Schema（第 6 頁）。投影片上的 JSON 就是 `--table` 的範本（拿掉 `$schema` 那行）；`per_src` 是為了投影片取的名稱。
- 下面的流程圖、上限、接法：第 7 頁。
- 被問「為什麼不在 gateway 上編譯」（`research/literature/ebpf-codegen/SYNTHESIS.md`）：在目標機器上產生原始碼、用 clang／LLVM 編是 BCC 和 Cilium 的做法，Cilium v1.20 的映像裡 clang 85 MB、llc 40 MB，Cilium 正在拿掉執行時編譯（PR #50467，12/13 還沒合併），Calico 2020 年把 clang 從映像拿掉；libpcap、Cloudflare cbpfc（為了拿掉 clang 改成直接產生 eBPF）是直接產生指令。wnc-gw 選直接產生：Pi／OpenWrt 上不放編譯器、改 JSON 就生效、不連 GPL 的東西。
- 開發者定的格式原則（DECISIONS §26 決定）：沿用 `[[features]]` 的 definition、不另起一套；模式決定的東西框架自己補；提供 JSON Schema 和填好固定部分的起始檔；不另外支援在 setting 直接寫範例特徵名稱的寫法（「這都可以寫在 spec 裡面，不要讓程式太複雜」）。

### 第 3 頁　feature spec 能做什麼

**投影片**
- 一張表（兩欄：類別｜內容），六列，頁面上不用括號：
  - 輸出方式：`ring`：每個 packet 一筆　`table`：依 key 累加
  - packet 欄位：16 個：`ip.src`、`l4.dst_port`、`tcp.flags`、`bytes.ip`、`time.ns`…
  - 跨 packet 的 state：`count`：同 key 之前有幾個 packet　`since`：距離上一個同 key 的 packet 多久（key 的三種寫法口頭講）
  - eBPF 運算：`add`、`sub`、`mul`、`div`、`bit_and`、`bit_or`、`shl`、`shr`／`eq`、`ne`、`lt`、`le`、`gt`、`ge`、`all`、`any`、`not`／`bit_length`、`default`、`present`、`case`（三行，名稱一律英文）
  - 條件、分組：`when`：符合才算　`group`：一個 packet 更新好幾組
  - user space 運算：`derived`：`add`、`sub`、`mul`、`div`、`mean`、`var`、`std`／`delta`、`rate`、`scale`、`bucket`、`percentile`、`enum`（兩行）
- 表下一行灰字：「查欄位：`wnc-gw features sources`　格式：JSON Schema」。

**當場講**
這頁是 JSON 裡能寫什麼。第一，輸出方式二選一：`ring` 是每個 packet 送一筆，`table` 是依 key 累加。第二，值的原料是 wnc-gw 定義好的 16 個 packet 欄位，像來源 IP、port、TCP flags、原始的 header bytes、時間，全部可以用 `wnc-gw features sources` 列出來。第三是 state，也就是 packet 之間要記住的值：`count` 是這個 key 之前有幾個 packet，`since` 是距離上一個同 key 的 packet 多久；key 可以是一條 connection、任何欄位，或全部共用一個。第四是運算，在 eBPF 裡每個 packet 算：四則、位元、比較、邏輯，還有多條件選值的 `case`。第五，`when` 決定這個 packet 要不要算，`group` 讓一個 packet 同時更新好幾組。最後是 derived，在 user space 讀出來之後算，平均、標準差、速率、差值、百分位數這些，共 13 種。要注意上一頁 JSON 裡的 `"add"` 是累加進 table，和運算的 `add`（同一個 packet 的兩個值相加）不一樣。例如要每條 connection 的前 5 個 packet，就用 state `count` 加上「小於 5」。這些名稱不用背：欄位用下面的 `features sources` 查，格式有一份 JSON Schema，編輯器靠它自動完成、標出打錯的名稱。

**補充**
- 來源：16 個欄位是 `src/features/spec.rs` 的 `SOURCES`（`wnc-gw features sources` 的輸出，12/14 用 12/13 編的 debug 版跑過）；eBPF 運算是同一檔的 `OPS`（20 個）加 `case`；derived 是 `src/features/definition.rs` 的 `FileDerived`（13 種：`add`、`sub`、`mul`、`div`、`mean`、`var`、`std`、`delta`、`rate`、`scale`、`bucket`、`percentile`、`enum`）；state 的種類是 `StateKind`（`count`、`since`）。
- `wnc-gw features init <檔案> --from <範例>` 做的事（`src/cli/features.rs` 的 `init`，12/14 實際跑過）：
  1. 寫出 `<檔案>`：範例 spec 的內容，第一行加 `"$schema": "feature_spec.schema.json"`，拿掉 `map`（改用新 feature 的名稱）；寫之前先檢查能不能解析。
  2. 同一個資料夾還沒有 `feature_spec.schema.json` 時寫一份（約 36 KB，編輯器用它自動完成、標錯）。
  3. 印出三行：`wrote per_src.json`、`wrote feature_spec.schema.json (the spec's "$schema": editors use it to complete and check the file)`、`check it with: wnc-gw features check per_src.json`。
  - 檔案已經存在時不覆蓋，直接報錯（`create_new`）。範例名稱打錯時列出可用的：`perpacket`、`firstn`、`timewindow`。`--ring`、`--table`、`--from` 一定要給一個，前兩個是空白起始檔。
- 三份範例用到的（讀 `spec_examples/*.json`）：`perpacket` 欄位 `ip.src`、`ip.proto`、`ip.total_len`、`tcp.flags`、`time.ns`、`skb.tstamp`，state `seq`（count）、`src_gap`（since，key `ip.src`），運算 `case`、`all`、`eq`、`bit_and`、`default`，derived `scale`、`enum`；`firstn` 欄位 `ip.src`／`dst`、`ip.proto`、`ip.hdr_len`、`l4.*`、`bytes.ip`、`ring.drops`，state `index`（count，key `flow`，`when` `l4.present`），運算 `all`、`any`、`ge`、`lt`、`ne`；`timewindow` 欄位 `ip.src`／`dst`、`ip.total_len`、`l4.src_port`／`dst_port`，state `src_gap`（和 `perpacket` 共用），`group` 6 組，運算 `bit_length`、`div`、`present`，derived `delta`。
- `"ring": {}`、`"table": {...}`：大括號裡是設定，不寫就用預設。`ring` 只有 `size`（預設 4 MiB）；`table` 有 `entries`（預設 65,536，最多 2^24）和 `per_cpu`（預設 true）。`timewindow` 寫 131,072 是沿用 11/23 手寫範例的大小；範例裡的 `map` 名稱也是為了和手寫的定義檔比對，`features init --from` 複製時會拿掉 `map`（改用新的 feature 名稱）。
- 寫不出的（第 5 頁）：除了機制，還缺欄位：TTL、整個 frame 的長度（CICIoT2023 的 `window`）、TCP window（CICFlowMeter 的 `Init_Win_bytes`）。TTL 和 TCP window 在 `bytes.ip`、`bytes.l4` 裡，但沒有取出某個 byte 的運算，只能整段輸出。欄位都是 IPv4 的。table 只能累加，沒有 min／max。

### 第 4 頁　feature spec 和 feature program 的差別

**投影片**
- 一張表（三欄：｜feature program｜feature spec）：需要的檔案、JSON 內容、setting 欄位、執行位置、map 種類、可計算的特徵、到期刪除（feature program「有：`expire`」、feature spec「還沒做」）、共同功能（跨兩欄：derived 13 種、輸出 `features/<name>.jsonl`、`features test`）。
- 表下不放文字（原本的「上一頁寫得出 → feature spec；寫不出 → feature program」12/15 已從 `main.typ` 刪掉，選法口頭講）。

**當場講**
feature program 還在，所以這頁比兩者差在哪。feature program 是使用者自己寫 eBPF，JSON 定義檔只描述 map 裡每個欄位的型別和順序，值怎麼算全在使用者的程式裡；要自己選掛在 XDP、TC ingress 或 TC egress。feature spec 只有 JSON，多寫的是「值從哪裡來」，型別可以不寫，由 wnc-gw 補；它在 core eBPF program 裡、查 trust map 之前算，不用選掛在哪。feature program 的彈性比較大，eBPF 做得到的都可以，例如 TCP 狀態機、connection 結束的規則，也有到期刪除，就是 map 裡過期的 entry 輸出之後自動刪掉；feature spec 只能用上一頁的欄位、state 和運算來組合，到期刪除目前還沒做。兩者讀出來之後的處理一樣：13 種 derived、每個特徵一個 JSONL 檔、都能用 `features test` 拿 pcap 試跑。所以選法是：上一頁的表寫得出來就用 feature spec，寫不出來才寫 feature program。下一頁看範例特徵裡哪些已經能用 spec 寫。

**補充**
- 來源：`security_gateway/README.md` 的 `[[features]]` 段（hook、支援的 map、`expire`）和 feature spec 段（setting 寫 `program`、`entry`、`definition`、`hook`、`xdp_mode` 是 C004）；spec 的 map 是 `gw-ebpf/src/features/spec_tail.rs` 預先宣告的 `HashMap`、`PerCpuHashMap`、`RingBuf`；spec 的格式沒有 `expire`（`src/features/spec*` 找不到；12/15 在 spec 裡寫 `expire`，`features check` 報 ``unknown field `expire` ``）。
- feature spec 的到期刪除還沒做，不是做不到：`table` 現在的設定只有 `entries`（預設 65,536）、`per_cpu`，加上 `overflow`（放不下的更新記在固定的 key）；entry 在 `wnc-gw run` 執行期間不會刪，滿了之後新的 key 進不來、舊的照常累加。讀出到期的並刪掉的程式（`take_expired`）已經有；缺的是 spec 能寫出到期時間，`table` 的 value 只能累加，不能覆寫成最新值（讀程式的判斷，**還沒做**）。
- feature program 的 `tc-ingress` 看不到 trusted packet、`tc-egress` 看不到被 drop 的 packet（第 7 頁補充）。feature spec 在查 trust map 之前，兩種都看得到。
- 兩者可以同時用：setting 裡好幾個 `[[features]]`，有的寫 `program`、有的寫 `spec`。

### 第 5 頁　範例 spec

**投影片**
- 標題下一句：「上次的範例特徵，feature spec 目前做到前三種」。
- 一張表（三欄：範例｜對應的系統｜feature spec），表下不放文字：

  | 範例 | 對應的系統 | feature spec |
  |---|---|---|
  | `perpacket` | Whisper（每個 packet 一筆） | 已完成 |
  | `firstn` | nPrint（每條 connection 前 5 個 packet） | 已完成 |
  | `timewindow` | host aggregation（每個來源 IP 的計數） | 已完成 |
  | `ladder` | NetBeacon（第 2^k 個 packet） | 未實作 |
  | `window` | CICIoT2023 的 39 個特徵（每 10 個 packet） | 未實作 |
  | `flowend` | CICFlowMeter 的 76 個特徵（CIC-IDS2017） | 未實作 |
  | `connend` | Zeek `conn.log`（IoT-23） | 未實作 |

**當場講**
11/23 我們為主流 AI 用的特徵各寫了一支範例 feature program。上次分成六種，其中 connection 結束才算的有 CICFlowMeter 和 Zeek 兩支，所以一共七支。feature spec 目前做到前三種，放在 wnc-gw 裡當範例：`perpacket` 是 Whisper 用的，每個 packet 送一筆；`firstn` 是 nPrint 用的，每條 connection 前 5 個 packet 的 header；`timewindow` 是每個來源 IP 的計數，依目的地、port、packet 大小、間隔分組。使用者可以複製一份範例，照自己的需要刪欄位、改條件，刪掉的欄位和 state 就不會算；怎麼複製下一頁講。後面四種，NetBeacon、CICIoT2023、CICFlowMeter、Zeek 的 `conn.log`，feature spec 還沒實作，因為它們要的機制還沒有，例如 connection 什麼時候算結束、TCP 的狀態機。

**補充**
- 三份範例 spec 對不對：移除之前，三份範例 spec 由參考模型算出的記錄和手寫的 built-in feature 逐筆相同；手寫的 built-in feature 又和 11/23 的範例 feature program 逐筆相同（Docker、同一個 pcap；時間相關的欄位每次跑都不同，不比）。範例 feature program 和官方工具的對齊是 11/23 報告過的。所以「範例 spec 和官方工具對齊」是把這三段接起來的**推論**，範例 spec 本身沒有直接對過官方 CSV。
- 和官方工具的對齊（範例 feature program，Docker，11/21–12/06）：CICFlowMeter 76 個特徵 73 個在三個片段都 ≥ 99.9% 相同（對不上的 3 個是 header 長度類，官方 CSV 對 UDP 用了前一個 TCP packet 的 header 長度）；Zeek `conn.log` 10 個欄位 ≥ 99.98%（6 個 IoT-23 scenario）；CICIoT2023 39 欄裡 37 欄完全相同，`Rate`、`IAT` 的差距在 float64 的精度以內。出處 `tests/features/examples/{flowend,connend,window}/README.md`。
- 每種算的是什麼（11/23 第 9 頁）：Whisper 每個 packet 的 length、protocol、IAT；nPrint 前 5 個 packet 的 header bytes；NetBeacon 第 2、4、8… 個 packet 的 length mean／variance、histogram；host aggregation 每個 host 的 IP、port、length 計數。`timewindow` 的範例 spec 分成 total、dst、sport、dport、len、gap 六組；`table` 多久讀一次由 setting 的 `interval` 決定（預設 1 秒）。
- 後面四種現在怎麼用（被問到再講）：11/23 的範例 feature program 還在，照上次的方式掛在 `[[features]]`。
- 後面四種缺的機制（DECISIONS §26「還沒做」）：第 2^k 個才送、全部 packet 共用一個窗、每個方向各自的 state、connection 結束的規則、TCP 狀態機，以及一份 spec 帶好幾個 output（例如 `flowend` 的 ended／open／lost 共用一份 state）。這四種的範例 feature program 在 `tests/features/examples/{ladder,window,flowend,connend}/`，掛法照 11/23（`program`＋`definition`＋`hook`）。
- 範例特徵本來就沒有的：entropy、衰減統計（Kitsune）、payload／應用層欄位（TLS SNI、DNS、HTTP）。entropy 是 12/06 決定先不做（常用的 dataset 都沒有）；衰減統計每個 packet 要算 2^(−λΔt)，eBPF 沒有浮點；payload 目前靠 Suricata 的 EVE。出處 `research/literature/ai-features/SYNTHESIS.md`。
- `firstn` 的 N＝5 在範例 spec 裡是 `when` 的條件（`index < 5`），使用者可以直接改。

### 第 6 頁　怎麼用

**投影片**
- 上方（整列）：五步（編號，每步一行＋一行灰字）；不放 `setting.toml` 的檔案框（第 2 頁有）：
  1. `wnc-gw features init <檔案> --from perpacket`：寫起始檔和 JSON Schema
  2. `wnc-gw features check <檔案>`：檢查，列出 wnc-gw 補了什麼
  3. 在 `setting.toml` 加 `[[features]]`：`name`、`spec`，同第 2 頁
  4. `wnc-gw features test perpacket <pcap>`：用 pcap 試跑
  5. `wnc-gw run`：寫到 `/var/log/wnc-gw/features/perpacket.jsonl`
- 下方（整列）：一筆輸出（code block，小字，兩行），上面一行小字「`perpacket` 的一筆（CIC-IDS2017 Benign）」：

  ```json
  {"ts_ms":1797062006770,"feature":"perpacket","saddr":"192.33.31.192","total_len":78,"proto":6,"tcp_flags":24,"proto_code":1000,"seq":1,"ts_ns":17383007373078,"ipd_ns":8790,"skb_tstamp":0,"drops":0,"ipd_s":8.79e-6,"proto_name":"tcp"}
  ```

**當場講**
實際操作是五步，用 `perpacket` 當例子。第一步，JSON 不用從零開始寫：`features init` 加 `--from perpacket` 會複製一份範例，旁邊放一份 JSON Schema；想從空白開始就用 `--ring` 或 `--table`。改成自己要的之後，第二步 `features check` 檢查寫得對不對，並列出 wnc-gw 自己補了什麼，例如 map 多大、每個欄位的型別。第三步，在 `setting.toml` 加一個 `[[features]]`，寫名稱和 JSON 的路徑，和第 2 頁看到的一樣。第四步 `features test` 用名稱從 setting 找到這個特徵，拿一個 pcap 試跑，看算出來的值，這時候還沒有掛到網路 port 上。第五步 `wnc-gw run` 正式跑，每個特徵寫成一個 JSONL 檔，一行一筆，和 feature program 的輸出一樣。下面是 `perpacket` 的一筆：來源 IP、packet 長度、protocol、TCP flags、序號，以及距離同一個來源 IP 上一個 packet 的時間。

**補充**
- `table` 的讀取間隔寫在同一個 `[[features]]` 的 `interval`（秒，預設 1）。
- 寫 `spec` 的時候不寫 `program`、`entry`、`definition`、`hook`、`xdp_mode`（寫了是 C004）；名稱不能重複（C002）。
- `wnc-gw doctor` 也會讀每個 spec、印出補完的結果，並像 run 一樣把全部 spec 一起產生一次指令（印出指令數）；spec 檔也列進「非 root 能不能改」的檢查。
- `features test`：只產生這一份，載入 core eBPF program 和產生的程式（不掛上），把 pcap 的每個 packet 用 `BPF_PROG_TEST_RUN` 跑一次，輸出印在 stdout。要 CAP_BPF。時間欄位用的是試跑當下 kernel 的時間，不是 pcap 裡的時間。
- JSONL 那一筆的出處：`~/datasets/feature_align/builtin/perpacket.C17_Benign.perpacket.builtin.jsonl` 第 2 行，是移除前在 Docker 用 `features test` 跑 built-in feature 的 `perpacket` 的輸出。範例 spec 的 `perpacket` 和它的欄位排列、值逐筆相同（參考模型；`ts_ns`、`ipd_ns` 這類時間欄位每次跑都不同），所以格式就是這樣；**這一筆本身不是 spec 跑出來的**。`ts_ms`、`feature` 是 wnc-gw 加的，`drops` 是 ring 塞不下的筆數，`ipd_s`、`proto_name` 是 `derived` 算的。
- 設定裡還寫 `builtin_features` 時，讀設定就報錯，並說明改用 feature spec 或範例 feature program。

### 第 7 頁　在 core eBPF program 裡怎麼跑

**投影片**
- 上半：一條橫向流程圖（fletcher，`c-stage1`）：

  `packet` → `core eBPF program（解析 header）` →（tail call）`產生的程式（feature spec）` →（tail call）`core eBPF program（查 trust map）` → 分兩路：`fast path（redirect）`／`交回 kernel`

  框外不加說明。
- 下半三步（編號，順著流程圖的三個框）：
  1. 解析 header：core eBPF program 先解析，結果交給產生的程式
  2. 算特徵：所有 spec 產生成一支程式，相同的 state 只算一次
  3. 查 trust map：算完特徵才查，所以 trusted packet 也算得到

**當場講**
這頁是一個 packet 進來之後怎麼跑，分三步。第一步，core eBPF program 先解析 header，把結果放在 packet 附帶的暫存空間，用 tail call 跳到產生的程式；tail call 就是一支 eBPF 程式跳到另一支繼續執行，不用重新編譯 core 就能接進去。第二步，產生的程式算特徵。不管使用者寫了幾份 spec，都產生成同一支程式，所以好幾份 spec 需要同一個值的時候只算一次，例如 `perpacket` 和 `timewindow` 都要同一個來源 IP 上一個 packet 的時間，就只存一份、只查一次。分開的 feature program 各跑各的，每支都要自己查一次。第三步，算完再用 tail call 跳到 core eBPF program 的後半段，查 trust map，決定走 fast path 還是交回 kernel。因為先算特徵才查 trust map，trusted packet 和之後會被 drop 的 packet 都算得到；現在的做法是每個 IPv4 packet 都算，trusted 的也算；IPv6 和帶 VLAN tag 的目前不算。和上次比，使用者不用選 hook，它跟著 core eBPF program 掛在兩個 port 的 TCX ingress；沒有寫 spec 的時候，載入的 core eBPF program 和之前一樣，不付任何成本。

**補充**
- 接法：有 spec 時載入的那份 core 多一個入口（core 的其餘部分）和一個 program array；core 先把解析結果放進 `__sk_buff.cb`（IPv4 header 沒有 option 時直接讀 packet），tail call 產生的程式，它最後 tail call 回 core。為什麼不用 freplace：freplace 要 kernel 的 vmlinux BTF，Pi 的 kernel 沒有。
- 交給產生的程式的解析結果只給它用；core 後半段查 trust map 前會自己再讀一次 header（`gw-ebpf/src/main.rs` 的 `fast_path`），所以投影片不寫「只解析一次」。
- 「和之前相同」：沒有 spec 時載入的 core，筆電上 verifier 處理 1,323 條、JIT 後 3,101 bytes，和加特徵之前相同（DECISIONS §26「B 移除」）。有 spec 的那份只多了交接和第二個入口。
- 「相同的 state」的條件：種類、key、條件、大小都一樣，而且不讀別的 state；這種 state 放在所有 spec 之前算一次、共用一個 map。這是第 10 頁補充 map sharing 在 feature spec 上的版本；built-in feature 的另一種 map sharing（`firstn`＋`ladder` 共用 packet 計數）在 spec 上沒有，因為 `ladder` 還不是 spec。
- 輸出用 core eBPF program 裡預先宣告的通用 map：state 8 個、ring 4 個、table 4 個（shared 和 per-CPU 各一份），沒用到的建成最小；key、value 的大小在載入前改寫進 ELF 的 map 定義。上限：ring、table 的 spec 各 4 份；有 key 的 state 8 個、沒有 key 的 8 個；一筆記錄最多 16 個欄位、512 bytes；table 的 key、value 各最多 8 個欄位、64 bytes；全部 spec 合起來 1,023 條中間指令；`entries` 最多 2^24、ring 最多 2^30。超過時 `features check`、doctor 會說明。
- 帶 spec 的 core 掛不上時（例如記憶體不夠建 map），run 記 ERROR G011，改掛沒有 spec 的 core，trust 照常。這條退路沒有測試觸發得到，是讀程式確認的。
- 被問「為什麼不像上次一樣分開掛」（原本的一頁，這次不放投影片）：feature program 掛在哪個 hook 都有缺點。`xdp` 什麼都看得到，但 Pi 4 的兩個 port 都沒有 native XDP（`bcmgenet` 和 USB 網卡都沒有；generic XDP 會關掉那個 port 的 GRO）。`tc-ingress` 排在 core eBPF program 後面，看不到 trusted packet（已經被 redirect）；排在前面，它的回傳值可以繞過 core eBPF program（TCX 上回傳 `TCX_PASS`／`TCX_DROP`／`TCX_REDIRECT` 時後面的程式不會執行，只有 `TCX_NEXT` 才交給下一支；wnc-gw 現在不檢查 feature program 的回傳值和 helper，note.md §7 O1）。`tc-egress` 看不到被 drop 的 packet，也會看到 gateway 自己送出的 packet（SSH、之後上傳 cloud 的流量，note.md §7 O5）。另外每支程式各自的 map，同一個值算好幾次。
- 被問「放在 fast path 前面，不是讓 trusted packet 變慢嗎」：是，現在 trusted packet 也付特徵的成本，和分開掛在 `tc-egress` 一樣（那邊也是每個 packet 都算）。只算沒被 trust 的 packet 是下一步（第 11 頁）。

### 章節頁　效能比較

### 第 8 頁　built-in feature 怎麼做

**投影片**
- 標題下一句：「依 11/23 會議的建議：特徵都寫進 core，再依設定做最佳化」。
- 橫向三個檔案框（`file-box`，11pt），中間兩個箭頭：
  - `setting.toml`：`builtin_features = ["perpacket", "firstn"]`
  - 箭頭「開關寫成常數」
  - `core eBPF program：載入前`：七行 `if (1) perpacket();`、`if (1) firstn();`、`if (0) ladder();`…`if (0) connend();`，最後 `check_trust_map();`（示意，不是真的原始碼）
  - 箭頭「verifier 刪掉沒開的」
  - `載入後`：只剩 `perpacket();`、`firstn();`、`check_trust_map();`
- 下面三步（編號）：
  1. 七種特徵用手寫 eBPF，和 core 一起編好，每種一個開關
  2. 載入前，wnc-gw 依設定把開關寫成常數，沒開的 map 縮到最小
  3. 載入時，kernel 的 verifier 刪掉不會執行的程式碼

**當場講**
把特徵放進 core，我們前後試了三種做法，這頁先講第一種，built-in feature。它來自 11/23 會議的建議：為什麼不把特徵的 eBPF 完整寫在 core 裡，再根據設定要的資料做最佳化。所以我們把上次的七支範例都用手寫 eBPF 編進 core eBPF program，每一種前面放一個開關。使用者在設定檔列出要哪幾種，例如左邊只要 `perpacket` 和 `firstn`。wnc-gw 在載入之前，把這些開關寫成固定的常數，要的是 1，不要的是 0。載入的時候，kernel 的 verifier 會檢查整支程式，它看到 `if (0)` 就知道那一段永遠不會執行，直接把那段程式碼刪掉。所以右邊真正載入的程式只剩下有開的特徵。這和一般編譯器刪掉不會執行的程式碼是同一個道理，只是做的人是 kernel。verifier 只會刪程式碼，map 不會跟著變小，所以沒開的特徵的 map 由 wnc-gw 另外縮到最小。這個做法很快，但是 `if` 只能刪掉事先寫好的東西，不能改、也不能加。例如 `firstn` 的「前 5 個 packet」寫死在程式裡，想改成前 10 個就要改 core、重新編譯。所以我們後來換了做法，下一頁講。

**補充**
- 來源：DECISIONS §25（12/12 的設計和當時的紀錄，12/13 移除）；最後的版本在 commit `0425683`（`gw-ebpf/src/features/mod.rs` 的 `FEAT_*`、`src/features/builtin.rs` 的 `object_options`）；11/23 會議的問題是使用者當天轉述的：「為什麼不把 eBPF 的程式寫完整放在 core 裡面，然後根據 JSON 定義要的資料做最佳化」。投影片上的程式碼是示意：實際是 Rust，開關是 `.rodata` 的 `u32`，載入前用 aya 寫入。
- 沒開的特徵真的不花時間嗎：有量。11/29 的原型（branch `incore-features` 的 E1）全部關掉時，Pi 上每個 packet 比原本的 core 多 16–48 ns；12/12 的正式版，有特徵的 core 全關比只有 core 多 17–19 ns（root）。只給 CAP_BPF 也一樣會刪。一種都沒列時載入的是另一份沒有特徵的 core，和之前完全相同。
- map：不縮的話不論開哪些都建 195 MB（Pi 記憶體的 4.9%），縮小後全關 5.9 MB（11/29 原型的 E5）。
- 開關為什麼寫成常數、不放在 map 裡：放 map 的版本載入後還能改，但是 verifier 不知道值、不能刪程式碼；真實流量下每個 packet 多 0.17–0.31 µs（同一個原型）。
- 設定列的是 output（12 個，例如 `flowend_ended`、`flowend_open`），不是特徵；同一種特徵只要有一個 output 用到就打開。
- 特徵之間共用 map：`perpacket` 和 `timewindow` 共用「上一個 packet 的時間」，`firstn` 用 `ladder` 的 packet 計數，同一個值只查一次。feature spec 沿用前一種（「相同的 state 只算一次」，第 7 頁）。
- 對不對：12 個 output 和 11/23 的範例 feature program 逐筆相同（Docker、同一個 pcap，時間相關的欄位不比；`tests/features/builtin/README.md`）。

### 第 9 頁　從 built-in feature 到 feature spec

**投影片**
- 標題下一句：「`if` 只能刪掉寫好的特徵，不能改內容，所以改用 JSON 描述」。
- 一張表（五欄：編號｜做法｜怎麼跑｜改特徵內容｜eBPF 每個 packet），照嘗試的順序，最後一列粗體：

  | | 做法 | 怎麼跑 | 改特徵內容 | eBPF 每個 packet |
  |---|---|---|---|---|
  | 1 | built-in feature | 事先編好，用 `if` 刪掉沒開的 | 改 core、重新編譯 | 2.3 µs |
  | 2 | feature spec：通用程式 | 事先編好，逐條執行 JSON 內容 | 改 JSON | 11.7 µs |
  | 3 | feature spec：編譯器 | 依 JSON 產生專用的 eBPF 指令 | 改 JSON | 2.3 µs |

- 表下小字：「`perpacket`＋`firstn`＋`timewindow`，只算 eBPF 程式本身的時間」。
- 粗體一句：「採用編譯器：改 JSON 就好，速度和手寫一樣」。

**當場講**
這頁是我們的三次嘗試。第一次就是剛剛的 built-in feature，問題是內容改不了，而且一開就是整種，例如 `flowend`，就是 CICFlowMeter 那種，一開就是 78 個累加欄位，只要其中幾個也會全部算。我們是框架，希望使用者要什麼就算什麼，所以改成前面講的 feature spec，內容由 JSON 決定。接下來的問題是 JSON 怎麼變成 eBPF，我們做了兩種來比。第二次嘗試是通用程式：事先編好一支 eBPF 程式，執行的時候照著 JSON 的內容一條一條做。彈性夠了，結果也正確，但是每一條都要多付一次解讀的成本，同樣三種特徵，eBPF 每個 packet 要 11.7 µs，是手寫的 5 倍。第三次是編譯器，它就在 wnc-gw 裡面，不是 clang：wnc-gw 先依 JSON 產生這份 spec 專用的 eBPF 指令，再載入 kernel，JSON 沒寫到的根本不會產生。每個 packet 是 2.3 µs，和手寫的一樣。所以最後採用編譯器，彈性和速度都有，前兩種都移除了。這裡的時間只算 eBPF 程式本身，整台 gateway 的成本下一頁看。

**補充**
- 表上的時間（DECISIONS §26 步驟 3）：`BPF_PROG_TEST_RUN` 重複跑同一個沒被 trust 的 TCP packet，Pi 4、鎖 1000 MHz、只給 CAP_BPF，移除前同一天兩輪：手寫 2.43／2.26、通用程式 11.6／11.7、編譯器 2.33／2.20 µs，表上是兩輪平均。移除後編譯器的版本是 2.17–2.23 µs。
- 投影片上的「通用程式」在文件裡叫 B，「編譯器」叫 A（補充裡第 10、11 頁的 A、B 就是這兩個）。
- 「78 個累加欄位」：DECISIONS §26 的決定，`flowend_ended` 一個 output。「前 5 個寫死」：commit `0425683` 的 `gw-ebpf/src/features/firstn.rs`，`const N: u32 = 5;`。
- 被問「`if` 不能切細一點嗎」：可以，例如每組欄位一個開關，12/13 討論過、**沒有做**。但是切得再細也只能刪掉寫好的，參數和新的組合還是要先寫進 core；開關變多，verifier 要檢查的路徑和要測的組合也變多。
- 兩種跑法的順序：一開始就定了先做通用程式、再做編譯器，用同一套測試比較（DECISIONS §26「先 B 再 A」），不是做完通用程式才想到編譯器。通用程式的輸出和參考模型逐筆相同，不採用只是因為慢。
- 為什麼不在 gateway 上用 clang 編：要在 Pi 上放上百 MB 的工具鏈；BCC、早期的 Cilium 這樣做，後來都往預先編好的方向走。直接產生指令是 libpcap、Cloudflare cbpfc 的做法（`research/literature/ebpf-codegen/SYNTHESIS.md`）。這個做法我們只評估過，**沒有實作來量**。
- 移除的理由（§25 開頭）：整組開關和「依使用者要的欄位剪枝」衝突；三種已經能寫成 spec，另外四種可以用範例 feature program。commit `d74db19`。

### 第 10 頁　整台 Pi 的成本

**投影片**
- 標題下一句：「同樣三種特徵、同一段流量：每個 packet 多花多少 CPU」。
- 圖例：■ 藍 `#3a6ea5` feature program（11/23 的做法）　■ 綠 `c-stage1` built-in feature　■ 紫 `#7c3aed` feature spec（編譯器）。
- 一張直條圖（`colchart`，y 軸 µs／packet，0–60），6 組，每組三根，組上方標 feature spec 比 feature program 的百分比：

  | 情境（20 kpps） | feature program | built-in | feature spec | 標註 |
  |---|---|---|---|---|
  | 有 trust `bridge` CIC-IDS2017 Benign | 35.05 | 33.70 | 34.94 | 0% |
  | 有 trust `bridge` IoT-23 60-1 | 15.94 | 13.29 | 13.69 | −14% |
  | 有 trust `routed` CIC-IDS2017 Benign | 34.69 | 33.99 | 34.92 | +1% |
  | 有 trust `routed` IoT-23 60-1 | 16.49 | 15.54 | 16.47 | 0% |
  | 沒有 trust `bridge` CIC-IDS2017 Benign | 48.83 | 48.53 | 49.55 | +1% |
  | 沒有 trust `routed` CIC-IDS2017 Benign | 47.14 | 40.83 | 42.61 | −10% |

- 圖下小字：「百分比：feature spec 比 feature program；環境同 11/23（Pi 4）、20 kpps、2 輪平均；已扣掉只有 trust 轉送的 CPU」。
- 粗體一句：「feature spec 不用寫 eBPF，成本和 feature program 差不多」。

**當場講**
這頁看整台 Pi 的成本，比上次的 feature program、built-in feature，和現在的 feature spec。實驗環境和上次一樣，是 Pi 4。三邊算的是同樣三種特徵：`perpacket`、`firstn`、`timewindow`，送同一段流量、同樣的速率。藍色是上次的做法，三支 feature program 分開掛在 TC egress；綠色是剛剛講的 built-in，手寫在 core 裡；紫色是現在的 feature spec，由編譯器產生。長條是整台 Pi 算這三種特徵，每個 packet 多花的 CPU 時間，已經扣掉只做 trust 轉送的部分，愈矮愈省。它包含 eBPF、kernel，還有 wnc-gw 讀資料、寫檔，所以是實際要付的成本。左邊四組是 packet 全部 trusted，走 fast path；右邊兩組是都沒有 trust，每個 packet 都送 Suricata 檢查。上面的百分比是紫色比藍色：六組裡有四組只差 1% 左右，三根幾乎一樣高；另外兩組 feature spec 省 14% 和 10%，其中 14% 那組兩輪的差距比較大，我們只當作沒有比較貴。10% 那組是 `routed`、沒有 trust，之前用九個輸出拆開量過，主要是因為特徵在 ingress 算比在 egress 算便宜，而放進 core 才能在 ingress 又看得到每個 packet；這次的三種特徵**沒有拆開量**，**推論**是同一個原因。綠色每一組都最矮，feature spec 比它多 0.4 到 1.8 µs，多在哪裡**沒有拆開量**，但是換到改 JSON 就能改特徵。所以結論是：使用者不用寫 eBPF，成本和自己寫 feature program 差不多。

**補充**
- 圖上的值：batch TRa（有 trust）、TRu（沒有 trust），2026-12-15 14:53–17:03 UTC，`~/datasets/throughput/builtin/`；`python3 -I tests/features/builtin/pi/spec_batch.py <kvl> [--all]` 印出，存在 `analysis/TRa.md`、`TRu.md`。四組（只有 trust 轉送、feature program、built-in、feature spec）用同一個執行檔（commit `0425683`，最後一個三種做法都有的版本），同一批、順序隨機、各 2 輪。243 個點都沒有降頻、沒有 swap、時脈 1000 MHz。移除 built-in 之後的版本整台 CPU **沒有重新量**（產生的程式沒變、core 少了關著的程式碼）。
- 長條的算法：整台 Pi 四個 core 的 `/proc/schedstat` 執行時間 ÷ packet 數，減掉同一輪的「只有 trust 轉送」（20 kpps：有 trust 39.6／15.3／41.3／16.1，沒有 trust 85.6／78.8 µs）。百分比是 (feature spec − feature program) ÷ feature program。
- 兩輪各自的差（feature spec − feature program，20 kpps，順序同上表）：−0.59／+0.36、−3.89／−0.60、+0.30／+0.15、0.00／−0.05、+1.76／−0.31、−3.91／−5.17 µs。−14% 那組 feature spec 兩輪是 12.2 和 15.2，雜訊大，**不能單獨當證據**。
- 其他速率（feature spec − feature program，2 輪平均）：有 trust 50 kpps +0.0／−0.6／+0.5／−2.3，IoT-23 80、100 kpps `bridge` −0.4／−0.2、`routed` −0.1／−0.0；沒有 trust 5／10 kpps `bridge` −4.1／−0.2、`routed` −8.5／−6.3。
- feature spec − built-in（2 輪平均）：有 trust −0.9…+2.8，沒有 trust −0.3…+3.9，20 kpps 六組 +0.4…+1.8 µs。12/13 那一批（SGa、SGu）是 −2.7…+2.2 和 +0.3…+2.0，同一個大小。只看 eBPF 程式本身兩者相同（第 9 頁），整台多出來的部分在哪裡**沒有拆開量**。
- built-in 比 feature program 省的比例（20 kpps，順序同上表）：4／17／2／6／1／13%。
- 容量（丟 ≤ 0.1% 的最高速率，kpps，兩輪；feature program／built-in／feature spec）：`bridge` CIC-IDS2017 50·50／50·50／50·50、`bridge` IoT-23 100·100／120·120／100·100、`routed` CIC-IDS2017 50·80／80·80／50·80、`routed` IoT-23 三種都是 100·100。feature spec 和 feature program 相同。
- 「在 ingress 算比在 egress 算便宜」的依據是 9 個 output 那次的拆解（下面「沒有 trust」），這三種特徵**沒有拆開量**。
- `routed` 沒有 trust 時每個點都固定少收約 375 個 packet，各做法都一樣、和特徵無關，照樣列出；原因**還沒查**。

**feature spec 和手寫、通用程式的比較（12/13，原本的第 10 頁）**（A＝編譯器，B＝通用程式；下面說的「圖」「小表」是舊版投影片）
- 圖上的值是從原始 kvl 算的（`us_per_pkt` 兩輪平均 − 同一批的只有 trust 轉送）：手寫和 A 取自 batch SGa（有 trust）、SGu（沒有 trust）；B 取自 batch SPa、SPu（另一個時段量的，B 改成「相同的 state 只算一次」之前的版本）。那一批的手寫是 33.52／14.35／33.81／13.39（有 trust）、47.57／40.36（沒有 trust），和 SGa／SGu 的手寫差在 1 µs 內。A − 手寫和 B − 手寫的差和 `tests/features/builtin/README.md` 最後一節相同（例：SGa `bridge` CIC 20 kpps +0.47、SPa +12.59）。`routed` 沒有 trust 時三種都少收 0.43%（同一件事，見下面「沒有 trust」固定少收約 375 個 packet 那點），照樣列出。
- 都是移除 built-in feature 和 B 之前（commit `0425683`）量的整台 CPU；右邊小表的 A（2.2 µs、0.24 s）是移除後量的，手寫和 B 是移除前。
- 圖只放 20 kpps；其他速率在下面「整台 CPU」那一點。
- eBPF 每個 packet（DECISIONS §26 步驟 3）：`BPF_PROG_TEST_RUN` 重複跑同一個沒被 trust 的 TCP packet，Pi 4、鎖 1000 MHz、只給 CAP_BPF。移除前同一天兩輪：手寫 2.43／2.26、B 11.6／11.7、A 2.33／2.20 µs。表上 A 的 2.17–2.23 µs 是移除後量的（§26「B 移除」），和移除前的 A 沒有差別；和手寫比要看移除前同一天的那組。單獨一種（`perpacket`／`firstn`／`timewindow`，移除前）：手寫 1.26–1.32／0.52／1.12、B 5.1–5.2／2.0／4.9、A 1.34–1.37／0.60／1.14–1.22 µs。三種一起時 A 比手寫略快，因為相同的 state 只算一次。這是只有 eBPF 程式本身的時間，不是整台 Pi 的 CPU。
- 筆電上（x86，移除前）：手寫 527、B 3,085、A 812 ns，A 是手寫的 1.5 倍，其中約 110 ns 是固定的（兩次 tail call、交接）。這個差在 Pi 上看不到，原因是筆電上沒有 CAP_PERFMON 時 kernel 加的防護指令，見下面「產生的程式怎麼變快」。
- B 為什麼慢、怎麼做的（給被問到時）：B 每個 packet 先算好 packet 欄位，再用 `bpf_loop` 一次執行一條中間指令（每條指令一次 callback，暫存器和指令都在記憶體）。為了在沒有 CAP_PERFMON 的 verifier 下通過，碰到的限制有：同一條「指標加偏移」的指令每次走到的偏移要是同一種（所以不能把迴圈展開）、同一條指令不能移動到大小不同的 map（每個 map slot 一份程式）、ring buffer reserve 的大小要是常數（改用 `bpf_ringbuf_output`）、map value 上的未知偏移要直接和「value 大小 − 寬度」比、atomic 運算要對齊、LLVM 重用存過指標的 stack 位置會被拒絕（拆成不 inline 的 subprogram）、程式太複雜（結果寫進 scratch 記憶體，71 萬條降到 21 萬條）。A 沒有這些問題，因為偏移、大小、map 在產生時就是常數。
- A 怎麼產生：從同一段中間指令產生，每個暫存器一個 stack 位置；常數折疊、同一個運算式只算一次、比較和邏輯運算不用分支、刪掉到不了的指令（verifier 不接受死碼）。載入用 `BPF_PROG_LOAD` 直接載指令。每一步最佳化的效果在下面「產生的程式怎麼變快」。
- 整台 CPU：量法和上面相同（整台 Pi 的 CPU 時間 ÷ packet 數），比較對象是手寫的三種（B3）和寫成 spec 的三種（P3），對照只有 trust 轉送；有 trust 是 `bridge`／`routed` × CIC-IDS2017 Benign／IoT-23 60-1 (Gafgyt)，沒有 trust 是 CIC-IDS2017 Benign 5／10／20 kpps，各 2 輪。原始資料 `~/datasets/throughput/builtin/batch{SPa,SPu,SGa,SGu}.kvl`，`python3 -I tests/features/builtin/pi/spec_batch.py <kvl> [--all]` 印出，整理在 `tests/features/builtin/README.md` 最後一節。
  - B（batch SPa、SPu，移除前、B 改成「相同的 state 只算一次」之前）：有 trust（順序 `bridge` CIC-IDS2017 Benign／`bridge` IoT-23 60-1 (Gafgyt)／`routed` CIC-IDS2017 Benign／`routed` IoT-23 60-1 (Gafgyt)）20 kpps +12.6／+15.9／+12.4／+18.1，50 kpps +8.8／+18.3／+7.1／+20.4；三種手寫特徵自己的成本（built-in − 只有 trust 轉送）50 kpps 是 +20.0／+11.9／+20.2／+11.3，B 多出的量和它同一個大小。沒有 trust：`bridge` +14.9／+17.4／+13.4，`routed` +16.9／+14.9／+11.3。容量：B 四種情境都是 50 kpps，手寫 50–100 kpps。
  - A（batch SGa、SGu，移除前）：有 trust（同上的順序，20／50 kpps）+0.5／+0.6、+1.0／+1.6、+1.0／+1.8、−0.1／−2.7；IoT-23 60-1 (Gafgyt) 和 `routed` CIC-IDS2017 Benign 更高的速率 +1.1、+0.5、+0.4（`bridge` 80–120 kpps）、−0.2（`routed` CIC-IDS2017 80 kpps）、+2.2、+0.6（`routed` IoT-23 80、100 kpps）。單輪 −2.88…+2.79，同一點兩輪常差 1 µs 以上，所以只說「在 ±2 µs 內」。沒有 trust：`bridge` +1.6／+1.8／+1.3，`routed` +2.0／+1.1／+0.3（單輪 −1.64…+3.91）。容量：`bridge` CIC-IDS2017 Benign A 50／50、手寫 80／50；`bridge` IoT-23 60-1 A 120／100、手寫 120／120；`routed` 兩段和手寫相同。
  - `routed` 沒有 trust 時每個點都少收超過 0.1%（固定約 375 個 packet，同上，各比較對象都一樣），照樣列出（`--all`）。
  - A 的真實流量是移除前量的；移除之後產生的程式沒變、core 只少了關著的程式碼，整台 CPU **沒有重新量**。
- 載入時間（Pi、只給 CAP_BPF）：移除後 3 份 spec 0.24 s，core 的 verifier 處理 360,231 → 3,403 條（不再有關著的 B 和 built-in feature 讓 verifier 走過）。移除前 A 是 5.2 s（core 約 36 萬條＋產生的程式 2,356 條）、手寫 1.7 s、B 4.2 s。為什麼移除前 A 最慢：第 11 頁。
- 驗證的細節（§26、README）：參考模型照 spec 算出 eBPF 該給的每一筆記錄和 table；比對用約 1,220 個 packet（IPv6、VLAN、分片、IP option、截斷、TCP header 太短、port 0，加上 37 條 flow 雙向輪流送），以及刁鑽的設定和 packet（TCP header 長度 0、立即值邊界、共用 state、所有 slot 都用上、`bridge` 和 `routed`）。比的 spec 有三份範例 spec、每種運算各一欄的 spec、隨機產生的 spec（每次 48 組，跑過 300 組 × 3 次）。故意改壞產生器 10 處（其中 2 處改了結果不變），其餘都讓測試失敗；隨機測試抓到 A 最佳化的兩個錯，已改並加成固定測試。移除前 B 也和參考模型逐筆相同。權限：只給 CAP_BPF＋CAP_NET_ADMIN，筆電 kernel 7.0（容器）和 Pi kernel 6.18。另有整合測試：`features init --from` 的兩份 spec 掛在 `wnc-gw run` 上，UDP 流量的每個 packet 都有記錄、停止時乾淨卸下。12/13 另外做了一次讀程式的審查，找到 8 個問題都已修（第 11 頁補充）。

**9 個 output 的比較（原第 8、9 頁，這次不放投影片）**
- 指標的細節：整台 Pi 四個 core 的 `/proc/schedstat` 執行時間 ÷ Pi 收到的 packet 數；每個速率點同一輪減掉「只有 trust 轉送」；每個速率點至少 5 秒。slice 是 20 萬個 packet。
- feature program 那一組怎麼掛：每種 feature 一個 ELF（這是分開掛能做到的最好情況；11/23 的範例把四種 feature 編在同一個 ELF，記憶體會多很多，見下面），掛 `tc-egress`、排在最後，definition 兩邊相同。
- 12 個 output 裡沒放進這 9 個的：`window_partial`、`flowend_lost`、`connend_stats`（計數器或很少輸出，不影響成本）。
- 另外有一個只為了拆原因的對照「built-in（no map sharing）」：特徵放在 core eBPF program 裡，但每種 feature 用自己的 map；它和 feature program 只差「有沒有放進 core」、和 built-in 只差「有沒有 map sharing」。這個版本（`tests/features/builtin/pi/noshare.patch`），正式的 wnc-gw 從來沒有這個選項（built-in feature 本身也已移除）。
- 量測日期 12/12–12/13（batch W、Y、Ys、Zu、Zt、V、Zn、Zns、Zi），全部的點 Pi 沒有降頻（throttled 0x0）、沒有用到 swap。原始資料 `~/datasets/throughput/builtin/`，說明在 `tests/features/builtin/README.md`。
- 圖上的值（`~/datasets/throughput/builtin/analysis/`）：有 trust 是 batch Y（`Y.md` 的「−T」欄，20 kpps）；沒有 trust 是 batch Zu（`Zu.md`；`routed` CIC-IDS2017 Benign 因為固定少收約 375 個 packet 被 `night.py` 排除，數字取自 `Zu_nopass.txt`：只有 trust 轉送 79.20、feature program 152.24、built-in 143.37）。百分比是 (built-in − feature program) ÷ feature program，四捨五入。
- 為什麼兩邊都用 20 kpps：沒有 trust 時 20 kpps 是量到的最高速率（Suricata 已經開始漏收），兩邊用同一個速率。其他速率見下面。

**有 trust（原本的一頁）**
- 拆成兩步（用只為實驗做的 built-in（no map sharing）對照）：放進 core（built-in（no map sharing）− feature program）整台 CPU −1.8…+2.1、16 個值 12 個省，**沒有穩定的差**；map sharing（built-in − built-in（no map sharing））−2.6…+0.4、16 個值 15 個省；eBPF 執行時間 map sharing −0.2…−0.8、16 個值都省，放進 core 那一格分不出來（見下面「分不出來」）。結論：有 trust 時穩定省下來的是 map sharing，它只有放在同一支程式裡才做得到；feature spec 上是「相同的 state 只算一次」（第 7 頁）。
- 絕對值（batch Y，50 kpps，2 輪平均；`bridge` CIC-IDS2017 Benign／`bridge` IoT-23 60-1 (Gafgyt)／`routed` CIC-IDS2017 Benign／`routed` IoT-23 60-1 (Gafgyt)）：只有 trust 轉送 28.3／10.2／29.2／10.6；feature program 58.5／32.8／57.8／34.5；built-in 56.6／31.1／57.2／32.6；差 −1.9／−1.7／−0.6／−1.9。20 kpps：只有 trust 轉送 40.1／15.7／41.5／16.2；feature program 94.4／41.1／95.2／42.8；built-in 93.7／39.1／93.9／40.2；差 −0.7／−2.0／−1.2／−2.6。
- 32 個值：batch W（12/12 08:09–10:45 UTC）16 個 −0.44…−3.06；batch Y（11:12–14:56 UTC）16 個 −0.29…−2.80。batch W 的 50 kpps 是 −0.96／−1.45／−1.21／−2.36。
- 9 個 output 的成本（feature program − 只有 trust 轉送）：50 kpps +22.6…+30.2，20 kpps +25.4…+54.3。速率低的時候每個 packet 比較貴，因為 wnc-gw 每秒固定要讀幾次 map，速率低時分攤到的 packet 比較少。大部分在 user space：`bridge` CIC-IDS2017 Benign 20 kpps（開 eBPF 計時的那一批）9 個 output 多 56.9 µs，其中 wnc-gw 自己（讀 map、寫 JSONL）36.0 µs（含打斷它的 softirq，是上限），eBPF 13.3 µs。最貴的是 `perpacket`（每個 packet 一筆，單獨開就 +32 µs）。
- 容量（丟 ≤ 0.1% 的最高速率，kpps，兩輪）：built-in 不比 feature program 低。`bridge` IoT-23 60-1：50／80 對 80／80；`routed` IoT-23 60-1：50／50 對 80／80；CIC-IDS2017 Benign 都是 50／50。
- 其他 slice（batch Zt，有 trust）：CIC-IDS2017 FTP-Patator 20／50 kpps：`bridge` −1.3／−0.9、`routed` −2.2／−0.8，8 個單輪值都是負的。CICIoT2023 Benign：`bridge` −0.2／−1.3、`routed` 20 kpps −4.7；這一段的雜訊比差距大（`bridge` 20 kpps 兩輪是 −3.9／+3.6），**不能單獨當證據**。
- 拆開的整台 CPU 是 batch Y（沒有開計時）。各情境的平均（同上的順序）：放進 core 20 kpps −0.30／−1.14／+0.81／−0.58，50 kpps −0.96／−0.99／+0.22／−1.39；map sharing 20 kpps −0.44／−0.81／−2.02／−1.97，50 kpps −0.92／−0.70／−0.81／−0.53。放進 core 比較貴的 4 個值裡 3 個在 `routed` CIC-IDS2017 Benign。
- eBPF 執行時間是 batch Ys（`kernel.bpf_stats_enabled=1`，每支程式的 `run_time_ns` 總和 ÷ packet 數）。µs／packet，20／50 kpps：`bridge` CIC-IDS2017 Benign：只有 trust 轉送 1.01／1.05、feature program 14.28／12.56、built-in（no map sharing）12.94／11.51、built-in 12.27／10.84。map sharing 的差：CIC-IDS2017 Benign −0.6…−0.7，IoT-23 60-1 −0.3…−0.4（connection 多的時候查 map 比較貴，省得比較多）。開計時的那一批，整台 CPU 的差被放大（built-in − feature program −0.6…−5.9），不能拿來和上面的 32 個值比。
- 「分不出來」的依據（**推論**）：放進 core 的 eBPF 時間少 0.75–1.34 µs；但是 feature program 每個 packet 被計時 8 次（實際量到 7.99 次）、放進 core 1 次。IoT-23 那一段只有 trust 轉送時，core 被計時到的時間是 0.65／0.86 µs（`bridge`／`routed`），單獨跑同一支程式量到的是 0.48／0.59 µs，差 0.17–0.27 µs 當成每次計時的成本，多 7 次就是 1.2–1.9 µs，和 0.75–1.34 同一個大小。
- map sharing 省的是什麼：`perpacket` 和 `timewindow` 各查一次「上一個 packet 時間」的 hash map 變成查一次；`firstn` 和 `ladder` 各更新一次 packet 計數變成一次。單獨跑 eBPF 程式（`BPF_PROG_TEST_RUN`，12/12 的 E9）：`perpacket`＋`timewindow` 每個 packet 少 7–8%，`firstn`＋`ladder` 少 12–14%。feature spec 只有前一種（「相同的 state 只算一次」）；它在真實流量上的效果沒有單獨拆開量，三種一起時編譯器的 eBPF 比手寫略快（第 9 頁補充），是同一個方向。
- map 的記憶體（原本一頁，這次拿掉；batch Y，CIC-IDS2017 Benign，`memlock` 加總）：只有 trust 轉送 5.8 MB、feature program 198.4 MB、built-in（no map sharing）198.0 MB、built-in 186.9 MB（map sharing −11.1 MB：`timewindow` 自己的「上一個 packet 時間」表和 `firstn` 自己的 packet 計數表不用了）。11/23 的範例把四種 feature 編在同一個 ELF 時，每載入一次就建一整份 map，分開掛是 375 MB（branch `incore-features` 的 E7）。feature spec 的記憶體**沒有量**：它的 map 大小由 spec 決定（預設 65,536 筆、ring 4 MiB），和 built-in 的固定大小不同，這些數字不能直接套用。
- 每種 feature 單獨開（原本一頁，這次拿掉；batch V，`bridge`、20 kpps）：built-in − feature program 都在 1 µs 左右以內（28 個平均值 27 個是負的，56 個單輪值 −2.13…+0.81），只能說 built-in 沒有比較貴。只開一種時沒有 map 可以 share。
- 被問「那不是只要 map sharing、不一定要放進 core？」：map sharing 的前提是兩種特徵在同一支程式的同一次執行裡，才能把查到的值直接交給下一個。分開的 feature program 可以 pin 同一個 map，但是每支還是要各查一次，省不到查表的時間；而且兩支程式要約定誰寫、誰讀、順序，使用者自己寫的程式做不到這個保證（這是從機制推的，**沒有實作來量**）。
- 和 12/05 的結論（量不出差別）為什麼不同：12/05 的原型沒有 map sharing。

**沒有 trust（原本的一頁）**
- built-in − feature program（µs／packet，batch Zu，2 輪平均，5／10／20 kpps）：`bridge` CIC-IDS2017 Benign −9.7／−4.9／−3.0；`bridge` FTP-Patator −4.5／−6.0／−2.4；`routed` CIC-IDS2017 Benign −15.6／−11.8／−8.9；`routed` FTP-Patator −16.0／−10.5／−6.6。3 次量測、48 個值全部省，佔 9 個 output 成本的 4–18%。
- 為什麼比有 trust 時省得多：`routed` 的差大部分來自 hook 的位置，feature program 改掛 `tc-ingress` 就少 5–13 µs，但那裡看不到 trusted packet；built-in 在 core eBPF program 裡、查 trust map 之前，位置在 ingress、又看得到每一個 packet。
- 表上是 batch Zu（12/12 16:25–17:24 UTC；T、feature program、built-in）。兩輪的值：`bridge` CIC-IDS2017 Benign −8.7／−10.8、−6.4／−3.5、−3.1／−3.0；`routed` CIC-IDS2017 Benign −15.5／−15.6、−12.1／−11.6、−8.2／−9.5。
- 重做兩次（只有 CIC-IDS2017 Benign；batch Zn、Zi）：`bridge` −6.7／−5.8／−2.8 和 −5.8／−3.2／−1.3；`routed` −15.2／−11.2／−8.1 和 −14.2／−9.8／−7.5。48 個單輪值的範圍是 −0.4…−16.0。
- 絕對值（batch Zu、`bridge` CIC-IDS2017 Benign，5／10／20 kpps）：只有 trust 轉送（這裡其實沒有 packet 被 trust）102.4／93.5／85.5；feature program 223.4／187.9／157.8；built-in 213.6／183.0／154.7。9 個 output 的成本是 +61…+121 µs（四種情境），速率越低越貴，因為 wnc-gw 每秒固定要讀 map、分攤到的 packet 比較少。比例：`bridge` 4–8%，`routed` 11–18%。
- 拆開（batch Zi，CIC-IDS2017 Benign，5／10／20 kpps）：
  - hook 的位置（feature program 掛 `tc-ingress` − 掛 `tc-egress`）：`routed` −12.8／−8.8／−5.2，6 個單輪值都是負的；`bridge` −5.8／+2.2／+1.0，不一致，**分不出來**。
  - 放進 core（built-in（no map sharing）− 掛 `tc-ingress` 的 feature program，位置相同）：`bridge` +0.6／−3.7／−1.3，`routed` +1.8／−1.3／−1.1；12 個單輪值 9 個省、3 個比較貴，和有 trust 時一樣沒有穩定的差。
  - map sharing（built-in − built-in（no map sharing））：batch Zn 12 個單輪值都省（−1.1…−3.5），batch Zi 12 個裡 10 個省（−4.8…+1.1）；eBPF 執行時間（batch Zns）兩輪平均每個 packet 少 0.6–1.0 µs，12 個單輪值都省（−0.3…−1.0）。和有 trust 時同一個大小。
- 所以三個來源的結論：map sharing 有 trust、沒有 trust 都穩定省一點；單純放進 core 沒有穩定的差；沒有 trust 時多出來的差是 hook 的位置。有 trust 的時候位置為什麼沒差（**推論**，沒有另外做實驗）：trusted packet 由 core eBPF program 直接 redirect 到另一個 port 的 egress，中間沒有經過 kernel 的 bridge／routing、netfilter，ingress 和 egress 是緊接著的。
- 為什麼沒被 trust 的 packet 在 `tc-egress` 算比較貴：**還沒查**。
- 被問「那 feature program 掛 `tc-ingress` 不就好了」：沒有 trust 的時候可以，成本就和 built-in（no map sharing）差不多。但是只要有 connection 被 trust，排在 core eBPF program 後面的 `tc-ingress` 就看不到那些 packet；排在前面可以繞過 core（第 7 頁補充）。
- `routed` CIC-IDS2017 Benign 這一段，每個速率、每個比較對象（包含不算特徵的）都固定少收約 375 個 packet（0.235%），超過我們平常「丟 ≤ 0.1%」的條件；因為三個比較對象都一樣、和特徵無關，這一格照樣列出。少收的原因**還沒查**。
- 20 kpps 有一部分的點 Suricata 漏收 0.5–2.6% 的複本（NFLOG 的 buffer 滿），各比較對象都有；5、10 kpps 沒有。
- 沒有 trust 的實驗沒有做 IoT-23 60-1 (Gafgyt) 和 CICIoT2023 Benign。

**產生的程式怎麼變快（原本的一頁，這次不放投影片）**

| 產生的程式 | eBPF 每個 packet | 手寫 | verifier 最多要驗 |
|---|---|---|---|
| 第一版 | 1,019 ns | 522 ns | — |
| ＋常數折疊、立即值、CSE、相同的 state 只算一次 | 768 ns | 523 ns | 763,353 條 |
| ＋為了 verifier 改寫（合併點經過記憶體、比較不用分支） | 812 ns | 527 ns | 38,483 條 |

編譯器產生的程式不是一開始就這麼快。這是在筆電上量的，同一個 TCP packet，三份 spec 一起開。第一版是 1,019 ns，我們拆開來看，發現產生的指令會重算同樣的值，常數也是先存進記憶體再讀出來，光是 `perpacket` 裡的一個運算式就要 200 ns 左右。所以第二版加了編譯器常見的最佳化：常數先算好、常數直接寫進指令、同一個運算式只算一次，也就是 CSE；另外好幾份 spec 有相同的 state 時只算一次。這一版是 768 ns。第三版是為了 verifier：我們用 300 組隨機 spec 測，最多要驗 76 萬條指令，很接近 kernel 100 萬條的上限，spec 再複雜一點就載入不了。改寫之後最多 3.8 萬條，代價是 eBPF 時間變成 812 ns。大家會看到筆電上手寫還是比較快，527 ns。我們查過，差距來自權限：為了安全我們只給 CAP_BPF，這時 x86 的 kernel 會在程式裡加防護指令，編譯器產生的程式受到的影響比較大；多給 CAP_PERFMON 這個權限再量，編譯器是 247 ns、手寫 255 ns，一樣快。我們的 gateway 是 Pi，在 Pi 上同樣只給 CAP_BPF，兩者都是 2.3 µs，沒有差別。

- 來源：DECISIONS §26 步驟 3「最佳化的依據」「驗證」（commit `d3cb05b` 補記）；原始輸出是 12/13 筆電上 `datapath::ingress::tests::spec::cost_per_packet`（`tests/privileged/run_docker.sh`，只給 CAP_BPF＋CAP_NET_ADMIN 的容器）的 `COST` 行，每個值是 5 次 × 2,000 個 packet 的中位數；verifier 指令數是 `random::both`（`SPEC_TIMES=1 SPEC_CASES=300`）印出的每個隨機 spec 的 verified 數取最大值。這些輸出只在當時的 session 紀錄裡，repo 沒有存原始檔。
- 三列是三次不同的執行（12/13 約 19:00、20:05、20:24，UTC+8），手寫在每次都有量，可以拿來看那次的雜訊（522／523／527 ns）。
- 第一版 → 第二列之間其實改了三件事：codegen 的常數折疊、立即值、CSE；compile 的「相同的 state 只算一次」；core 在 IPv4 header 沒有 option 時直接讀 packet（交接用）。三件事**沒有拆開量**。只看 `perpacket` 一份（沒有共用 state 的效果）：574 → 445 ns。
- `proto_code` 是什麼：`perpacket` 裡依 protocol 給 Whisper 用的代碼（5 個條件的 `case`）。第一版 `ip.proto` 讀 6 次、`proto == 6` 算 4 次（DECISIONS §26 的記載，當時從產生的指令看出來）。
- 第三列改了什麼：產生的程式用 r7 的位元記「這個值在不在」；分支合併時 r7 的常數不同，verifier 就把每種組合分開走。改成合併處把 r7 存進 per-CPU 記憶體再讀回來（verifier 看到的是未知值，路徑能合併），763,353 → 250,794；再把比較、邏輯運算和「全部都在」的 `case` 改成不用分支，→ 中位數 988、最大 38,483。768 → 812 ns 是這兩項加起來的代價，**沒有拆開量**，同一個版本重量也會差 10–15 ns（例：第一版 1,019／1,034）。
- 筆電上手寫為什麼比較快（2026-12-16 量，commit `0425683` 的 `cost_per_packet`，各 2 輪，原始輸出 `~/datasets/throughput/builtin/analysis/laptop_perfmon.txt`）：只差有沒有 CAP_PERFMON，其他都一樣。只給 CAP_BPF＋CAP_NET_ADMIN：手寫 527／544、編譯器 847／899、通用程式 2,993／2,953 ns；加上 CAP_PERFMON：手寫 248／262、編譯器 239／254、通用程式 933／932 ns。兩次 tail call 和交接（「產生的程式、什麼都不送出」− 只有 core）也從 102–116 降到 13 ns。「防護指令」是沒有 CAP_PERFMON 時 verifier 為 Spectre 加的 LFENCE（11/29 在 core 上看過指令，core 本身 148 → 30 ns）；編譯器的程式為什麼受影響比較大，**推論**是每個暫存器都放在 stack、寫入次數比較多，**沒有逐條數**。
- 之前推測筆電和 Pi 的差是「CPU 的間接跳躍成本」，這次的結果不支持：給了權限之後交接只要 13 ns。
- 如果正式機是 x86，就要考慮給 CAP_PERFMON 或接受這個成本，**還沒決定**。
- 正確性：每加一項最佳化都重跑 oracle 和隨機測試；隨機測試抓到兩個最佳化的錯（寫入目的地也是運算元時，別名和常數被清掉後才讀），已改並加成固定測試。

### 第 11 頁　結論

**投影片**
- 一張流程圖，三個框由左到右，箭頭上寫換做法的原因，框下寫 eBPF 每個 packet 的時間（Pi）：
  - 上方小標：「特徵要放在哪」（第一個框）、「JSON 怎麼跑」（後兩個框）。
  - built-in feature（手寫 eBPF 編進 core）2.3 µs —「只能整組開關」→ 通用程式（逐條執行 JSON 內容）11.7 µs —「太慢」→ 編譯器（產生專用的 eBPF 指令）2.3 µs。
  - 前兩個灰色＝已移除，編譯器綠底白字＝採用；圖下小字說明單位和顏色。
- 粗體一句：「feature spec：改 JSON 就好，成本和 feature program 差不多」。

**當場講**
最後是結論。這次的進度遇到兩個問題。第一個是特徵要放在哪。我們照上次的建議放進 core，做了 built-in feature。開三種特徵、每秒 2 萬個 packet 的時候，特徵的成本比分開掛的 feature program 省 1% 到 17%。但是它只能整組開關，使用者只要其中幾個欄位也沒辦法選，不夠彈性。所以我們想，能不能讓使用者在 JSON 寫好要什麼，就直接跑那些特徵。這就帶到第二個問題：JSON 要怎麼跑。我們先做了通用程式，照著 JSON 一條一條執行，量出來很慢，eBPF 每個 packet 要 11.7 µs，是手寫的 5 倍。所以再做編譯器，依 JSON 產生專用的 eBPF 指令，降到 2.3 µs，和手寫一樣，整台的成本也和 feature program 差不多，最後採用這個，前面兩種都移除了。接下來要做的是兩件：讓 JSON 也寫得出另外四種特徵；還有只算沒被 trust 的 packet，把 trusted packet 的特徵成本省下來。這兩件都還沒做。

**補充**
- built-in feature：1–17% 是第 10 頁那一批（三種特徵、20 kpps）。它是特徵成本（扣掉只有 trust 轉送）的差：−3.9／−16.6／−2.0／−5.8／−0.6／−13.4%；沒有扣掉的整台 CPU 是 −1.8／−8.5／−0.9／−2.9／−0.2／−5.0%。兩端都是兩輪差距大的情境：有 trust `bridge` IoT-23 兩輪 −21／−12%，沒有 trust `bridge` 兩輪 +2.0／−3.2%。9 個 output 那次（DECISIONS §25 當時的紀錄、`tests/features/builtin/README.md`）有 trust 省 1–10%、沒有 trust 省 4–18%：有 trust 是 batch W、Y 的 32 個單輪值 −0.29…−3.06；沒有 trust 是 batch Zu、Zn、Zi 的 48 個單輪值 −0.4…−16.0（第 10 頁補充）。移除的理由（§25 開頭）：依 dataset 分組、整組開關的做法和「依使用者要的欄位剪枝」（§26）衝突；三種已經能寫成 spec、產生的程式在 Pi 上和手寫一樣快，另外四種可以用範例 feature program。開發者的話：「如果沒有要實驗那個數據可以把他刪除」。「`flowend` 一開就是 78 個累加欄位」出自 §26 決定。
- 通用程式：B 的 eBPF 11.6–11.7 µs、手寫 2.26–2.43 µs（同一天、test_run）；整台 +7.1…+20.4（有 trust）、+11.3…+17.4（沒有 trust），容量四種情境都只到 50 kpps（第 10 頁補充）。實作順序「先 B 再 A、先把測試建起來」是開發者定的（§26 決定）。
- 編譯器：A 的 eBPF 移除前 2.20–2.33 µs、移除後 2.17–2.23 µs；整台 −2.7…+2.2（有 trust）、+0.3…+2.0（沒有 trust）。做法選擇：在 gateway 上產生原始碼、用 clang 編（BCC、Cilium 的做法，要上百 MB 的工具鏈）或 wnc-gw 直接產生指令（libpcap、Cloudflare cbpfc）；選後者：不放編譯器、改 JSON 就生效、不連 GPL 的東西（`research/literature/ebpf-codegen/SYNTHESIS.md`）。主要的最佳化：常數折疊、常數當立即值、同一個運算式只算一次、比較和邏輯運算不用分支、刪掉到不了的指令。A 第一版的量測見第 10 頁補充「產生的程式怎麼變快」。
- 編譯器的 verifier 指令數（§26 步驟 3）：300 組隨機 spec 產生的程式，verifier 處理的指令數最初最大 763,353；暫存器 r7 在路徑合併處經過 per-CPU 記憶體後 250,794；比較不用分支後中位數 988、最大 38,483。原因：用分支時每條路徑各有常數，verifier 要把每種組合都走一遍。
- 載入時間（12/17 從投影片拿掉，被問到再講；Pi 上量的，§26 步驟 3、「B 移除」）：3 份 spec 從 5.2 s 變成 0.24 s。〔已驗證〕Pi 6.18、只給 CAP_BPF 時，只開 `firstn` 和開三種，core 的 verifier 都處理約 18 萬條（179,766／178,923；root 時 1,548／5,242），但 JIT 後的大小和 root 相同，所以關掉的程式碼最後還是被拿掉、不會執行，只是載入不會因為關掉而變快。原因**推論**是沒有 CAP_PERFMON 時 kernel 為了 Spectre v1 也檢查不會走的分支（**沒查**原始碼）。移除後 core 的 verifier 360,231 → 3,403 條、載入 5.2 → 0.24 s，eBPF 每個 packet 2.17–2.23 µs 不變；Pi 上 spec 的特權測試 12 個從約 8 分鐘變成 7 秒。移除後有特徵的 core 也不再需要用 `-Ctarget-cpu=v3` 編（原本是 built-in feature 的 atomic 要用）。
- 這頁的「決定」都是開發者 12/12–12/13 做的；移除在 commit `d74db19`（移除前的版本 `0425683`）。

**代價（原本的一頁，被問到再講）**
除了還有四種特徵沒實作之外，有三點。第一，現在 trusted packet 也會算特徵，所以 fast path 上的 packet 也要付特徵的成本。這和 feature program 掛在 TC egress 一樣，不是變差，但是特徵和 trust 在同一支程式裡之後，有機會做得更好，見下面的下一步。第二，產生 eBPF 指令的程式是我們自己寫的，指令產生錯了，kernel 的 verifier 只保證程式安全，不保證算出來的值對，算錯的值會直接送給 AI。所以正確性要靠測試：和參考模型逐筆比對、隨機產生的 spec，另外做過一次讀程式的審查，找到的問題都修了。第三，啟動時要產生、載入程式，3 份 spec 在 Pi 上是 0.24 秒，只在啟動時發生一次。

- 審查（12/13，DECISIONS §26「審查」）找到 8 個問題，都已修，例如：產生的程式超過 32,767 條時跳躍位移被截斷（改成回報錯誤）；位址放進 big-endian 欄位時 eBPF 和參考模型的位元組順序不同（spec 拒絕 `endian: big`）；TCP data offset 0 時參考模型送一筆、eBPF 不送（照參考模型送出）；ring 滿時本來就不會產生記錄的 packet 被算進 drops；`entries` 太大時 kernel 拒絕，run 原本會整個不掛 core、trust 跟著沒了（spec 加上限，run 改掛沒有 spec 的 core）。其中 4 個用修之前的程式跑特權測試確認過，最後一條的退路是讀程式確認的。
- 「verifier 只保證安全」：verifier 檢查記憶體存取、迴圈、helper 的使用，不檢查算出來的值是否符合 spec；所以才需要參考模型。
- built-in feature 時代的代價（載入 0.71–0.84 s、新特徵要改 core 重編、map 大小和讀取頻率固定）隨著移除都不在了：feature spec 的 map 大小在 spec 裡設（`entries`），讀取頻率在 setting 的 `interval`。
- 被問「那 feature program 是不是可以拿掉」：**還沒決定**；JSON 寫不出的四種現在要靠它。

**下一步（原本的一頁，被問到再講）**
這四件都**還沒做**。第一，讓 JSON 寫得出另外四種要的機制：第 2^k 個 packet 才送、全部 packet 共用一個窗、每個方向各自的 state、connection 結束的規則、TCP 狀態機。第二，只算沒被 trust 的 packet。現在每個 packet 都算；特徵和 trust 的判斷在同一支程式裡，就可以做到 trusted 的 packet 直接走 fast path、不算特徵，把特徵的成本也省下來，做完會量能省多少。第三，和第二點相反的需求：有些特徵是 trusted 之後也一定要算的，因為要用它來發現一條 connection 前面正常、被 trust 之後才開始攻擊。哪些特徵屬於這一類、怎麼用來撤銷 trust，還沒有研究，所以先不支援。第四，XDP。Pi 4 沒有 native XDP，所以現在都在 TC；之後正式的硬體如果有，要確認哪些欄位在 XDP 拿不到，例如 XDP 沒有 skb。

- 第一點另外還缺：一份 spec 帶好幾個 output、counter 模式（`flowend_lost` 這種固定幾個計數）、ring 塞不下時的參考模型（DECISIONS §26「還沒做」）。
- 第二點為什麼放進 core 才做得到：feature program 掛在 `tc-egress` 時，它不知道這個 packet 是不是 trusted（要自己再查一次 trust map，或由 core 在 packet 上做記號）。在 core 裡，查完 trust map 就知道。
- 第二、三點合起來就是 11/23 講稿說的「eBPF 的順序：撤銷用的特徵 → forwarding → 給 AI 的特徵」：一定要算的排在查 trust map 之前，其他的排在之後、只有沒被 trust 的 packet 會走到。
- XDP 版要不要也做 forwarding（現在的決定是 forwarding 和 trust 一律在 TC）：**還沒決定**。
- 特徵送到 edge AI、cloud 的部分和上次一樣還沒做（第 1 頁的虛線）。
- 被問時程：沒有排。

### Q&A

- 一頁，只寫「Q&A」。

### 第 12 頁　參考資料

**投影片**
- 六筆，每筆兩行（名稱、網址），只放和這次做的東西直接有關的公開資料：
  - eBPF Docs：Tail calls，https://docs.ebpf.io/linux/concepts/tail-calls/
  - eBPF Docs：Verifier（dead code elimination），https://docs.ebpf.io/linux/concepts/verifier/
  - Cloudflare：xdpcap，https://blog.cloudflare.com/xdpcap/
  - RFC 9669：BPF Instruction Set Architecture，https://www.rfc-editor.org/rfc/rfc9669.html
  - JSON Schema，https://json-schema.org/overview/what-is-jsonschema
  - Aya，https://aya-rs.dev/book/

**當場講**
（放在 Q&A 後面，不用講；被問到出處時翻到這頁。）

**補充**
- Tail calls：第 7 頁，core eBPF program 怎麼跳到產生的程式；文件寫它不會回到原本的程式，比較像 goto。
- Verifier：第 8 頁，built-in feature 靠 verifier 的 dead code elimination 刪掉沒開的特徵。
- xdpcap：第 9 頁，Cloudflare 原本先轉成 C 再用 Clang 編，為了拿掉 Clang 改成直接產生 eBPF，和我們的編譯器是同一種做法。
- RFC 9669：第 9 頁，編譯器產生的 eBPF 指令的標準。
- JSON Schema：第 6 頁，編輯器自動補齊、標出打錯的名稱用的格式。
- Aya：wnc-gw 載入 eBPF 用的 Rust library。

### 講稿補充最後：沒有投影片的修改（11/23 之後，被問到再講）


- **trust 的正確性修正**（12/07，commit 53a3751）：review 找到的 9 個問題都修了。FIN／RST 會結束 trust；fast path 會檢查 IP 長度；trust map 的 key 帶 address family；寫入失敗會重試；trust 要等到比決定更新的 alert 都讀完才寫入；NAT 過的 connection 在 `tc` backend 不 trust；只有 LAN–WAN 的 connection 才會被標記；trusted 的 TCP connection 在 conntrack 設成 liberal。Pi 上 fast path 的成本沒有變慢（實驗 16）。其中「trust 在 FIN／RST 之後還在」「fast path 會轉送長度不對的 packet」是 11/23 講稿補充提過的 `tc` 的問題。
- **definition 的 `expire`**（12/05，91e2126）：definition 可以指定一個欄位當到期時間，wnc-gw 每次只輸出到期的 entry、輸出後刪掉。解決「map 沒人刪」和「每秒整張輸出」。Pi 上 `connend` 在 CIC-IDS2017 Benign 的成本從 +5.6…+9.5 降到 +1.9…+4.1 µs／packet。
- **sample 版的 variance／std**（12/07，fd4e038）：definition 的 `var`、`std` 可以選 sample 的公式（11/23 提到 CICIoT2023 的 `Std`、`Variance` 兩欄對不上就是這個原因）。
- **feature program 共用載入**（11/30，a545c79）：同一支 feature program 的多個 output 只載入、只掛一次。
- **`connend` 拆成 subprogram**（12/05，80c4e77）：原本在 Pi 上只給 CAP_BPF 時 verifier 不過。
- **definition 的 JSON Schema**（11/29，8304520）。
- **測試**（12/01，0825436）：加了在 privileged container 裡用 network namespace 跑 wnc-gw＋Suricata 的整合測試。

## 5. 給製作的 subagent

- 原始碼：`src/main.typ`，`#import "../../template.typ": *`。版面、小工具（`m()`、`sn()`、`frame()`、`small-tbl()`、`note()`、`tbl`）和架構圖直接參考 `../20261123_security_gateway_專案進度/src/main.typ`；第 1 頁的架構圖從那份的第 1 頁改。第 2、7 頁的流程圖用 fletcher（`diagram`／`node`／`edge`），eBPF 程式配色 `c-stage1`。第 6 頁的 code block 用 14pt。表格字級不小於 0.7em。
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

## 7. 12/14 的修改（使用者：「不用提到 p2 的問題」「根據上次報告的回饋做了整合並測試不同方案，說明架構」「只有 perpacket、firstn、timewindow」「優化的部分」）

- 刪掉原第 2 頁「feature program 分開掛的問題」；各 hook 的缺點移到第 5 頁補充（被問「為什麼不分開掛」時用）。原第 3–10 頁改成第 2–9 頁，各處頁碼跟著改。
- 引用原第 2 頁的三處改寫：第 5 頁當場講改成直接講放在 core 的好處；第 6 頁當場講補一句 feature program 為什麼只能掛 `tc-egress`；第 8 頁當場講與補充改成「前面講過」「第 5 頁補充」。
- 封面當場講改成「依 11/23 會議的回饋整合進 core、測了幾種做法、目前七種裡做到三種」。
- 新增第 10 頁「產生的程式怎麼變快」（筆電 `test_run` 1,019 → 768 → 812 ns、verifier 763,353 → 38,483 條）。數字對過 DECISIONS §26 和 12/13 session 紀錄的原始輸出（§1 最後一列）。
- 第 2、4 頁的程式碼改成檔案框（`file-box`），檔名標在框的上方，不再用 `# setting.toml` 註解；第 2 頁的 JSON 框標 `/etc/wnc-gw/features/per_src.json`（使用者 12/14：用檔案框表示是一個檔案、上面標檔名，不要當標籤）。
- `file-box` 從本報告的 `main.typ` 移到 `slides/template.typ`（`tbl` 後面），之後的報告可以直接用；11/02、11/09、11/23、12/11 的報告重新編譯都通過。
- 新增第 3 頁「feature spec 能寫什麼」、第 4 頁「feature spec 和 feature program」（使用者 12/14：要讓 WNC 知道能怎麼做、和 feature program 的 JSON 差在哪）；原第 3–13 頁改成第 5–15 頁。
- `security_gateway/README.md` feature spec 段「tail call 回 core 的其餘部分（內建特徵、查 trust）」改成「（查 trust）」（內建特徵已移除）。
- 數據頁改成直條圖（使用者 12/14：「…」的範圍很難看懂、要證明 built-in 和 feature program 差不多、報告時不會仔細看數字）：原第 9、10 頁合成第 9 頁「feature program 和 built-in 的成本」（有 trust／沒有 trust 兩張直條圖，各 20 kpps，只標百分比），拆開的分析（放進 core、map sharing、hook 位置）移到補充；第 10 頁「feature spec 的成本」改成三色直條圖＋小表；第 8 頁表格拿掉 built-in（no map sharing）那一列（移到補充）；第 12 頁決策表第一列改成「有 trust 省 1–10%、沒有 trust 省 4–18%」。原第 11–15 頁改成第 10–14 頁。直條圖的函式 `colchart` 在本報告的 `main.typ`。
- 第 3 頁：欄名「有哪些」改成「內容」；拿掉「範例 spec 怎麼用到」那一欄（內容留在補充）；頁面上的括號都拿掉；運算名稱一律英文、用頓號分隔；表下改成兩行（使用者 12/14）。
- 12/15 第 2、3、5、6 頁去掉重複（使用者：「p2 跟 p6 是不是在說一樣的東西？」）：第 2 頁講是什麼、第 6 頁講怎麼操作。第 2 頁拿掉輸出路徑；第 3、5 頁拿掉 `features init`；第 6 頁拿掉 `setting.toml` 檔案框，四步改成五步，把「在 `setting.toml` 加 `[[features]]`」排在 `features test` 之前（`test` 用名稱在設定檔裡找特徵，`src/cli/features.rs` 的 `test`）。
- 12/15 第 3 頁 state 那一列改成寫出 `count`、`since` 各是什麼，類別改成「跨 packet 的 state」（使用者：「p3 state 是什麼？」）。
- 12/15 第 4 頁最左欄改名（使用者：敘述寫得很奇怪）：使用者寫→需要的檔案、JSON 寫什麼→JSON 內容、setting→setting 欄位、在哪裡算→執行位置、map→map 種類、能算什麼→可計算的特徵、到期刪除（`expire`）→到期刪除、相同的部分→共同功能。
- 12/15 第 4 頁「到期刪除」的 feature spec 那格從「沒有」改成「還沒做」；第 5 頁第三欄「現在怎麼用」換成「feature spec」（已完成／未實作），拿掉表下那一點，另外四種怎麼用移到補充；第 14 頁不加（使用者：p14 不用寫、p5 說目前做到前三個、後面未實作）。
- 12/15 第 5 頁標題下那句改成「上次提到的不同情況的特徵，feature spec 目前做到前三種」；第 13 頁拿掉「JSON 還寫不出四種」那一列（和第 5 頁重複）。
- 12/15 第 7 頁下面四點換成三步，順著流程圖說明每一步做什麼（使用者：「這些點跟要說明的在 core eBPF program 裡怎麼跑有什麼關係？」）；「只掛一次」「沒有寫 spec 時和之前相同」只在當場講。
- 12/15–16 效能章節重做（使用者：「built-in feature 怎麼做要講詳細一點，然後後面決定用編譯器的方式，最後兩個跟原本 feature program 在同樣的架構下比較，數據都要講清楚」「實驗環境就說跟之前一樣」「介紹一下最一開始的優化方式然後再說明數據」）：第 8 頁改成「built-in feature 怎麼做」（開關寫成常數、verifier 刪掉沒開的），第 9 頁改成「從 built-in feature 到 feature spec」，第 10 頁改成「三種做法的成本」。為此補量 batch TRa、TRu（三種做法同一批）。原第 8、9 頁的 9 個 output 比較和原第 10 頁的內容移到第 10 頁補充。投影片上 A、B 改叫「編譯器」「通用程式」。第 11 頁加「Pi 上最終版和手寫相同」和筆電差距的原因（補量 CAP_PERFMON）。第 12 頁數字跟著改。
- 12/16 第 9 頁改成照「三次嘗試」的順序講，標題下一句寫出 `if` 的限制，欄名「改特徵」改成「改特徵內容」（使用者：「通用程式跟 p8 有關？」「built-in 改特徵不用重新編譯吧？」「要講清楚一開始的作法沒有那麼彈性」）；第 8 頁當場講最後補上限制。
- 12/16 拿掉「產生的程式怎麼變快」「代價」「下一步」三頁和章節頁「決策與下一步」，內容移到第 10、11 頁補充；「這兩週的決策與實驗」改名「結論」（第 11 頁）、拿掉 verifier 那一列，當場講最後補一句下一步；新增第 12 頁「參考資料」，只放公開連結（使用者：「p12-14 保留 p12 就好，叫做結論」「最後一頁放參考資料，不要放本機才有的文件」）。上面各條的頁碼是改之前的。
- 12/16 「參考資料」移到 Q&A 後面（使用者），編號仍是第 12 頁，當場不講。
- 12/17 依檢查結果修改（使用者同意）：第 11 頁「整台省 1–17%」改成「特徵成本省 1–17%（開三種）」、「載入多久」的決定改成「移除後解決」；第 10 頁改名「整台 Pi 的成本」；第 5 頁欄名改成「範例／對應的系統」；第 1 頁圖上三個箭頭標籤移開；當場講改掉互相矛盾（不經過編譯器／採用編譯器、兩種／三次、這兩週）和說得太滿的地方（三根一樣高、10% 的原因、0.4–1.8 µs 的代價、每個 packet 都算）；第 2 頁 BCC、Cilium 那段只留在補充；補充改正舊頁碼、`features init` 的選項、過時的推測。
- 12/17 第 11 頁拿掉「載入多久」那一列和當場講的說明，移到補充（使用者：不用說明）。
- 12/17 第 11 頁的講法改成「兩個問題」一路接下來：放在哪 → 只能整組開關、不夠彈性 → 用 JSON 直接跑 → 通用程式很慢 → 編譯器（使用者）；表格「決定」欄跟著改。
- 12/17 第 11 頁的表格改成流程圖（使用者同意）：和第 9 頁的表不重複；「省 1–17%」只在當場講和補充，「整台多 7–20 µs」只在補充。

#import "../../template.typ": *

#show: slides.with(
  title: "Security Gateway 專案進度",
  date: "2026-12-21",
)

// template 的 show raw 把 inline code 固定成 0.82 × 全域字級（縮小字級的表格、圖的
// 節點裡也一樣），所以 inline code 一律用 m("...")，字級跟著所在位置走
#let m(s) = text(font: font-mono, size: 1em, s)

// ---- 本報告用的小工具 ----
#let small-tbl(size: 0.85em, body) = text(size: size, body)
#let note(body) = text(size: 0.7em, fill: c-muted, body)

// 標題下一句
#let lead(body) = align(center, text(size: 0.95em, body))

// 表下的幾點（短）
#let points(..items) = align(center)[
  #block(width: 92%)[
    #set align(left)
    #set text(size: 0.88em)
    #set list(spacing: 0.8em)
    #list(..items)
  ]
]

// 實作狀態用框線表示：實線＝已實作、虛線＝還沒實作（planned: true）
#let sn(pos, body, color: c-muted, planned: false, size: 0.8em, width: auto, inset: 8pt, ..args) = node(
  pos,
  align(center, text(size: size, body)),
  shape: rect,
  fill: tint(color, amount: 90%),
  stroke: if planned { (paint: color, dash: "dashed", thickness: 1.2pt) } else { 1.2pt + color },
  corner-radius: 3pt,
  inset: inset,
  width: width,
  ..args,
)

// 容器框：只表示「在裡面」，用實線淡灰（虛線留給「還沒實作」）
#let frame(pos, body, enclose: (), color: c-line, inset: 10pt, ..args) = node(
  pos,
  body,
  enclose: enclose,
  stroke: 0.8pt + color,
  corner-radius: 4pt,
  inset: inset,
  fill: none,
  snap: -1,
  ..args,
)

// 箭頭樣式
#let ln(c) = 1pt + c
#let dln(c) = (paint: c, dash: "dashed", thickness: 1pt)
#let lbl(body, c: c-muted) = text(fill: c, body)

// 圖例的線段範例
#let sample(planned: false) = box(
  width: 1.1em, height: 0.7em, baseline: 0.1em, radius: 1.5pt,
  stroke: if planned { (paint: c-muted, dash: "dashed", thickness: 1pt) } else { 1pt + c-muted },
)

// 第 1 頁：這次新增的部分用綠底白字
#let new-node(pos, body, size: 0.66em, ..args) = node(
  pos,
  align(center, text(size: size, fill: white, weight: "bold", body)),
  shape: rect,
  fill: c-stage1,
  stroke: 1.2pt + c-stage1,
  corner-radius: 3pt,
  inset: 5pt,
  ..args,
)
#let new-sample = box(width: 1.1em, height: 0.7em, baseline: 0.1em, radius: 1.5pt, fill: c-stage1)

// 框內的小標籤
#let inner(body, c: c-stage1) = box(
  stroke: 0.8pt + c, inset: (x: 4pt, y: 2pt), radius: 2pt, fill: white, body,
)

// 還沒做的小標（虛線框）
#let todo-tag = box(
  stroke: (paint: c-muted, dash: "dashed", thickness: 1pt),
  inset: (x: 5pt, y: 3pt), radius: 2pt,
  text(size: 0.7em, fill: c-muted)[還沒做],
)

#title-slide

// =====================================================================
== 本次進度

#v(0em)
#align(center)[
  #diagram(
    spacing: (2.9cm, 1.45cm),
    node-stroke: none,
    sn((0, 1.5), [LAN], color: c-lan, width: 1.6cm, size: 0.85em, height: 1.3cm),
    sn((4, 1.5), [WAN], color: c-wan, width: 1.6cm, size: 0.85em, height: 1.3cm),
    frame((2, 1.5), [], enclose: ((1, 1), (3, 1), (1, 2), (3, 2), (2, 0)), inset: 12pt),
    node((2, 0), [], inset: 0pt),
    node((3, 1.5), text(size: 0.7em, fill: c-muted)[gateway], inset: 0pt),

    node(enclose: (<core>, <feat>), stroke: 0.8pt + c-stage1, corner-radius: 4pt, inset: 7pt, snap: -1),
    node((0.78, 1.58), text(size: 0.7em, weight: "bold", fill: c-stage1)[eBPF], inset: 0pt),
    sn((1, 1), [core eBPF program \ #v(1.15cm)], color: c-stage1, width: 5.4cm, size: 0.76em, inset: 6pt, height: 2.7cm, name: <core>),
    new-node((1, 1.2), [feature spec \ #text(weight: "regular")[（產生的程式）]], size: 0.7em, width: 3.8cm, height: 1.15cm, name: <spec>),
    sn((2, 1), [netfilter], color: c-stage2, width: 5.4cm, size: 0.76em, inset: 6pt, height: 1.9cm),
    sn((3, 1), [Suricata 8], color: c-stage3, width: 3.2cm, size: 0.76em, inset: 6pt, height: 1.9cm),
    sn((1, 2), [feature program], color: c-stage1, width: 5.4cm, size: 0.76em, inset: 6pt, height: 1.6cm, name: <feat>),
    sn((2, 2), [wnc-gw], color: c-stage3, width: 5.4cm, size: 0.76em, inset: 6pt, height: 1.6cm),
    sn((3, 2), [edge AI], color: c-stage3, planned: true, width: 3.2cm, size: 0.76em, inset: 6pt, height: 1.6cm),
    sn((2, 3.4), [cloud], color: c-cloud, planned: true, width: 2.4cm, size: 0.76em, inset: 6pt, height: 1.3cm),

    edge((0, 1.5), (2, 1.5), "<|-|>", stroke: ln(c-lan)),
    edge((2, 1.5), (4, 1.5), "<|-|>", stroke: ln(c-wan)),
    edge((1, 1), (1, 0), (4, 0), (4, 1.5), "-|>", stroke: 1.8pt + c-stage1, label: lbl(c: c-stage1)[*fast path*], label-pos: 50%, label-side: center, label-fill: true, label-size: 0.85em),
    edge((1, 1), (2, 1), "-|>", stroke: ln(c-stage1)),
    edge((2, 1), (3, 1), "-|>", lbl[copy／queue], label-side: left, label-size: 0.64em, stroke: ln(c-stage2)),
    edge((3, 1), (2, 2), "-|>", lbl[alert], label-side: right, label-pos: 25%, label-size: 0.7em, stroke: ln(c-stage3)),
    edge((2, 2), (2, 1), "-|>", lbl[trust（#m("ctmark")）], label-side: right, label-size: 0.7em, stroke: ln(c-stage3)),
    edge((1.85, 1.778), (1.285, 1.156), "-|>", lbl[trust（#m("tc")）], label-side: right, label-pos: 50%, label-size: 0.7em, stroke: ln(c-stage3)),
    edge((1, 2), (2, 2), "-|>", lbl[讀 map], label-side: right, label-size: 0.7em, stroke: ln(c-stage1)),
    edge(<spec>, (1.735, 1.908), "-|>", lbl(c: c-stage1)[特徵], label-side: right, label-pos: 35%, label-size: 0.7em, stroke: ln(c-stage1), layer: 1),
    edge((2, 2), (3, 2), "<|-|>", lbl[特徵], label-side: left, label-size: 0.7em, stroke: dln(c-stage3)),
    edge((2, 2), (2, 3.4), "<|-|>", lbl[特徵], label-side: right, label-size: 0.7em, stroke: dln(c-cloud)),
  )
]

#v(0.1em)
#align(center)[#text(size: 0.72em, fill: c-muted)[#new-sample  綠底：這次新增　　#sample()  實線：已實作　　#sample(planned: true)  虛線：還沒實作]]

// =====================================================================

// =====================================================================
= feature spec

== feature program 分開掛的問題

#lead[feature program 掛在哪個 hook 都有缺點]

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.85em)[
    #set table(inset: (x: 10pt, y: 6pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, left + horizon, left + horizon),
      [hook], [看不到的 packet], [其他問題],
      [#m("xdp")], [—], [Pi 4 的兩個 port 都 \ 沒有 native XDP],
      [#m("tc-ingress") \ （排在 core eBPF program 後面）], [trusted packet \ （已經被 redirect）], [],
      [#m("tc-ingress") \ （排在 core eBPF program 前面）], [—], [它的回傳值可以繞過 \ core eBPF program],
      [#m("tc-egress")], [被 drop 的 packet], [也會看到 gateway \ 自己送出的 packet],
    )
  ]
]

#v(0.6em)
#points(
  [使用者要自己寫 eBPF],
  [每支程式各自的 map，同一個值算好幾次],
)

// =====================================================================
== feature spec：用 JSON 描述特徵

#lead[不用寫 eBPF：寫一份 JSON，wnc-gw 建 map、產生 eBPF]

#grid(
  columns: (0.5fr, 0.5fr), column-gutter: 1.4em, align: horizon,
  [
    #[
      #show raw: set text(size: 12pt)
      ```toml
      # setting.toml
      [[features]]
      name = "per_src"
      spec = "/etc/wnc-gw/features/per_src.json"
      ```
      #v(0.2em)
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
    ]
  ],
  [
    #set text(size: 0.85em)
    #enum(
      spacing: 1em,
      [wnc-gw 定義好每個欄位怎麼從 packet 取得 \ #text(size: 0.9em, fill: c-muted)[#m("ip.src")、#m("l4.dst_port")、#m("tcp.flags")…]],
      [使用者選哪些當 key、哪些當 value 累加 \ #text(size: 0.9em, fill: c-muted)[或每個 packet 送一筆（#m("ring")）]],
      [wnc-gw 依此建 map、產生 eBPF \ #text(size: 0.9em, fill: c-muted)[輸出一樣寫到 #m("features/<name>.jsonl")]],
    )
  ],
)

#v(0.2em)
#align(center)[
  #diagram(
    spacing: (2.0cm, 1.0cm),
    node-stroke: none,
    sn((0, 0), [JSON], color: c-stage3, size: 0.68em),
    sn((1, 0), [wnc-gw 產生 eBPF 指令], color: c-stage3, size: 0.68em),
    sn((2, 0), [產生的程式], color: c-stage1, size: 0.68em),
    sn((3, 0), [core eBPF program], color: c-stage1, size: 0.68em),
    edge((0, 0), (1, 0), "-|>", stroke: ln(c-stage3)),
    edge((1, 0), (2, 0), "-|>", lbl[載入], label-side: left, label-size: 0.7em, stroke: ln(c-stage3)),
    edge((2, 0), (3, 0), "<|-|>", lbl(c: c-stage1)[tail call], label-side: left, label-size: 0.7em, stroke: ln(c-stage1)),
  )
]

// =====================================================================
== 範例 spec

#lead[11/23 的範例特徵：三種改寫成 spec，另外四種照舊用 feature program]

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.74em)[
    #set table(inset: (x: 10pt, y: 6.5pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, left + horizon, left + horizon),
      [特徵], [對應的特徵], [現在怎麼用],
      [#m("perpacket")], [Whisper（每個 packet 一筆）], [範例 spec（#m("ring")）],
      [#m("firstn")], [nPrint（每條 connection 前 5 個 packet）], [範例 spec（#m("ring")）],
      [#m("timewindow")], [host aggregation（每個來源 IP 的計數）], [範例 spec（#m("table")）],
      [#m("ladder")], [NetBeacon（第 2#super[k] 個 packet）], [feature program],
      [#m("window")], [CICIoT2023 的 39 個特徵（每 10 個 packet）], [feature program],
      [#m("flowend")], [CICFlowMeter 的 76 個特徵（CIC-IDS2017）], [feature program],
      [#m("connend")], [Zeek #m("conn.log")（IoT-23）], [feature program],
    )
  ]
]

#v(0.4em)
#points(
  [範例 spec：#m("wnc-gw features init <檔案> --from perpacket")],
  [下面四種：JSON 還寫不出，用 #m("tests/features/examples/") 的 feature program],
)

// =====================================================================
== 怎麼用

#v(0.2em)
#grid(
  columns: (0.45fr, 0.55fr), column-gutter: 1.4em, align: horizon,
  [
    #[
      #show raw: set text(size: 14pt)
      ```toml
      # setting.toml
      [[features]]
      name = "perpacket"
      spec = "/etc/wnc-gw/features/perpacket.json"
      ```
    ]
  ],
  [
    #set text(size: 0.8em)
    #enum(
      spacing: 0.8em,
      [#m("wnc-gw features init <檔案> --from perpacket") \ #text(size: 0.9em, fill: c-muted)[寫起始檔和 JSON Schema（也有 #m("--ring")、#m("--table")）]],
      [#m("wnc-gw features check <檔案>") \ #text(size: 0.9em, fill: c-muted)[列出 wnc-gw 補了什麼]],
      [#m("wnc-gw features test <name> <pcap>") \ #text(size: 0.9em, fill: c-muted)[用 pcap 試跑]],
      [#m("wnc-gw run") \ #text(size: 0.9em, fill: c-muted)[寫到 #m("/var/log/wnc-gw/features/<name>.jsonl")]],
    )
  ],
)

#v(0.6em)
#note[#m("perpacket") 的一筆（CIC-IDS2017 Benign）]
#v(-0.3em)
#[
  #show raw: set text(size: 0.62em)
  #block(width: 100%, fill: luma(245), inset: 8pt, radius: 3pt)[
    #raw("{\"ts_ms\":1797062006770,\"feature\":\"perpacket\",\"saddr\":\"192.33.31.192\",\"total_len\":78,\"proto\":6,\"tcp_flags\":24,\n \"proto_code\":1000,\"seq\":1,\"ts_ns\":17383007373078,\"ipd_ns\":8790,\"skb_tstamp\":0,\"drops\":0,\"ipd_s\":8.79e-6,\"proto_name\":\"tcp\"}", lang: "json", block: true)
  ]
]

// =====================================================================
== 在 core eBPF program 裡怎麼跑

#v(0.2em)
#align(center)[
  #diagram(
    spacing: (1.7cm, 1.0cm),
    node-stroke: none,
    sn((0, 0), [packet], color: c-muted, size: 0.72em),
    sn((1, 0), [core eBPF program \ 解析 header], color: c-stage1, size: 0.72em),
    sn((2, 0), [產生的程式 \ （feature spec）], color: c-stage1, size: 0.72em),
    sn((3, 0), [core eBPF program \ 查 trust map], color: c-stage1, size: 0.72em),
    sn((4, -0.6), [fast path \ （#m("redirect")）], color: c-stage1, size: 0.72em),
    sn((4, 0.6), [交回 kernel], color: c-muted, size: 0.72em),

    edge((0, 0), (1, 0), "-|>", stroke: ln(c-stage1)),
    edge((1, 0), (2, 0), "-|>", lbl(c: c-stage1)[tail call], label-side: left, label-size: 0.65em, stroke: ln(c-stage1)),
    edge((2, 0), (3, 0), "-|>", lbl(c: c-stage1)[tail call], label-side: left, label-size: 0.65em, stroke: ln(c-stage1)),
    edge((3, 0), (4, -0.6), "-|>", stroke: 1.8pt + c-stage1),
    edge((3, 0), (4, 0.6), "-|>", stroke: ln(c-muted)),
  )
]

#v(0.8em)
#points(
  [只掛一次：兩個 port 的 TCX ingress],
  [查 trust map 之前算：trusted packet、之後被 drop 的 packet 都算得到],
  [好幾份 spec 有相同的 state 時只算一次（例：#m("perpacket")、#m("timewindow") 的「上一個 packet 的時間」）],
  [沒有寫 spec：載入的 core eBPF program 和之前相同],
)

// =====================================================================
= 效能比較

== 怎麼比

#lead[特徵放進 core 值不值得：用 12/12 的 built-in feature（已移除）和分開掛比]

#v(0.1em)
#align(center)[#note[Pi 4 Model B（4 GB）、1000 MHz、#m("ids")、同一段 pcap 重複送； \ 整台 Pi 的 CPU 時間 ÷ packet 數（µs／packet）；每個值 2 輪]]

#v(0.3em)
#align(center)[
  #small-tbl(size: 0.82em)[
    #set table(inset: (x: 10pt, y: 8pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, left + horizon, center + horizon),
      [比較對象], [9 個 output 在哪裡算], [每個 packet 的 eBPF 程式],
      [只有 trust 轉送], [不算], [1 支],
      [feature program], [7 支 feature program，掛 #m("tc-egress")], [8 支],
      [built-in（no map sharing）], [core eBPF program 裡， \ 每種 feature 用自己的 map], [1 支],
      [built-in], [core eBPF program 裡], [1 支],
    )
  ]
]

#v(0.4em)
#align(center)[#note[9 個 output：#m("perpacket")、#m("firstn")、#m("ladder")、#m("timewindow")、#m("window")、#m("flowend_ended")＋#m("open")、#m("connend_ended")＋#m("conns")]]
#v(0.1em)
#align(center)[#note[流量：CIC-IDS2017 Benign（5,079 條 connection）、IoT-23 60-1 (Gafgyt)（59 條 connection）；#m("bridge")、#m("routed")]]

// =====================================================================
== 有 trust：省在哪裡

#v(0.1em)
#align(center)[#note[9 個 output、packet 全部 trusted；µs／packet]]

#v(0.2em)
#align(center)[#text(size: 0.9em)[built-in − feature program：前後兩批、20 與 50 kpps、共 32 個值全部省（−0.3…−3.1）]]

#v(0.3em)
#align(center)[
  #small-tbl(size: 0.78em)[
    #set table(inset: (x: 10pt, y: 9pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, center + horizon, center + horizon),
      [],
      [放進 core \ #text(size: 0.85em, weight: "regular")[built-in（no map sharing） \ − feature program]],
      [map sharing \ #text(size: 0.85em, weight: "regular")[built-in \ − built-in（no map sharing）]],
      [整台 CPU（µs／packet）], [−1.8…+2.1；16 個值 12 個省], [−2.6…+0.4；16 個值 15 個省],
      [eBPF 執行時間（µs／packet）], [分不出來], [−0.2…−0.8；16 個值都省],
    )
  ]
]

#v(0.2em)
#align(center)[#note[拆開的兩欄：4 種情境 × 20／50 kpps × 2 輪＝16 個值]]

#v(0.4em)
#align(center)[#text(size: 0.95em, weight: "bold")[有 trust 時，穩定省下來的是 map sharing；它只有放在同一支程式裡才做得到]]

// =====================================================================
== 每個 packet 的 CPU：沒有 trust

#align(center)[#note[9 個 output、不 trust 任何 connection（每個 packet 都交回 kernel、送 Suricata）； \ built-in − feature program，µs／packet，2 輪平均]]
#v(0.4em)
#align(center)[
  #small-tbl(size: 0.8em)[
    #set table(inset: (x: 12pt, y: 8pt))
    #tbl(
      columns: (auto, auto, auto, auto),
      align: (left + horizon, center + horizon, center + horizon, center + horizon),
      [], [5 kpps], [10 kpps], [20 kpps],
      [#m("bridge") CIC-IDS2017 Benign], [−9.7], [−4.9], [−3.0],
      [#m("bridge") CIC-IDS2017 FTP-Patator], [−4.5], [−6.0], [−2.4],
      [#m("routed") CIC-IDS2017 Benign], [−15.6], [−11.8], [−8.9],
      [#m("routed") CIC-IDS2017 FTP-Patator], [−16.0], [−10.5], [−6.6],
    )
  ]
]

#v(0.6em)
#points(
  [3 次量測、48 個值：built-in 全部比較省（9 個 output 成本的 4–18%）],
  [#m("routed") 的差大部分來自 hook 的位置： \ feature program 改掛 #m("tc-ingress") 就少 5–13 µs，但那裡看不到 trusted packet],
)

// =====================================================================
== feature spec 的成本

#v(0.1em)
#align(center)[#note[Pi 4、1000 MHz、只給 CAP_BPF；#m("perpacket")＋#m("firstn")＋#m("timewindow")，feature spec 是把它們寫成 JSON]]

#v(0.3em)
#align(center)[
  #small-tbl(size: 0.76em)[
    #set table(inset: (x: 9pt, y: 9pt))
    #tbl(
      columns: (auto, auto, auto, auto),
      align: (left + horizon, center + horizon, center + horizon, center + horizon),
      [做法], [eBPF 每個 packet \ #text(size: 0.85em, weight: "regular")[#m("BPF_PROG_TEST_RUN")]], [整台 CPU（µs／packet） \ #text(size: 0.85em, weight: "regular")[− built-in feature]], [載入],
      [built-in feature（手寫 eBPF）#super[†]], [2.26–2.43 µs], [—], [1.7 s],
      [通用程式照 JSON 執行（B）#super[†]], [11.6–11.7 µs], [有 trust +7.1…+20.4 \ 沒有 trust +11.3…+17.4 #super[\*]], [4.2 s],
      [wnc-gw 依 JSON 產生專用程式（A）], [2.17–2.23 µs], [有 trust −2.7…+2.2 \ 沒有 trust +0.3…+2.0 #super[†]], [0.24 s],
    )
  ]
]

#v(0.2em)
#align(center)[#note[#super[†] 移除 built-in feature 和 B 之前量的（commit #m("0425683")）　#super[\*] B 改成「相同的 state 只算一次」之前的版本]]

#v(0.5em)
#points(
  [wnc-gw 用 A：eBPF 和手寫一樣快，整台 CPU 和手寫差在 ±2 µs 內],
  [A 和參考模型逐筆相同；只給 CAP_BPF＋CAP_NET_ADMIN 在筆電、Pi 都通過],
)

// =====================================================================
= 決策與下一步

== 這兩週的決策與實驗

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.7em)[
    #set table(inset: (x: 7pt, y: 7pt))
    #tbl(
      columns: (auto, auto, 1fr, auto),
      align: (left + horizon, left + horizon, left + horizon, left + horizon),
      [問題], [試了什麼], [量到什麼（Pi）], [決定],
      [特徵要放在哪], [built-in feature： \ 7 種手寫 eBPF 編進 core], [比分開掛省（µs／packet）： \ 有 trust −0.3…−3.1 \ 沒有 trust −0.4…−16.0 \ （map sharing、掛點）], [放進 core 對；但只能整組選 \ → 改 feature spec，built-in 移除],
      [不寫 eBPF， \ JSON 怎麼跑], [B：通用程式照 JSON 執行], [eBPF 11.6 µs（手寫 2.3）； \ 整台多 7–20 µs], [不採用，已移除],
      [], [A：wnc-gw 產生專用指令], [eBPF 2.2–2.3 µs； \ 整台和手寫差 ±2 µs], [採用],
      [verifier 過不過得了], [A 產生的程式， \ 300 組隨機 spec], [最多要驗 76 萬條（上限 100 萬） \ → 改寫後最多 3.8 萬條], [比較不用分支等改寫],
      [載入多久], [3 份 spec，只給 CAP_BPF], [沒有 CAP_PERFMON 時 verifier 也走過關掉的程式碼： \ 5.2 s → 移除後 0.24 s], [移除 B 和 built-in feature],
    )
  ]
]

// =====================================================================
== 代價

#v(0.4em)
#align(center)[
  #small-tbl(size: 0.85em)[
    #set table(inset: (x: 14pt, y: 9pt))
    #tbl(
      columns: (auto, auto),
      align: (left + horizon, left + horizon),
      [代價], [現況],
      [JSON 還寫不出 #m("ladder")、#m("window")、 \ #m("flowend")、#m("connend")], [先用 feature program \ （#m("tests/features/examples/")）],
      [trusted packet 也算特徵], [和 feature program 掛 #m("tc-egress") 相同； \ 只算沒被 trust 的還沒做],
      [產生 eBPF 的程式要自己保證正確], [和參考模型逐筆比對、隨機 spec],
      [啟動時要產生、載入], [3 份 spec 0.24 s（Pi、只給 CAP_BPF）； \ 只在啟動時一次],
    )
  ]
]

// =====================================================================
== 下一步

#v(0.8em)
#align(center)[
  #block(width: 88%)[
    #set align(left)
    #grid(
      columns: (auto, 1fr), column-gutter: 0.9em, row-gutter: 1.1em, align: top,
      todo-tag, [JSON 寫得出另外四種：第 2#super[k] 個 packet、共用一個窗、 \ 每個方向的 state、connection 結束的規則、TCP 狀態機],
      todo-tag, [只算沒被 trust 的 packet：trusted packet 走 fast path 時不算特徵],
      todo-tag, [「一定要算」的特徵：trusted packet 也要算， \ 用來發現先正常、後攻擊的 connection],
      todo-tag, [XDP：有 native XDP 的硬體],
    )
  ]
]

#focus-slide[Q&A]

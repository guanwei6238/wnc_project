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

// 直條圖：每組幾根並排，組上方一個標註（例：−1%），下方是組名；y 軸只有淡格線和刻度
#let c-prog = rgb("#3a6ea5")   // feature program
#let c-spec-b = rgb("#c77b16") // 通用程式（B）
#let c-spec-a = rgb("#7c3aed") // 產生的程式（A）
#let colchart(groups, colors, ymax: 60, ticks: (0, 20, 40, 60), w: 11cm, h: 4.2cm, bw: 0.55cm, gap: 2pt, unit: "µs／packet") = {
  let n = groups.len()
  let k = colors.len()
  let slot = w / n
  let ax = 1.0cm
  let top-pad = 0.9cm
  box(width: w + ax, height: h + top-pad + 1.3cm, {
    place(top + left, dx: 0cm, dy: 0cm, text(size: 0.5em, fill: c-muted, unit))
    for t in ticks {
      let y = top-pad + h - h * t / ymax
      place(top + left, dx: ax, dy: y, line(length: w, stroke: if t == 0 { 0.8pt + c-muted } else { 0.4pt + luma(225) }))
      place(top + left, dx: 0cm, dy: y - 0.45em, box(width: ax - 0.2cm, align(right, text(size: 0.5em, fill: c-muted, str(t)))))
    }
    for (i, g) in groups.enumerate() {
      let x0 = ax + slot * i + (slot - (bw * k + gap * (k - 1))) / 2
      for (j, v) in g.vals.enumerate() {
        let bh = h * v / ymax
        place(top + left, dx: x0 + (bw + gap) * j, dy: top-pad + h - bh,
          rect(width: bw, height: bh, fill: colors.at(j), radius: (top-left: 3pt, top-right: 3pt)))
      }
      let peak = calc.max(..g.vals)
      place(top + left, dx: ax + slot * i, dy: top-pad + h - h * peak / ymax - 1.25em,
        box(width: slot, align(center, text(size: 0.62em, weight: "bold", g.note))))
      place(top + left, dx: ax + slot * i, dy: top-pad + h + 0.3em,
        box(width: slot, align(center, text(size: 0.5em, g.label))))
    }
  })
}
#let swatch(c) = box(width: 0.8em, height: 0.8em, baseline: 0.1em, radius: 1.5pt, fill: c)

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
    new-node((1, 1.2), [feature spec], size: 0.7em, width: 3.8cm, height: 1.15cm, name: <spec>),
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
    edge((2, 2), (2, 1), "-|>", lbl[trust（#m("ctmark")）], label-side: right, label-pos: 72%, label-size: 0.7em, stroke: ln(c-stage3)),
    edge((1.85, 1.778), (1.285, 1.156), "-|>", lbl[trust（#m("tc")）], label-side: right, label-pos: 28%, label-size: 0.7em, stroke: ln(c-stage3)),
    edge((1, 2), (2, 2), "-|>", lbl[讀 map], label-side: right, label-size: 0.7em, stroke: ln(c-stage1)),
    edge(<spec>, (1.735, 1.908), "-|>", lbl(c: c-stage1)[特徵], label-side: right, label-pos: 67%, label-size: 0.7em, stroke: ln(c-stage1), layer: 1),
    edge((2, 2), (3, 2), "<|-|>", lbl[特徵], label-side: left, label-size: 0.7em, stroke: dln(c-stage3)),
    edge((2, 2), (2, 3.4), "<|-|>", lbl[特徵], label-side: right, label-size: 0.7em, stroke: dln(c-cloud)),
  )
]

#v(0.1em)
#align(center)[#text(size: 0.72em, fill: c-muted)[#new-sample  綠底：這次新增　　#sample()  實線：已實作　　#sample(planned: true)  虛線：還沒實作]]

// =====================================================================

// =====================================================================
= feature spec

== feature spec：用 JSON 描述特徵

#lead[不用寫 eBPF：寫一份 JSON，wnc-gw 建 map、產生 eBPF]

#grid(
  columns: (0.5fr, 0.5fr), column-gutter: 1.4em, align: horizon,
  [
    #[
      #show raw: set text(size: 11pt)
      #file-box("setting.toml")[
        ```toml
        [[features]]
        name = "per_src"
        spec = "/etc/wnc-gw/features/per_src.json"
        ```
      ]
      #v(-0.2em)
      #file-box("/etc/wnc-gw/features/per_src.json")[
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
    ]
  ],
  [
    #set text(size: 0.85em)
    #enum(
      spacing: 1em,
      [wnc-gw 定義好每個欄位怎麼從 packet 取得 \ #text(size: 0.9em, fill: c-muted)[#m("ip.src")、#m("l4.dst_port")、#m("tcp.flags")…]],
      [使用者選哪些當 key、哪些當 value 累加 \ #text(size: 0.9em, fill: c-muted)[或每個 packet 送一筆（#m("ring")）]],
      [wnc-gw 依此建 map、產生 eBPF],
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
== feature spec 能做什麼

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.74em)[
    #set table(inset: (x: 10pt, y: 8pt))
    #tbl(
      columns: (auto, auto),
      align: (left + horizon, left + horizon),
      [類別], [內容],
      [輸出方式], [#m("ring")：每個 packet 一筆　#m("table")：依 key 累加],
      [packet 欄位], [16 個：#m("ip.src")、#m("l4.dst_port")、#m("tcp.flags")、#m("bytes.ip")、#m("time.ns")…],
      [跨 packet 的 state], [#m("count")：同 key 之前有幾個 packet　#m("since")：距離上一個同 key 的 packet 多久],
      [eBPF 運算], [#m("add")、#m("sub")、#m("mul")、#m("div")、#m("bit_and")、#m("bit_or")、#m("shl")、#m("shr") \ #m("eq")、#m("ne")、#m("lt")、#m("le")、#m("gt")、#m("ge")、#m("all")、#m("any")、#m("not") \ #m("bit_length")、#m("default")、#m("present")、#m("case")],
      [條件、分組], [#m("when")：符合才算　#m("group")：一個 packet 更新好幾組],
      [user space 運算], [#m("derived")：#m("add")、#m("sub")、#m("mul")、#m("div")、#m("mean")、#m("var")、#m("std") \ #m("delta")、#m("rate")、#m("scale")、#m("bucket")、#m("percentile")、#m("enum")],
    )
  ]
]

#v(0.4em)
#align(center)[#note[查欄位：#m("wnc-gw features sources")　格式：JSON Schema]]

// =====================================================================
== feature spec 和 feature program 的差別

#v(0.1em)
#align(center)[
  #small-tbl(size: 0.72em)[
    #set table(inset: (x: 10pt, y: 7pt))
    #tbl(
      columns: (auto, 1fr, 1fr),
      align: (left + horizon, left + horizon, left + horizon),
      [], [feature program], [feature spec],
      [需要的檔案], [eBPF 程式＋JSON 定義檔], [只有 JSON],
      [JSON 內容], [map 的排列：欄位、型別、順序、#m("merge")], [值從哪裡來：#m("from")、#m("add")、#m("state")、#m("when")、#m("group") \ （型別可不寫，wnc-gw 補）],
      [setting 欄位], [#m("name")、#m("program")、#m("entry")、#m("definition")、#m("hook")], [#m("name")、#m("spec")],
      [執行位置], [自己選：#m("xdp")／#m("tc-ingress")／#m("tc-egress")], [core eBPF program 裡、查 trust map 之前],
      [map 種類], [hash、lru_hash、array（含 per-CPU）、ringbuf], [#m("ring")，或 #m("table")（hash／per-CPU hash）],
      [可計算的特徵], [eBPF 做得到的都可以 \ （TCP 狀態機、connection 結束的規則）], [16 個欄位＋state＋運算],
      [到期刪除], [有：#m("expire")], [還沒做],
      [共同功能], table.cell(colspan: 2)[derived 13 種、輸出 #m("features/<name>.jsonl")、#m("features test") 用 pcap 試跑],
    )
  ]
]
// =====================================================================
== 範例 spec

#lead[上次的範例特徵，feature spec 目前做到前三種]

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.74em)[
    #set table(inset: (x: 10pt, y: 6.5pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, left + horizon, left + horizon),
      [範例], [對應的系統], [feature spec],
      [#m("perpacket")], [Whisper（每個 packet 一筆）], [已完成],
      [#m("firstn")], [nPrint（每條 connection 前 5 個 packet）], [已完成],
      [#m("timewindow")], [host aggregation（每個來源 IP 的計數）], [已完成],
      [#m("ladder")], [NetBeacon（第 2#super[k] 個 packet）], [未實作],
      [#m("window")], [CICIoT2023 的 39 個特徵（每 10 個 packet）], [未實作],
      [#m("flowend")], [CICFlowMeter 的 76 個特徵（CIC-IDS2017）], [未實作],
      [#m("connend")], [Zeek #m("conn.log")（IoT-23）], [未實作],
    )
  ]
]

// =====================================================================
== 怎麼用

#v(0.2em)
#[
#set text(size: 0.8em)
#enum(
  spacing: 0.7em,
  [#m("wnc-gw features init <檔案> --from perpacket") \ #text(size: 0.9em, fill: c-muted)[寫起始檔和 JSON Schema]],
  [#m("wnc-gw features check <檔案>") \ #text(size: 0.9em, fill: c-muted)[檢查，列出 wnc-gw 補了什麼]],
  [在 #m("setting.toml") 加 #m("[[features]]") \ #text(size: 0.9em, fill: c-muted)[#m("name")、#m("spec")，同第 2 頁]],
  [#m("wnc-gw features test perpacket <pcap>") \ #text(size: 0.9em, fill: c-muted)[用 pcap 試跑]],
  [#m("wnc-gw run") \ #text(size: 0.9em, fill: c-muted)[寫到 #m("/var/log/wnc-gw/features/perpacket.jsonl")]],
)
]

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
#[
  #set text(size: 0.9em)
  #enum(
    spacing: 1em,
    [*解析 header*：core eBPF program 先解析，結果交給產生的程式],
    [*算特徵*：所有 spec 產生成一支程式，相同的 state 只算一次],
    [*查 trust map*：算完特徵才查，所以 trusted packet 也算得到],
  )
]

// =====================================================================
= 效能比較

== built-in feature 怎麼做

#lead[依 11/23 會議的建議：特徵都寫進 core，再依設定做最佳化]

#v(0.3em)
#let step-arrow(body) = align(center + horizon)[
  #text(size: 0.6em, fill: c-muted, body) \
  #v(-0.9em)
  #text(size: 1.2em, fill: c-muted)[→]
]
#[
  #show raw: set text(size: 11pt)
  #grid(
    columns: (1fr, auto, 1.2fr, auto, 0.85fr), column-gutter: 0.5em, align: horizon,
    file-box("setting.toml")[
      ```toml
      builtin_features = [
        "perpacket", "firstn"
      ]
      ```
    ],
    step-arrow[開關寫成 \ 常數],
    file-box("core eBPF program：載入前")[
      ```c
      if (1) perpacket();
      if (1) firstn();
      if (0) ladder();
      if (0) timewindow();
      if (0) window();
      if (0) flowend();
      if (0) connend();
      check_trust_map();
      ```
    ],
    step-arrow[verifier \ 刪掉沒開的],
    file-box("載入後")[
      ```c
      perpacket();
      firstn();
      check_trust_map();
      ```
    ],
  )
]

#v(0.5em)
#[
  #set text(size: 0.88em)
  #enum(
    spacing: 0.8em,
    [七種特徵用手寫 eBPF，和 core 一起編好，每種一個開關],
    [載入前，wnc-gw 依設定把開關寫成常數，沒開的 map 縮到最小],
    [載入時，kernel 的 verifier 刪掉不會執行的程式碼],
  )
]

// =====================================================================
== 從 built-in feature 到 feature spec

#lead[#m("if") 只能刪掉寫好的特徵，不能改內容，所以改用 JSON 描述]

#v(0.3em)
#align(center)[
  #small-tbl(size: 0.78em)[
    #set table(inset: (x: 10pt, y: 9pt))
    #tbl(
      columns: (auto, auto, auto, auto, auto),
      align: (center + horizon, left + horizon, left + horizon, left + horizon, center + horizon),
      [], [做法], [怎麼跑], [改特徵內容], [eBPF 每個 packet],
      [1], [built-in feature], [事先編好，用 #m("if") 刪掉沒開的], [改 core、重新編譯], [2.3 µs],
      [2], [feature spec：通用程式], [事先編好，逐條執行 JSON 內容], [改 JSON], [11.7 µs],
      [*3*], [*feature spec：編譯器*], [*依 JSON 產生專用的 eBPF 指令*], [*改 JSON*], [*2.3 µs*],
    )
  ]
]

#v(0.5em)
#align(center)[#text(size: 0.9em, weight: "bold")[採用編譯器：改 JSON 就好，速度和手寫一樣]]

// =====================================================================
== 整台 Pi 的成本

#v(0.1em)
#align(center)[#text(size: 0.72em)[#swatch(c-prog) feature program　　#swatch(c-stage1) built-in feature　　#swatch(c-spec-a) feature spec]]
#v(-0.2em)
#align(center)[
  #colchart((
    (label: [有 trust \ #m("bridge") \ CIC-IDS2017 Benign], vals: (35.05, 33.70, 34.94), note: [0%]),
    (label: [有 trust \ #m("bridge") \ IoT-23 60-1], vals: (15.94, 13.29, 13.69), note: [−14%]),
    (label: [有 trust \ #m("routed") \ CIC-IDS2017 Benign], vals: (34.69, 33.99, 34.92), note: [+1%]),
    (label: [有 trust \ #m("routed") \ IoT-23 60-1], vals: (16.49, 15.54, 16.47), note: [0%]),
    (label: [沒有 trust \ #m("bridge") \ CIC-IDS2017 Benign], vals: (48.83, 48.53, 49.55), note: [+1%]),
    (label: [沒有 trust \ #m("routed") \ CIC-IDS2017 Benign], vals: (47.14, 40.83, 42.61), note: [−10%]),
  ), (c-prog, c-stage1, c-spec-a), ymax: 60, ticks: (0, 20, 40, 60), w: 22cm, h: 4.6cm, bw: 0.7cm)
]
#v(0.2em)
#align(center)[#text(size: 0.9em, weight: "bold")[feature spec 不用寫 eBPF，成本和 feature program 差不多]]

// =====================================================================
== 結論

// 三種做法依序排；灰框＝已移除、綠底＝採用；箭頭上是換做法的原因
#let way(x, name, how, adopted: false) = node(
  (x, 1),
  align(center, text(fill: if adopted { white } else { black })[
    #text(size: 0.95em, weight: "bold", name) \
    #v(-0.35em)
    #text(size: 0.72em, how)
  ]),
  shape: rect, width: 6.2cm, height: 2.7cm, inset: 6pt, corner-radius: 4pt,
  fill: if adopted { c-stage1 } else { luma(240) },
  stroke: 1.2pt + if adopted { c-stage1 } else { luma(170) },
)
// 問題的小標，底線的寬度＝它管到的框
#let question(x, w, body) = node((x, 0), inset: 0pt, width: 0pt,
  box(width: w, stroke: (bottom: 1pt + luma(170)), inset: (bottom: 5pt), align(center, text(size: 0.85em, fill: c-muted, body))))
#let ns(x, v, c: black) = node((x, 2), text(size: 1.15em, weight: "bold", fill: c, v), inset: 2pt)
#v(0.4em)
#align(center)[
  #diagram(
    spacing: (3.6cm, 0.45cm),
    node-stroke: none,
    question(0, 6.2cm)[特徵要放在哪],
    question(1.5, 16cm)[JSON 怎麼跑],
    way(0, [built-in feature], [手寫 eBPF 編進 core]),
    way(1, [通用程式], [逐條執行 JSON 內容]),
    way(2, [編譯器], [產生專用的 eBPF 指令], adopted: true),
    edge((0, 1), (1, 1), "-|>", [只能整組開關], label-side: left, label-size: 0.72em, stroke: 1.4pt + c-muted),
    edge((1, 1), (2, 1), "-|>", [太慢], label-side: left, label-size: 0.72em, stroke: 1.4pt + c-muted),
    ns(0, [2.3 µs]), ns(1, [11.7 µs]), ns(2, [2.3 µs], c: c-stage1),
  )
]
#align(center)[#note[eBPF 每個 packet（Pi）　　灰色：已移除　綠色：採用]]
#v(0.6em)
#align(center)[#text(size: 0.95em, weight: "bold")[feature spec：改 JSON 就好，成本和 feature program 差不多]]

#focus-slide[Q&A]

// =====================================================================
== 參考資料

#v(0.6em)
// 每筆兩行：名稱一行、網址一行
#let webref(name, url) = block(spacing: 0pt)[
  #name \
  #text(font: font-mono, size: 0.8em, link(url))
]
#align(center)[
  #block(width: 88%)[
    #set align(left)
    #set text(size: 0.8em)
    #set par(justify: false, leading: 0.5em)
    #stack(spacing: 1.1em,
      webref([eBPF Docs：Tail calls], "https://docs.ebpf.io/linux/concepts/tail-calls/"),
      webref([eBPF Docs：Verifier（dead code elimination）], "https://docs.ebpf.io/linux/concepts/verifier/"),
      webref([Cloudflare：xdpcap], "https://blog.cloudflare.com/xdpcap/"),
      webref([RFC 9669：BPF Instruction Set Architecture], "https://www.rfc-editor.org/rfc/rfc9669.html"),
      webref([JSON Schema], "https://json-schema.org/overview/what-is-jsonschema"),
      webref([Aya], "https://aya-rs.dev/book/"),
    )
  ]
]

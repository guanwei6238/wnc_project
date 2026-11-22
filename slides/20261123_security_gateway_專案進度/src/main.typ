#import "../../template.typ": *

#show: slides.with(
  title: "Security Gateway 專案進度",
  date: "2026-11-23",
)

// template 的 show raw 把 inline code 固定成 0.82 × 全域字級（縮小字級的表格、圖的
// 節點裡也一樣），所以 inline code 一律用 m("...")，字級跟著所在位置走
#let m(s) = text(font: font-mono, size: 1em, s)

// ---- 本報告用的小工具 ----
#let small-tbl(size: 0.85em, body) = text(size: size, body)
#let note(body) = text(size: 0.65em, fill: c-muted, body)
#let bad(body) = text(fill: c-bad, weight: "bold", body)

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

// 框內的小標籤（例如 core eBPF program 裡的 trust map）
#let inner(body, c: c-stage1) = box(
  stroke: 0.8pt + c, inset: (x: 4pt, y: 2pt), radius: 2pt, fill: white, body,
)

#title-slide

== 本次進度

#v(0em)
#align(center)[
  #diagram(
    spacing: (2.9cm, 1.75cm),
    node-stroke: none,
    sn((0, 1.5), [LAN], color: c-lan, width: 1.6cm, size: 0.85em, height: 1.3cm),
    sn((4, 1.5), [WAN], color: c-wan, width: 1.6cm, size: 0.85em, height: 1.3cm),
    frame((2, 1.5), [], enclose: ((1, 1), (3, 1), (1, 2), (3, 2), (2, 0)), inset: 12pt),
    node((2, 0), [], inset: 0pt),
    node((3, 1.5), text(size: 0.7em, fill: c-muted)[gateway], inset: 0pt),

    node(enclose: (<core>, <feat>), stroke: 0.8pt + c-stage1, corner-radius: 4pt, inset: 7pt, snap: -1),
    node((1, 1.5), text(size: 0.7em, weight: "bold", fill: c-stage1)[eBPF], inset: 0pt),
    sn((1, 1), [core eBPF program], color: c-stage1, width: 5.4cm, size: 0.76em, inset: 6pt, height: 1.9cm, name: <core>),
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
    edge((2, 2), (1, 1), "-|>", lbl[trust（#m("tc")）], label-side: right, label-pos: 50%, label-size: 0.7em, stroke: ln(c-stage3)),
    edge((1, 2), (2, 2), "-|>", lbl[讀 map], label-side: right, label-size: 0.7em, stroke: ln(c-stage1)),
    edge((2, 2), (3, 2), "<|-|>", lbl[特徵], label-side: left, label-size: 0.7em, stroke: dln(c-stage3)),
    edge((2, 2), (2, 3.4), "<|-|>", lbl[特徵], label-side: right, label-size: 0.7em, stroke: dln(c-cloud)),
  )
]

#v(0.1em)
#align(center)[#text(size: 0.72em, fill: c-muted)[#sample()  實線：已實作　　#sample(planned: true)  虛線：還沒實作]]

// =====================================================================
= trust 搬到 TC

== fast path：packet 怎麼走

#v(1.2em)
#align(center)[
  #diagram(
    spacing: (1.4cm, 2.5cm),
    node-stroke: none,
    sn((0, 1), [port A \ TCX ingress], color: c-muted, width: 4.6cm, size: 1em),
    sn((1, 1), [core eBPF program], color: c-stage1, width: 7.0cm, size: 1em),
    sn((1, 0), [trust map], color: c-stage1, width: 3.6cm, size: 0.95em, inset: 7pt),
    sn((3, 1), [port B], color: c-muted, width: 3.2cm, size: 1em),

    sn((1, 2), [bridge／routing], color: c-stage2.lighten(40%), width: 7.0cm, size: 1em),
    sn((2, 2), [netfilter], color: c-stage2.lighten(40%), width: 4.4cm, size: 1em),
    sn((3, 2), [Suricata], color: c-stage3.lighten(40%), width: 3.2cm, size: 1em),
    node((2.45, 1.24), text(size: 0.8em, fill: c-muted)[#m("routed")：TTL −1、修 checksum], inset: 0pt),

    edge((0, 1), (1, 1), "-|>", stroke: ln(c-stage1)),
    edge((1, 1), (1, 0), "<|-|>", lbl[查詢／純 SYN 刪除], label-side: right, label-size: 0.85em, stroke: ln(c-stage1)),
    edge((1, 1), (3, 1), "-|>", stroke: 1.8pt + c-stage1, label: lbl(c: c-stage1)[*fast path*：#m("redirect")], label-side: left, label-size: 1em),
    edge((1, 1), (1, 2), "-|>", lbl[沒 trust：#m("TCX_NEXT")], label-side: left, label-size: 0.85em, stroke: ln(c-muted)),
    edge((1, 2), (2, 2), "-|>", stroke: ln(c-muted)),
    edge((2, 2), (3, 2), "-|>", stroke: ln(c-muted)),
  )
]

== 每個 trusted packet 省多少

#v(0.1em)
#align(center)[#text(size: 0.65em, fill: c-muted)[Pi 4、1000 MHz、實體網卡、#m("ips")、50 kpps；整台 Pi 的 CPU 時間 ÷ packet 數（µs／packet）；2 輪平均]]

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.9em)[
    #set table(inset: (x: 12pt, y: 6.5pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, center + horizon, center + horizon),
      [slice], [#m("bridge")：ct mark → TC], [#m("routed")：ct mark → TC],
      [IoT-23 60-1 (Gafgyt)], [14.2 → 8.8（−38%）], [11.1 → 9.2（−17%）],
      [IoT-23 Honeypot-5-1 (Amazon Echo)], [30.5 → 24.7（−19%）], [29.4 → 25.2（−14%）],
      [CIC-IDS2017 Benign], [30.8 → 26.4（−15%）], [28.6 → 26.9（−6%）],
      [CIC-IDS2017 FTP-Patator], [30.1 → 22.6（−25%）], [27.2 → 23.2（−15%）],
      [CIC-DDoS2019 Benign], [29.5 → 26.6（−10%）], [27.3 → 25.3（−7%）],
      [CICIoT2023 Benign], [29.6 → 25.7（−13%）], [27.3 → 29.5（#bad[+8%]）],
    )
  ]
]

#v(0.3em)
#align(center)[#text(size: 0.9em)[throughput（全部 trusted、丟包 ≤ 0.1%，#m("bridge")）：ct mark 50–80 → TC 50–197 kpps]]

// =====================================================================
= #m("[trust] backend")

== #m("tc") 與 #m("ctmark")

#v(0.1em)
#align(center)[#text(size: 1.1em)[#m("[trust] backend = \"tc\"")（default）／#m("\"ctmark\"")]]

#v(0.8em)
#align(center)[
  #small-tbl(size: 0.85em)[
    #set table(inset: (x: 10pt, y: 15pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, left + horizon, left + horizon),
      [], [#m("tc")（default）], [#m("ctmark")],
      [trust 存在], [trust map（5-tuple，每個方向一筆）], [conntrack entry 的 ct mark],
      [port 重用], [純 SYN 刪 trust], [純 SYN 清 mark],
      [TCX 不能用], [沒有 trust], [不影響],
    )
  ]
]

// =====================================================================
= 特徵

== 特徵框架

#v(0.2em)
#align(center)[
  #diagram(
    spacing: (1.0cm, 1.5cm),
    node-stroke: none,
    frame((0, 0.5), [], enclose: ((0, 0), (0, 1), (0, -0.55)), inset: 6pt),
    node((0, -0.55), text(size: 0.62em, fill: c-muted)[使用者提供], inset: 0pt),
    frame((3.5, 0.5), [], enclose: ((1, 0.5), (2, 0.5), (3, 0.5), (4, 0.5), (5, 0.5), (3, -0.55)), inset: 6pt),
    node((3, -0.55), text(size: 0.62em, fill: c-muted)[wnc-gw], inset: 0pt),

    sn((0, 0), [#m("flows.o") \ feature program], color: c-stage1, size: 0.72em, inset: 6pt),
    sn((0, 1), [#m("flows.json") \ definition], color: c-stage3, size: 0.72em, inset: 6pt),
    sn((1, 0.5), [檢查格式], color: c-stage3, size: 0.72em, inset: 6pt),
    sn((2, 0.5), [載入、 \ 掛到 hook], color: c-stage1, size: 0.72em, inset: 6pt),
    sn((3, 0.5), [讀 map \ 或 ring buffer], color: c-stage3, size: 0.72em, inset: 6pt),
    sn((4, 0.5), [照 definition \ 解碼], color: c-stage3, size: 0.72em, inset: 6pt),
    sn((5, 0.5), [#m("features/") \ #m("<name>.jsonl")], color: c-stage3, size: 0.72em, inset: 6pt),
    sn((3.5, 2.2), [edge AI], color: c-stage3, planned: true, size: 0.72em, inset: 6pt),
    sn((4.5, 2.2), [cloud], color: c-cloud, planned: true, size: 0.72em, inset: 6pt),

    edge((0, 0), (1, 0.5), "-|>", stroke: ln(c-stage1)),
    edge((0, 1), (1, 0.5), "-|>", stroke: ln(c-stage3)),
    edge((1, 0.5), (2, 0.5), "-|>", stroke: ln(c-stage3)),
    edge((2, 0.5), (3, 0.5), "-|>", stroke: ln(c-stage3)),
    edge((3, 0.5), (4, 0.5), "-|>", stroke: ln(c-stage3)),
    edge((4, 0.5), (5, 0.5), "-|>", stroke: ln(c-stage3)),
    edge((4, 0.5), (3.5, 2.2), "-|>", stroke: dln(c-stage3)),
    edge((4, 0.5), (4.5, 2.2), "-|>", stroke: dln(c-cloud)),
  )
]

#v(0.2em)
#align(center)[
  #block(width: 80%)[
    #set align(left)
    #set text(size: 1.0em)
    #set list(spacing: 0.9em)
    - definition 描述 map 的格式
  ]
]

== eBPF 和 user space 怎麼溝通

#align(center)[
  #diagram(
    spacing: (3.9cm, 0.8cm),
    node-stroke: none,
    node(enclose: (<fp>, <map>, <rb>), stroke: 0.8pt + c-line, corner-radius: 4pt, inset: 8pt, snap: -1),
    node((0.5, -0.75), text(size: 0.62em, fill: c-muted)[kernel], inset: 0pt),
    node((2, 0.98), text(size: 0.62em, fill: c-muted)[user space], inset: 0pt),

    sn((0, 0.5), [feature program \ #text(size: 0.85em)[（每個 packet 跑一次）]], color: c-stage1, size: 0.72em, inset: 6pt, name: <fp>),
    sn((1, 0), [map \ #text(size: 0.85em)[累計狀態]], color: c-stage1, size: 0.72em, inset: 6pt, width: 3.9cm, name: <map>),
    sn((1, 1), [ring buffer \ #text(size: 0.85em)[一筆一筆的事件]], color: c-stage1, size: 0.72em, inset: 6pt, width: 3.9cm, name: <rb>),
    sn((2, 0.5), [wnc-gw \ #text(size: 0.85em)[照 definition 解碼]], color: c-stage3, size: 0.72em, inset: 6pt, name: <gw>),

    edge((0, 0.5), (1, 0), "-|>", lbl[更新（累加）], label-side: left, label-size: 0.62em, stroke: ln(c-stage1)),
    edge((0, 0.5), (1, 1), "-|>", lbl[送一筆], label-side: right, label-size: 0.62em, stroke: ln(c-stage1)),
    edge((1, 0), (2, 0.5), "-|>", lbl[每 #m("interval") 秒讀快照], label-side: left, label-pos: 62%, label-size: 0.62em, stroke: ln(c-stage3)),
    edge((1, 1), (2, 0.5), "-|>", lbl[kernel 通知就取走], label-side: right, label-pos: 62%, label-size: 0.62em, stroke: ln(c-stage3)),
  )
]

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.7em)[
    #set table(inset: (x: 8pt, y: 5pt))
    #tbl(
      columns: (auto, auto, auto, auto),
      align: (left + horizon, left + horizon, left + horizon, left + horizon),
      [#m("op")], [user space 怎麼算], [#m("op")], [user space 怎麼算],
      [#m("add")、#m("sub")、#m("mul")、#m("div")], [兩個欄位加減乘除], [#m("delta")], [這次 − 上次（同一個 key）],
      [#m("scale")], [欄位 × 常數（例如 ns → s）], [#m("rate")], [（這次 − 上次）÷ 兩次讀的間隔],
      [#m("mean")], [sum ÷ count], [#m("bucket")], [落在第幾個 bin],
      [#m("var")、#m("std")], [sumsq ÷ n − mean²；std 再開根號], [#m("percentile")], [histogram 累加到 p%，取那個 bin 的上界],
      [], [], [#m("enum")], [數值換成名稱（例如 6 → tcp）],
    )
  ]
]

#v(0.1em)
#align(center)[#text(size: 0.78em)[eBPF 只累加 sum、sumsq、count、histogram（verifier 不允許浮點）]]

== 設定檔與 definition

#v(0em)
#grid(
  columns: (0.92fr, 1.08fr), column-gutter: 1.2em, align: top,
  [
    #text(size: 0.85em, weight: "bold")[#m("setting.toml")]
    #v(0.15em)
    #[
      #show raw: set text(size: 13pt)
      ```toml
      [[features]]
      name = "flows"
      program = "/etc/wnc-gw/features/flows.o"
      entry = "flows"
      definition = "/etc/wnc-gw/features/flows.json"
      hook = "tc-ingress"
      interval = 1
      ```
    ]
  ],
  [
    #text(size: 0.85em, weight: "bold")[#m("flows.json")（definition）]
    #v(0.15em)
    #[
      #show raw: set text(size: 12pt)
      ```json
      {
        "map": "FLOWS",
        "key": [
          {"name": "saddr", "type": "ipv4"},
          {"name": "daddr", "type": "ipv4"},
          {"name": "sport", "type": "u16", "endian": "big"},
          {"name": "dport", "type": "u16", "endian": "big"},
          {"name": "proto", "type": "u8"}],
        "value": [
          {"name": "packets",   "type": "u64"},
          {"name": "bytes",     "type": "u64"},
          {"name": "len_sumsq", "type": "u64"},
          {"name": "first_ns",  "type": "u64"},
          {"name": "last_ns",   "type": "u64"},
          {"name": "hist", "type": "u32", "len": 4}],
        "derived": [
          {"name": "len_mean", "op": "mean",
           "sum": "bytes", "count": "packets"},
          {"name": "pps", "op": "rate", "of": "packets"}]
      }
      ```
    ]
  ],
)

== 載入前的檢查

#align(center)[
  #small-tbl(size: 0.7em)[
    #set table(inset: (x: 8pt, y: 4.6pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, left + horizon, left + horizon),
      [], [檢查], [不合的情況],
      table.cell(rowspan: 9)[definition],
      [檔案], [不存在、超過 64 KiB、不是合法 JSON],
      [欄位的 #m("type")], [不是 #m("u8")–#m("u64")、#m("i8")–#m("i64")、#m("ipv4")、#m("ipv6")],
      [欄位的設定], [#m("len") 不在 1–1024；位址寫了 #m("endian") 或做成陣列；#m("merge") 寫在 key],
      [名稱], [不是小寫英文、數字、底線或超過 64 字；key、value、derived 之間重複],
      [數量], [#m("key")／#m("value") 是空的；欄位、derived 超過 128 個],
      [#m("op")], [不在 13 種裡；這種 #m("op") 要寫的 key 多寫或少寫],
      [derived 的引用], [不是 key、value 或前面的 derived；型別不合；互相引用],
      [參數], [#m("p") 不是大於 0、最多 100；#m("bounds") 個數和陣列長度不同；#m("by") 不是有限的數],
      [#m("delta")、#m("rate")], [definition 沒有 key（ring buffer）],
      table.cell(rowspan: 6)[和 #m(".o") 對照],
      [程式], [不存在、不是 eBPF 的 ELF],
      [entry], [沒有這個函式，或和 hook 不合（#m("xdp") 要 XDP 程式，#m("tc-*") 要 TC 程式）],
      [map], [ELF 裡沒有這個 map，或不是支援的種類],
      [長度], [key／value 長度和 map 不同；ring buffer 寫了 key；per-CPU 沒寫 #m("merge")],
      [BTF], [欄位名稱、offset、大小、有無號和程式的 struct 不同（例如順序寫反）],
      [沒有 BTF], [只能比長度（warning）],
    )
  ]
]

== 主流 AI 要的特徵

#v(0.4em)
#align(center)[
  #small-tbl(size: 0.8em)[
    #set table(inset: (x: 9pt, y: 7pt))
    #tbl(
      columns: (auto, auto, auto, auto),
      align: (left + horizon, left + horizon, left + horizon, left + horizon),
      [granularity], [代表], [特徵], [user space 讀],
      [per packet], [Whisper], [length、protocol、IAT], [ring buffer],
      [first N packets], [nPrint], [前 5 個 packet 的 header bytes], [ring buffer],
      [2#super[k]-th packet], [NetBeacon], [length mean／variance、histogram], [ring buffer],
      [every N packets], [CICIoT2023], [flag count、protocol ratio 等 39 個], [ring buffer],
      [flow end], [CIC-IDS2017、\ CIC-DDoS2019、IoT-23], [CICFlowMeter 76 個 \ Zeek #m("conn.log")], [ring buffer＋map],
      [every T seconds], [host aggregation], [每個 host 的 IP、port、length count], [map（每 T 秒讀）],
    )
  ]
]

== 特徵要多花多久

#v(0.1em)
#align(center)[#text(size: 0.65em, fill: c-muted)[Pi 4、1000 MHz、#m("bridge")、#m("ids")、20 kpps、全部 trusted；整台 Pi 的 CPU 時間 ÷ packet 數（µs／packet）；2 輪平均]]

#v(0.2em)
#align(center)[
  #small-tbl(size: 0.85em)[
    #set table(inset: (x: 12pt, y: 6pt))
    #tbl(
      columns: (auto, auto, auto),
      align: (left + horizon, center + horizon, center + horizon),
      [], [CIC-IDS2017 Benign \ #text(size: 0.8em)[5,079 條 connection]], [IoT-23 60-1 (Gafgyt) \ #text(size: 0.8em)[59 條 connection]],
      [只有 trust 轉送], [36.5], [15.4],
      [＋per packet], [+31.3（+86%）], [+12.3（+80%）],
      [＋first N packets], [+1.2（+3%）], [+0.9（+6%）],
      [＋2#super[k]-th packet], [+0.9（+2%）], [≈ 0],
      [＋every N packets], [+9.0（+25%）], [+7.3（+47%）],
      [＋flow end], [+14.5（+40%）], [+2.5（+16%）],
      [＋every T seconds], [+3.7（+10%）], [+1.3（+9%）],
    )
  ]
]

#v(0.3em)
#align(center)[#text(size: 0.62em, fill: c-muted)[括號：比只有 trust 轉送多幾 %]]

#focus-slide[Q&A]

# feature spec 參考手冊

用一份 JSON 描述要從封包算出什麼特徵，wnc-gw 依此產生 eBPF，不用自己寫 eBPF 程式。

設計理由、驗證和成本在 [DECISIONS.md §26](../DECISIONS.md)。寫不出來的特徵（例如要看 payload、要自己的狀態機）要自己寫 eBPF，見 [README](../README.md) 的 `[[features]]`（`program`、`definition`）。

- [1. 快速開始](#1-快速開始)
- [2. 完整例子](#2-完整例子)
- [3. 最外層參數](#3-最外層參數)
- [4. 欄位（key、value）](#4-欄位keyvalue)
- [5. state：跨封包記住的值](#5-state跨封包記住的值)
- [6. group：一個封包更新好幾組計數](#6-group一個封包更新好幾組計數)
- [7. 值的寫法（from、add、when）](#7-值的寫法fromaddwhen)
- [8. derived：讀出來之後才算的欄位](#8-derived讀出來之後才算的欄位)
- [9. 注意事項](#9-注意事項)
- [10. 上限](#10-上限)
- [11. record：一條 flow 或一個窗一筆](#11-record一條-flow-或一個窗一筆)
- [12. connection：Zeek conn.log 的連線紀錄](#12-connectionzeek-connlog-的連線紀錄)
- [13. 維護這份文件](#13-維護這份文件)

## 1. 快速開始

```bash
# 1. 產生起始檔（不會覆寫已有的檔案），旁邊會放 feature_spec.schema.json 給編輯器用
wnc-gw features init syn.json --table        # 或 --ring
wnc-gw features init tw.json --from timewindow   # 從範例開始，--help 列出 7 個範例

# 2. 列出可以用的封包欄位
wnc-gw features sources

# 3. 檢查，並列出 wnc-gw 自動補了什麼
wnc-gw features check syn.json
```

在 `setting.toml` 加上：

```toml
[[features]]
name = "syn"                              # 小寫字母、數字、_；不能和別的特徵重複
spec = "/etc/wnc-gw/features/syn.json"    # 絕對路徑
interval = 1                              # 幾秒讀一次 table（1–3600，預設 1）；ring 不看這個
```

不寫 `program`、`entry`、`definition`、`hook`、`xdp_mode`，寫了會報錯（C004）。

```bash
# 4. 用 pcap 試跑，不掛到網卡（要 root）；--pcap-time 用 pcap 裡的時間
sudo wnc-gw features test syn traffic.pcap --pcap-time

# 5. 正式執行
sudo wnc-gw doctor
sudo wnc-gw run
```

`run` 的輸出在 `/var/log/wnc-gw/features/<name>.jsonl`，一行一筆，到 64 MiB 時改名成 `.jsonl.1`（只留一份舊的）。每行開頭是 `ts_ms`、`feature`，接著依序是 key、value、derived 的欄位。

改了 spec 要重新啟動 `wnc-gw run` 才會生效。

## 2. 完整例子

### table：每個來源 IP 的 SYN 比例

```json
{
  "$schema": "feature_spec.schema.json",
  "table": {"entries": 4096},
  "when": {"op": "eq", "args": ["ip.proto", 6]},
  "key": [{"name": "saddr", "from": "ip.src"}],
  "value": [
    {"name": "pkts", "add": 1},
    {"name": "bytes", "add": "ip.total_len"},
    {"name": "syns", "add": {"op": "eq", "args": [{"op": "bit_and", "args": ["tcp.flags", 18]}, 2]}}
  ],
  "derived": [
    {"name": "syn_ratio", "op": "div", "args": ["syns", "pkts"]},
    {"name": "mean_len", "op": "mean", "sum": "bytes", "count": "pkts"},
    {"name": "pps", "op": "rate", "of": "pkts"}
  ]
}
```

- 只看 TCP（`ip.proto` 是 6），依來源 IP 分開累加。
- `syns`：18 是 SYN(2)＋ACK(16)，取這兩個位元後等於 2，就是只有 SYN、沒有 ACK。比較的結果是 1 或 0，直接加起來就是個數。

用 `tests/demo/pcaps/mirai.pcap`（500 個封包）試跑的其中一筆：

```text
{"ts_ms":1797314391724,"feature":"syn","saddr":"192.168.1.195","pkts":253,"bytes":20692,"syns":10,"syn_ratio":0.039525691699604744,"mean_len":81.78656126482214,"pps":null}
```

`pps` 是 null：`rate` 要有前後兩次讀取才算得出來，`features test` 只讀一次。

### ring：每條 flow 前 3 個封包各送一筆

```json
{
  "$schema": "feature_spec.schema.json",
  "ring": {},
  "state": [
    {"name": "index", "kind": "count", "key": "flow", "when": "l4.present"},
    {"name": "gap", "kind": "since", "key": "flow", "when": "l4.present"}
  ],
  "when": {"op": "lt", "args": ["index", 3]},
  "value": [
    {"name": "saddr", "from": "ip.src"},
    {"name": "daddr", "from": "ip.dst"},
    {"name": "dport", "from": "l4.dst_port"},
    {"name": "index", "type": "u8", "from": "index"},
    {"name": "len", "from": "ip.total_len"},
    {"name": "gap_ns", "type": "u64", "from": {"op": "default", "args": ["gap", 0]}}
  ]
}
```

- `index` 是「這條 flow 之前有幾個封包」，所以小於 3 就是前 3 個。
- 第一個封包沒有 `gap`，用 `default` 補 0，否則那一筆不會送出。

更多例子在 [`spec_examples/`](../spec_examples/)：

| 檔案 | 模式 | 內容 |
|---|---|---|
| `perpacket.json` | ring | 每個封包一筆，示範 `case`、`since`、`derived` 的 `enum` |
| `firstn.json` | ring | 每條 flow 前 5 個封包的原始 header，示範 `bytes.ip`、`bytes.l4` |
| `timewindow.json` | table | 每個來源依目的地、port、大小、間隔分別計數，示範 `group`、`overflow`、`delta` |
| `ladder.json` | record | 每條 flow 在第 2、4、8… 個封包各送一筆累計值（NetBeacon），示範 `keep` |
| `window.json` | record | 每 10 個封包一筆（CICIoT2023），示範沒有 key、`frames`、`carry`、`reset` |
| `flowend.json` | record | 每條 flow 結束時一筆（CICFlowMeter），示範 `before`、`send`、`remove` |
| `connend.json` | connection | 每條連線結束時一筆（Zeek conn.log） |

## 3. 最外層參數

| 參數 | 用在 | 必填 | 作用 |
|---|---|---|---|
| `ring` | — | 四種模式選一 | 每個符合 `when` 的封包送一筆。`{}` 就是全部用預設值 |
| `ring.size` | ring | | 緩衝區 bytes，2 的次方，4096–2^30，預設 4194304（4 MiB） |
| `table` | — | 四種模式選一 | 依 `key` 累加，user space 每 `interval` 秒讀一次 |
| `table.entries` | table | | 最多幾個 key，1–2^24，預設 65536 |
| `table.per_cpu` | table | | 每顆 CPU 各記一份、讀的時候再合併，封包路徑上不用 atomic。預設 `true` |
| `record` | — | 四種模式選一 | 每個 key 一筆開著的紀錄，結束時送出（§11） |
| `connection` | — | 四種模式選一 | 每條連線一筆，照 Zeek 的 conn.log（§12） |
| `let`、`end`、`expire`、`expire_send` | record | | 見 §11 |
| `frames` | 都可以 | | `["ipv4", "arp"]`：ARP 也算。預設只有 IPv4 |
| `when` | 都可以 | | 條件，結果不是 0 才輸出（ring）或更新（table）。預設每個封包都算 |
| `key` | table | 沒有 `group` 時必填 | 依什麼分組（§4） |
| `value` | 都可以 | 是 | 輸出的欄位（§4） |
| `group` | table | | 一個封包更新好幾組計數（§6） |
| `overflow` | table | | table 滿了時，放不下的更新記到哪裡（見下） |
| `state` | 都可以 | | 跨封包記住的值（§5） |
| `derived` | 都可以 | | 在 user space 算的欄位（§8） |
| `map` | 都可以 | | map 的名稱，1–15 個字元。預設是特徵名稱的大寫，通常不用寫 |
| `$schema` | 都可以 | | schema 的路徑，給編輯器用，wnc-gw 不看 |

**ring 還是 table？** 要保留每個封包的資訊（順序、間隔、header）用 ring；只要統計量用 table。ring 的輸出量和封包數成正比，table 和 key 的數量成正比。

**`overflow`**：指定一個固定的 key，table 滿了之後每次放不進去的更新，就在這個 key 的 `count` 欄位加 1。`key` 裡每個 key 欄位（包含 `group` 的兩欄）都要給一個常數。

```text
"overflow": {"key": {"saddr": "0.0.0.0"}, "count": "pkts"}
```

挑一個不會真的出現的 key，並預留它會佔掉一個 `entries`。

## 4. 欄位（key、value）

`key` 和 `value` 都是欄位的清單。

| 參數 | 用在 | 作用 |
|---|---|---|
| `name` | 全部 | 欄位名稱：小寫字母開頭，只有小寫字母、數字、`_`，最多 64 字元。`ts_ms`、`feature` 保留，key、value、derived 之間不能重複 |
| `from` | `key`、ring 的 `value` | 值從哪裡來（§7） |
| `add` | table 的 `value` | 每次更新加多少（§7），要是整數 |
| `type` | 全部 | `u8` `u16` `u32` `u64` `i8` `i16` `i32` `i64` `ipv4` `ipv6`。`from` 直接寫封包欄位時照那個欄位；`add` 預設 `u64`；`from` 是運算、state、常數時必填 |
| `len` | ring 的 `value` | 陣列長度，只給 `bytes.ip`、`bytes.l4` 用，預設 60。header 比陣列長時那一筆不送 |
| `endian` | `key`、ring 的 `value` | 整數存在記錄裡的順序，`little`（預設）或 `big`。輸出的 JSON 數字不受影響，一般不用寫 |
| `merge` | table 的 `value` | 各 CPU 的副本怎麼合併：`sum`（預設）、`min`、`max`、`or`、`first`。spec 的欄位都是累加的，用預設的 `sum` 才有意義 |

- table 的 `value` 只能是 `u32`、`u64`、`i32`、`i64`，不能是陣列。
- 位址只能放進 `ipv4`，或沒有寫 `endian: "big"` 的 `u32`、`i32`（保留封包裡的 byte 順序）。封包欄位沒有 IPv6，所以 `ipv6` 目前用不到。
- ring 沒有寫 `ring.drops` 時，wnc-gw 會在最後自動加一欄 `drops`。

## 5. state：跨封包記住的值

後面的 `state`、`when`、`key`、`value` 可以用名稱引用前面定義的 state。

| 參數 | 必填 | 作用 |
|---|---|---|
| `name` | 是 | 名稱，規則同欄位 |
| `kind` | 是 | `count`：這個 key **之前**有幾個封包（第一個是 0）。`since`：距離上一個同 key 的封包幾 ns（第一個沒有值） |
| `key` | | `"flow"`、值的清單，或不寫 |
| `entries` | | 最多記幾個 key，1–2^24，預設 65536。沒有 `key` 時不能寫 |
| `when` | | 只有符合的封包才更新；不符合的封包，這個 state 沒有值 |

`key` 的三種寫法：

- `"flow"`：5-tuple，兩個方向算同一條。
- `["ip.src"]`、`["ip.src", "l4.dst_port"]`：依這些值分開，最多 8 個。
- 不寫：全部封包共用一個。

state 滿了之後，新的 key 沒有值。已經有的 key 不會過期，要等 `wnc-gw run` 重新啟動才清空。

好幾份 spec 有相同的 state（`kind`、`key`、`when`、`entries` 都相同，而且不引用別的 state）時，只算一次、共用一個 map。

## 6. group：一個封包更新好幾組計數

想同時知道「每個來源連到哪些目的地」「用了哪些 port」，不用寫兩份 spec：

```json
{
  "$schema": "feature_spec.schema.json",
  "table": {},
  "key": [{"name": "saddr", "from": "ip.src"}],
  "group": {"name": "kind", "value": "val", "by": [
    {"name": "total", "from": 0},
    {"name": "dst", "from": "ip.dst"},
    {"name": "dport", "from": "l4.dst_port", "when": "l4.present"}
  ]},
  "value": [{"name": "pkts", "add": 1}]
}
```

每個封包對 `by` 的每一項各更新一次，table 的 key 變成 `saddr`＋`kind`＋`val`。輸出會多一欄 `kind_name`，內容是項目的名稱（`total`、`dst`、`dport`）。

| 參數 | 必填 | 作用 |
|---|---|---|
| `name` | 是 | 放項目編號的 key 欄位（`u8`，第一項是 0） |
| `value` | 是 | 放項目的值的 key 欄位 |
| `type` | | `value` 欄位的型別，預設 `u32` |
| `by` | 是 | 項目的清單（1–256 項）：`name`（字母、數字、`_`、`-`、`.`）、`from`，可以加 `when` |

位址放進 `u32` 時輸出是數字，不是 `192.168.1.1` 的寫法，而且 bytes 順序和封包相同。

每多一項，每個封包就多更新一次 table，key 的數量也會變多，`entries` 要跟著調大。

## 7. 值的寫法（from、add、when）

可以是封包欄位、state 的名稱、整數（0 到 2^64−1）、IPv4 位址（`"10.0.0.1"`）、運算或分支，運算和分支可以巢狀。

### 封包欄位

| 名稱 | 型別 | 內容 |
|---|---|---|
| `ip.src`、`ip.dst` | ipv4 | 來源、目的位址 |
| `ip.proto` | u8 | 協定：6 TCP、17 UDP、1 ICMP |
| `ip.total_len` | u16 | IPv4 總長度（header＋payload，bytes） |
| `ip.hdr_len` | u8 | IPv4 header 長度（bytes） |
| `l4.present` | u8 | 有 TCP 或 UDP header 時是 1（後面的分片沒有） |
| `l4.src_port`、`l4.dst_port` | u16 | TCP、UDP 的 port，沒有 L4 header 時是 0 |
| `l4.hdr_len` | u8 | TCP header 長度，UDP 是 8；沒有 L4 header 時**沒有值** |
| `tcp.flags` | u8 | FIN 1、SYN 2、RST 4、PSH 8、ACK 16；不是 TCP 時是 0 |
| `time.ns` | u64 | 看到封包的時間（kernel 的 monotonic clock，開機後起算，不是日期） |
| `skb.tstamp` | u64 | skb 的時間戳記，網卡沒有給時是 0 |
| `ip.ttl` | u8 | TTL，ARP 是 0 |
| `frame.len` | u32 | 整個 frame 的長度，包含 Ethernet header |
| `tcp.window` | u16 | TCP window（沒有乘上 scale）；不是 TCP 時**沒有值** |
| `l4.payload_len` | u16 | TCP、UDP header 之後的 bytes；沒有 L4 header 時**沒有值** |
| `eth.arp` | u8 | ARP 是 1，要寫 `"frames": ["ipv4", "arp"]` 才看得到 |
| `bytes.ip`、`bytes.l4` | u8[60] | header 的原始 bytes，不足的補 0 |
| `ring.seq` | u64 | 這個 ring 之前收了幾筆 |
| `ring.drops` | u64 | 這個 ring 之前因為塞滿而丟了幾筆 |

最後四個只能當 ring 一個欄位的整個 `from`，不能放進運算、`when` 或 `key`。`ring.seq` 最多一欄。

### 運算

`{"op": "<名稱>", "args": [...]}`，都是 64 位元無號整數。

| 運算 | 參數 | 結果 |
|---|---|---|
| `add` `sub` `mul` | 2 | 加、減、乘。超過範圍會繞回去，例如 `1 - 2` 是 2^64−1 |
| `sub_sat` | 2 | 減，比 0 小時給 0 |
| `div` | 2 | 除，無條件捨去；除以 0 時沒有值 |
| `bit_and` `bit_or` | 2 | 位元 AND、OR |
| `shl` `shr` | 2 | 左移、右移；位移 64 以上時沒有值 |
| `eq` `ne` | 2 | 相等、不相等（整數或位址），結果 1 或 0 |
| `lt` `le` `gt` `ge` | 2 | `<`、`<=`、`>`、`>=`，結果 1 或 0 |
| `all` `any` | 2 以上 | 全部不是 0、任何一個不是 0，結果 1 或 0 |
| `not` | 1 | 是 0 時給 1，否則 0 |
| `bit_length` | 1 | 這個數要幾個位元（0 是 0）。適合把大小、間隔分成 2 的次方的區間 |
| `default` | 2 | 第一個值；沒有值時用第二個 |
| `present` | 1 | 有值時 1，否則 0 |

### 分支

```text
{"case": [[條件, 值], [條件, 值]], "else": 值}
```

取第一個條件不是 0 的值，都不成立時用 `else`（必填）。每個值要同一種（都是整數，或都是位址）。

### 沒有值的時候

會沒有值的情況：`since` 的第一個封包、state 滿了、state 的 `when` 不符合、除以 0、沒有 L4 header 時的 `l4.hdr_len`。

- 運算的參數沒有值，結果也沒有值（`default`、`present` 例外）。
- `when` 沒有值，當作不符合。
- `key`、`value` 有任何一欄沒有值，**整筆不送、不更新**。

## 8. derived：讀出來之後才算的欄位

在 user space 算，不增加每個封包的成本。可以引用 key、value 和其他 derived 的欄位，順序不限，但不能互相循環。和 `[[features]]` 定義檔的 `derived` 是同一套。

| 運算 | 參數 | 結果 |
|---|---|---|
| `add` `sub` `mul` `div` | `args`：兩個欄位名稱 | 四則運算，`div` 有小數 |
| `mean` | `sum`、`count` | sum ÷ count |
| `var` `std` | `sum`、`sumsq`、`count`，選填 `sample` | 變異數、標準差。預設除以 n，`"sample": true` 除以 n−1 |
| `delta` | `of` | 和上一次讀取的差（同一個 key） |
| `rate` | `of` | `delta` ÷ 經過的秒數 |
| `scale` | `of`、`by` | 乘上固定倍數，例如 ns 換成秒用 `1e-9` |
| `bucket` | `of`、`edges` | 落在第幾個區間：大於等於幾個 `edges` |
| `enum` | `of`、`values`，選填 `other` | 數字換成名稱，例如 `{"6": "tcp"}` |
| `percentile` | `of`、`p`、`bounds` | 從直方圖陣列估百分位數。table 的欄位不能是陣列，所以 spec 裡用不到 |

- `delta`、`rate` 只能用在 table。第一次讀到這個 key 時是 null。
- 除以 0、沒有值時是 null。
- `std` 的平方和要自己累加：

```json
{
  "$schema": "feature_spec.schema.json",
  "table": {},
  "key": [{"name": "saddr", "from": "ip.src"}],
  "value": [
    {"name": "pkts", "add": 1},
    {"name": "bytes", "add": "ip.total_len"},
    {"name": "bytes_sq", "add": {"op": "mul", "args": ["ip.total_len", "ip.total_len"]}}
  ],
  "derived": [
    {"name": "len_std", "op": "std", "sum": "bytes", "sumsq": "bytes_sq", "count": "pkts"},
    {"name": "new_pkts", "op": "delta", "of": "pkts"}
  ]
}
```

## 9. 注意事項

1. **table 一直累加，不會清空，key 也不會過期。** 每次讀取會輸出整張 table。要「這個時間窗的量」用 `delta`。滿了之後新的 key 進不來，用 `overflow` 才看得出來。
2. **state 不受最外層 `when` 影響。** 沒有輸出的封包照樣會讓 `count` 加 1。要限制就在 state 自己寫 `when`。
3. **放不下的數字會被截斷，不會報錯。** 例如 300 放進 `u8` 會變成 44。不確定範圍時用 `u64`。
4. **只看得到 Ethernet＋IPv4。** IPv6、帶 VLAN tag 的封包不會被算進去。寫了 `frames` 才看得到 ARP。
5. **封包可能已經被 GRO 合併。** 特徵在 TC ingress 算，好幾個 TCP segment 可能合成一個，所以封包數會比線上少、`ip.total_len` 會比較大。
6. **信任的連線也看得到。** 特徵在查 trust 之前算。兩個 port 收到的封包都算，所以一條連線的兩個方向都看得到。
7. **`features test` 預設用試跑當下的時間，不是 pcap 裡的。** 要看 `time.ns`、`since`、`expire` 就加 `--pcap-time`。`delta`、`rate` 都是 null。
8. **spec 載入失敗不影響轉送和 trust。** `run` 記 ERROR G011，改掛沒有 spec 的核心程式，這時沒有任何 spec 的特徵輸出。

`features check` 通過代表格式、名稱、型別和上限都正確，但不會真的載入 kernel。完整確認用 `features test`。

## 10. 上限

全部 spec 合計：

| 項目 | 上限 |
|---|---|
| ring 和 record 的 spec | 合計 4 份 |
| connection 的 spec | 1 份 |
| table 的 spec | 4 份 |
| 有 `key` 的 state | 8 個（相同的只算一個） |
| 沒有 `key` 的 state | 8 個（相同的只算一個） |
| 中間指令 | 1,023 條 |

單一 spec：

| 項目 | 上限 |
|---|---|
| ring 一筆記錄 | 16 個欄位、512 bytes（包含自動加的 `drops`） |
| record 一筆紀錄 | 512 bytes（包含自動加的欄位） |
| table 的 key | 8 個欄位、64 bytes（包含 `group` 的兩欄） |
| table 的 value | 8 個欄位、64 bytes |
| state 的 `key` 清單 | 8 個值 |
| 同時存在的值 | 32 個（運算式巢狀太深才會碰到） |

`features check` 只看一份 spec；合計的上限由 `wnc-gw doctor` 檢查。

## 11. record：一條 flow 或一個窗一筆

`record` 為每個 key 留一筆「還開著的紀錄」，每個封包更新它，由規則決定何時送出、送出後怎麼辦。`ladder.json`、`window.json`、`flowend.json` 都是這種。

```json
{
  "$schema": "feature_spec.schema.json",
  "record": {"key": "flow"},
  "when": "l4.present",
  "value": [
    {"name": "saddr", "first": "ip.src"},
    {"name": "daddr", "first": "ip.dst"},
    {"name": "pkts", "add": 1},
    {"name": "bytes", "add": "ip.total_len"},
    {"name": "longest", "max": "ip.total_len"},
    {"name": "last_ns", "last": "time.ns"}
  ],
  "end": [
    {"name": "fin", "when": {"op": "bit_and", "args": ["tcp.flags", 1]}, "then": "remove"},
    {"name": "every_100", "when": {"op": "ge", "args": ["pkts", 100]}, "then": "reset"}
  ],
  "expire": {"op": "add", "args": ["last_ns", 120000000000]}
}
```

每條 flow 在 FIN、滿 100 個封包、或 120 秒沒有封包時送出一筆。

| 參數 | 作用 |
|---|---|
| `record.key` | `"flow"`（5-tuple，兩個方向同一個）、值的清單，或不寫（全部封包共用一筆，例如每 N 個封包一個窗） |
| `record.entries` | 同時最多幾筆，預設 65536。滿了之後新的 key 不記錄，`run` 會警告 G016 |
| `record.ring_size` | 送出紀錄用的緩衝區，同 `ring.size` |
| `let` | 命名的中間值，寫一次、後面重複用 |
| `value` | 每欄選一種更新方式：`add`（累加）、`min`、`max`、`first`（第一個值）、`last`（最後一個值）。可以加 `when`（條件成立才更新）、`carry`（`reset` 之後保留） |
| `end` | 規則，依序檢查，第一條成立的執行 |
| `end[].when`、`name` | 條件；`name` 會出現在輸出的 `reason_name` |
| `end[].then` | `keep`（送出後繼續累加）、`reset`（從頭開始）、`remove`（刪掉） |
| `end[].send` | 要不要送出，預設 `true` |
| `end[].before` | `true`：看這個封包**之前**的紀錄，成立就先結束舊的，這個封包算進新的一筆。`then` 只能是 `reset`，不能用 `let` |
| `expire` | 算出「到這個時間就算結束」（`time.ns` 的 ns）。0 或沒有值代表不會到期 |
| `expire_send` | 到期時要不要送出：0 或沒有值就只刪除，不送。每個封包重新決定，以最後一個封包的結果為準。預設送出 |

`end` 和 `expire` 至少要有一個，否則不會送出任何東西。自動加的欄位：`reason`、`reason_name`、`drops`，有 `expire` 時還有 `expire_at`。

一個封包的處理順序：

1. 最外層的 `when` 不成立就跳過。
2. 找到這個 key 的紀錄，沒有就建立。
3. 已經到期：送出舊的，重新開始。
4. 檢查 `before` 規則。
5. 算 `let` 和 `value`。這時讀到的欄位是**這個封包之前**的值，所以 `{"op": "sub", "args": ["time.ns", "last_ns"]}` 就是和上一個封包的間隔。
6. 更新欄位。
7. 檢查其他 `end` 規則，這時讀到的是**更新後**的欄位。

注意：

- **沒有 `expire` 的 flow 不會自己結束。** 掃描的 flow 只有一個封包、沒有 FIN，會一直佔著位置，直到滿了出現 G016。`ladder.json`、`flowend.json` 因此分兩級：只有 1 個封包的 flow 閒置 5 秒就刪，其他閒置 120 秒；`ladder` 到期不送，`flowend` 只送 2 個封包以上的。
- **到期之後同一個 key 的封包算新的一筆。** 第 2 個封包晚於 5 秒才到的 flow，第 1 個封包會不見；要和論文或工具逐筆比對時，拿掉 `expire`、`expire_send`。
- 到期的紀錄由下一個同 key 的封包送出，或由 user space 每 `interval` 秒掃描送出。
- wnc-gw 停止時，還開著的紀錄不會輸出。`features test` 會另外列出來。
- `min` 還沒有值時輸出 null，方法是保留型別的最大值。所以沒寫 `type` 時會自動用大一級的型別；自己指定 `type` 時，真的等於最大值（例如 u16 的 65535）也會變成 null。
- 位址只能用 `first`、`last`。
- 封包時間倒退時（多張網卡、重播的 pcap），`sub` 會繞回成很大的數。要避免就用 `sub_sat`。
- 同一個 key 的更新有鎖，多顆 CPU 同時更新不會算錯。

## 12. connection：Zeek conn.log 的連線紀錄

TCP 的狀態機用 JSON 寫不出來，所以做成內建的機制，每條連線結束時送一筆，欄位和 Zeek 的 conn.log 對應。

```json
{"connection": {}}
```

這樣就會輸出全部欄位。只要一部分時用 `value` 列出來：

```json
{
  "connection": {"zeek": "3.0"},
  "value": [
    {"name": "saddr", "from": "conn.orig_h"},
    {"name": "state", "from": "conn.state_name"},
    {"name": "duration", "from": "conn.duration"}
  ]
}
```

| 參數 | 作用 |
|---|---|
| `connection.entries` | 同時最多幾條連線，預設 262144 |
| `connection.ring_size` | 同 `ring.size` |
| `connection.zeek` | 要和哪個版本相同：`"2.5"`、`"2.6"`、`"3.0"`（預設，3.0 以後） |

- `conn.*` 欄位用 `wnc-gw features sources` 列出，只能當一個欄位的整個 `from`，不能放進運算。
- 結束的時間點照 Zeek：TCP 正常關閉後 5 秒、連線建立不成功、閒置逾時等，所以不會在 FIN 的當下就看到紀錄。
- `when`、`key`、`state`、`end` 不能和它一起用。全部 spec 只能有一份 `connection`。
- 沒有鎖：同一條連線的兩個方向剛好在兩顆 CPU 上同時處理時，計數可能少算。Pi 上兩個 port 的封包同時進來時可能發生。

## 13. 維護這份文件

- 參數的定義在 `src/features/spec.rs`（`File*` 型別、`SOURCES`、`OPS`），`derived` 在 `src/features/definition.rs`，上限在 `gw-common/src/spec.rs`。改了這些就要更新這份文件。
- `feature_spec_schema.json` 由程式的型別產生，不要手改。重新產生：

  ```bash
  WNC_GW_WRITE_SCHEMA=1 cargo test --target x86_64-unknown-linux-musl features::spec::tests::the_schema_file
  ```

- schema 只檢查格式。名稱存不存在、型別合不合由 `features check` 檢查。

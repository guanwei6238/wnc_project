# CIC-DDoS2019 分析（只看 01-12，2026-12-24）

做法和指標定義見 `METHOD.md`；分布全表在 `cicddos2019.tsv`，腳本 `cicddos2019.py`。03-11 是 hold-out，這份分析沒有讀它的 flow 或 pcap（只看過 `README.md` 裡既有的 03-11 偵測結果）。

標記：**量**＝這次從 flow label 或 pcap 量到；**既有**＝repo 先前的結果；**推**＝推測或一般知識，沒有在這份資料驗證。

## 結論

1. **反射攻擊用 payload 就分得開，不能靠來源 port。** 01-12 的反射封包 payload 是真的服務回應，但來源 port 大多不是服務 port（NTP、DNS、LDAP、NetBIOS、SNMP 主要是 512–1023 的 port，MSSQL、SSDP 是高 port）。ET 的 NTP、MSSQL 規則限定來源 port 123、1434，所以幾乎抓不到。（量）
2. 八種反射類加 TFTP，payload 特徵涵蓋 flood 時段 98.5–100% 的 datagram；同一特徵在 benign 約 5.9 小時（21,262 秒）的封包裡是 0 筆。（量）
3. **計數要用 `track by_dst`（只看目的 IP），不能連目的 port 一起算。** flood 的目的 port 是亂的：同一個（來源、目的、目的 port）每秒 p50 只有 1 條新 flow，比 benign 的 DNS 還少。（量）
4. WebDDoS 規則做不到；UDP-lag 的 label 大多是別的攻擊混進來的，真正的 UDP-lag 樣本很少。
5. **pcap 幾乎每個封包都錄了兩次**（內容完全相同，含 IP ID、MAC）。本文的封包數都已去重；用 Suricata 重播時 threshold 看到的次數約是兩倍。（量）

## 總表

攻擊值是 flood 時段、目的 IP 192.168.50.1 每秒的 datagram（IP 重組後）或封包數，格式 p50／max。benign 值是同一指標任一目的 IP 的 p99.9／max。

| 攻擊 | 行為 | 看得出來的地方（量） | 攻擊每秒 p50／max | benign 每秒 p99.9／max | ET 現況（既有） | 候選規則：特徵；key、次數／秒數 |
|---|---|---|---|---|---|---|
| DrDoS_NTP | 偽造來源向 NTP server 要 monlist，回應打向受害者 | mode 7 回應、`03 2a`；dsize 440 占約 99%；不分段；來源 port 512–1022（634 最多） | 83,397／103,171 | 特徵 0 筆；來源 port 123 的封包 1／1 | 3 條 flow（2017966），限來源 123、目的 <1024、只認 sequence 0 | 第 1 byte `&0x87`＝0x87、offset 2 為 `03 2a`（另一條 `02 2a`）；by_dst 100／10 s |
| DrDoS_DNS | open resolver 的 ANY 大回應 | QR=1、QDCOUNT=1、question type ANY；常見 dsize 約 2,500–4,100；多數分段 | 8,449／8,789 | 特徵 0 筆；全部 DNS 回應（sport 53）73／75 | 抓不到（19 條都是掃描規則或 ping） | dsize>512、offset 2 `&0x80`、offset 4 `00 01`、`00 00 ff 00 01`；by_dst 100／10 s |
| DrDoS_LDAP | CLDAP rootDSE 查詢的大回應 | `30 …`、`02 01 01 64`（searchResEntry）；dsize 1,876–3,449；全部分段 | 3,878／3,979 | 特徵 0 筆 | 抓不到；ET 的 CLDAP 規則看的是送往 389 的請求 | dsize>1000、開頭 `30`、`02 01 01 64`；by_dst 100／10 s |
| DrDoS_MSSQL | SQL Browser（MC-SQLR）回應 | `05` 長度 `ServerName;`；dsize 400 以上；來源 port 61850 或隨機 | 7,587／8,466 | 特徵 0 筆 | 抓不到；2020306 限來源 1434 | `05`＋offset 3 `ServerName;`；by_dst 100／10 s |
| DrDoS_NetBIOS | NBSTAT 節點狀態回應 | QR=1、offset 12 `20 CKAAA…`、type 0x21；dsize 229 占約 83% | 7,019／7,578 | 特徵 0 筆 | 抓不到 | QR=1＋`20 CK A×30 00 00 21 00 01`；by_dst 100／10 s |
| DrDoS_SNMP | GetBulk 的大回應 | `30`、`04 06 public a2`（GetResponse）；dsize 多為 1,500–1,700；幾乎都分段 | 8,154／8,453 | 特徵 0 筆 | 103 條 2101411，看的是送往 161 的 `public`，不是反射回應 | dsize>900、`04 06 public a2`；by_dst 100／10 s |
| DrDoS_SSDP | UPnP 設備的 M-SEARCH 回應 | UDP payload 開頭 `HTTP/1.1 200 OK`；dsize 約 230–570 | 7,454／18,167 | 特徵 0 筆 | 抓不到 | `HTTP/1.1 200 OK\r\n` depth 17；by_dst 100／10 s |
| DrDoS_UDP | 名稱是 UDP flood，**實際 payload 是 SSDP 回應** | 同上，取樣的兩段 99.9% 以上是 SSDP | 6,929／12,215 | dsize≥200 的 UDP：10／12（10 s：16／17） | 抓不到 | SSDP 那條；通用備援：UDP dsize≥200，by_dst 5,000／10 s |
| TFTP | TFTP server 的第一個 data block 不斷重送 | `00 03 00 01`＋dsize 516，取樣 99.9% 以上都是 block 1 | 4,492／33,892 | 特徵 0 筆 | 抓不到 | dsize 516、`00 03 00 01`；by_dst 100／10 s |
| Syn | 大量 SYN 占滿連線表 | 只有 SYN；window 5840、多為無 TCP option；目的 port 亂數；約 90% 的 flow 沒回應 | 9,996／10,962 | 22／29（10 s：24／31；60 s：31／35） | 抓不到 flood；44 條是剛好打到資料庫、VNC 等 port 的掃描規則 | `flags:S`；by_dst 1,000／10 s |
| UDP-lag | 用 UDP 拖慢連線（資料集說明） | 17:10:30–17:15:30 有全零、dsize 4,068、分段的 UDP；**是不是官方說的 UDP-lag 是推測** | 13／33（10 s：146／180） | 特徵 0 筆；分段封包 0 個 | 抓不到 | dsize>1000＋開頭 16 個 `00`；by_dst 50／10 s（信心低） |
| WebDDoS | HTTP 應用層 DDoS | **看不出來**：請求是 `GET /c.php`，帶各種正常瀏覽器 User-Agent | 新 flow 每 10 s：2／8 | 新 flow 每 10 s：28／49 | 2 條 Go-http-client（INFO） | 規則做不到 |
| Portmap | – | 01-12 沒有這個 label，只在 hold-out 03-11 | – | – | 抓不到 | 未分析；照原理可看 RPC reply（推） |

## 門檻怎麼訂

- **反射類 100／10 s**：benign 是 0，資料本身給不出上限，所以這是取捨而不是量出來的界線。上緣很寬：最慢的 LDAP 每 10 秒約 3.9 萬個，是門檻的 390 倍。下緣用 100 是為了放過零星的合法回應，例如管理者自己查一次 monlist（最多約 100 個封包）或開機時抓幾個 TFTP 檔（推）。
- **SYN 1,000／10 s**：benign 最大 31，攻擊約 10 萬。門檻是 benign 最大值的 32 倍，留給比這個實驗室大的公司。對外開放的網站要重新量。
- **通用 UDP 5,000／10 s**：benign 最大 17，攻擊最低約 3.9 萬。但這份 benign **沒有 UDP 443（QUIC）、視訊會議或 VPN**，實際公司很容易超過；不建議直接當告警，要先用真實流量定（推）。
- **UDP-lag 50／10 s**：真實速率 p50 是 146，設 100 會漏掉較慢的時間窗。
- 都用 `threshold: type both`，同一目的地每個時間窗只報一次。

### benign 的正常回應速率（每個目的 IP，量）

| 指標 | 1 s p99／p99.9／max | 10 s | 60 s |
|---|---|---|---|
| DNS 回應（sport 53） | 49／73／75 | 107／144／144 | 125／185／185 |
| NTP 回應（sport 123） | 1／1／1（共 22 筆，dsize 都是 48） | 1／1／1 | 1／1／1 |
| 全部 UDP | 44／61／75 | 92／114／144 | 131／168／185 |
| UDP dsize≥200 | 6／10／12 | 10／16／17 | 12／49／49 |
| 只有 SYN | 12／22／29 | 15／24／31 | 19／31／35 |

benign 沒有 SSDP、SNMP、NetBIOS、CLDAP、TFTP、MSSQL 的回應，也沒有 IP fragment 或 ICMP，所以這些項目的誤判率**沒有被真正考驗過**。

## 規則寫法已用 Suricata 8.0.7 試過

把候選特徵寫成暫時的規則，對部分 pcap 段用 `wnc-suricata8` 跑（HOME_NET 192.168.50.0/24；封包仍是重複兩次的原始檔）：

- 九種 payload 特徵和 SYN 都載入成功，並在對應的段告警（NTP、DNS、LDAP、MSSQL、NetBIOS、SNMP、SSDP、TFTP、SYN、全零 UDP）。
- 混有 benign 的段 0、617、817（約 4.7 小時）裡，告警全部來自 172.16.0.5，沒有 benign 觸發。段 818 結尾不完整，也沒有告警。
- 這次全零 UDP 用的是 100／10 s，不是建議的 50。通用 UDP 用的是 5,000／10 s。

## IP fragment

DNS、LDAP、SNMP 幾乎都是分段 UDP，只有第一段有 port 和 payload 開頭。上面的規則要靠 Suricata 重組後的 datagram 才比對得到（實測可以）。重組失敗或 defrag memcap 滿的時候，可用 `alert ip … fragbits:M`、by_dst 1,000／10 s 當備援：段 250（DNS）、520（SNMP）有告警，段 0 沒有。benign 沒有分段封包，所以 VPN、大型 EDNS 回應的誤判率不知道。

## 標籤和資料的疑點

- **label 是照時間切的**：攻擊者 172.16.0.5 的所有流量（SSH、ping、少量 HTTP）都標成當時那種攻擊。`cicddos2019.tsv` 裡來自 flow 的攻擊分布因此混進安靜時段，p50 會偏低；上表用的是 pcap 的 flood 段。
- 實際 flood 時段（UTC，由密集的 pcap 段估計，約略值）：NTP 14:36–14:45、DNS 15:06–15:16、LDAP 15:22–15:33、MSSQL 15:37–15:47、NetBIOS 15:51–16:00、SNMP 16:13–16:23、SSDP 16:27–16:37、UDP 16:55–17:05、TFTP 17:39 起，18:02 後逐漸變慢。
- **UDP-lag 混了三種東西**：開頭是 DrDoS_UDP 的 SSDP 尾巴；最後約 50 秒（17:29:40 起）是每秒約 9,000 個 SYN，window 5840，和後面的 Syn 一樣。README 的 366,461 條裡有 317,291 條是攻擊者送出的 TCP。TFTP label 的開頭也有約 20 秒 SYN。
- 各段之間混有少量前一種反射的殘留（例如 SSDP 時段有 SNMP 回應，每秒最多 35 個），對應的 SNMP 規則也會告警，不算誤判。
- 只有一個來源 IP（NAT 後的 172.16.0.5），所以 by_src 和 by_dst 在這裡分不出好壞；選 by_dst 是因為真實反射攻擊來源很多（推）。
- benign 只有幾台電腦，另外 CICFlowMeter 把 ARP 誤解成 IP 的列（8.6.0.1）已排除。

## 限制和沒做到的

- pcap 每種攻擊只看 1–4 段，不是整段攻擊。DNS、NTP 的完整 1 秒窗只有 4、3 個，p99 以上沒有意義；60 秒的 pcap 窗大多沒有。
- `dst_pkts_est_*` 是用 flow 的封包數除以 2、按 flow 長度平均分配估出來的，不是逐封包量的。
- benign 的封包指標來自 11 段、21,262 秒（全天約 28,800 秒），不是全天；段的頭尾有不完整的窗。
- `src_unanswered` 對 benign 不可靠：CICFlowMeter 會把一條連線切成幾條，切剩的沒有回應封包，所以 benign 的「沒回應比例」p99 就到 100%。個數仍分得開（benign 每秒最大 20，Syn p50 5,727）。
- 特徵取自 2018 年的工具和回應。真實反射攻擊的來源 port 通常就是服務 port，規則不限 port 兩種都能抓（推）。SNMP 規則只認 community `public`；DNS 規則只認 ANY，用 TXT 或 DNSSEC 放大的抓不到。
- 沒有在 03-11 驗收，也沒有量這些規則的 CPU 成本；UDP 任意 port 的規則在 flood 時每個封包都要比對。

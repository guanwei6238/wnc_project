# IoT-23 分析（2026-12-24）

## 切分（寫於開始計算任何指標之前）

| | scenario（malware） |
|---|---|
| dev | 1-1（Hide and Seek）、3-1（Muhstik）、7-1（Mirai）、8-1（Hakai）、17-1（Kenjiro）、20-1（Torii）、34-1（Mirai）、44-1（Mirai）、48-1（Mirai）、49-1（Mirai）、H4-1（Hue）、Somfy-01／03／05 |
| hold-out | 9-1（Hajime）、21-1（Torii）、33-1（Kenjiro）、35-1（Mirai）、36-1（Okiru）、39-1（IRCBot）、42-1（Trojan）、43-1（Mirai）、52-1（Mirai）、60-1（Gafgyt）、H5-1（Echo）、Somfy-02／04／06 |

分的原則：同一個 malware 有兩個 scenario 時一邊一個，其餘讓每種 label 盡量兩邊都有；兩邊都行時選本機還有檔案的。

- 只在一邊出現的 label：C&C-PartOfAHorizontalPortScan、C&C-HeartBeat-Attack、C&C-HeartBeat-FileDownload（48-1）、PartOfAHorizontalPortScan-Attack（17-1）只在 dev，沒有 hold-out 可驗收；**C&C-Mirai（52-1）、Okiru-Attack（36-1）只在 hold-out，這次沒有分析**。
- **hold-out 不是完全沒看過。** 定切分之前，依指示讀的既有資料（`results/iot23_by_scenario.tsv`、`tests/iot23/`、心跳 C&C 調查）含有 hold-out 的 flow 數、alert 數、主要 port、部分 C&C 的 payload 格式。指標分布只從 dev 算，門檻也只看 dev。完全沒接觸過數值的是 Somfy-02／04／06。

## 總表

攻擊值與 benign 都是 dev 的實測（完整分布見 `iot23.tsv`）。「benign 設備」是 H4-1＋Somfy-01（conn.log），封包類指標另加 Somfy-03／05；記成 p99.9／max。**這個 benign 只有兩種 IoT 設備，門檻對辦公室流量是否成立要用 CIC-IDS2017 的 benign 決定。**
ET 現況是全部 23 個 scenario 的 `gw_corp` 結果（`unified_by_label.tsv`）。「試跑」見下一節。

| Label（flow 內容） | 行為 | 從哪裡看得出來 | 最能分開的指標：攻擊 p50／max 對 benign p99.9／max | ET 現況 | 候選規則 |
|---|---|---|---|---|---|
| PartOfAHorizontalPortScan、Okiru，Mirai 系（7-1、17-1、49-1） | 對隨機 IP 的 IoT 服務 port（8081、80、8080、37215）送 SYN | header：SYN 沒有任何 TCP option（header 20 bytes），seq＝目的 IP；次數 | 無 option 的 SYN／10 s：1,600（7-1）–12,800（17-1，封包重複錄兩份）對 0／0 | 只抓 port 22；37215、8081 等都是 0 | **S1** `flags:S; tcp.hdr; bsize:20;` by_src 20 次／10 s |
| PartOfAHorizontalPortScan，用一般 socket 掃（1-1、3-1、48-1） | 同上，port 23、2323、8080、9527、22 | 次數；SYN 帶 option，單看封包和正常連線一樣 | src_new_flows_tcp／60 s：80（1-1）、94（3-1）、5,821（48-1）對 8／8 | 22 抓得到（每 5 個 SYN 報 1 次）；23、2323 是 0 | **S2** port 23、2323：by_src 10 次／60 s；**S3** 不分 port：by_src 60 次／60 s（和辦公室流量可能重疊） |
| PartOfAHorizontalPortScan（34-1） | 實際是對單一 IP 的 port 63798 做 SYN flood，標錯 | 同 DDoS SYN | — | 0 | 用 F1 |
| DDoS，SYN／SYN+PSH+ACK+URG flood（34-1） | 被感染設備對一個目標大量送封包 | 旗標、次數 | dst_pkts_all／10 s：9,762／22,959 對 20／38；dst_pkts_syn／10 s：16,463／18,482 對 5／5 | 0 | **F1** `flags:S` by_dst 1,000 次／10 s；**F2** `flags:SP+`（SYN 帶 PSH，不合法）by_dst 100 次／10 s；S1 也會中 |
| DDoS，UDP flood（7-1、34-1、44-1） | 同上，UDP 512／4,096／1,337 bytes 的隨機或記憶體內容 | 次數 | dst_pkts_udp／10 s：43,194／49,201（7-1 單獨約 15,000）對 12／24 | 0 | **F3** `udp` by_dst 5,000 次／10 s |
| DDoS（17-1） | 實際是對 port 52869 的水平掃描，標錯 | 同 Mirai 掃描 | src_hosts_tcp／10 s：1,600 對 5／5 | 0 | S1 |
| C&C-HeartBeat、C&C（S0／REJ）、C&C-PartOfAHorizontalPortScan、C&C-HeartBeat-Attack | C2 已經不在，bot 每幾秒重連同一個 IP:port。不是心跳 | 多個 flow 的關係：同一目標一直連不上 | svc_unanswered／600 s：7-1 102、17-1 44、48-1 37–42、8-1 30、34-1 57、49-1 16 對 0（設備沒有連不上的 TCP） | HeartBeat 0；C&C 18.9%（多半是 IRC 指令）、其餘 0 | **C1** 回 RST：`flags:RA` 向內，by_both 5 次／300 s；**C2** 沒回應：`flags:S` by_both 15 次／600 s，低嚴重度（Suricata 分不出有沒有回應） |
| C&C-HeartBeat、C&C：連得上的 Mirai（7-1） | 註冊後每 60 s 雙向各送 2 bytes | payload | `00 00 00 01` 註冊、`00 00` 固定 2 bytes：設備 94,040 個 TCP payload 封包裡 0 個 | 0 | **P1** to_server `dsize:4; content:"\|00 00 00 01\|"`；**P2** `dsize:2; content:"\|00 00\|"` by_both 3 次／300 s |
| C&C：Gafgyt 文字（44-1、48-1、49-1） | bot 送 `BUILD …`／`arch …`，C2 送 `!* <指令>`，bot 回報破解的帳密 `REPORT ip:user:pass` | payload | 開頭字串，設備 0 個 | 49-1 靠 2027366 抓到 | **P3** C2→bot 開頭 `!* `；**P4** bot→C2 開頭 `REPORT ` ＋ IP 格式；`BUILD `、`arch ` 限 `dsize:<40` |
| C&C：IRC（3-1、34-1） | 進頻道等指令 | payload | `PRIVMSG … :!* `、`NICK` 帶 `\|`：設備 0 個 | NICK／USER 等 IRC 規則、Muhstik 2034743 | **P5** `PRIVMSG ` 後接 ` :!* `；NICK 帶 `\|` 當輔助 |
| C&C（1-1，8 條） | Hide and Seek 的 P2P 探測，剛好碰到 port 2407 才被標 | 固定 12 bytes 的 UDP，每秒一個隨機 IP、隨機 port | src_new_flows_udp／60 s：61／65 對 14／14 | 0 | **P6** `udp`、`dsize:12`、port 不是 53／123／443，by_src 30 次／60 s（只有一個家族） |
| C&C-Torii | 443 上的加密通道，不是 TLS；每 100 s 雙向各 37 bytes | 固定大小＋週期＋443 上不是 TLS | 37 bytes 到 443：861 個對 0 | 0／30 | **P7** to_server 443、`dsize:37`、開頭不是 `17 03`，by_both 4 次／600 s（只有一個家族） |
| Attack（3-1） | SSH 密碼猜測 | 次數、client banner `SSH-2.0-libssh-0.5.2` | svc_flows／60 s 到 port 22：10／66；設備沒有 SSH | 14.7%（只是 SSH scan 規則順便中） | **A1** `ssh.software; content:"libssh"` 向外 by_src 5 次／60 s |
| Attack（48-1） | telnet 登入嘗試，散在很多目標 | 同一目標 60 s 內幾乎只有 1 條，單看 Attack flow 分不開 | svc_flows／60 s：1／2 對 14／14 | 0 | 直接規則做不到；靠 S2（同時在掃）和 P4 |
| Attack、PartOfAHorizontalPortScan-Attack（17-1，共 9 條） | D-Link `login.cgi` command injection | payload（URI） | 樣本太少 | 1／9（2025890） | 用 ET 現有規則 |
| FileDownload、C&C-FileDownload、C&C-HeartBeat-FileDownload | wget 逐一抓各 CPU 架構的 ELF | payload：回應是 ELF、`Host` 是 IP | 設備 0 個 | 16／18、50／53、11／11 | 不用新寫，留 ET（2019240 等） |

## 試跑

候選寫法用 Suricata 8（`wnc-suricata8`，`-k none`）在 dev 的 pcap 上跑過，只確認語法和「會不會中」，不是偵測率。44-1、49-1 只跑前 150 MB，7-1、17-1、48-1 是拿掉大部分掃描 SYN 之後的 pcap，17-1 另跑一段 60 MB 的原始 pcap。

| 規則 | alert 數 |
|---|---|
| S1 | 17-1 62、49-1 298、34-1 9 |
| S2 | 1-1 6,647、48-1 200 |
| S3 | 1-1 6,677、3-1 1,083、17-1 11、49-1 52、34-1 5 |
| F1／F2／F3 | 34-1 8／3／3；F3 在 44-1 3 |
| C1 | 7-1 107、48-1 42、17-1 26；掃描也會觸發：1-1 38、3-1 2 |
| C2 | 34-1 83、7-1 58、48-1 22、49-1 277、44-1 1；掃描和猜密碼也會觸發：1-1 141、3-1 298 |
| P1／P2 | 7-1 7／101 |
| P3／P4 | 49-1 300、44-1 2、48-1 2／48-1 48 |
| P5 | 3-1 36、34-1 23 |
| P6／P7 | 1-1 6,656／20-1 141 |
| A1 | 3-1 326 |
| benign 設備 | H4-1、Somfy-01／03／05 在第一輪全部 0 筆；`tcp-pkt` 版和 C2 只在 H4-1 重跑過，也是 0 筆 |

**指令類的規則要用 `alert tcp-pkt`，不要用 `alert tcp`。** 3-1 的 C2 每小時下一次指令，pcap 裡有 36 個指令封包：`alert tcp` 只報 8 筆，第一個指令 19:15 UTC 送出、21:20 才告警；`alert tcp-pkt` 報 36 筆，時間和指令一致。原因推測是 `alert tcp` 的 content 等 stream 累積到一段才檢查，沒有另外改設定驗證。

## 門檻理由

- **S1**：正常系統的 SYN 都帶 option（MSS 等）。設備的 148 個 SYN、1-1／3-1／8-1／48-1 用一般 socket 送的 SYN 都沒有例外；7-1、17-1、49-1 的無 option SYN 則 100% 是 seq＝目的 IP。次數 20 只是留餘裕，最慢的 7-1 也有 1,600 次／10 s。
- **S2**：設備沒有任何對外 telnet。1-1 分散在 4 個 port，port 23 平均每分鐘約 40 條，所以 10 次／60 s 夠低。
- **S3**：設備最多 8 次／60 s，最慢的掃描約 80 次，取 60。辦公室電腦開網頁可能超過，要用 CIC-IDS2017 確認後才決定留不留。
- **F1／F3**：設備 10 s 最多 5 個 SYN、24 個 UDP。F1 訂在攻擊的約 1/16，F3 訂在最慢的 7-1 的約 1/3。34-1 的 UDP 是分片的 4,096 bytes，Suricata 重組後約 7,600 次／10 s，5,000 還在門檻內。大量上傳（QUIC、視訊）會不會超過 5,000 沒有資料。
- **C1／C2**：重連間隔中位數 6–17 s。C1 5 次／300 s 對每個有回 RST 的 C2 都夠；C2 的 15 次是參考設備 svc_flows／600 s 最大 14。C2 數的是 SYN 封包，包含成功的連線和重送，所以常用服務也可能中，只適合當線索或給 edge AI 的特徵。
- **P1–P7**：看內容，次數只用來避免單一封包巧合。

## 標籤和資料的疑點

1. **malware scenario 裡的 benign 很多不是 benign（量到的）。** 1-1 的 401,572 條沒回應的 UDP 是 Hide and Seek 的 P2P 探測；34-1 有 41 條、19,437 個 SYN 打 50.50.50.53:53；17-1 有 12 條帶 HTTP 或 exploit 的 flow 標 benign，看到的 payload 是 `login.cgi` 和 `HNAP1` 的攻擊。所以 `iot23.tsv` 把這些另列為 `benign:infected-scenarios`，不拿來定門檻。
2. label 像是依 port 或目的位址貼的（推測）：1-1 的 C&C 全是 port 2407，和 3-1 的 Muhstik 同一個 port；17-1 的 DDoS 全是 port 52869；48-1 對 C2 的重連標成 PortScan。
3. 34-1 的 XMAS flood TCP checksum 全錯，conn.log 記成 0 個封包。F2 只看旗標，開 checksum 檢查（`-k all`）重跑還是一樣 3 筆，不受影響；用 conn.log 算 34-1 的封包數則會少算。
4. 17-1、48-1、49-1 的 pcap 每個封包錄兩次，從 pcap 算的封包數約是實際的兩倍；conn.log 的 flow 數不受影響，但 `orig_pkts` 會。
5. 8-1 有一半的 C&C 連的是 128.185.250.50，像是把 178.128.185.250:50 解析錯位（推測）。

## Suricata 做不到的

- 不會數「不同的 IP／port」：S1–S3 數的是 SYN 封包，掃同一台和掃一千台一樣。
- 不能表達「沒有回應的比例」和「間隔固定」：C&C 重連只能用次數近似，週期性做不到。
- seq＝目的 IP（Mirai 掃描的指紋）我不知道有 keyword 可以比，沒有查證；可以改在 eBPF 做。

## 限制

- 7-1、17-1 只算前 400 萬條 flow，49-1 前 300 萬條；其餘 scenario 整份。SYN 指紋：17-1 前 622 秒，7-1、48-1 前 300 萬個 SYN，49-1 前 500 萬個。
- `tsv` 的 600、3600 秒只算 C&C 和 benign。conn.log 依 flow 結束時間寫，窗結束 300 s 後才出現的長 flow 不計入（最多 427 條）。
- 大 scenario 的窗數遠多於小的，合併的 p50 會偏向 1-1、3-1、8-1；看單一 scenario 用 `iot23/<scenario>` 的列。
- `src_unanswered` 把 S0 和 REJ 都算進去。試跑的規則沒有在 hold-out 上驗過。

## 重跑

```
python3 -I iot23.py conn  7-1  <conn.log.labeled[.gz]> out/7-1.json 4000000
python3 -I iot23.py pcap  44-1 <pcap> out/p-44-1.json <conn.log.labeled>   # DDoS 目標；不給 conn.log 就算 benign 設備
python3 -I iot23.py syn   49-1 <pcap> out/s-49-1.json 5000000              # benign 設備的次數給 -1
python3 -I iot23.py merge iot23.tsv out/*.json
```
1-1、7-1、17-1、48-1 不在本機，從 NAS 的壓縮檔用 `tar --to-command` 取出後壓縮暫存，已刪除。

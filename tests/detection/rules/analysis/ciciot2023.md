# CICIoT2023 分析（2026-12-24）

定義和切分照 `METHOD.md`。數字在 `ciciot2023.tsv`，由 `ciciot2023.py` 產生。沒有特別標明的都是量到的；「推測」「未驗證」會寫出來。

## 先講結論

1. **flood 類很好分。** 16 種非 HTTP 的 flood，每 10 秒打到受害者的封包數中位數是 7,600–230,000；同樣特徵在 Benign 最多 0–26 個（UDP 8 bytes 是 596）。封包由固定工具產生，旗標、window、長度都固定。
2. **這份 pcap 的 TCP 封包順序是亂的，Suricata 因此看不到大部分 HTTP。** 兩個方向的封包差了約 10–150 ms，SYN/ACK 排在 client 的 ACK 和請求之後。Backdoor_Malware 的 dev 部分原檔解析出 0 個 HTTP 請求，把順序排回來是 69 個。所以 Web 類偵測率低，有一部分是資料集的問題，不全是規則的問題（見「封包順序」）。
3. **gateway 看不到或規則寫不出來的：** MITM-ArpSpoofing、PingSweep（dev 部分只有 ARP）。DNS_Spoofing 只有一種寫法可用，而且前提是 gateway 看得到同一個區網內的封包。

## 怎麼分出攻擊流量

- 官方文件（`docs/README*.pdf`）沒有給攻擊者位址，也沒有 flow 標籤。看封包後發現攻擊都由 Raspberry Pi 送出，IP 每天換但 MAC 固定，所以用 **MAC 的廠商碼 `dc:a6:32`、`e4:5f:01`** 認攻擊者。DDoS 是 7 台 Pi 打 1 台（`e4:5f:01:55:90:c4` 是第 7 台，第一次分析漏掉它，背景裡就出現上萬的 flood 封包，補上後重跑）；DoS 和 Recon 都是 `dc:a6:32:dc:27:d5` 一台。
- 只算從攻擊者送往受害者、協定和 port 符合該攻擊的封包。每種攻擊的受害者、port 寫在 `ciciot2023.py` 開頭。例外：BrowserHijacking 的 key 是受害瀏覽器連往 BeEF（`.35:3000`）。
- Pi 平常也有背景流量（連 Chromecast 的 8009 port、每分鐘 ping 一台設備），已排除。
- 不牽涉 Pi 的封包另外合成 `Background(attack files)`，當第二份正常流量。flood 期間它可能受影響（例如斷線重連），只當參考。

## 讀了哪些（dev）

| 類別 | 讀的範圍 |
|---|---|
| Benign | `BenignTraffic.pcap`、`BenignTraffic1.pcap` 整檔，642 萬個 IPv4 封包、16.5 小時 |
| 多檔的 flood | 第一個檔的前 150 MB（76–276 秒的錄製；DoS-TCP_Flood 是三段共約 4 分鐘），DoS-HTTP 300 MB，MITM 500 MB。**每種只涵蓋第一台受害設備** |
| 單檔的攻擊 | 前一半時間。檔案由多段錄製接成（DDoS-HTTP 前後差 54 天），所以用扣掉空檔後的錄製時間算一半 |

單檔攻擊為了找一半的位置，掃過整個檔的時間戳記和封包數，沒有看 hold-out 的內容。

## 總表

- 攻擊值：10 秒窗的 p50／max；括號標 60 秒的是 60 秒窗。benign 是 Benign 的 p99.9／max。
- 「規則」的寫法是 key／次數／秒數。全部載入 Suricata 8.0.7 跑過：對應的攻擊有觸發，兩個 Benign 檔（665 萬個封包）0 個 alert。例外會註明。
- ET 現況來自 `results/ciciot2023_judgement.tsv`（全部檔案，沒有重跑）。

### Flood

| 攻擊 | 行為 | 看得出來的地方 | 指標：攻擊對 benign | ET | 候選規則 |
|---|---|---|---|---|---|
| DDoS-SYN_Flood | 只送 SYN 占滿連線表；7 台打 1 台，source port 逐一加 1 | 旗標＋次數；SYN 沒有任何 TCP option、window 512（hping3 預設值，工具名稱是推測） | 沒有 option 的 SYN／dst：105,963／128,326 對 0 | ✗ | `flags:S; tcp.window:512; tcp.hdr; bsize:20`，dst／100／10 |
| DoS-SYN_Flood | 同上，1 台 | 同上 | 90,757／116,001 對 0 | ✗ | 同上 |
| DDoS-SynonymousIP_Flood | 來源 IP 偽造成受害者自己的 SYN flood | 來源＝目的 IP | 230,378／261,503 對 0 | ✗ | `sameip`，dst／10／10 |
| DDoS-TCP_Flood | 名稱是 TCP flood，實際是**完全沒有旗標**的封包 | `flags:0`、dsize 0、window 512 | 189,819／215,406 對 0 | ✗ | `flags:0`，dst／100／10 |
| DoS-TCP_Flood | 同上，1 台 | 同上 | 103,918／122,665 對 0 | ✗ | 同上 |
| DDoS-PSHACK_Flood | 不建立連線直接送 PSH+ACK | PSH+ACK 但 dsize 0 | 200,742／237,575 對 0 | ✗ | `flags:PA; dsize:0`，dst／100／10 |
| DDoS-RSTFINFlood | 送 RST+FIN | 正常 TCP 不會同時設 RST 和 FIN | 213,509／237,665 對 0 | ✗ | `flags:FR`，dst／100／10 |
| DDoS-ACK_Fragmentation | 1,800 bytes 級的 ACK 切成 2 個 fragment，內容全是 `X` | fragment 的次數 | fragment／dst：12,088／16,402 對 4／4 | ✗ | `fragbits:M`，dst／500／10 |
| DDoS-UDP_Fragmentation | UDP 1,800 bytes 切成 2 個，內容全是 0 | 同上 | 17,465／22,330 對 4／4 | ✗ | 同上（後面的 fragment 會讓 `dsize:<9` 規則也響） |
| DDoS-ICMP_Fragmentation | ping 3,000 bytes 切成 3 個，內容全是 `X` | 同上，另有 echo 次數 | 14,120／18,487 對 4／4 | ✗ | 同上（echo 規則也會響） |
| DDoS-ICMP_Flood | echo request，dsize 0 | `itype:8` 的次數 | echo／dst：222,270／238,614 對 20／26 | ✗ | `itype:8`，dst／500／10 |
| DDoS-UDP_Flood | UDP 8 bytes，目的 port 會換 | 小 UDP 的次數 | 8 bytes／dst：210,123／237,933 對 525／596 | ✗ | `dsize:<9`，dst／3000／10 |
| DoS-UDP_Flood | UDP 0 bytes，打同一個 port | 同上 | 0 bytes／dst：102,565／130,795 對 0 | ✗ | 同上 |
| Mirai-udpplain | UDP 固定 512 bytes 亂數，每台打一個固定 port | dsize 固定加次數；payload 每包不同，不能用 content | 512 bytes／dst：46,474／49,256 對 1／1 | △ | `dsize:512`，dst／1000／10 |
| Mirai-greeth_flood | GRE 裡包 Ethernet frame（proto 0x6558），內層位址隨機 | 外層 IP protocol 47 | GRE／dst：44,304／48,546 對 0 | △ | `ip_proto:47`，dst／500／10 |
| Mirai-greip_flood | GRE 裡包 IP（proto 0x0800），內層位址隨機 | 同上 | 7,599／36,252 對 0 | △ | 同上 |
| DDoS-HTTP_Flood | 7 台建立正常連線大量 GET，URI 是亂數、User-Agent 輪流換（假 Googlebot 等） | 只有次數；單一請求看起來正常 | GET／dst：1,593／2,553 對 7／17；GET／src：204／1,117 | △ | port 80 `content:"GET "; startswith`，dst／300／10；或 port 80 的 SYN，dst／200／10 |
| DoS-HTTP_Flood | 同上，1 台，打 `/dvwa/login.php?亂數` | 同上 | GET／dst：1,206／2,503 對 7／17 | △ | 同上 |
| DDoS-SlowLoris | 開很多連線，header 一直不送完，每隔一段時間補一行 `X-a: 數字` | payload＋次數 | `X-a:`／src（60 秒）：228／1,614 對 0。同一服務的新連線／src（60 秒）：58／298 對 39／39，**下半部重疊** | △ | `content:"X-a: "; startswith; dsize:<16`，src／20／60。只認這個工具；換 header 名稱就失效 |

### 掃描、暴力破解、Spoofing

| 攻擊 | 行為 | 看得出來的地方 | 指標：攻擊對 benign | ET | 候選規則 |
|---|---|---|---|---|---|
| Recon-PortScan | nmap SYN scan，每台掃 1,000 個常用 port | header（window 1024、只有 MSS 一個 option）＋次數；很多 port | 同一目的的不同 port：419／1,000 對 2／4；nmap SYN／src：561／2,078 對 0 | ✓ | `flags:S; tcp.window:1024; tcp.hdr; bsize:24`，src／50／60 |
| Recon-HostDiscovery | 看封包其實也是對 61 台做 1,000 port 的 SYN scan | 同上 | 不同 port：22／1,000 對 2／4；nmap SYN／src（60 秒）：63／18,525 對 0 | ✓ | 同上 |
| Recon-OSScan | SYN scan 之後送 nmap 的 OS 探測封包 | 同上，另有 FIN+SYN+PSH+URG、無旗標、FIN+PSH+URG 探測 | FIN+PSH+URG 類／src：5／32 對 0 | ✓ | 同上；另加 `flags:FPU`，src／1／60 |
| VulnerabilityScan | nmap 掃 port 後跑 NSE 腳本 | 同上；User-Agent 有 `Nmap Scripting Engine`、路徑 `/nmaplowercheck` | nmap SYN／src（60 秒）：366／10,253 對 0 | ✓ | 同上；User-Agent 用 ET 現有的就好 |
| Recon-PingSweep | 找出哪些主機在線 | **dev 部分攻擊者沒有送出任何 ICMP，只有 ARP**（10 秒問 81–255 個 IP） | — | ✗ | **規則做不到。** `README.md` 記的 138 個 ICMP echo（79 台）應該在後半段。ICMP 版也難：規則不能數「不同的 IP」，benign 一台 60 秒最多送 56 個 echo |
| DictionaryBruteForce | 用 libssh 反覆試 SSH 密碼 | 次數＋client banner | 對 22 port 的新連線／src（60 秒）：19／40。benign 所有服務一起算是 39／39，**次數分不開，要限定 port 22** | ✓ | port 22 的 SYN，src／10／60。HostDiscovery、VulnerabilityScan 也會觸發 |
| DNS_Spoofing | 先 ARP spoofing，再搶答 DNS，把公開網域指到攻擊者 | DNS 回應裡是私有 IP、TTL 3600 | 27 個假回應對 0（benign 96,736 個有答案的 DNS 回應） | ✗ | `udp any 53`，`content:"\|c0 0c 00 01 00 01 00 00 0e 10 00 04 c0 a8\|"`，不用次數。27 個都抓到 |
| MITM-ArpSpoofing | 對受害者宣告「gateway 的 IP 是我的 MAC」，之後每 10 秒一次 | 同一個 IP 被兩個 MAC 宣告 | 32 個假 ARP reply | ✗ | **規則做不到**：Suricata 規則不檢查 ARP 內容 |

### Web

次數都很低（每 10 秒 1–5 個請求），和正常瀏覽分不開，只能看 payload。目標都是 DVWA。「觸發」是我的規則在 dev 的 alert 數，原檔 → 排回順序後；SqlInjection、XSS、BrowserHijacking 沒有跑原檔，寫「未跑」。

| 攻擊 | 行為 | 看得出來的地方 | ET | 候選規則 | 觸發 |
|---|---|---|---|---|---|
| SqlInjection | 手動 `' or '1'='1`、UNION SELECT，再跑 sqlmap | URI；User-Agent `sqlmap/1.5.2` | ✓ | ET 已有；不必新寫 | 未跑 |
| CommandInjection | `POST /vulnerabilities/exec/`，`ip=google.com%3B+cat+…` | body 裡分隔符號後接指令 | ✓（只有 `/etc/passwd`） | body 的 pcre：`=` 之後出現 `%3b`／`%26`／`%7c` 再接 `ls`、`cat`、`whoami`、`ifconfig` 等 | 4 → 39 |
| Backdoor_Malware | 上傳 `backdoorNew.php`，再用 curl POST `idx=指令` | 上傳檔名是 `.php`；執行上傳目錄裡的 `.php` | ✓ | (a) body `filename="….php"`；(b) URI `/uploads/….php` | (a) 0 → 2、(b) 0 → 57 |
| Uploading_Attack | 上傳 `my_file.php`，再 GET `?cmd=指令` | 同上 | ✓ | 同上 | (a) 0 → 2、(b) 2 → 11 |
| XSS | URI 帶 `<script>alert(…)` | URI | ✓（2 條 flow） | `http.uri; content:"<script"; nocase` | 未跑 → 10 |
| BrowserHijacking | 瀏覽器載入 BeEF 的 `hook.js` 後約每 1.0 秒回報一次 | cookie／URI 有 `BEEFHOOK=`；週期固定 | ✓ | ET 已有；`content:"BEEFHOOK="` 也可以 | 未跑 → 513 |

這些 pattern 直接比對 Benign 的 18,947 個 HTTP 請求封包（port 80／8080／3000）是 0 次。這裡只能說明 IoT 設備不會誤判；一般網站後台合法上傳 `.php` 會觸發 (a)、(b)，要用其他資料驗。

## 門檻怎麼訂的

- **旗標不合法或工具特徵明顯的**（無旗標、RST+FIN、PSH+ACK 空 payload、沒有 option 的 SYN）：benign 是 0，用 100／10 秒，比攻擊的 p50 低 900 倍以上。設 100 是為了讓少量 nmap 探測封包（OSScan 10 秒最多 16 個無旗標封包）不要被報成 flood。
- **正常也會出現的**：設在 benign max 的 5 倍以上。echo 500 對 26；小 UDP 3,000 對 596；GET 300 對 17；port 80 的 SYN 200，對 benign 所有服務合計的 18。
- **SSH 10／60 秒**：dev 觸發 14 次（攻擊分布在 17 個 60 秒窗）。Benign 裡沒有觸發，但這個網路平常幾乎沒有 SSH，**誤判率要用別的 dataset 定**。
- 攻擊的速度都遠超門檻，門檻放大 10 倍多數 flood 仍抓得到。比 dev 慢的攻擊抓不抓得到，這份資料回答不了。
- 單純數 SYN（dst／1000／10）也能抓 SYN flood 和多數 HTTP flood，但 PortScan（50 次）、OSScan（41 次）也會觸發，不能當成 flood 的證據。

## 封包順序（影響這個 dataset 的所有 TCP 結果）

量到的：三向交握裡 SYN/ACK 排在 client 的 ACK 之後的比例（取樣，各檔開頭 150 MB 或 dev 部分）：Benign 對外連線 99%（中位數晚 145 ms）、Backdoor 和 CommandInjection 的 DVWA 100%（33、13 ms）、DDoS-HTTP 91%、SlowLoris 89%、SSH 85%、SqlInjection 2%。

把 dev 部分依 ack 的因果關係重排，用同樣的設定跑 Suricata：

| dev 部分 | 原檔解析出的請求 | 原檔，`stream.midstream` + `async-oneside` | 重排後 |
|---|---:|---:|---:|
| Backdoor_Malware | 0 | 66 | 69 |
| CommandInjection | 4 | 40 | 44 |
| Uploading_Attack | 2 | 16 | 14 |
| XSS | 8 | 33 | 33 |
| SqlInjection | 88 | 158 | 88 |
| BrowserHijacking | 292 | 371 | 304 |
| DictionaryBruteForce（SSH 事件） | 197 | 349 | 349 |

- 原因推測是兩個方向由不同擷取點錄下再合併，沒有查證。真正 inline 的 gateway 不會遇到這種順序。
- 影響：先前用原檔量的 ET 結果，Web 類偏低；**Benign 的 HTTP／TLS 誤判也可能偏低**，因為 99% 的對外連線順序是亂的。
- SqlInjection、BrowserHijacking 重排後沒有增加，但 midstream 模式會增加，還有別的原因（例如錄製開始前就建立的連線），沒有查。
- 建議：驗收 Web 類之前先決定用重排過的 pcap，並用它重跑 ET，才能比較規則的差別。

## 限制

- **fragment 規則在 gateway 上可能不會觸發（未驗證）**：inline 模式若 kernel 的 conntrack 先把 fragment 重組，Suricata 就看不到 fragment。離線讀 pcap 沒有這個問題。要在 Docker／Pi 上確認；備案是數重組後的大封包，或在 nftables 處理。同理，來源＝目的的封包在路由模式可能先被 kernel 丟掉。
- 攻擊者和受害者在同一個區網。gateway 若只放在內外網之間，這些內部對打的流量不會經過，DNS_Spoofing、MITM、PingSweep 尤其如此。
- hping3、slowloris.py、nmap 的特徵都能改（window、header 名稱）。工具特徵規則旁邊應留一條只看次數的。
- 規則數的是符合的封包，不能數「不同的 port／IP」，所以 PortScan 靠 nmap 的 header 特徵；別的掃描工具要另外寫。
- flood 只看第一台受害設備、第一段錄製，10 秒窗只有 5–28 個，p99 以上等於 max。
- 部分封包是網卡合併過的（一個 2,962 bytes 含多個請求），HTTP 請求「封包」數低於真正的請求數，合併過的 TCP 也不適合用 dsize 上限。
- METHOD 的 flow 指標只算從 SYN 開始的 TCP flow，所以無旗標、RST+FIN 這類 flood 沒有 flow 指標，看 `dst_pkts`。只列有出現的窗，沒有出現的窗（0）不在分布裡。
- TSV 比 METHOD 多了 `src_pkts`（同樣的封包類別，key 換成來源）、`src_refused_cnt`（第一個回應是 RST）和 ARP 指標。

## 重跑

```
export WORK=<暫存資料夾>
python3 ciciot2023.py scan Benign                                   # 約 3 分鐘
python3 ciciot2023.py scan $(python3 ciciot2023.py list | grep -v Benign)   # 約 6 分鐘
python3 ciciot2023.py report
```

封包順序的檢查、重排和候選規則試跑是一次性的暫存腳本，沒有放進 repo。

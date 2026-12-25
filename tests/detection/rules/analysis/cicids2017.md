# CIC-IDS2017：每種攻擊從哪裡看得出來

切分、指標定義照 `METHOD.md`；分布在 `cicids2017.tsv`，腳本是 `cicids2017.py`。以下數字都只來自 dev。
標記：**【量】** 從 flow 標籤或 pcap 量到；**【測】** 用 Suricata 8.0.7 讀抽樣 pcap 試過（每種攻擊最多 12 條 flow）；**【推】** 推測，沒驗證。

## 先看結論

1. **有工具指紋可用的**：Slowloris、Slowhttptest、Hulk、GoldenEye、LOIC、Botnet Ares、Metasploit stage、nmap SYN scan。指紋在 dev benign 都是 0 個封包，但改工具設定就能避開，要搭配次數規則。
2. **靠次數就分得開的**：FTP-Patator、SSH-Patator、Hulk、GoldenEye、DDoS、Slowloris、Heartbleed、外部對內的大量 portscan。
3. **做不到或很弱的**：Ares 的週期性（Suricata 不會算間隔，而且 benign 有 46 組一樣規律的連線）、C&C 關掉之後的 Attempted Botnet、只看引號的 SQLi、內網橫向掃描（封包不經過 gateway）。
4. **最大的限制：dev 裡幾乎沒有「外部連進來」的 benign。** 排除攻擊者 `172.16.0.1` 後，inbound 的 benign SYN 是 0 個、HTTP request 是 0 個。所以 inbound 規則「benign 0 次」不代表不會誤判；下面拿**內網 client 連外部 server（outbound）**的分布當代替，這是假設。
5. **「有 alert 的 flow 比例」會低估 ET**：DDoS、FTP-Patator、Slowhttptest 的 ET 規則有 `threshold`，一段時間只報一次。DDoS 95,144 條只有 20 條有 alert，是因為 SID 2019348 每 60 秒報一次，不是漏掉其他 95,124 條。評估次數型規則應該看「攻擊期間每分鐘有沒有報」。

## dev 範圍（當地時間 = UTC − 3；換算後和我記得的官方攻擊時段相符，沒有重新查官網）

每段攻擊取 Malicious flow 第一條到最後一條的前一半；同一段的 Attempted 用同一個切點。

| 攻擊 | 全段 | dev 到 |
|---|---|---|
| FTP-Patator／SSH-Patator（二） | 09:19:20–10:20:13／14:09:01–16:04:15 | 09:49:46／15:06:38 |
| Slowloris／Slowhttptest／Hulk／GoldenEye（三） | 09:48:54–10:10:11／10:15:37–10:35:18／10:43:23–11:01:34／11:10:03–11:19:49 | 09:59:32／10:25:28／10:52:28／11:14:56 |
| Heartbleed（三） | 15:12:15–15:32:18 | 15:22:16 |
| Web Brute Force／XSS／SQLi（四） | 09:19:27–09:59:41／10:16:16–10:34:28／10:35:45–10:42:50 | 09:39:34／10:25:22／10:39:18 |
| Infiltration／Infiltration-Portscan（四） | 14:19:02–15:44:24／14:00:31–15:46:04 | 15:01:43／14:53:18 |
| Botnet／Portscan／DDoS（五） | 10:04:13–11:02:02／13:55:32–15:23:53／15:56:31–16:16:10 | 10:33:08／14:39:42／16:06:21 |

例外：
- `Attempted Botnet`（C&C 不再回應）全部在 Malicious 之後，自成一段：11:03:14–17:01:12，dev 到 14:02:13。
- 標成 Benign 但和 `172.16.0.1` 有關的不算 benign。它們大多是受害主機回給攻擊者的 flow（FTP 登入失敗也在裡面），共排除 39,696 個封包。不排除的話，benign 的 FTP 530 每分鐘最多 9 次，其實是攻擊殘留。
- 看過的 hold-out 資訊：決定切點要用的起訖時間、各 label 的 flow 總數、一次按 IP 列出的整段 flow 總數。沒有用來訂門檻。

## 總表

benign 欄寫 p99.9／max。`[out]` 是內網連外部，`[int]` 是內網對內網。攻擊值是 p50（窗 60 秒，另註明的除外）。

| 攻擊 | 行為 | 看得出來的地方 | 攻擊值對 benign | ET 現況 | 候選規則 |
|---|---|---|---|---|---|
| FTP-Patator | 固定帳號 `iscxtap` 換密碼，一條連線試 3 次 | server 回 `530 Login incorrect` 的次數 | 530 回應 195，benign 沒有；PASS 196 對 2／2 | ✓ 2002383（300 秒 5 次） | 沿用 ET。自己寫：`content:"530 "; depth:4`，by_dst，60 秒 10 次 |
| SSH-Patator | 每條連線試幾個密碼就重連 | 加密後看不到成敗，只能數連線；client banner 全是 `SSH-2.0-paramiko_2.0.0` | SSH banner 50 對 4／4 `[int]` | △ 只有 SYN 的 2001219；LibSSH 規則 2006546 只認 `libssh` | `ssh.software` 或 `tcp-pkt` 的 `SSH-`，by_src，60 秒 15 次 |
| DoS Slowloris | 開很多連線，HTTP header 一直不送完 | 第一個封包有 `GET / HTTP/1.1` 但沒有空行；之後送 `X-a: b`；UA 打錯成 `2.0.503l3` | 沒送完的 header 849 對 3（max，只有 8 個窗） | ✗ 2016033 找的是 POST 和 `Content-length: 5235` | 指紋：UA `503l3`，1 次。通用：`GET ` 且沒有 `0d0a0d0a`、`dsize:<1000`，by_both，60 秒 20 次 |
| DoS Slowhttptest | 宣告 body 8192 bytes，之後約 110 秒才送幾 bytes | Referer 是 `github.com/shekyan/slowhttptest`；method 是 `FAKEVERB` | 指紋 3,035 個對 0；小封包 278 對 76／163 | ✓ 2014103，但只報 4 次 | `tcp-pkt` 找 `slowhttptest` 或開頭 `FAKEVERB `，1 次。**不能用 http 規則**（見下） |
| DoS Hulk | 大量不同 URI 的 GET，避開快取 | URI `/?[A-Z]+=[A-Z]+`；`Keep-Alive: 11x` 卻又 `Connection: close` | request 9,122 對 132／499 `[out]` | ✗ | 指紋：URI＋兩個 header，60 秒 10 次。通用：GET，by_both，60 秒 600 次 |
| DoS GoldenEye | 和 Hulk 類似，header 順序和值隨機，keep-alive | URI `/?亂數=亂數`、`Keep-Alive: 數字`、**沒有 Accept** | request 1,399 對 132／499 `[out]` | ✗ | 指紋：`http.header_names` 有 Keep-Alive、沒有 Accept，URI 以 `/?` 開頭，60 秒 10 次（Hulk 也會中）。通用：同 Hulk |
| Heartbleed | 送出長度不實的 heartbeat，server 吐回記憶體 | server 送出長度 > 1000 的 TLS type 24 record | 60 對 2／2 | ✓ 2018377（整條連線報 1 次） | 沿用 ET。備援：`18 03`、`byte_test:2,>,1000,3`，by_dst，60 秒 10 次 |
| Web Brute Force | 對 `/dv/login.php` 重複 POST，約每 1.3 秒一次 | 同來源 POST 到 login 的次數 | POST login 47，benign 沒有；**所有 POST 47 對 44／61，分不開** | ✗ | `http.method` POST＋`http.uri` 含 `login`，by_src，60 秒 10 次 |
| Web XSS | URL 參數帶 `<script>` | URI 有 `%3Cscript` | 450 個對 0 | ✓ 2009714 | 沿用 ET |
| Web SQLi | URL 參數帶 SQL 片段 | URI 內容；只有 5 條 dev flow 有 request | 引號 1 個，benign 有 247 個，**單看引號分不開** | ✓ 三條，9／13 條 flow | 沿用 ET，不另寫 |
| Infiltration | 被害主機連回 Metasploit，開出 cmd.exe | 外部 server 先送 4 bytes `0b 01 00 00`，再送 267 bytes 的 stage（含 `d9 74 24 f4`）；接著是 cmd.exe banner | stage 7 條對 0；次數沒有用（p50 1） | ✓ cmd.exe／reverse shell，15／36 | 沿用 ET，加一條：`flow:to_client; dsize:4; content:"\|0b 01 00 00\|"`，1 次 |
| Infiltration-Portscan | 先由外部掃 `.51`，再由被入侵的 `.8` 掃整個內網 | 外部：1 分鐘 954 個 port。內網：1,003 個 port | 不同 port 954 對 5／45；`[in]` 沒有可比的 | ✓ 少數（Nmap UA、資料庫 port） | 外部：同 Portscan。內網：封包不經過 gateway，做不到 |
| Botnet Ares | 每 10 秒 GET 一次 C&C 領指令 | URI `/api/pop?botid=…&sysinfo=…`；UA `python-requests` | URI 209 個對 0；次數 4 對 38／689，分不開 | ✗ | `http.uri; content:"/api/pop?botid="`，outbound，1 次 |
| Attempted Botnet | C&C 關閉後持續重連，每次都被 RST | 只有「連線被拒」 | 被拒 3–6 對 benign p50 5 | ✗ | 做不到，不建議寫 |
| Portscan（dev 是防火牆開啟的階段） | nmap 反覆掃少數 port | SYN 的 window 固定 1024；沒開的 port 回 RST、seq 0 | win1024 29 對 0；對外的 seq-0 RST 15 對 0；**port 數只有 5，和 benign 5／45 重疊** | ✓ 175／159,064 | `flags:S; window:1024`，by_src，60 秒 10 次；加上 `flags:RA; seq:0` 由內往外，by_dst，60 秒 10 次 |
| DDoS LOIC | 對首頁狂送 GET（NAT 後只看到一個來源 IP） | payload 固定 20 bytes：`GET / HTTP/1.0` 加三個 CRLF | 4,841 對 132／499 `[out]` | ✓ 2019348（60 秒 500 次） | 沿用 ET |

## 門檻理由

「達到」是 dev 裡有幾個 60 秒的窗達到門檻；沒達到的多半是攻擊開頭和結尾不完整的窗。

| 規則 | 攻擊窗達到 | benign 窗達到 | 為什麼選這個值 |
|---|---|---|---|
| FTP 530，10 次 | 31／31 | 0 | 攻擊約 200，留 20 倍 |
| SSH banner，15 次 | 58／58 | 0／1,261 | benign 最多 4，而且鏡像錄兩次，實際約 2。門檻是 benign 的 3 倍以上、攻擊 p50 的三分之一 |
| 沒送完的 header，20 次 | 14／14 | 0／8 | benign 最多 3 |
| GET flood，600 次 | DDoS 11／12、Hulk 10／13、GoldenEye 4／5、Slowloris 10／14 | 0／33,360 | 只比 benign max 499 高 20%，偏緊；1000 次時 Hulk、GoldenEye、DDoS 的結果相同、離 benign 較遠，但 Slowloris 降到 5／14（它有自己的規則） |
| POST login，10 次 | 19／22 | 0 | 攻擊 47；人工登入很難一分鐘 10 次【推】 |
| Heartbeat > 1000，10 次 | 11／11 | 0／6 | benign 6 條可能只是剛好以 `18 03` 開頭【推】 |
| SYN window 1024，10 次 | Portscan 5／6、Infiltration 2／2 | 0（307,357 個 SYN 裡沒有一個） | nmap `-sS` 的預設值；`-sT` 的 window 是 29200，抓不到 |
| 由內往外 RST seq 0，10 次 | Portscan 7／9、Infiltration 1／1 | 0（這個方向沒有 benign） | 補 `-sT`；反方向（內網 client 被拒）benign 有 89／225 個窗會中，不能不分方向 |
| 非 80／443 的 SYN，by_both，100 次 | Portscan 0／9、Infiltration 2／2 | 0／4,808（max 70） | 只抓得到快速大量掃描 |

GET flood 用 10 秒窗比較差：200 次時 benign 有 2 個窗會中，GoldenEye 只中 18／27。

**Suricata 不會數「不同的 port／IP」**，portscan 規則數的都是封包。benign 的 45 個 port 來自內網主機連外部 FTP 的 passive 資料連線。

## Suricata 實測發現（寫規則時會踩到）【測】

- **`FAKEVERB` 不會被認成 HTTP**：這些 flow 的 `app_proto` 是空的，`http.referer` 規則在抽樣裡只中 1 次（那條用 GET），`tcp-pkt` 規則中 28 次。這也解釋了 ET 2014103 為什麼很少報【推：沒有跑完整 pcap】。
- **`alert http` 加 `threshold`、但不寫任何 HTTP 欄位，數到的是封包，不是 request**：12 條 brute force flow 就觸發「60 秒 600 次」。要加 `http.method; content:"GET"`。
- **`alert tcp` 加 `content` 可能算兩次**：SSH banner 每條 flow 中 2 次。改用 `tcp-pkt` 或 `ssh.software` 就是 1 次。
- **封包規則會把重傳也算進去**：Slowloris 的 server 滿載時，同一個 request 會重傳，平均每條 flow 約 8 個 request 封包，所以 849 是封包數；同一分鐘的新 flow 是 259 條。
- `flags`、`window`、`seq`、`byte_test`、`http.header_names` 的寫法都能載入，內容規則在對應的抽樣上都有命中。次數型門檻沒有用完整攻擊流量測。

## 資料與標籤的疑點

- **內網對內網的封包被錄兩次**【量】：benign 內網 SYN 17,713 個裡 8,900 個是同一個封包（IP ID、seq 都相同）。`[int]` 的封包數大約要除以 2。
- **Portscan 的 dev 和 hold-out 性質不同**：資料集說明寫前段開著防火牆規則、後段關掉（憑記憶，沒有重新查官網）。dev 只看到 5 個 port，不能代表整段；門檻主要靠 Thursday 的外部掃描（954 個 port）支持。
- **Hulk 會讓 flow 數失真**：dev 有 93,711 個 SYN，但只有 14,108 組 5-tuple，因為 source port 重複使用。
- **Slowhttptest 有 64 個 request 是正常的 Firefox**，看起來是攻擊者在確認網站還活著【推】。
- **Heartbleed 的 11 條 flow 是同一條 TCP 連線**，被標籤工具切開。所以 ET 報 1 條就是完整偵測。
- **Web attack 的 flow 大多沒有 HTTP request**【量】：Brute Force dev 有 635 組 5-tuple 送 SYN，只有 75 組送過 request；XSS 是 326 組對 13 組。所以用 flow 比例算偵測率會偏低，抽樣看到的 Attempted 也多是開網頁、載入 CSS。
- **指紋依賴明文 HTTP**：現在的流量大多是 HTTPS，gateway 不解密就看不到 URI 和 header；能留下的是 SYN 數、連線數這類次數指標【推】。
- **規律連線不等於 beacon**：Ares 間隔中位數 10.1 秒、四分位距 ≤ 1%（dev 內連線夠多的 3 台）；benign 的 1,851 組 outbound 連線裡也有 46 組間隔 ≥ 5 秒且四分位距 ≤ 5%。

## 沒做到的

- 沒有用完整 pcap 跑候選規則，也沒有碰 hold-out 驗收。
- 指標的窗從 epoch 對齊，Suricata 的 threshold 從第一次命中起算，實際觸發次數會有些差別。
- 慢速攻擊沒有測「連線存活很久但資料很少」的寫法（`flow.age` 加 `flow.bytes_toserver`）。
- Benign 只有 Monday 整天和其他天的上午；下午的攻擊沒有同時段的 benign 可以比。

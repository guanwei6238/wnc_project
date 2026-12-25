# tests/detection/rules — 針對四個 dataset 寫的 Suricata 規則（wnc.rules）

ET Open 在四個 dataset 上漏掉的攻擊，能不能用自己寫的規則補上？做法：先分析每個 dataset（`analysis/`），把看得出來的攻擊都寫成規則，之後再依情況挑。2026-12-24 做完第一版 58 條（v1）；2026-12-25 為了減少誤報改成 **54 條**（v2，SID 1100001–1100075，見「v2 改了什麼」）。`results/` 和下面的表是 v1 的結果。

## 結論

1. 保留資料（規則定稿前沒看過的那一半）上，攻擊 label 的平均涵蓋率（每個 label 算一次，不含兩條低優先規則）：

   | Dataset | 攻擊 label 數 | ET Open | ET＋wnc.rules | 達 90% 的 label | benign 被涵蓋 |
   |---|---|---|---|---|---|
   | CIC-IDS2017（Tue–Fri 後半） | 23 | 25.0% | **81.1%** | 17 | 1.27%（ET 0.18%） |
   | CIC-DDoS2019（03-11） | 7 | 14.7% | **98.7%** | 7 | 0.38%（ET 0.34%） |
   | IoT-23（10 個 malware scenario） | 11 | 30.0% | **97.6%** | 10 | 見限制 1 |
   | IoT-23 正常設備（Echo、Somfy-02／04／06） | — | — | — | — | 0 筆 alert |

   CICIoT2023 沒有 flow 標籤，只能看每種攻擊有沒有觸發對應的規則：33 種裡 2 種的保留段沒有攻擊（DDoS-HTTP_Flood 0 個攻擊封包、VulnerabilityScan 掃描主機只有 43 個 SYN），其餘 31 種抓到 28 種；沒抓到的是 MITM-ArpSpoofing、Recon-PingSweep，和 SqlInjection（沒有寫 SQLi 規則，留給 ET）。benign 兩個檔 106,460 條 flow，不含低優先規則只有 1 筆 alert。
2. CIC-IDS2017 沒到 90% 的 6 個 label：Heartbleed 0%、XSS（Attempted）0%、SQL Injection 66.7%（ET 的規則）、Infiltration（Attempted）33.3%、Botnet（Attempted）0%、DoS Hulk（Attempted）73.2%。Attempted 是攻擊沒成功或沒有 payload 的 flow；只算 Malicious 的話，沒到的只有 Heartbleed 和 SQL Injection。
3. **即時重播**（規則真的觸發當初那段流量，經 `wnc-gw run`＋Suricata）：Pi 上觸發 48 條，Docker 補到 55 條。`1100048`（IP 分片 flood）**在 gateway 上不會觸發**；1100029、1100037 沒有即時測過，只有離線。
4. **成本**（Pi 4、1000 MHz、ids、不信任、benign 流量，5 和 10 kpps）：加上 58 條，全機每個封包多 1.9–4.0 µs（約 2–3%），Suricata 記憶體多 1 MB。只載入 wnc.rules 是 81–103 µs、51 MB；ET gw_corp 是 88–129 µs、938 MB。

## v2 改了什麼（2026-12-25）

重點放在不要誤報：刪 4 條、收窄 2 條。測過的正常流量上，誤報從 510 筆降到 4 筆（CIC-IDS2017 五天、CIC-DDoS2019 03-11、CICIoT2023 benign 三個檔；同一對主機 2 分鐘內有攻擊的 alert 不算；IoT-23 正常設備兩版都是 0）。

| SID | v1 誤報 | 改動 | 原因 |
|---|---|---|---|
| 1100032 | 248 | 刪 | 伺服器關著、服務沒開時的正常重試也會中 |
| 1100033 | 209 | 刪 | 正常程式斷線重連也會中 |
| 1100005 | 42 | 刪 | 自動化 SSH 也會中；SSH 暴力破解由 1100002、1100004 抓 |
| 1100048 | 0 | 刪 | gateway 上看不到分片（限制 4） |
| 1100073 | 5 | 只看連進 HOME_NET 的 request | 誤報都是內部瀏覽器連外部廣告網站 |
| 1100036 | 2 | 不看來源 port 80、443 | 誤報都來自 port 80；攻擊來自 23、4554、17769 |

- 剩下的 4 筆是 1100021（3）、1100020（1），其中 2 筆的對方是攻擊主機。
- 代價（刪 1100032／33）：CIC-IDS2017 Botnet（Attempted）100→0%、Infiltration（Attempted）94.4→33.3%；IoT-23 34-1 C&C 99.9→16.6%、35-1 C&C 100→69.1%、60-1 C&C-HeartBeat 100→74.7%。上表的平均本來就不含這兩條，不受影響。
- 其他 4 項用 CIC-IDS2017 四天、CIC-DDoS2019 03-11、IoT-23 3-1／34-1／60-1 重算，每個 label 的變化都不到 0.1 個百分點。CICIoT2023 的 DDoS-ACK_Fragmentation 離線只有 1100048 抓到，所以離線變成抓到 27 種。
- v2 重跑 CIC-IDS2017 五天和 IoT-23 3-1、44-1、49-1 的 pcap：少掉的 alert 只有上面 6 條的，攻擊的 1100036（49-1 2,736 筆、44-1 11 筆）、1100073（星期四 888 筆）全部還在。Pi 上沒有重測。
- 這些改動看過保留資料才決定，所以改完的數字不是獨立驗收。

## v2 在沒看過的資料上：CTU-SME-11（2026-12-25）

[CTU-SME-11](https://zenodo.org/records/7958259)（CC-BY-4.0）：模擬中小企業的真實網路，11 台設備各錄 7 天，有真人操作。規則固定在 v2（sha256 `d6ff5489…`）之後才下載，跑之前沒有看過內容，所以這是獨立的結果。目前只測了 1 台：Windows 7 AD 主機（192.168.1.108）。離線、HOME_NET `[192.168.1.0/24]`。

| 標籤 | flow | v2 | ET（gw_corp） |
|---|---|---|---|
| Benign | 173,108 | **0** | 28（27 條是 .to／.cc 的 DNS 查詢） |
| Unknown | 9,394 | 0 | 164 |
| 內網主機對它的攻擊（幾乎都是 portscan） | 1,815 | **1,002（55%）** | 1 |
| Trickbot C2 | 221 | 0 | 180（81%） |
| Lockbit SMB2 | 2 | 0 | 0 |

- **pcap 有重複封包**：20、22–26 日有 43–88% 的封包錄了兩次，會讓數次數的規則算成兩倍，所以先用 `editcap -D 100` 去掉。沒去掉時 1100011 會誤報 1 筆：一個程式把 request line 和其他 header 分兩個封包送，2 秒內 12 次被數成 23 次（門檻 20）。去掉後不報，但離門檻不遠，**這種程式送得更多就會誤報**。
- **漏掉第二波 portscan**：第一波是 nmap SYN 掃描（window 1024，1,000 個 SYN），有抓到；第二波是一般的 connect 掃描（window 64240、有完整的 TCP option，10 秒內 627 個 SYN），沒有規則認得。1100021 只看外部主機，而這次的攻擊者在內網。
- v1 的 1100032 在這裡報過 1 筆，是真的惡意連線（193.233.20.20:4134，ET 判為 RedLine Stealer 的 C2；資料集標成 Unknown）。v2 刪掉它就少這筆，但 ET 對同一個位址報了 2,157 筆。Unknown 裡有惡意流量，所以不拿來算誤報。
- 只有一台主機，benign 有一半是 DNS，其他很多是內網廣播和 Chromecast，不經過 gateway。還是不能代表公司流量。

重做：`sme11.sh`（邊解壓邊測，pcap 測完就刪）。原始結果在工作站 `~/datasets/ctu_sme11/`。

## 數字怎麼看

- **涵蓋（covered）**：flood、掃描、暴力破解的規則有次數門檻，一個時間窗只報一次，直接數「有 alert 的 flow」會低估很多。所以每條規則在 `metadata: wnc_cover` 寫明一筆 alert 代表哪些 flow（flow、pair、scan、source、victim、host，定義在 `wnc.rules` 開頭），在門檻時間窗 ±W 秒內符合的 flow 都算。ET 規則用同一套：有門檻而且 by_src 的算 scan，其他有門檻的算 pair。**這個定義是我們定的**；`on_flow`（flow 上真的有 alert）也在表裡，兩個差很多。
- `main` 不含 1100032、1100033（v2 已刪）：這兩條（一直被拒絕、一直重連同一個伺服器）設成低優先（priority 3），正常設備也會這樣，只適合當線索。
- `source` 類規則一觸發，那台主機同一段時間的所有 flow 都算涵蓋。所以 IoT-23 的 C&C 常常是「這台設備正在掃描」而算到，不代表看懂了 C&C；CIC-DDoS2019 的 WebDDoS 也是同時段的 flood 帶到的。要看各規則自己抓到什麼，用 `results/alerts_by_rule.tsv`。

## 限制

1. **IoT-23 malware scenario 的 benign 不能當 FPR。** 那些 benign flow 是被感染的設備自己送的（35-1、43-1 有幾百萬條標成 benign 的掃描），規則說「這台有問題」就會涵蓋到。FPR 看 CIC 兩個 dataset、CICIoT2023 benign 和正常設備。
2. CIC-IDS2017 的 benign 涵蓋 1.27% 幾乎都在星期四（4.03%）：來源是正在做 portscan 的內網主機 192.168.10.8，它同時段的正常 flow 也算進去；星期五是 0.85%，星期二、三不到 0.1%。
3. **CIC-IDS2017 沒有從外面連進來的正常流量**，所以 `EXTERNAL → HOME` 規則的誤報沒有驗證到。上線前要用真實的公司流量再看一次。
4. **IP 分片**：wnc-gw 一定用 conntrack，kernel 會先把分片組回去再交給 Suricata，所以 1100048 看不到分片（Docker 和 Pi 都是 0 次）。分片類攻擊裡，ICMP 和 UDP 靠 1100049、1100058 抓得到；DDoS-ACK_Fragmentation 即時抓不到。1100042、1100059 用分片流量也不會觸發，用一般 UDP flood 有（Docker）。
5. CICIoT2023 的 TCP 封包順序是亂的，HTTP、SSH 類要先用 `analysis/ciciot2023_reorder.py` 重排才讀得到；XSS、SSH 暴力破解的結果是重排後的。
6. 規則做不到的：ARP spoofing、ping sweep（規則不能數「不同的 IP」）、不經過 gateway 的內網橫向掃描。
7. 只認得一個家族或一種工具的寫法：1100029（Hide and Seek）、1100039（Torii）、1100012／13（slowhttptest）、1100030（Ares）、1100055（SNMP 只認 public）、1100051（DNS 只認 ANY）。換工具就抓不到。
8. IoT-23 的切分不是完全沒看過保留資料（`analysis/iot23.md` 有寫）。保留資料只驗收一次，v1 之後沒有再改規則；v2 是看過結果才改的。

## 之後怎麼挑

- 每條規則在每個 dataset 觸發幾次：`results/alerts_by_rule.tsv`；每個 label 是誰抓到的：`results/{dev,holdout}.tsv` 的 `top_sids`。
- 效果大、不綁工具的：掃描 1100020–25、flood 1100040–47／49／58–61、反射 1100050–57、HTTP DoS 1100010／11／14–16、暴力破解 1100001–04。

待決：
- 驗收的 Recall 要以什麼為單位（flow、攻擊事件、攻擊種類）、四個 dataset 各自達標還是平均、只看 Edge 還是 Edge＋Cloud。上面的數字換一種單位會差很多。
- 分片 flood 要不要改在 TC 核心程式裡數（TC 看得到分片），或接受抓不到。

## 重做

v1 的規則檔在工作站 `~/datasets/detection/wnc_rules/wnc_v1_58.rules`，v2 的 alert 在同目錄的 `v2/`。

原始 alert 和 `evaluate.py` 的 JSON 在工作站 `~/datasets/detection/wnc_rules/`：挑規則時刪掉不要的 SID 再跑 `evaluate.py` 就好，不用重跑 pcap。

| 步驟 | 指令 |
|---|---|
| 離線跑一個 pcap | `run_wnc.sh <pcap\|-> <out> <HOME_NET>`（用和 wnc-gw 相同的 midstream 設定）。HOME_NET：CIC-IDS2017 `[192.168.10.0/24]`、CIC-DDoS2019 `[192.168.50.0/24]`、IoT-23 RFC1918 三段、CICIoT2023 `any` |
| 對 label | `evaluate.py`；上千萬條 flow 用 `evaluate_parallel.sh <N> …`（和單一程序結果相同，用 CIC-IDS2017 星期四比對過） |
| 彙整 | `summarize.py <out.tsv> <名稱=檔案>...` |
| 切出每條規則觸發的那段流量 | `live_slices.py`（改成 LAN／WAN 兩個 MAC、修 IP checksum、切開超過 1514 bytes 的 frame） |
| 即時重播 | Docker：`live_docker.sh`（routed 模式；筆電沒載入 br_netfilter，bridge 由 Pi 驗證）。Pi：`live_pi.sh`（bridge，ET gw_corp＋wnc.rules） |
| 成本 | `cost_pi.sh`，原始數字 `results/pi_cost.kvl` |

重播的一個坑：兩張網卡各自批次送達，回應可能比請求早到（真實的主機不會這樣），Suricata 就讀不到那條連線的 HTTP、SSH。第一次在 Pi 上少了 1100002、1100003、1100073 就是這個原因；`live_replay.py` 現在在連線換方向時等 4 ms，三條都觸發。

# tests/detection/rules — 針對四個 dataset 寫的 Suricata 規則（wnc.rules）

ET Open 在四個 dataset 上漏掉的攻擊，能不能用自己寫的規則補上？做法：先分析每個 dataset（`analysis/`），把看得出來的攻擊都寫成規則，之後再依情況挑。2026-12-24 做完第一版 58 條（v1）；2026-12-25 為了減少誤報改成 54 條（v2），再刪 1100024 成為 53 條（v3）。2026-12-26 補 C2 規則、修掉驗收找到的誤報，成為現在的 **61 條**（v6，見「v4–v6 改了什麼」）。`results/` 和「結論」的表是 v1 的結果。

**現在的狀態**：在測過、有標籤的正常流量上，v4–v6 驗收找到的誤報都修掉了；CIC-IDS2017 等資料上還留著 4 筆（見「v2 改了什麼」）。沒有近年公司的正常流量可以驗，上線前要先只記錄、不處理，看一兩週。自己的規則主要補 flood、掃描、暴力破解；C2 主要還是靠 ET（見「v4–v6 在沒看過的資料上」）。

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
| 1100032 | 248 | 刪 | 243 筆是 CICIoT2023 用 HOME_NET any，把設備自己送的 RST 也算進去；4 筆是 FTP 用 RST 關連線；1 筆是攻擊主機。原本寫「正常重試」是錯的（12-26 逐筆查過） |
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

[CTU-SME-11](https://zenodo.org/records/7958259)（CC-BY-4.0）：模擬中小企業的真實網路，11 台設備各錄 7 天，有真人操作。規則固定在 v2（sha256 `d6ff5489…`）之後才下載，跑之前沒有看過內容，所以這是獨立的結果。測了 4 台。離線、HOME_NET `[192.168.1.0/24]`。

**4 台的誤報（alert 筆數）**

| 設備 | Benign flow | v2 | ET（gw_corp） |
|---|---|---|---|
| Windows 7 AD | 173,108 | 0 | 28 |
| Windows 7 | 67,950 | 0 | 0 |
| iPhone | 47,586 | **1**（1100024） | 1（把一般 iOS 16 Safari 的 User-Agent 當成 Coruna） |
| MacBook | 835,046 | **2,865**（全是 1100024） | 6（SNMP public） |

**v2 的誤報全部來自 1100024（60 秒 60 個 SYN、不是 web port），其他 53 條是 0。**

- iPhone：app 連不上伺服器（port 55443）時一直重送 SYN，告警前 60 秒的 56 個 SYN 只屬於 10 條連線。
- MacBook：一直連 port 7000（應該是 AirPlay，從 port 推測）都沒有回應，2 月 26 日就有 708,376 條。每次是新連線，所以「每條連線只數第一個 SYN」也擋不住；要數「不同的目的地」，Suricata 8 的 threshold 文件沒有這種寫法。
- 所以 v3 刪掉它，見下一節。

**惡意流量**

| 設備 | 標籤 | flow | v2 | ET（gw_corp） |
|---|---|---|---|---|
| iPhone | 內網 portscan | 1,031 | **1,008（98%）** | 0 |
| MacBook | 內網 portscan | 1,044 | **1,044（100%）** | 0 |
| Windows 7 | 惡意程式查 ddns.net（DNS） | 180,545 | 0 | 0 |
| MacBook | RealtimeSpy（HTTP） | 332 | 0 | 0 |
| MacBook | Nukesped miner（TLS） | 30 | 0 | 0 |
| MacBook | Eviquest ransomware（HTTP） | 2 | 0 | 0（另有 1 筆 DNS alert 是它的 C2 網域） |

內網掃描不經過 gateway，實際部署時看不到。

**Windows 7 AD（192.168.1.108）**

| 標籤 | flow | v2 | ET（gw_corp） |
|---|---|---|---|
| Benign | 173,108 | **0** | 28（27 條是 .to／.cc 的 DNS 查詢） |
| Unknown | 9,394 | 0 | 164 |
| 內網主機對它的攻擊（幾乎都是 portscan） | 1,815 | **1,002（55%）** | 1 |
| Trickbot C2 | 221 | 0 | 180（81%） |
| Lockbit SMB2 | 2 | 0 | 0 |

- **pcap 有重複封包**：20、22–26 日有 43–88% 的封包錄了兩次，會讓數次數的規則算成兩倍，所以先用 `editcap -D 100` 去掉。沒去掉時 1100011 會誤報 1 筆：一個程式把 request line 和其他 header 分兩個封包送，2 秒內 12 次被數成 23 次（門檻 20）。去掉後不報，但離門檻不遠，**這種程式送得更多就會誤報**。
- **漏掉第二波 portscan**：第一波是 nmap SYN 掃描（window 1024，1,000 個 SYN），有抓到；第二波是一般的 connect 掃描（window 64240、有完整的 TCP option，10 秒內 627 個 SYN），沒有規則認得。1100021 只看外部主機，而這次的攻擊者在內網。
- v1 的 1100032 在這裡報過 1 筆，是真的惡意連線（193.233.20.20:4134，ET 判為 RedLine Stealer 的 C2；這條 flow 標成 Unknown）。v2 刪掉它就少這筆，但 ET 對同一個位址報了 2,157 筆。這個位址另外有 95 條 flow 標成 Malicious（Trickbot）。Unknown 裡有惡意流量，所以不拿來算誤報。
- AD 這台的 benign 有一半是 DNS，其他很多是內網廣播和 Chromecast，不經過 gateway。4 台都在同一個實驗室錄的，還是不能代表公司流量。

重做：`sme11.sh`（邊解壓邊測，pcap 測完就刪）。原始結果在工作站 `~/datasets/ctu_sme11/`。

## v3 改了什麼（2026-12-25）

刪 1100024，剩 53 條。CTU-SME-11 這 4 台的誤報因此變成 0，但這是看過結果才改的，**不是獨立驗收**；獨立的結果見下一節。

代價（涵蓋率，ET＋我們的規則，用原本的 alert 重算；沒有重跑 pcap）：

| IoT-23 | 標籤 | flow | v2 | v3 |
|---|---|---|---|---|
| 35-1 | C&C | 81 | 69.1% | 22.2% |
| 39-1 | C&C | 1,530 | 100% | 97.8% |
| 3-1 | 掃描 | 145,597 | 92.2% | 84.0% |
| 34-1 | 掃描 | 122 | 100% | 99.2% |

- 這四個場景的其他攻擊標籤沒有變（差不到 0.1 個百分點；39-1 的掃描沒有重算，v1 時光靠其他一條規則就涵蓋 100%）。其他 IoT-23 場景由 v1 結果看也都由其他規則涵蓋，CIC-IDS2017、CIC-DDoS2019 上它沒觸發過，CICIoT2023 每種它報過的攻擊都還有其他規則觸發。
- 3-1（連很多台 SSH）剩下的 84% 幾乎都來自 ET：只看我們的規則是 92.2% → 28.3%。39-1 的 Attack 也是（99.9% → 15.5%）。只載入 wnc.rules、不載 ET 的話，代價比表上大。

## v3 在沒看過的資料上：CTU-SME-11 另外 3 台（2026-12-25）

規則固定在 v3（sha256 `9a8ca213…`）之後才下載，測的時候沒有改，所以這是 v3 的獨立結果。做法和前 4 台相同，ET 是 gw_corp。

| 設備 | Benign flow | v3 誤報 | ET 在標成 Benign 的 flow 上的 alert |
|---|---|---|---|
| Android（Nokia） | 54,842 | **0** | 73（`.top` 的 DNS 查詢，其實是 Octo 的 C2 網域，見下） |
| Windows 7 full-2 | 70,750 | **0** | 3（下載 EXE） |
| Windows 7 full-3 | 60,794 | **0** | 0 |

| 設備 | 標籤 | flow | v3 | ET | 刪掉的規則（用 v1 重跑） |
|---|---|---|---|---|---|
| Android | 內網 portscan | 1,000 | **1,000** | 0 | — |
| Android | Octo | 2,744 | 0 | 0（只有上面的 DNS alert） | 0 |
| Windows 7 full-2 | Redline stealer | 9,683 | **0** | 0 | 1100033：9,683（100%） |
| Windows 7 full-2 | AgentTesla、Lockbit | 21 | 0 | 0 | 0 |
| Windows 7 full-3 | Remcos RAT | 78,965 | **0** | 39 | 1100033：99.9%；1100032、1100024：各 99.2% |
| Windows 7 full-3 | DNS 外洩（PyExfil） | 6 | 0 | 0 | 0（1100024 同時段帶到 3 條，不是看懂它） |

- **為了不誤報而刪的規則，正好是抓得到這兩種 C2 的規則。** 它們在這 3 台的誤報：1100032、1100024 是 0 筆，1100033 是 215 筆（全在 Android 連 9.9.9.9、1.1.1.1 的 DNS over TLS，port 853）。但 1100024 在 MacBook 誤報 2,865 筆，1100032、1100033 在 CIC 的正常流量誤報 248、209 筆，所以不能直接加回來。後來量了全部 7 台：Redline 每小時 417 個 SYN，正常的 iPhone 406、MacBook 1,601，用連線次數分不開，所以 1100033 沒有收窄的寫法；Remcos 改由 1100080 抓（下一節）。
- Remcos 的伺服器拒絕連線，它就一直重連（每分鐘最多 88 條）；Redline 每分鐘最多 5 條，慢但一直連同一台。
- v3 的 alert 只有 Android portscan 的 2 筆。`evaluate.py` 在 Android 算到 1 條 benign，是手機回給掃描者的 RST，不算誤報。
- `.top` 網域（例如 12fdghhoo11.top）也出現在連往 109.206.243.143 的 TLS SNI，那就是標成 Octo 的位址；資料集把它的 DNS 查詢標成 Benign。
- 7 台都在同一個實驗室、同一週錄的，不能代表公司流量。

## v4–v6 改了什麼（2026-12-26）

| 版本 | 條數 | 改動 |
|---|---|---|
| v4 | 60 | 加 7 條 C2 規則（下表前 7 列） |
| v5 | 60 | 收窄 2 條：1100029 只看沒建立連線的流量（RDP over UDP 誤報）、1100039 排除 Flash RTMP 的封包 |
| v6 | 61 | 加 1100101；1100034（Mirai 註冊）必須在連線最開頭，因為遠端管理軟體 RMS 送完 12 bytes 之後會送同樣的 4 bytes |

| SID | 看什麼 | 依據的樣本 |
|---|---|---|
| 1100080 | 同一對主機在 160 分鐘內，有 13 個 5 分鐘時段連線被拒絕 | Remcos、CIC Botnet（Attempted） |
| 1100090 | .NET SOAP 預設 namespace，連裸 IP，沒有 User-Agent | RedLine |
| 1100092 | 自簽的 `www.example.com` 憑證 | Octo |
| 1100094 | 查 geoplugin，沒有 User-Agent | Remcos |
| 1100095 | 動態 DNS 查不到位址，600 秒內 30 次 | ddns.net |
| 1100096 | RealtimeSpy 的 HTTP | RealtimeSpy |
| 1100097 | DNS 查詢後面夾帶資料 | PyExfil |
| 1100101 | POST 到公網 IP，沒有 User-Agent 和 Accept（排除 OCSP、SOAP／XML、列印、簽章） | Koi、StealC |

- 前 7 條在 CIC-IDS2017 五天、CIC-DDoS2019 03-11、IoT-23 本機 17 個檔、CTU-SME-11 七台（benign 1,310,076 條 flow）都沒有誤報，舊規則的結果不變。
- 看過這些資料才寫的，所以 CTU-SME-11 上的涵蓋率不是獨立結果：ddns.net 100%、Remcos 99.2%、RealtimeSpy 84.6%、Octo 83.9%、Redline 48.8%。AgentTesla、Nukesped 寫不出不誤報的規則，Lockbit 也還是 0。
- **1100080 只抓得到 C2 已經關閉的感染**，第一次告警要約 60 分鐘。正常程式一直重連關掉的伺服器超過一小時也會中（每對主機每天最多 9 筆）。
- 1100034 收窄後：RMS 樣本 6 → 0 筆；IoT-23 52-1 的 2 條 C2 連線、43-1 的 65 條、7-1 的 7 條，2025-12-17 的 Mirai 樣本 3 筆，都還抓得到。如果 client 在註冊之前先送過別的資料就可能漏，界線沒有測。

**考慮過、沒有收的**（完整數字在工作站 `v4/round2/REPORT.md`）

| 規則 | 原因 |
|---|---|
| 1100102 PowerShell 連公網 IP、1100103 只有 Host 和 Connection 的 GET | 測過的資料 0 誤報、抓到 12 和 10 個感染，但這些 gw_corp 都已抓到；管理者的腳本也會這樣，不值得冒誤報的風險 |
| ET 2035892（NetSupport） | 多抓 3 個感染，但它認的是 NetSupport 這套合法的遠端管理軟體；公司確定沒有用才適合打開 |
| ET 2021076（從 IP 下載 EXE） | 有確認的誤報：正版 Windows Defender 更新 |
| ET 2016141、2018789、2035895、2047743 | 軟體更新或 Tor 也會中、和 2035892 重複、沒抓到東西 |

## v4–v6 在沒看過的資料上（2026-12-26）

每一輪都先固定規則再開資料。

**正常流量**

| 資料 | 固定的版本 | 誤報 |
|---|---|---|
| CUPID（2019，瀏覽和 AD，約 5.4 小時） | v4 | 1（1100029） |
| M57-Patents（2009，小公司辦公，約 31 天） | v4 | 4（1100039） |
| CTU-SME-11 的 Echo、Raspberry Pi、Ubuntu（各 7 天） | v5 和 1100101 | **0**（v5 的 862 筆 alert 對應的 flow 全部標成 Malicious） |

- 前兩列的 5 筆在 v5 修掉了，但那是看過結果才改的。
- **0 誤報的證據有限**：Ubuntu 的 1.04 億個封包大多是它自己在掃描，標成 Benign 的只有 37,104 條 flow；三台都沒有「正常的 HTTP 直接連公網 IP」，所以 1100101 沒有遇過差一點就中的正常流量。ET gw_corp 在 Ubuntu 有 2 筆誤報（.top、.cc 的 DNS 查詢）。
- 羅馬尼亞 LAN 資料的 37 筆是 BreakingPoint 壓測的 flood；捷克組織的 74 筆沒有標籤，都不列入。

**沒看過的惡意程式**（malware-traffic-analysis.net，一篇文章算一個感染）

| 組合 | 第一批 42 個 pcap | 第二批 106 個感染（40 個家族） |
|---|---|---|
| 自己的規則 | 明確抓到只有 Mirai（v4） | v5 是 4；加上 1100101 是 **15** |
| ET gw_corp（精準的規則） | 18 | 73 |
| ET gw_corp＋v5＋1100101 | — | 75 |
| 只用比樣本早寫的 ET | — | 56；加上 v5 和 1100101 是 **61** |

- **C2 主要靠 ET 持續更新**：自己的規則只多抓 2 個；ET 還沒寫出規則的時候多 5 個。
- 第一批看完之後才設計 1100101，第二批是它的獨立結果（11 個感染、3 個家族）。1100034 的收窄看過第二批才改。
- 告警是不是真的對到惡意伺服器，作者有寫位址的只有一部分，其餘是我們判斷的。

**說明和實際不符的告警**（主機確實有問題，但名稱會誤導）：1100011（slow HTTP）在 Ubuntu 的 420 筆是 Lupper 蠕蟲；1100046（空的 PSH+ACK flood）會碰到某些 C2 和 Tor relay 的連線。

**即時測試與成本**：v4 的 7 條經 `wnc-gw run`＋Suricata 都會觸發，Docker、Pi 的次數和離線相同；1100080 用真實時間重播 65 分鐘，在約 60 分鐘告警。Pi 上 v4 比 v3 每個封包多 0.2–0.9 µs（1% 以內），和 ET 一起載入時量不出差別；最壞情況是大量連線被拒絕（+14–15 µs）和持續查動態 DNS（+18–19 µs），約多 10–12%。

v6 重測（v5 改動的部分）：1100101、1100034 在 Docker、Pi、離線的次數都相同（各重播 5 次），RMS 樣本 v6 是 0 筆、v5 當對照是 6 筆。單獨 61 條、和 ET gw_corp 一起 38,572 條都載入成功，0 失敗。Pi 成本（v6 − v5，每格 6 輪，`/proc/schedstat`，和上面 v4 的 µs 算法不同、不能直接比）：

| 流量 | 只載入自己的規則 | 和 ET gw_corp 一起 |
|---|---|---|
| 一般流量（CIC-IDS2017、CICIoT2023，5 和 10 kpps） | 量不出差別 | 量不出差別 |
| 全部是瀏覽器的 POST | 量不出差別 | 量不出差別 |
| 全部是完全符合 1100101 的 POST | +6.7 µs（3.2%） | +10.6 µs（3.5%） |
| 全部是 Content-Type 有 1,000 bytes 的 POST（刻意造的） | +19.7 µs（7.9%） | +18.8 µs（4.1%） |

POST 流量是造出來的極端情況。真實樣本上 1100101 的即時測試只有 1 個感染、1 筆告警。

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
8. IoT-23 的切分不是完全沒看過保留資料（`analysis/iot23.md` 有寫）。保留資料只驗收一次，v1 之後的版本都看過結果才改；獨立的結果只有「沒看過的資料」那幾節。
9. **沒有近年公司的正常流量**（完整 payload、雙向、真人）。CUPID 是 2019 年、M57 是 2009 年，CTU-SME-11 是實驗室。最好錄自己辦公室的流量。
10. 公司若用 explicit proxy，gateway 看到的目的地是 proxy，看「連到公網 IP」的規則（1100090、1100101）行為沒有測。
11. **大量 POST 會讓 Suricata 跟不上**（v5 就有，不是 v6 造成的）：Pi 上只有一個 Suricata 執行緒、和 ET 一起載入時，Content-Type 有 1,000 bytes 的 POST 在 2,500 pps 就會漏掉 2–19% 的封包複本。有人可以藉此讓 ids 漏看流量。
12. Pi 的網卡開著 GRO 時，ids 模式的 Suricata 看到的是合併後的 TCP 封包（最大 9,672 bytes），用 `dsize` 的規則可能因此漏掉。這次 1100034 沒受影響，其他規則沒有測。

## 之後怎麼挑

- 每條規則在每個 dataset 觸發幾次：`results/alerts_by_rule.tsv`；每個 label 是誰抓到的：`results/{dev,holdout}.tsv` 的 `top_sids`。
- v4 之後加的規則不在 `results/` 裡，看「v4–v6 改了什麼」。
- 效果大、不綁工具的：掃描 1100020–23、1100025、flood 1100040–47／49／58–61、反射 1100050–57、HTTP DoS 1100010／11／14–16、暴力破解 1100001–04。

待決：
- 驗收的 Recall 要以什麼為單位（flow、攻擊事件、攻擊種類）、四個 dataset 各自達標還是平均、只看 Edge 還是 Edge＋Cloud。上面的數字換一種單位會差很多。
- 分片 flood 要不要改在 TC 核心程式裡數（TC 看得到分片），或接受抓不到。

## 重做

各版的規則檔在工作站 `~/datasets/detection/wnc_rules/`（`wnc_v1_58`、`wnc_v2_54`、`wnc_v3_53`、`wnc_v4_60`、`wnc_v5_60`、`wnc_v6_61`，副檔名 `.rules`）。v4–v6 的報告和腳本在同目錄的 `v4/`（`rate/`、`content/`、`accept/`、`miss/`、`live/`、`round2/` 各有 REPORT.md）和 `v6/`。v2 的 alert 在同目錄的 `v2/`；v2 對 v3 的重算（`ev.sh`）在 `v3/`。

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

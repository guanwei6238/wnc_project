# 分析四個 dataset 的共同做法（2026-12-24）

目的：每種攻擊從哪裡看得出來、門檻訂在哪裡不會誤判正常流量，之後據此寫 Suricata 規則。四份分析用同一套定義才能比較。

## 切分（先定好，分析只能看 dev）

| Dataset | dev（定規則、門檻） | hold-out（只在最後驗收用，分析時不看數值） |
|---|---|---|
| CIC-IDS2017 | Monday 全部；其他天每段攻擊時間的前一半，benign 是每天 12:00（當地時間）以前 | 其餘 |
| CIC-DDoS2019 | 01-12（官方 training） | 03-11（官方 testing） |
| IoT-23 | 先依 malware 和 label 分成兩半（分的時候只看 scenario 名稱、malware、有哪些 label，不看流量數值），寫下清單 | 另一半 |
| CICIoT2023 | 每種攻擊的第一個檔（只有一個檔的取前一半時間）、Benign 前 2 個檔 | 其餘 |

例外（例如某種攻擊只在一個 scenario 出現）寫明，不要默默改。

## 指標

時間窗 W = 1、10、60 秒（從 epoch 對齊）。每個值以「一個 key、一個窗」為單位：

| 名稱 | key | 值 |
|---|---|---|
| src_new_flows | 來源 IP、協定 | 新 flow 數 |
| src_ports | 來源 IP、目的 IP | 不同的目的 port 數（port scan） |
| src_hosts | 來源 IP、目的 port | 不同的目的 IP 數（水平掃描） |
| svc_flows | 來源 IP、目的 IP、目的 port、協定 | 新 flow 數（暴力破解、單一來源 flood） |
| dst_flows | 目的 IP、目的 port、協定 | 新 flow 數（分散式 flood） |
| dst_pkts | 目的 IP、協定 | 封包數，另外分 TCP 旗標組合（只有 SYN、只有 ACK、RST+FIN、PSH+ACK）、ICMP、UDP（從 pcap 算） |
| src_unanswered | 來源 IP | 新 TCP flow 裡沒有回應的比例和個數 |

每個指標對 benign 和每種攻擊各列：窗數、p50、p90、p99、p99.9、max。攻擊只算攻擊者／受害者的 key。
flow 標籤來自資料集；「flow 開始時間」落在哪個窗就算哪個窗。

## 每種攻擊要回答

1. 攻擊行為一句話（從攻擊原理說，不是從數據倒推）。
2. 從哪裡看得出來：payload／header 或旗標／次數或速率／多個 flow 的關係（週期、比例）／看不出來。
3. 最能分開的 1–2 個指標：攻擊的數值對 benign 的 p99.9 和 max；重疊就明說分不開。
4. ET Open 現在抓不抓得到（`tests/detection/results/unified_by_label.tsv` 已有，不要重跑）。
5. 候選規則：用 Suricata 8 做得到的寫法描述（`flags`、`itype`、`dsize`、`content`、`threshold`／`detection_filter`、`flow`、`xbits` 等），key、次數、秒數，門檻理由。Suricata 的 threshold 數的是「符合規則的封包」，不會數「不同的 port／IP」，需要時指出來。
6. 標籤或資料的疑點（例如攻擊檔混著背景流量）。

量到的、從文獻或資料集說明來的、推測的要分開標明。沒做到的寫出來。

# 實驗裡的奇怪數據（2026-11-20 稽核）

10/11 以來每一段實驗派一個 subagent，從原始資料（kvl、log、eve、pcap、stats）重算，找出總結自己標了「沒查」的地方和沒標但不合理的數字，判斷是真的異常、總結寫錯還是現有資料查不了，並列出可以分辨原因的實驗。全部唯讀，沒有跑新實驗；**Pi 這段時間是關機的，所以 Pi 上的資料都還沒看**，每節最後列了要看什麼。

每一項的標記：
- **README 有標／沒標**：原本的總結有沒有把它當成問題。
- **驗證過／排除／沒驗證**：原因的狀態。只有「驗證過」是從資料或程式碼確認的；「沒驗證」都是候選，不能引用。

大部分總結表裡的數字都重算得出來；問題集中在解讀、量測方法和測試輸入。下面先整理跨實驗的重點，再依實驗分節。

## 一、可能是 wnc-gw 本身的問題（要先在 Docker 確認）

| 編號 | 現象 | 證據 | 要做的 |
|---|---|---|---|
| tls-1 | tc backend 下，被閒置清除的連線之後**再也沒有重新信任**（ctmark 約 10 秒後就重新信任） | Docker、Pi 6 次 idle 都一樣；照程式碼應該要重新信任 | Docker 17 分，同時記 conntrack 的計數和狀態 |
| ts-1 | 週期性的 UDP（例如 65 秒一次的 NTP）在 TC 下只被信任一次：fast path 跳過 conntrack，entry 過期後每次都只剩 30 秒的逾時 | trust_sim 在 IoT-23 20-1 和合成時間軸上驗證；真的 kernel 沒驗證 | Docker 約 40 分 |
| ts-2 | TC 的信任在 FIN、RST 之後還在，已經關閉的 5-tuple 上的非 SYN 封包在 600 秒閒置清除或 TTL 前都繞過 Suricata | trust_sim 合成測試驗證；344 個檔裡 208 個 TC 的 fast path 反而比 ct mark 高 | Docker 10 分 |
| ct-1 | bridge＋NFQ＋conntrack 時，每條 L2 廣播／多播 IP flow 的第一個封包到不了 Suricata（DHCP、mDNS、SSDP），`loss_pct` 看不到 | S_m1 剛好 2,391 個、S_h5 9 條 flow 掉 8 個，計數對得上；機制是讀 kernel 的推論 | Docker 約 30 分，再 Pi 15 分 |
| cpu14-3 | TC fast path 會轉送 kernel 路徑會丟掉的截斷（長度不對）的 IPv4 封包 | I23_DNS_Spoofing 的 29,018 個截斷幀：ctmark／C 丟 20.88%，tc 0% | Docker 約 30 分 |
| tls-2 | ips 下，在信任中關閉的 TCP 連線可能每條都丟 FIN（不只中途接手的情況） | 和 partial_inspect 3b 一致，沒驗證 | Docker 再 Pi，約 10 分 |

## 二、影響很多實驗的量測工具問題（筆電離線就能修）

1. **cap_loss 把 USB 側的 backlog drop 算兩次**（cpu13-4）：`alloc.py diff` 的 `max(short + snd, nic)`，0.1% 的門檻實際上一直是 0.05%。修公式、重算實驗 1–15 的容量表；trust14 有 3 次掃描的容量會從 50 變 80。
2. **bcmgenet 的 drop 計數到 0xC000 會被清掉，造成剛好多算 49,152**（feat-2），解釋了實驗 13–15 幾個大的輪間不一致；另外有些損失 Pi 上沒有任何計數看得到。
3. **量測窗包含 `sleep 2`＋ssh 快照**（E1-1、cpu1-4、cpu14-8、rt 組的 util）：流量只佔窗的 63–65%，使用率被稀釋、和速率無關的 CPU 每封包被放大約 1.5 倍、「AI 被拖慢」低估 1.6–1.8 倍。
4. **背景 CPU 不是「幾十 ms」**，是每個窗 0.6–1.5 CPU 秒（cpu-bg、cpu1-6），所有百分比的分母被灌大。
5. **Suricata worker 的 µs／封包分母包含 NFQ 丟掉的封包**（cpu1-2）：實驗 2 的 δ 其實和 α 一樣差、γ mem ×3 是最差的。
6. **kernel 沒開 IRQ_TIME_ACCOUNTING**（cpu1-5、cpu5-1）：worker 的 CPU 包含 softirq，「多開 queue 讓 worker 變貴」部分是歸錯。
7. **只存加總、沒存原始計數**：miss0／drop0／drop1 加在一起、kvl 沒時間戳、`trust add` 失敗的 tuple 沒記、很多實驗的 log 沒保存（exp10–12、hook_docker、§11／§12、demo、E2）。之後的腳本要改。
8. **兩種容量定義不一致**（cpu1-8）：`cap()` 取沒丟包的最高速率，`capacity()` 取第一次失敗前的速率；加上 2 輪、粗階距，很多容量差一階是雜訊。
9. **`run_pi_scen3.sh` 的 `| head -80` 截掉了可重現性檢查**（ids5-1），`summarize.py` 沒查 `bytes_match`（ids-tp-5、ids5-2）。

## 三、測試輸入本身的問題

| 問題 | 影響的切片 | 影響 |
|---|---|---|
| pcap 檔頭 snaplen 1500，但幀最大 34 KB，libpcap 讀的時候截斷（ids5-2、cpu14-3、cpu13-5） | I23_MITM-ArpSpoofing（31.8% 的封包變 invalid）、Mirai-greip_flood、**I23_DNS_Spoofing** | 實驗 5 的速度列、實驗 13／14 的 DNS 切片、CICIoT2023 這幾類的偵測 |
| 超過 1,514 B 的 offload 幀送不出去（cpu14-4） | C17_FTP-Patator（只送出 74.6%、實際平均 659 B 不是 1,289）、D12_Benign、C17_Benign、I23_Benign_Final | 實驗 13 用大小做的推論 |
| 50% 相鄰重複幀（cpu4-1、ids-12、cpu13-6） | S_m17、S_m60、Honeypot-7-1、D12.fp 34.5% | conntrack insert_failed、routed 的損失 |
| S_m17 的 99,744 個 tuple 超過 conntrack 上限 65,536（cpu4-1） | S_m17 | 所有 S_m17 的成本都含逐出 |
| IP header checksum 0（ids-4） | 3-1 的 WAN 側一半 | inline 只看到一個方向 |
| IP 分片在 conntrack 前就被重組（ids-3） | 34-1 | §16 的 34-1 比較 |
| label 錯誤（det-3、iot23-3、det-11） | IoT-23 的 Benign（84% 有 alert 的是惡意流量）、60-1 的 Benign 大部分是 DDoS、CIC-DDoS2019 的 Syn label 延續好幾小時 | 簡報的「誤報」、Benign 計數 |
| 協定反射的 flow 沒用到服務 port（det-4） | CIC-DDoS2019 的 DrDoS_* | 回答老師「rule 還是 dataset」的證據 |

## 四、測試平台的問題

- **實驗 15 時筆電的 USB 網卡跑在 USB 2.0**（feat-1，從 journald 確認）：實驗 15 的 T 基準、容量、eth0 中斷都和實驗 13／14 不同，S_m60 在 50k 丟 21% 就是這個時期。實驗 15 內部的差還是一致的。
- **Pi 的 USB 網卡**：xhci 的 IRQ 固定在 CPU0（E1-2、cpu4-3），小幀時 eth1 收包路徑 backlog 溢出（cpu13-3）。很多「容量」量的其實是這張 USB 網卡，不會延續到兩張原生網卡的正式設備。
- **啟動方式**：Suricata 和 burner 從不同 ssh session 啟動，SCHED_IDLE 可能被 autogroup／cgroup 抵消（cpu1-3）。
- **Suricata 版本**：實驗 1、2、4 和 §1、§11 的 Pi 數字是 7.0.10；8.0.7 的 RSS 大 12–15%（ids-mem-4、ids5-7）。

## 五、建議的調查順序

**第一批：筆電，不用 Pi（約半天）**
1. 修 `alloc.py`（cap_loss 公式、0xC000、worker 分母、窗的稀釋），重新彙整實驗 1–15，看哪些結論會變。
2. Docker：tls-1、ts-1、ts-2、ct-1、cpu14-3、tls-2 六個可能的 wnc-gw 問題，每個 10–40 分。
3. 用正確的 snaplen 重建 MITM、greip、I23_DNS_Spoofing；`--fixcsum` 修 3-1；決定超大幀和重複幀要怎麼處理。
4. 離線重新計分：partial_inspect 實驗 4（pi4-1）、偵測拿掉 threshold（det-2）、啟用停用的規則（det-7）、IoT-23 時間窗和分片的對齊（iot23-5、7）。

**第二批：Pi**
1. 先做唯讀檢查（下面的清單），把只在 Pi 上的 log 拿回筆電。
2. 筆電網卡插 USB 3，做 10 分鐘的 USB 2／3 A／B，再決定要不要重跑實驗 15。
3. 每個 task 的 CPU 計帳（cpu14-1、cpu13-1、cpu13-2、feat-4）：一次 run 同時回答 routed I23 的例外、wnc-gw 的 130 ms／秒、特徵讀取的固定成本。
4. 之後再依結果排：信任 flow 數對 wnc-gw 背景、USB backlog、實驗 4 用 8.0.7 重量、ids-1 的單變數拆解等。

## 六、Pi 開機後要先看的（唯讀）

- **只在 Pi 上的 log**：`~/ids_inline/runs/{inline2,compare2,mq2,sym2,addr2,trust2}/*/run.log`、`~/ids_throughput/results/pi_memcorp_*`、`~/ids_throughput/data/runs/pi_{E,R1,R2a1,R2a2,R2b}`、`~/ctbench/`、ctfull 的輸出、`~/demo/run/run.log`。拿回筆電並記 sha256。
- **設定和 kernel**：`journalctl --list-boots`、`uname -r`、`zcat /proc/config.gz | grep -E 'IRQ_TIME_ACCOUNTING|SCHED_AUTOGROUP|FAIR_GROUP_SCHED'`、`/proc/sys/kernel/sched_autogroup_enabled`、cgroup 的 `subtree_control`、`net.core.netdev_max_backlog`、`nf_conntrack_max`、`ethtool -c eth0`、`/sys/class/net/eth0/{gro_flush_timeout,napi_defer_hard_irqs,threaded}`、`/proc/interrupts` 的 xhci IRQ、bridge 的 multicast_snooping、`suricata --build-info`、`/etc/suricata/suricata.yaml` 的 eve 類型、`/boot/firmware/config.txt`。
- **檔案對照**：gw_corp 規則、pcap、bench 執行檔、`~/cpu_alloc/*.flows` 和筆電的 sha256。
- `/tmp`、`/var/log/wnc-gw` 是 tmpfs，重開機後大概已經沒有了。

## 七、memory 裡要更正的

- `pi-inline-ids-20261027`：11/03 的 run 用的是 `when_unavailable="drop"`，所以 exception-policy 是 drop-flow、`nfq.fail-open=no`，不是「ignore、fail-open」；60-1 是一條單向 UDP，不是 TCP。

---

# 各實驗的詳細

## ids_throughput 實驗 1、2（Pi 上 offline 的 Suricata 7.0.10／Snort 3）

重算的主要數字都和 README、10/19 簡報一致（實驗 1 的 366 pps → 64.3 kpps、sel − full −1.5%～+1.0%；實驗 2 的 Snort full 0.37–0.92 kpps、Suricata full 15.47–175.6 kpps、gw_corp 快 1.2–25.6%；載入時間；348 次 run、0 void；「Suricata 在 10 個 scenario 比較快」）。跨實驗也一致（C_somfy02 和 S_somfy02 是同一個 sha256，Suricata full 2.869 對 2.90 秒）。問題在方法和機制。

### ids-tp-1（README 部分有標）：Suricata `empty` 讀完 pcap 後有 0.3–6.7 秒的尾巴，`full`／`gw_corp` 沒有
- **重算**：empty 的 wall − self：S_m39 6.73 秒、S_m36 5.10、S_m17 2.62、S_m1 0.63、其他約 0.25（實驗 1 的 A_scan17 6.3）；full 每個切片都是 34.83–35.00 秒（就是載入時間），沒有多的尾巴。
- **原因**：**驗證過**：清理的路徑不同。empty 時約 18.2 萬條 flow 交給 recycler 執行緒（S_m39：`flow.recycler.recycled` 182,055、`queue_max` 166,589、`flows_injected` 7）；full 時同樣的 flow 被注入回 worker（`flows_injected` 182,022、recycled 37），工作算在「time elapsed」裡。尾巴和 recycler 的 `queue_max` 成比例（約每條 39 µs）。**驗證過**：這個隨時間變動的積壓也解釋了 empty 的 RSS 偏高且不穩（S_m39 165 對 54 MB；A_scan17 157–182）、self 的 CV 偏高（6–8%）。**沒驗證**：為什麼每條約 39 µs（懷疑是預設 yaml 開著的 EVE `flow` 事件）。
- **實驗**：Pi 約 30 分。S_m39、S_m36、S_m17 × empty／full，關掉 eve-log 的 `flow`（`SURICATA_YAML=<複本>`，measure.sh 會用），比 self、wall − self、recycler 計數。Pi 現在是 8.0.7，要做 7.0.10／8.0.7 一對，或接受版本不同。
- **影響**：掃描流量的 Suricata「empty」基準（pps_diff 24–47 kpps）量的是 flow 結束的處理，不是「沒有規則的 engine」；實驗 2 選 empty = pps_diff，和實驗 5 因為同一個原因拿掉 empty 矛盾；S_m39 的「規則成本」用 diff 是 −37%、用 self 是 −86%，兩個都不乾淨。

### ids-tp-2（README 只泛泛提到）：SYN 掃描時 Suricata 的成本跟 flow 數走，「單一封包執行緒」其實用了約 2 顆核心
- **重算**：full 的 self 和 flow 數的關係比和規則數大（S_m36 19.9 萬條 11.05 秒、S_m39 18.2 萬條 12.9 秒、S_m17 9.97 萬條 6.06 秒），所以 gw_corp 在這些切片只快 1–3%。載入之外的 CPU（cpu − (wall − self)）：S_m36 20.6 秒對處理 11.05 秒、S_m39 15.5 對 12.9；S_h5 2.25 對 1.62。flow manager 和 recycler 跑在 `taskset 2,3` 的第二顆。（假設載入是單執行緒，是近似。）
- **實驗**：Pi 約 20 分。S_m36 full 時從 `/proc/<pid>/task/*/schedstat` 取每個執行緒的 CPU；再用 `taskset -c 2`（一顆）重跑。
- **影響**：掃描流量的 offline kpps 假設第二顆核心是空的，和 gateway 上與 edge AI 共用核心有關。

### ids-tp-3（README 沒標）：Snort 3 對沒有 option 的 SYN 不建 flow，Snort 和 Suricata 的比較不對等
- **重算（計數＋pcap 驗證過）**：S_m36 的 Snort `stream: flows 140`、`no_flow_unwanted` 199,232、`stream_tcp syns` 465；pcap 裡剛好 199,232 個 20 bytes、沒有 option 的 SYN，和 465 個帶 window scale 的 SYN。S_m17（44 條）、S_m39（71 條）同樣。SYN 帶 window scale 的切片 Snort 會建 flow（S_m48 24,957、S_m3 34,309、S_m1 61,974）。Snort gw_corp 比 Suricata 快的 4 個 scenario（S_m17 80 對 34 kpps、S_m36 77 對 18.5、S_m39 20 對 15.8、S_m42）包含這 3 個無 option 的掃描。
- **實驗**：x86 Docker 約 1 小時（`runs/x86_scen_R` 也有這個現象）：讓 Snort 也追蹤只有 SYN 的 flow，比 S_m36／S_m17 的 kpps 和 alert。
- **影響**：簡報「Suricata 在 10 個 scenario 比 Snort 3 快」的 4 個例外有一部分是 Snort 做的事比較少；影響 Suricata 對 Snort 的論點，不影響 10/18 選 Suricata。

### ids-tp-4（只在 driver log 有）：S_m34 的 Suricata alert 數每次不同
- full 6917／6918／6919、gw_corp 6904–6908，driver log 印了「NOT DETERMINISTIC」，README 沒寫。只有 2002028（IRC PONG ±1）、2002027（IRC PING ±2）在變，都是單純的 `flow:established` content 規則、沒有 threshold；pcap 跨 72,000 秒。Snort 的 alert 一直是 6195，但內部計數也有些微不同。
- **原因（沒驗證）**：flow manager 依 pcap 時間的逾時和 worker 在長時間閒置的 IRC session 上競賽，改變某個封包算不算「established」。
- **實驗**：Docker 約 30 分，S_m34 full 跑 10 次、保留 eve alert、比出 alert 的封包，再用更長的 established 逾時重複。
- **影響**：吞吐量小；用長 pcap 做 offline 偵測率比較時有影響。

### ids-tp-5（README 沒標）：S_m34 的 Snort `bytes_reported` 和 pcap 對不上，檢查沒抓到
- 12 列 Snort S_m34 的 `bytes_match` 都是 0：Snort `rx_bytes` 199,666,891，pcap 120,370,397；codec 總數 219,163 = 200,000 + 19,163 個重組封包（= 38,326 個分片 ÷ 2）。驗證過 Snort 把重組後的 datagram 算進總數。Snort S_m34 的 Mbps 高估 1.66 倍，kpps 不受影響。`summarize.py` 的可重現性檢查只看封包數和 alert，所以報「通過」，要加 `bytes_match`（改程式，不是實驗）。

### ids-tp-6（README 沒標）：self 時間含固定 55–85 ms，小切片的 kpps 被低估
- 500 個封包的 `.small` 檔 self 0.053–0.086 秒，約每封包成本的 10 倍，兩種 engine 都是。S_h4（21,664 個封包）扣掉 0.06 秒後 Suricata full 37.1 → 約 41 kpps、Snort gw_corp 28.7 → 31；S_m20 Suricata empty self 149 對 diff 196。20 萬個封包的切片影響不到 5%。原因沒驗證（前幾個封包的延遲初始化或結束清理）。Pi 約 30 分可補：S_h4、S_m20、S_m42 的 `.small` 跑 full／gw_corp，扣掉後報 kpps。影響小（只有 3 個小切片）。

### ids-tp-7（README 沒標）：Snort `full` 每封包成本依流量類型差 200 倍，README 的原因只解釋一部分
- full 每個封包：S_h5 12 µs、S_somfy02 47、S_h4（良性 Philips HUE）562、S_m42 660、S_m44（35 條 flow）1.15 ms、S_m36 2.7 ms。拿掉長清單規則（`sel`）可以解決掃描；Snort `common` 和 `full` 差 355 個 sid（337 個是 CINS 等長清單），在 A 和 B2 約花 20%，和 README 一致。沒解釋：為什麼 established TCP（S_somfy02、S_h5）幾乎不付這個成本，UDP flood 和良性、UDP 多的 S_h4 付很多。簡報的「慢的原因是帶 IP 清單的 rule」是從拿掉它們推論的。
- **實驗**：x86 Docker 約 1 小時，Snort 開 rule profiling（`profiler = { rules = { show = true } }`）跑 S_h4、S_m60、S_somfy02 的 full。現在沒有決策依賴它（以 Suricata 為 base）。

### ids-tp-8（README 沒標，影響已排除）：實驗 1 的 `pi_E` 在有外部負載時跑，而且整個實驗 1 的 throttle 檢查是瞎的
- 開始時 load average 3.42／1.02／0.42，pi_E 期間 load1 1.87–4.68（實驗 2 是 1.0–1.5）；暖身輪有離群值（Suricata B2 empty self 18.75 秒對約 5.1、Snort B2 wall 23.5 對 10.5）。throttled 整個實驗 1 都是 0xe0000（「開機以來」的 bit 17–19 已經設了），run 中新的 throttle 改不了這些 bit，檢查看不到。每次 run 前時脈都是 1000 MHz。計入的 self 和實驗 2（同樣的檔案）差 1–3%，所以對 self 的影響排除；實驗 1 的 wall 和 diff（Suricata empty A_scan17 48.3 kpps）有風險。之後的批次要記 `/proc/pressure/io`，throttled ≠ 0 就不開始。

### ids-tp-9（README 沒標）：S_m34 的 Snort gw_corp 一輪比一輪快
- self 13.09 → 13.00 → 12.58 → 12.17 秒（4 小時內 −7%），交錯跑的 full S_m34 沒有趨勢（265–269 秒），其他格的差都在 3% 內。原因沒驗證（和 ids-tp-4 同一個切片）。優先度低：Docker 或 Pi 連跑 10 次。

### 小的驗證註記
- S_m39 有規則時多的 RSS（1240 對 1184 MB）是 `flow.memuse` 66.4 對 14.9 MB；但 S_m39 的 `memcap_pressure` 到 82%，更長的掃描可能讓 Suricata 進入 emergency mode，沒測。
- `$BIG/manifest.json` 是舊的（24 筆，10/11），repo 的是 52 筆；重疊的相同，但 README 說要 `cp $BIG/manifest.json .`。

### 缺少或要重跑的
1. 掃描切片關掉 EVE flow log（ids-tp-1／2），Pi 約 30 分。
2. Suricata 每個執行緒的 CPU、單核（`taskset -c 2`）（ids-tp-2），Pi 約 20 分。
3. Snort 追蹤只有 SYN 的 flow（ids-tp-3），Docker 約 1 小時。
4. S_m34 的 Suricata 可重現性，10 次＋eve diff（ids-tp-4），Docker 約 30 分。
5. Snort 依流量類型的 rule profiling（ids-tp-7），Docker 約 1 小時。
6. S_h4、S_m20、S_m42 的 `.small`（ids-tp-6），Pi 約 30 分。
7. 已知、還沒量：每個 scenario 只有一個切片（前 20 萬個封包）；多執行緒擴展；R2b（Snort common／full 在 A 和 B2）只跑 2 次、沒暖身；gw_corp 的偵測價值。
8. 實驗 1、2 是 Suricata 7.0.10，現在 gateway 是 8.0.7；實驗 5 只重量了 Suricata，所以 Snort 的比較和 empty／flow 路徑的發現仍是 7.0.10 的結果。
9. `summarize.py` 沒檢查 `bytes_match`（ids-tp-5，改程式）。

### Pi 上要看的
實驗 1 的原始 log（`~/ids_throughput/data/runs/pi_{E,R1,R2a1,R2a2,R2b}`，筆電沒有，所以實驗 1 的計數（flow 注入、A_scan17 的 Snort `no_flow_unwanted`）都沒驗證）；`/etc/suricata/suricata.yaml` 有沒有 eve `flow` 類型（和 8.0.7 之前的備份）；`pcaps.SHA256SUMS` 對切片；10/11 開機的 journalctl（什麼設了 0xe0000、什麼造成 load 3.4）。measure.sh 會刪 tmpfs 的 run 目錄（eve.json、fast.log），EVE log 的原因無法從現有資料查。

---

## ids_throughput 實驗 3（gw_corp）、實驗 4（39-1 的 memory）、`ids_rules`

重算過、對得上的：規則數（suricata_full 52,606、snort_full 52,445、gw_corp 38,511／38,086 …）、SHA256SUMS 全部、Snort 轉換的計數、實驗 3 的分類表、gw_corp 可以從腳本重現（差集 0）、實驗 4 的中位數（full 15.47 → 13.44 kpps −13.1%、gw_corp −10.2%）、RSS、VmSwap。

### ids-mem-1（README 沒標）：沒寫進總結的 `pi_memcorp_*` 實驗，1 GB 時慢了 44%
- **來源**：`~/datasets/throughput/runs_pi/pi_memcorp_{4gb,2gb,2gb_void_clock,1gb}[_probe]/`（10/18 07:14–07:50Z，在 pi_mem39 之前）。沒有 CSV 或總結，README、簡報、git 都沒提到。
- **重算**：Suricata gw_corp × C_somfy02（119,638 個封包），r1–r3 中位數：4 GB self 2.315 秒、2 GB 2.49（另一次開機 2.465）、**1 GB 4.17 秒（−44%）**，major fault 2.8–6.4 萬；Snort 一直約 4.90 秒。`_void_clock` 的 r0 跑在 1800 MHz（剛開機時脈沒鎖住）。
- **原因（沒驗證）**：1 GB 時 swap-in 是每次 run 約 1.5–2 秒的固定成本，不是每個封包變慢：S_m39 full +2.0 秒、gw_corp +1.5 秒、somfy02 +1.85 秒差不多。所以 README 的 −13%／−10% 取決於 pcap 長度；39-1 是最慢的 scenario，相對懲罰反而最小。
- **實驗**：Pi，重開機 2 次，1–2 小時。total_mem=1024 下用 S_m39 和串成 2 倍、5 倍的 pcap（`pcap_concat.py`），看多出來的時間是固定還是跟封包數成比例；同時取樣 VmSwap 和 `/proc/vmstat` pswpin。`run_pi_mem_scen.sh`（`PCAP=`）。另外把 memcorp 的 CSV 和 log 從 Pi 拿回來。
- **影響**：README 和 10/19 簡報（p8、p12）的「1 GB 只讓 Suricata 慢 10–13%」。

### ids-mem-2：2 GB、完全沒有 swap 時，Suricata 仍比 4 GB 慢
- **重算**：somfy02 gw_corp self 2.315 → 2.47–2.49 秒（+7%，兩次開機都是，0 個 major fault），Snort 不變；S_m39 Suricata +1%；S_m39 Snort full 512 → 532 秒（+3.9%，超過輪間差異，簡報備註有提，README 寫「不受影響」）；載入時間 full 35.0 → 37.6 秒。
- **原因（沒驗證）**：total_mem 變小後 transparent huge page 比較少或碎片化；page cache 被擠掉、規則檔和 library 要從 SD 卡重讀；不同開機之間的差異（4 GB 的 S_m39 是 10/17 另一天量的）。
- **實驗**：Pi，約 2 小時。同一天依序 4／2／4 GB 跑 S_m39，記 `/sys/kernel/mm/transparent_hugepage/*`、smaps_rollup 的 AnonHugePages、major fault。`run_pi_mem_scen.sh`。

### ids-mem-3（README 沒標）：1 GB 時載入規則的時間增加得比處理時間多
- **重算**：full 載入 35.0 秒（4 GB）→ 45.8–46.7 秒（1 GB，+31%），處理只多 2 秒；gw_corp 25.0 → 28.6–29.7。full 的 VmSwap 峰值 794 MB，接近 zram 大小 904 MB。
- **原因（沒驗證）**：建 signature group 時在 swap（1 GB 的 probe 有 13.3 萬個 major fault、pswpout 292,833）。會不會拉長 Suricata 重啟、重載規則時沒檢查的時間，沒量。
- **實驗**：Pi，約 1 小時。1 GB 下量 inline Suricata 從啟動到 READY=1 的時間，取樣 zram 的 mm_stat。
- **影響**：重啟和重載時沒檢查的時段（「失敗事件一定要記 log」）。

### ids-mem-4（README 沒標）：現在用的 8.0.7 比實驗 4 量的 7.0.10 大
- **重算**：S_m39 的 RSS full 1,386.8 MB、gw_corp 1,050.9 MB（實驗 5 的 `pi_scen3_S.summary.csv`），實驗 4 是 1,240／977 MB（+12%／+7.5%）。實驗 4 沒用 8.0.7 重量。
- **實驗**：Pi，約 3 小時。用 8.0.7 和 rules_1030 重跑 `run_pi_mem_scen.sh` 的 2 GB、1 GB；再試 1 GB、mask 掉 zram（README 說 Pi 3B+ 等級的結果取決於 zram）。
- **影響**：「gateway 塞得進 1 GB」的任何說法。

### ids-rules-1：gw_corp 的規則 hash 量測時沒記錄（總結寫錯）
- **重算**：`pi_scen2_*`、`pi_mem39_*` 的 env.json 的 `rules_sha256` 只列了 6 個檔（common、full、sel），因為它讀的是 10/11 tarball 帶過去的 SHA256SUMS，那時還沒有 gw_corp（10/17）；gw_corp 是另外複製上去的。README 說每批的 hash 都寫在 env.json、量測用的是 `d0d76bde…`／`88894917…`，env.json 不支持這兩點。log 的規則數對得上（Suricata 38,511；Snort 38,305 − 219 = 38,086），hash 沒有驗證。
- **實驗**：Pi 上 `sha256sum ~/ids_throughput/data/rules/*gw_corp*.rules`，1 分鐘。
- **影響**：實驗 2、4 的可重現性。

### ids-rules-2（README 部分有標）：gw_corp 有永遠不會觸發的規則，也有 77 條來自「不保留」類別、會發 alert 的規則
- **重算（離線驗證過）**：
  - 3 條 zgRAT（2033108、2033212、2044196）要 `isset` 一個 flowbit，只有 2033107／2033211 會設；這兩條被「逗號 ≥ 8」（port 清單）篩掉了，就是那 21 條誤篩之一。README 沒提這個副作用。
  - 05／12 忽略 `xbits`：2033387（MALWARE DarkRats）要 ET.ipcheck、ET.dropsite，只有被排除的 INFO 規則會設，所以也不會觸發。
  - 為了 flowbits 補回的 121 條裡，有 40 條 HUNTING、34 條 INFO、3 條 GPL_CHAT 會發 alert，44 條 INFO 是 `noalert`。
  - `tests/detection/README.md` 用 gw_corp 的 SID 篩 alert，並說 HUNTING「不在 gw_corp」，對這 40 條不成立。
- **實驗**：不用新實驗。改 12，讓 flowbits／xbits 的設定者不受逗號條件影響，重新產生；再用現有的比對表算 detection 的 gw_corp alert 有多少來自這 77 個 SID。筆電，1 小時內。
- **影響**：gw_corp 的偵測面、`tests/detection` 的 alert 數和誤報率。

### ids-rules-3：rules_1030 的 gw_corp 是舊的 SID 清單，沒有重新分類
- **重算**：10/30 的 full 多了 203 個 SID、少了 11 個；新的裡有 142 個在「保留」的類別（MALWARE 97、WEB_SPECIFIC_APPS 20、EXPLOIT 11、EXPLOIT_KIT 7…），都不在 gw_corp（38,506）；舊清單有 5 個 SID 已經不存在。
- **README**：`tests/detection/README.md` 有標，ids_throughput 實驗 5 沒寫。
- **實驗**：在筆電用 10/30 的快照重跑 05、12（幾分鐘）。對實驗 5 吞吐量的影響可能很小（規則 +0.4%），沒量。

### ids-rules-4：Snort 轉換失敗的原因表寫得不精確
- **重算**：39 條轉換失敗（25 條「unknown_option=fast_pattern」、6 條 http_header…），snort2lua 報的選項都緊接在 `isdataat:`（20）、`pcre:`（14）、`urilen`（2）、`byte_test`（1）或 content／nocase 之後，也就是 content 的修飾詞放在非 content 選項後面。另外 5 條是 asn1／ftpbounce 的註解。gw_corp 在 Snort 版少的 425 個 SID 裡，43 個是轉換或載入失敗，不是 README 說的「Snort 規則包裡沒有」（那只解釋其他 382 個）。
- **實驗**：Docker（`wnc-ids-lab`）把 39 條的修飾詞移到 content 旁邊，重跑 `15_snort_convert.sh` 和 `snort -T`，約 30 分。優先度低（以 Suricata 為 base，佔 0.09%）。

### ids-mem-5（小）：OOM 檢查依賴 nohup 腳本裡的 sudo
- `run_pi_mem_scen.sh` 用 `sudo dmesg -T 2>/dev/null`，兩個 `.dmesg.txt` 都只有標題，分不出「沒有 OOM」和「sudo 失敗」。run 都是 rc=0，Suricata 被 OOM kill 的機會不大。要在 Pi 上看 10/18 那幾次開機的 `journalctl -k`（如果 journal 有保存）。

### 缺少或要重跑的
1. 實驗 4 用 8.0.7 和 10/30 的規則重跑 2 GB、1 GB，加一次 1 GB、mask zram，看會不會 OOM。
2. 1 GB 的 swap-in 是固定成本還是持續變慢：更長、串接的 pcap，多個 scenario（somfy02 是 −44%）。
3. S_m39 的 4 GB 基準在同一天重量，不要沿用 10/17 的。
4. 1 GB 時 inline 的啟動／READY 時間（實驗 4 只有 offline）。
5. 修 gw_corp：補回 21 條和它們的 flowbit 設定者、處理 xbits、用 10/30 快照重新分類。
6. gw_corp 各類別的偵測價值（README 說沒驗證）；1,216 條只看 IP 的規則改用 nftables IP set 沒實作也沒量，但 `tests/detection` 假設「偵測面一樣」。
7. 1 GB 下多執行緒或 inline 的 memory 沒量過。
8. memcorp 的資料：寫進 README 或刪掉；從 Pi 拿回 CSV 和 log。

### Pi 上要看的
`~/ids_throughput/data/rules/*gw_corp*` 的 sha256 和 Pi 上的 SHA256SUMS；`~/ids_throughput/results/pi_memcorp_*`、`~/pi_memcorp*.log`；10/18 開機的 `journalctl -k`（OOM）；`/boot/firmware/config.txt` 確認 total_mem 已經拿掉；`~/ids_throughput/data/runs` 有沒有沒拿回來的 run。zram 的壓縮率、同頁合併在實驗 4 時沒記錄；`ids_rules/README.md` 提到的 Snort 中間檔（`snort_accepted.rules` 等）已經不在，只能靠 hash（32dd7ba9…）和 iteration log 追。

---

## ids_throughput 實驗 5（Suricata 8.0.7 × IoT-23＋CIC 三個 dataset）和切片本身

README 的每個 kpps、各 dataset 的最小／中位數／最大、gw_corp 的增益（1.5–121.7%、中位數 7.9%）、載入時間、7.0.10 欄、RSS、498 次正式 run／0 void、anchor 都重算過，和原始 CSV 一致。

### ids5-1（總結寫錯）：README 說可重現性檢查通過，但 S_m34 不是每次相同
- **重算**：S_m34 的 alert 數每次不同：full 6919 或 6920、gw_corp 6905 或 6906；變的是 2002028（1816／1817）和 2002027（992／994）。driver log 的表裡印了「NOT DETERMINISTIC」，但 S 批次的 `[檢查]` 行沒出現：`run_pi_scen3.sh` 把 summarize 接到 `| head -80`，S 的摘要超過 80 行被截掉，log 裡的「通過」是 E 和 anchor 的（**驗證過**）。實驗 2 也有同樣問題，log 有寫（`有問題: S_m34 6917,6918,6919`），README 沒提。
- **原因（沒驗證）**：flow manager 的行為受實際時間影響（同一格 S_m42 兩次的 `flow.mgr.flows_timeout` 3108 對 3124）；分片重組的時序（S_m34 有 57,489 個 IPv4 分片）。
- **實驗**：筆電 Docker 30–45 分。8.0.7 對 S_m34 × full 跑約 20 次、保留 eve alert，比哪條 flow 多了 2002027／2002028；再綁單一 CPU 看會不會消失。另外建議兩個腳本修正：拿掉 `run_pi_scen3.sh` 的 `head -80`、`summarize.py` 加查 `bytes_match`。

### ids5-2（README 沒標）：MITM-ArpSpoofing 和 Mirai-greip_flood 被 libpcap 截斷，MITM 有三分之一沒被檢查
- **重算**：兩個 pcap 的檔頭 snaplen 都是 1500，但檔裡有到 14,346 bytes 的幀，libpcap 讀的時候把每筆截到 1500。Suricata 的 bytes 證實：MITM 報 135,688,778 B（manifest 是 225,679,660），離線算 min(incl, 1500) 的總和剛好 135,688,778；greip 113,146,020 對 114,051,142。MITM 的 `decoder.ipv4.trunc_pkt` = `decoder.invalid` = 63,558（31.8% 的封包），超過 1500 B 的幀 63,550 個；greip 575 個 invalid、567 個超過 1500。這兩個切片 S 的 32 列、E 的 8 列 `bytes_match` 都是 0，沒人報。Suricata 實際看到的 MITM 平均是 678 B，特徵表的 1,128 B 是檔案的。cpu_alloc 用的 **`I23_DNS_Spoofing` 也是 snaplen 1500**（29,042 個超過 1500 B 的幀，最大 34,818）；pcaps_cic 其他檔沒有。
- **原因（驗證過）**：CICIoT2023 原始檔的 snaplen 欄位是錯的，`13_make_cic_slices.py` 原樣複製檔頭；orig_len 都不超過 incl_len，資料是完整的，只有檔頭錯。
- **實驗**：筆電把複本的 snaplen 改成 262144，Docker Suricata 確認 `trunc_pkt` 變 0（10 分）；Pi 重跑 MITM、greip × full／gw_corp（暖身 1＋3 次，約 15 分）；查 `tests/detection` 和 cpu_alloc 的 tcpreplay 是不是讀同樣的檔（tcpreplay 也用 libpcap，會送出 1500 B、但 IP 總長錯的幀，沒驗證）。
- **影響**：MITM、greip 的速度列；可能影響 CICIoT2023 MITM、DNS_Spoofing、greip 的偵測結果，以及用 DNS_Spoofing 的 cpu_alloc 實驗（見 cpu14-3）。

### ids5-3（README 沒標）：`full` 的 kpps 沒算 pcap 讀完之後的 flow 清理（最多快了 4.5 倍）
- **重算**：full 多出來的 wall（wall − self − 載入時間中位數 39.13 秒）在 flow 多的切片等於 empty 的 diff − self（I23_DDoS-TCP_Flood 6.11 對 6.11 秒）。算進去之後（self 的 kpps → 含清理）：I23_DDoS-TCP_Flood 113.4 → **25.4**、I23_DoS-UDP_Flood 162.2 → 60.8、D12_DrDoS_SNMP 76.5 → 35.1、D12_DrDoS_MSSQL 52.0 → 31.0、I23_DoS-TCP_Flood 96.7 → 42.5、I23_Mirai-greip_flood 35.1 → 22.8、D12_DrDoS_DNS 43.0 → 35.5；gw_corp 一樣。I23_DDoS-TCP_Flood 的 `flow.recycler.recycled` 181,554／181,583：幾乎全部 flow 都在 pcap 結束後才清。SYN 為主的切片不同：full 多出來約 0（worker 在跑的時候就 evict，S_m36 `wrk.flows_evicted` 188,507），empty 有 2.8–6.9 秒。封包執行緒以外的 CPU（第二顆核心）很大：S_m36 10.4 秒、ACK_Fragmentation 和 greip 約 4.8、S_m39 2.7。所以 README 的「empty 27.6 對 full 113.4」比的是兩種不同的指標。
- **原因**：清理發生在 self 停止計時之後（計數和 wall 對得上，**驗證過**）；清理花在什麼（eve flow log 或釋放 flow）、S_m36 為什麼平行多用 10 秒 CPU（沒驗證）。
- **實驗**：約 8 個 flow 多的切片加 full／gw_corp 的 `.small`，讓 full 也有差分法的數字；記每個執行緒的 CPU（`/proc/<pid>/task/*/schedstat`）；關掉 eve `flow` 再跑。先筆電 Docker 確認機制（30 分），再 Pi（約 1 小時）。`run_matrix.py`／`measure.sh`。
- **影響**：狀態表的 flood、DDoS 速度；「反射式 DDoS／UDP flood 比 SYN scan 快」（順序還成立，但差距縮很多）；任何建立在這些 kpps 上的 CPU 預算（cpu_alloc）。和 ids-tp-1 是同一個機制。

### ids5-4（README 只標了一個）：gw_corp 的增益不只在 UDP_Fragmentation 不平均
- **重算**：README 沒討論的：D12_DrDoS_NTP +34%、D12_DrDoS_SNMP +29%、S_somfy02 +25%、I23_DDoS-TCP_Flood +21%、D12_DrDoS_UDP +19%。UDP_Fragmentation：193,874 個分片、重組 96,715、582 條 flow、兩種規則都 0 alert；ACK_Fragmentation（189,224 個分片）只 +3.5%、ICMP_Fragmentation +7.6%。gw_corp 拿掉 413 條只看 IP 的清單規則（CINS 299、DROP 68…）、803 條 TOR、40 條 UDP any-port content 規則，加上大部分 INFO、HUNTING、P2P。
- **原因**：「分片本身」排除（其他兩個分片切片增益小）；沒驗證：沒有 flow 的封包也要評估 IP-only 規則；UDP any-port content 規則掃重組後約 1.8 KB 的亂數 payload；SNMP（99,721 條 flow）每條 flow 的 IP-only 比對（解釋不了只有 2,467 條的 NTP）。
- **實驗**：筆電 Docker 二分：full 拿掉 IP-only 清單、再拿掉 UDP content 規則，跑 UDP_Fragmentation、NTP、SNMP；或用開 rule profiling 的 Suricata build；再在 Pi 確認一格。1–2 小時。
- **影響**：「gw_corp 只快 2–122%、中位數 8%」的結論；把 IP 清單搬到 nftables 的計畫。

### ids5-5（README 標了一個、沒標一個）：S_m42 的 2.05 秒離群值是不在 CPU 上的停頓，E 也發生過一次
- **重算**：S_m42 離群那次 wall +0.9、self +0.92 秒，cpu_s 只 +0.25；自願 context switch 25,201 次（正常 4,191–5,623）。E 的 D12_DrDoS_NTP 第 1 輪同樣特徵、README 沒提：self 1.381 對 0.667–0.674、CPU 73%、cpu 比 wall 少 0.48 秒、自願切換 22,750（正常約 6,560），那一格 CV 45%。S_m42 那一對的工作計數幾乎相同、minor fault 完全相同（577,614）。是約 0.6–0.9 秒的等待，不是多做事。
- **原因**：記憶體／page fault 排除；沒驗證：CPU 2／3 上別的程式干擾（load1 正常約 1.06）；worker 和 flow manager／recycler 之間的同步停頓。
- **實驗**：Pi 約 30 分，這兩格各跑 20 次加 `pidstat -t` 或每個執行緒的 schedstat；查 10/31 17:52:54Z、14:37:52Z 的 journalctl。
- **影響**：中位數影響小；inline 時這麼長的停頓會讓 NFQUEUE 溢出。

### ids5-6：self 含約 0.06–0.085 秒的固定成本
- 500 個封包的 `.small` self 0.058–0.085 秒；很短的 run（S_h4 0.57 秒、S_m20 0.48、ICMP_Flood 0.73、UDP_Flood 0.98、S_m60 1.09）如果 full 也有同樣的固定部分，kpps 低估 6–14%。沒有 full 的 `.small`，查不了，和 ids5-3 一起補。

### ids5-7（README 沒標）：8.0.7 的 RSS 比 7.0.10 大
- 基準 RSS full 1,356 對 1,184 MB（+172 MB、+14.5%），gw_corp 1,016 對 918（+98 MB）；Hulk 的 +315 MB 大多是 `tcp.reassembly_memuse` 136 MB 和 `http.memuse` 128 MB，沒有規則時也到 451 MB。實驗 4（39-1 在 1 GB／2 GB）是 7.0.10 量的，要用 8.0.7 重跑（同 ids-mem-4）。

### ids5-8：切片本身的性質（實驗 13–15 會用到）
- **超過 1,514 B 的幀（錄製時的 GRO／TSO）**：C17_FTP-Patator 50,211（25%，佔 61% 的 bytes；不算它們平均 649 B）、MITM 63,114、D12_Benign 32,334（最大 38,014）、C17_DoS_Hulk 32,134、DNS_Spoofing 20,755、C17_Benign 9,498、DDoS-HTTP_Flood 4,183、Recon-PortScan 3,578、I23_Benign_Final 3,548、C17_Portscan 2,070；IoT-23 的 S_* 最多 17 個，S_m17、S_h5、S_m60、S_m3、S_m36、S_somfy02 沒有；D12 的 DrDoS DNS、SNMP、NTP 沒有。
- **和 cpu_alloc README 對不上**：它說 C17_Benign 有 9,373 個大幀，這裡數到 9,498 個超過 1,514 B（9,487 個超過 1,518 B）；它說 C17_FTP-Patator 是「1,289 bytes」，切片平均 1,257.5 B。都沒對上。
- **封包順序**：IoT-23、CICIoT2023、D12 依時間排序；CIC-IDS2017 有倒退（Hulk 872 次、Portscan 244、FTP-Patator 51、Benign 49，最多 18 µs），可忽略。
- **多播、廣播、ARP**：S_h4 多播 41.8%、ARP 21.9%；S_m20 ARP 17.8%；S_somfy02 ARP 7.5%；I23_Benign_Final 多播 3.3%、廣播 8.8%、ARP 4.5%；DNS_Spoofing 2.7%／6.9%／4.0%；D12_Benign 多播 3.3%。
- **短切片**：S_m20（50,156）、S_m42（24,484）、S_h4（21,664）、S_somfy02（119,638）是整個檔，不是 20 萬個封包，表裡沒標。
- S_somfy02 和 C_somfy02 是同一個檔，anchor 和這個切片不是獨立的。

### 缺少或要重跑的
1. 修 snaplen 後重跑 MITM、greip；查 `tests/detection` 和 cpu_alloc 有沒有同樣的截斷（包括 DNS_Spoofing）。
2. flow 多的切片用差分法（`.small`）量 full／gw_corp，加每個執行緒的 CPU，eve flow log 開和關各一次。
3. gw_corp 拿掉的規則在 UDP_Fragmentation、NTP、SNMP 上二分。
4. S_m34 的不確定性；兩個腳本修正（`head -80`、`bytes_match`）。
5. 實驗 4 的 memory 用 8.0.7 重量。
6. S_m42、D12_DrDoS_NTP 的停頓診斷。
7. README 自己承認沒單獨量的類型：03-11 Benign（538 B、UDP 36%）、DoS-HTTP_Flood（848 B），以及 cpu_alloc 用到但實驗 5 沒有速度數字的 I23_DNS_Spoofing。
8. 全部在同一次開機、每格 3 次；多執行緒（workers）從沒量。

### Pi 上要看的
`~/ids_throughput/results/pi_scen3_*` 對 repo 的副本；`/etc/suricata/suricata.yaml` 的 eve 輸出類型（flow log 有沒有開，和 ids5-3 有關）；`suricata --build-info`；10/31 14:37:52Z、17:52:54Z 前後的 journalctl；MITM、greip 的 `data/pcaps` sha256。measure.sh 會刪每次 run 的 tmpfs 目錄，沒有 eve.json，所以查不了 S_m34 多出來的 alert 是哪條 flow、清理在做什麼。

---

## IoT-23 的 label 對齊（`tests/iot23/`）

用唯讀的 probe（重用 `align_stream.py` 的解析，另外數每條沒對上的 flow 在 `ts` 前 60 秒、`ts+duration` 後 60 秒內同 5-tuple 的封包）跑了 34-1、3-1、4-1、5-1、20-1、21-1、44-1 的全部 flow，和 49-1、52-1 的非 PortScan flow；對齊數和 `results/*.json` 相同，現在的 `align_stream.py` 還能重現 10 月的結果。本機只剩 4-1、5-1、Somfy-01～06、3-1、8-1、20-1、21-1、34-1、44-1、49-1、52-1、60-1，其他 scenario 已刪、NAS 沒掛。

### iot23-1（總結標成已驗證，但資料矛盾）：7-1 的 65,726 條「找不到」Benign flow，pcap 裡卻剛好有差不多數量沒被 flow 涵蓋的 IP 封包
- **重算**：IP 封包 11,500,821、涵蓋 11,435,072，**65,749 個 IP 封包沒有任何 flow 涵蓋**；沒對上的 flow 是 65,726 條「找不到」＋15 條「比較少」。其他 scenario 沒涵蓋的 IP 封包都約等於「比較少」的 flow 缺的封包（36-1 2／2、42-1 36／36…），只有 7-1 多出約 6.57 萬，幾乎等於「找不到」的條數。和總結「這些 flow 不在 pcap 裡」（`tcpdump host 196.118.25.105` 0 個）矛盾。
- **原因（都沒驗證）**：(a) 真的不在、數量是巧合；(b) tcpdump 跑錯 pcap（「7-1」同時是 CTU-Honeypot-Capture-7-1（Somfy）和 CTU-IoT-Malware-Capture-7-1）；(c) 封包在但 key 對不上（IP 分片，34-1 就是這樣；或位址、時間不同）。
- **實驗**：從 NAS 的 tar 只解 `*Malware-Capture-7-1/*`（Wi-Fi 30–60 分），跑 `probe.py --all-uncovered`、`tcpdump 'host 196.118.25.105'`、`tcpdump 'ip[6:2]&0x1fff!=0'`，筆電約 1 小時。
- **影響**：7-1 的 Benign 能不能用。兩份文件對 7-1 也不一致：summary §4 說排除（「10 個可用」），`tests/detection/run_iot23.sh` 和它的 README 用「11 個可用、含 7-1」，都沒解釋。

### iot23-2（README 有標，原因已驗證）：60-1 DDoS 只有 0.02% 對齊，原因是 checksum 錯誤
- 3,578,391 條 DDoS flow 是 `tcp OTH`、history `C`、orig+resp 封包 0；另有 40 條 DDoS、1,973 條 Benign 是 `^c`；3,578,391＋40＋1,973 = **3,580,404，剛好是 JSON 的「比較多」**。Zeek 的 `C`／`c` 是「checksum 錯的封包」。pcap 切片（06:23:18–21）**19,996／19,996 個 DDoS 封包** TCP checksum 錯（tshark）。Zeek 不把 checksum 錯的封包算進 `orig_pkts`，這些 flow 的 duration 是 `-`。小錯：總結說 3,580,404 條沒對上「幾乎都是比較多」，實際沒對上 3,580,405 條，其中剛好 3,580,404 條是比較多。用目前的對齊定義 60-1 DDoS 不能用，但只用 5-tuple＋時間可以救回（偵測的比對已經是這樣）。

### iot23-3（README 沒標）：60-1 的「Benign」大部分其實是 DDoS 流量
- **驗證過**：1,974 條沒對上的 Benign 裡 1,973 條是 `^c OTH`，記成 162.248.88.215:62336 → 192.168.1.195:{6668, 139, 21, 25, …}；pcap 裡其中一條的封包是 192.168.1.195:6668 → 162.248.88.215:62336、flags 0x4ff、checksum 錯，和 DDoS 封包一樣，切片裡沒有任何從 162.248.88.215 來的封包。Zeek 因為亂數來源 port 剛好是知名 port 而把方向反過來，所以拿到 Benign label。
- 另外 6 條 Benign 是被感染裝置的單向 UDP flood（S0，14,319,118／1,007,050／977,074／385,420／346,673／91,360 個封包，約 10 kpps），和有 DDoS label 的 UDP flow 一樣（例如 port 9306 對 DDoS 的 9307），佔 Benign 預期 17,129,253 個封包裡的 1,710 萬（從流量樣態推論，無法確認作者本意）。對上的 502 條 Benign 剛好是非 `^c` 的。
- **影響**：任何 60-1 Benign 封包或 alert 的計數（誤報率、良性流量比例、拿 60-1 當良性的信任／flood 實驗）都是錯的。

### iot23-4（總結數字小錯，原因已驗證）：34-1 的「比較多」
- DDoS 的 history：`C` 14,252、`CCCC` 6、`CCC` 2，就是 Zeek 自己記的 checksum 錯，不用再寫「未在 Zeek 設定上驗證」。「比較多」= **14,260 條 DDoS＋5 條 Benign**，總結寫「14,265 條 DDoS」。DDoS flow 的 duration 是 0、而且重用 5-tuple，同 5-tuple 剩下的封包在窗後到（p50 1.6 秒、最多 5.0 秒），寬鬆的 5-tuple 比對要處理重複的 5-tuple。

### iot23-5（README 部分有標，驗證過）：34-1 涵蓋率 75.24% 是 IP 分片造成的（腳本限制）
- 52,514 個沒涵蓋的 IP 封包裡 **38,326 個是非第一片的 IP 分片**：36,888 個屬於 UDP flood 192.168.1.195:44924 → 74.91.117.248:5376（DDoS，18,444 個 4,096 B 的 datagram，各 3 片），1,438 個到 1.1.1.1:256（PartOfAHorizontalPortScan）；其他約 14,171 個是窗外的 checksum 錯 DDoS 封包。`parse_packet` 把非第一片的 payload 當 port 讀，只有 `--cic` 會處理分片。flow 數還是對得上（Zeek 算重組後的 datagram）。總結說 4-1 也一樣是錯的：4-1 的 142 個沒涵蓋的 IP 封包都是已知 5-tuple 的遲到封包。
- **實驗**：非 CIC 的解析器加分片處理（用 IP ID 對到第一片），重跑對齊，筆電、小工程。
- **影響**：涵蓋率和會分片的 UDP flood 每個 label 的封包數（34-1 DDoS 約是表上的 3 倍）；其他 scenario 可能也有（7-1？）。

### iot23-6（README 有標，已解決）：8-1、20-1、21-1、4-1、Somfy-01 涵蓋率低都是非 IP 的幀
- 沒涵蓋的 IP 封包是 0、1、1、142、1；非 IP：8-1 ARP 6,946、20-1 ARP 8,949、4-1 ARP 4,743、Somfy-01 ARP 623＋LOOP 509＋CDP 85。無害，但 summary §4 的「封包涵蓋率 ≥ 90%」只因為 ARP 排除了 8-1、20／21-1、Somfy-01，涵蓋率應該只算 IP 封包。

### iot23-7（README 部分有標，驗證過）：「比較少」的 flow 是時間窗的假象，也解釋了帶 payload 的攻擊 label 對齊率低
- 3-1、4-1、5-1、34-1、44-1、49-1（非掃描）、52-1（非掃描）**每一條**「比較少」的 flow，都由 `ts+duration` 之後剛到的同 5-tuple 封包完整解釋（窗後的 p50：3-1 0.59 ms、44-1 21 ms、49-1 C&C 101 ms、52-1 15 ms、5-1 112 ms；最多 5.0 秒）。缺的不只「最後一個封包」，最多 5 個以上（49-1 C&C 1,063 條缺 3 個；3-1 Attack 443 條缺 2、69 條缺 3…）。`diag_flow.py` 看 3-1 的兩條：第一個封包在 t−ts = 0、窗結束在第二個 FIN，最後的 ACK 和約 1 秒後的 FIN 重傳算在 pkts 但不在 duration 裡。所以 log 和 pcap 是同一次錄的，只是 duration 的定義不同（Zeek 原始碼沒查）。封包遺失或不同錄製排除。
- 受影響、驗證過可以救回的：3-1 Attack 0.47%、44-1 C&C-FileDownload 0%、49-1 C&C 38.71% 和 FileDownload 7.14%、52-1 C&C-FileDownload 0%。同樣特徵但不在本機（沒驗證）：39-1 Attack 11.96%、C&C 44.64%；42-1、43-1、48-1 的 FileDownload 0%。
- **實驗**：`align_stream.py` 加一個選項，`ts+duration` 後 N 秒內、同 key 下一條 flow 還沒開始前的封包也算進來，逐 label 重跑（要從 NAS 解資料；全部約 3.5 小時運算，本機的約 1 小時）。
- **影響**：summary §4 的「可用」篩選用整體 flow 對齊率，被掃描 flow 主導：排除了可以完整救回的 3-1（96.19%），卻保留了帶 payload 攻擊 label 只有 0–45% 的 39-1、42-1、43-1、48-1。偵測用的可用清單應該修好時間窗後逐 label 決定。

### iot23-8（README 有標，已解決）：20-1、21-1、4-1 多 1–2 個封包是 checksum 錯的封包
- history 裡 `C`／`c` 的個數每次都等於多出來的數（`ShADaCGr` +1、`ShADCaGcgd` +2…）；4-1 兩條「比較多」各有一個 `c`、`C`。

### iot23-9（README 沒標）：60-1 每個 label 的封包數有重複計算
- 每個 label 的 `pkts` 加起來 271,741,061，涵蓋的是 271,138,261，**602,800 個封包被算進兩條以上的 flow**（同 5-tuple 的窗重疊）；其他 scenario 加總都剛好等於涵蓋數。是哪些 flow 沒找。筆電約 10 分可補（probe 記一個封包命中多條 flow 的 key）。影響小，只有 60-1 的封包欄。

### iot23-10（小）
49-1 的 log 提早結束，總結寫「約 0.9 小時」，JSON 和報告表是 0.83 小時；報告的「有 payload 的 flow」說是對「對得到的封包」算，程式其實是對找到的所有封包算（60-1 DDoS 3,578,431 條有 payload，但只有 26 條對上）；06_ports.awk 在 tunnel_parents 是 `-` 時 Benign label 會是 `-   Benign   -`（外觀）。

### iot23-11（README 沒標，沒驗證）：看起來像掃描的 Benign label
- `ports_summary.txt`：35-1 Benign 8,262,389 條、tcp/23 99.9%、S0 100%、一個來源 ≥ 1,000 條；43-1 Benign 20,574,934 條、tcp/23 100%、S0；33-1 Benign 1,380,791 條、tcp/8080 98.5%、S0；1-1 Benign 469,275 條、S0 95%、port 很分散。log 不在本機。
- **實驗**：從 NAS 只解這四個 conn.log（整個 tar 循序讀 30–60 分），看 orig_h 是不是被感染的主機、目標的分布。
- **影響**：Benign 總數和誤報的解讀（`tests/detection/README.md` 的 3,086 萬條 Benign）。

### 缺少或要重跑的
1. **`compare_small.sh` 已經跑不了**：`tests/dataset/`（02_align.py 和小樣本）在工作目錄被刪了，原版和串流版輸出相同的檢查無法重現；`align_stream.py` 在 JSON 產生後也改過（`--cic`、`--part`、pipe 輸入）。這次用 probe 重驗了本機 9 個 scenario，其他 14 個沒有。
2. 容許時間窗、會處理分片的對齊（iot23-5、7），再逐 label 重定可用清單，並解決 7-1 和「11 個可用」的矛盾。
3. 34-1、60-1 DDoS 的寬鬆 5-tuple 定義（summary §4 說沒做），要處理重用的 5-tuple。
4. 7-1 的「找不到」flow（iot23-1）和 35-1、43-1、33-1、1-1 的 Benign label（iot23-11），都要 NAS。
5. 沒對齊過的額外 pcap（3-1 test.pcap、4-1 Hue-Bridge、9-1 telnet.pcap 275 MB、34-1 irc.pcap、35-1 的六個 pcap 含 1.4 GB 的 port 23、17-1 only15000000 1.1 GB）；log 屬於最大的 pcap 只用時間範圍重疊確認過。
6. 49-1、52-1 log 結束之後的尾巴（184 萬、2,490 萬個沒有 label 的 IP 封包）沒人看過是什麼流量。

### 查不了的
1-1、7-1、9-1、17-1、33-1、35-1、36-1、39-1、42-1、43-1、48-1 的資料已刪，`/mnt/nas` 沒掛（tar 應該在 `/mnt/nas/wnc_data/`）。這組 Pi 上沒有資料。

---

## 四個 dataset 的偵測評估（`tests/detection/`）

從 `~/datasets/detection` 的 eve.json、run.log、stats.log，`~/datasets/{iot23/extracted,cicddos2019/conn}` 的 conn log、規則快照、`tests/detection/results` 重算。對得上的：統一表的加總、✓／△／✗ 數（5／2／8、9／1／5、2／17／0、11／22／0）和百分比；IoT-23 封包總數；CICIoT2023 的 flow.total（931,869,557）和 56 個 emergency mode 檔；資料庫 port 掃描的 alert（219＝154／65、181＝75／106）；39-1 的扣除（49,694／220,887,611）。

### det-1（總結小錯）：SSH 掃描「每 5 條 flow → 剛好 20%」的上限不對，3-1 到 31.11%
- 3-1 PortScan 145,597 條裡 45,289 條有 alert（31.11%）、Attack 21.20%，都超過 20%。規則 2003068 的 threshold（`type threshold, by_src, count 5/120s`）數的是 SYN 封包不是 flow：3-1 有 122,302 條到 port 22 的 PortScan flow、244,169 個 orig 封包（每條約 2 個 SYN），244,169／5 ≈ 48,834，實際 48,620。39-1 剛好 20% 只是因為每條 1 個 SYN（驗證過）。掃描的 flow 比例是「threshold × 每條 flow 的封包數」的假象。

### det-2（README 只定性提到，驗證過）：好幾個 ✓ 的 label，flow 比例是規則 threshold 和攻擊時長決定的，不是流量
- LOIC 2019348（`type both, by_dst, 500/60s`）：18:56:49–19:15:43 每分鐘一個、共 20 個 alert，所以 20 條 flow；SSH-Patator 2001219（`type both, 5/120s`）：61.5 分鐘 31 個，所以 31 條；Heartbleed 每 120 秒限 1 個，1 條；資料庫 port 掃描每 60 秒限 5 個。
- **實驗**：複製 et_all.rules 拿掉 `threshold:` 和 `detection_filter:`，重跑 CIC-IDS2017 週二、週三、週五和 IoT-23 3-1，得到每條 flow 的上限，回答老師問題裡「指標」那一部分。筆電 Docker 約 1 小時（`run_cicids2017.sh`／`run_iot23.sh` 換 -S）。
- **影響**：掃描、暴力破解、DoS 的「有 alert 的 flow 比例」。（和 pi4-1 同一個問題。）

### det-3（README 部分有標，驗證過）：IoT-23「Benign」的 alert 大部分在被標成 Benign 的惡意流量上，簡報稱它們是誤報
- 42-1：約 1,019 條 Benign flow 帶非標準 port 的 IRC NICK，從被感染的 192.168.1.197 到 185.244.25.183:4975；42-1 根本沒有 C&C label。3-1：2,322 條 Benign flow 從被感染的 192.168.2.5 到 port 22、history `Sr`（掃描樣態），其中 560 條有 SSH 掃描 alert。39-1：1,470 萬個 2003068 alert 全部來自被感染的 192.168.1.194，命中的 flow 裡 587 條是 Benign。34-1：12 條 Benign flow 帶 ELF 下載。下限：2,837 條有 alert 的 Benign flow 裡至少 2,389 條（84%）看起來是惡意流量。11/02 簡報把 2,837 印成「誤報」，和 README 自己「不要叫誤報」的規則矛盾。33-1 的 Mirai User-Agent flow 是不是惡意沒驗證。
- **實驗**：離線稽核每條有 alert 的 Benign flow（來源是不是被感染主機、目的地），用 match JSON 和 eve.json；39-1、42-1 的 conn log 要先從 NAS 重解。筆電 1–2 小時。
- **影響**：簡報的 Benign 誤報數；42-1 的 C&C 偵測沒被算成偵測。

### det-4（README 沒標，驗證過）：CIC-DDoS2019 的「DrDoS」flow 幾乎都沒用到被反射服務的 port
- 碰到服務 port（任一側）的 flow／全部：01-12 DrDoS_SNMP（161）215／5,159,870、DNS（53）180／5,071,011、LDAP（389）89／2,179,930、NTP（123）32／1,202,642、NetBIOS（137）195／4,093,279、MSSQL（1434）154／4,522,492、SSDP（1900）0／2,610,611、TFTP（69）254／20,082,580；03-11 Portmap（111）0／186,960、MSSQL 217／5,787,453。SNMP、DNS、MSSQL、NetBIOS、LDAP 超過 99.8% 的 flow 只有 2 個以下的封包。流量是攻擊者 172.16.0.5 → 受害者、隨機 port（例如 634 → 60495）加上非第一片的 IP 分片。label 以 5-tuple 對 pcap 99.95%，所以 pcap 裡真的是這些 port。
- **意義**：協定反射的規則（DNS amplification、NTP MON_LIST、SNMP、CLDAP、SSDP）對 99.99% 以上的 flow 不可能命中。這是老師問題裡「dataset」那一方的有力證據。
- **實驗（可選，確認 payload）**：用 `zip_pcap_concat.py | tcpdump -c 50 -vv` 串流一段 1 分鐘的 DrDoS_DNS，筆電 15 分。

### det-5（README 沒標）：Suricata 的 stream memcap 和 defrag 上限被用完（之前的 memcap 檢查只調高了 flow.memcap）
- tcp.ssn_memcap_drop：43-1 53,761,107、03-11 5,690,117、01-12 2,359,782（都是 4 GiB flow memcap 的 run，stream.memcap 仍是 64 MiB）；CICIoT2023（預設）共 148,856,454，分布在全部 16 個 DDoS-SYN_Flood 檔（每個 880–1,140 萬），其他沒有。01-12：defrag.max_frags_reached 14,192,706（5,340 萬個分片裡重組了 1,116 萬）、memcap.pressure_max 100。IoT-23、CIC-IDS2017、CIC-DDoS2019 正式 run 用的 detect.yaml 關了 stats，計數未知，但用同樣的 64 MiB stream／32 MiB defrag 預設。
- **原因**：Debian 預設的 stream.memcap 64 MiB、defrag max-frags 65535（detect.yaml 驗證過）；對 alert 的影響沒驗證。
- **實驗**：筆電 Docker，03-11、01-12、一個 DDoS-SYN_Flood 檔、43-1 用 `stream.memcap=4gb`、更大的 defrag memcap／max-frags／trackers、開 stats 重跑，比每個 label 的 alert（`memcap_check.sh` 加 `--set`；03-11 約 4 分、01-12 20–70 分、43-1 要從 NAS 讀）。
- **影響**：CIC-DDoS2019 和 flood 檔的結果。Pi 用同樣的預設，所以 gateway 在 flood 時也會瞎。

### det-6（README 有標，部分解釋）：flow.memcap 調到 4 GiB 後 DrDoS_SNMP 從 210 條掉到 207 條
- alert 214 → 209。被移除的 12 個和新增的 7 個 2101411 alert 都沒有 `pcap_cnt`，也就是在分片重組出來的封包上觸發的；SNMP 的 alert 214 個裡 166 個（預設）、209 個裡 161 個（4 GiB）在重組封包上；規則沒有 threshold。
- **原因**：(a) defrag pool 用完時（det-5），哪些 datagram 被重組取決於 tracker 何時被逐出，有些逾時由 flow manager 依實際時間處理（defrag.mgr.tracker_timeout 338 萬），結果可能不確定（沒驗證）；(b) flow.memcap 本身改變結果（沒驗證）；(c) **混雜**：4 GiB 那次也從 detect.yaml 換成 detect_stats.yaml（開了 stats 輸出），diff 驗證過這是唯一的另一個差別。pipe 對 file 測試在 Syn 時段有 15 個 flow 欄位不同的 alert，符合 (a)。
- **實驗**：切出 DrDoS_SNMP 時段（約 16:15–16:25 UTC），預設跑 2 次、調高 defrag 跑 1 次，比 2101411 的集合。筆電 Docker 約 1 小時。
- **影響**：README 依賴的「每次結果相同」。

### det-7（總結部分寫錯）：README 說快照沒有這些 port 的掃描規則，其實有、只是被停用
- 19,507 條被註解掉的規則不在 et_all.rules，包括：2001904／2008230（Telnet 快速連入／連出，port 23、30／60 秒）、NMAP `-sS window` 2000537 和 2009582–4、GPL SCAN NULL／XMAS／nmap、2018208 `ET DOS Inbound GoldenEye DoS attack`（CIC-IDS2017 的 GoldenEye 是 ✗）、2012049 LOIC desu、`DNS Amplification Attack Outbound`、Tsunami SYN flood 2019404。CVE-2017-17215／HG532 連停用的裡面都沒有，README 對 Okiru 的說法成立。
- **實驗**：et_all 加上全部停用規則（檢查載入錯誤），重跑 CIC-IDS2017 週三、有 telnet 掃描的 IoT-23 scenario、CICIoT2023 的 Recon 和 DDoS-SYN_Flood 檔；同時加上 Suricata 內建的 event 規則（open-items 記的：`-S et_all.rules` 沒帶 29 個 event 規則檔）。筆電 Docker 1–2 小時。
- **影響**：老師問題裡「rule」那一方。

### det-8（README 沒標）：「flow.start ±1 ms」的備援比對在好幾個 scenario 承擔了大部分 alert
- 備援比對佔全部 alert：49-1 1,178／1,394（85%）、34-1 5,840／7,876（74%）、33-1 360／436、42-1 873／2,019。README 說備援是給 flow 逾時才送的 alert，但 49-1 的樣本不是：conn 50196 的 ts 19:51:38.226761、duration 1.262 秒、結束在 19:51:39.489，alert（2027366）在 19:51:39.582，是 Zeek 結束後 93 ms，不是逾時。multi_conn 都是 0，沒有重複計算。原因（沒驗證）：alert 在 Zeek duration 不包含的後續 ACK／RST 上觸發（和 iot23-7 一致）。
- **實驗**：筆電 30 分，`match_iot23.py` 的複本對備援比對印出（alert ts − conn 結束）。
- **影響**：IoT-23 的 C&C 數字（49-1 1,232 條、34-1 1,767 條）。

### det-9（README 沒標，驗證過）：讓 IoT-23 拿到 ✓ 的 C&C 規則是用 49-1 本身寫的
- 規則 2027366 的 reference 是 Stratosphere 寫 CTU-IoT-Malware-Capture-49-1 的部落格文章，它佔了 IoT-23 1,238 條「規則對得上」的 C&C flow 裡的 1,232 條；12 條 ET 規則引用 Stratosphere／CTU 的錄製，只有 2027366 觸發。IoT-23 C&C 的 ✓ 不代表規則能泛化，回答老師時值得說明。

### det-10（README 沒標）：CIC-DDoS2019 的 Benign alert 是 HOME_NET 的假象
- 333 條有 alert 的 Benign flow 裡 311 條是 `SSH Scan OUTBOUND`，從 192.168.50.6／7／8／9 到 192.168.10.50:22，兩天都是；HOME_NET = 192.168.50.0/24 時另一個實驗室網段算外部（來源／目的驗證過；192.168.10.50 是實驗室主機沒驗證）。影響「Benign 0.30%」。

### det-11（README 有標，部分解決）：攻擊者整天在探測 TCP port，這些 flow 帶著當時的攻擊 label，Syn flood 結束幾小時後還標成「Syn」
- 03-11 每小時都有 172.16.0.5 → 192.168.50.4 的 TCP flow：12 點標成 Portmap（469 條、339 個 port）、13 點 NetBIOS（306 條、256 個 port）、15–20 點還是 Syn（每小時 334–514 條、119–208 個 port）。這解釋了 Syn 時段之外的資料庫 port 掃描 alert。攻擊者為什麼這樣探測沒驗證。影響 label 品質和 CIC-DDoS2019 的 △ 的意義。

### det-12（README 列了數字沒解釋）：CIC-DDoS2019 有些 label 對齊率低
- 03-11 Benign 75.50%、UDPLag 65.19%；01-12 Benign 80.31%、WebDDoS 91.12%。要對 03-11 重跑 align_stream 並輸出每條沒對上的 flow（筆電約 1 小時、峰值 4.8 GB，要 systemd-run MemoryMax 約 8G）。

### det-13（小）
CICIoT2023 的分母是單向的 flood flow：931,869,557 條裡 923,627,450 條（99.1%）結束在 `new` 狀態。DDoS-ICMP_Flood.pcap 結尾有 12 bytes 截斷，但每筆都讀到了。

### 離線就能結案的已知限制
- gw_corp 的 flowbits 錯誤：只有 3 條 gw_corp 規則（2033108、2033212、2044196）檢查只有 gw_corp 以外的規則會設的 flowbit，沒有一條在任何 eve.json 觸發過（包括全部 CICIoT2023），也沒有 isnotset 的情況，所以這些結果的誤差是 0。
- 10/11 之後新增的 203 個 SID 只有 3 個觸發（2072593 HUNTING 15 個、2400067 和 2400070 是 IP 清單規則 8 個），可忽略。
- IoT-23 7 個截斷的 pcap：`tests/iot23/report.md` 已記錄，Suricata 的封包數等於對齊的數，沒影響。

### 缺少或要重跑的
1. 偵測從沒在 Pi 上跑過，和 x86 等價是推論（有標）。用小的輸入（IoT-23 3-1／34-1、CICIoT2023 的 web 檔）在 Pi 上用 8.0.7 和同樣的規則跑，比 alert 集合。Pi 約 1 小時。
2. 拿掉 threshold（det-2），再加停用規則和 event 規則（det-7）。
3. 調高 stream 和 defrag 的 memcap、開 stats（det-5）；4 GiB flow memcap 只重跑了 56 個 CICIoT2023 emergency 檔裡的 3 個（有標）。
4. 可重現性：沒有 flood 輸入用相同設定跑過兩次（det-6）。
5. HOME_NET 的影響只比較了 CIC-IDS2017 週三，而且預設 HOME_NET 的輸出沒留（有標）；5 天和 03-11 都用預設 HOME_NET 重跑，筆電約 1 小時。
6. IoT-23 Benign label 稽核（det-3）。
7. CICIoT2023 只算攻擊者的指標（例如 SqlInjection 的攻擊者佔 4,808 條裡的 393 條），要對小的 web、recon 檔用 flow 事件或 tshark，讀 NAS 約 1 小時。
8. `--cic` 還沒涵蓋的封包（03-11 35,771、01-12 35,234）沒看過（有標）。

### 查不了的
偵測只在筆電跑過，Pi 上沒有。IoT-23、CIC-IDS2017、CIC-DDoS2019 正式 run 沒開 stats，det-5 對報告表的影響要重跑才知道。39-1、42-1 的 conn log 本機已刪（只在 NAS 的 tar），det-3 這兩個是靠 eve.json 和 match JSON。pipe 對 file 的測試輸出（`~/datasets/detection/pipe_test/0311`）沒重新 diff。

---

## partial_inspect 實驗 3、3b、4、5

`report.py`、`summarize_policies.py`、`eval_late.py` 從 `~/datasets/partial_inspect/` 的原始資料重新產生的表，和 `results/` 裡的逐位元組相同；`exp3b_live.kvl` 也相同。表沒有算錯，問題在解讀和指標。

### pi4-1：實驗 4 FTP-Patator 的「保留率」不是 flow 的保留，是 threshold 規則的算術
- **重算（eve 驗證過）**：FTP-Patator 的偵測全部來自一條規則 2002383（`threshold: type threshold, track by_dst, count 5, seconds 300`），alert 都是同一對 IP（192.168.10.50 → 172.16.0.1）。指標只算「有 alert 的 flow 數」，沒看是不是同一批 flow。和 full 的 1,536 個 4-tuple 比：first20 總結 94.0%、重疊 658（43%）、只在這裡出現 780；dpa_ack10／hpa_ack10 102.6%、重疊 1,306（85%）、267；cut4k、obs20_dpa_ack10 100% 且完全相同。以攻擊者來看，每種策略（包括 pkt_s1、flow_s1）都在整段攻擊期間發 alert，唯一量得出的差別是第一個 alert：pkt_s1 比 full 晚 80 秒。SSH-Patator 同類：2001219 是 `type both, by_src, 5/120 s`，31 個 alert、每 120 秒一個，2,961 條有 label 的 flow 只有 31 條有 alert。
- **README 有標**：部分（只用 threshold 解釋 DPA 多 39 條），仍把 first20 94.0%、obs20 97.2%、pkt 5.9% 當成真的漏抓。
- **原因**：每個目的地每 5 個事件發一次 alert，丟掉或延遲任何一個 530 回應，alert 就移到別的 flow（first20 驗證過：1,591 對 2,385 個 alert）；DPA 減少純 ACK 讓 to_client 的檢查延後、事件重排（沒驗證）。
- **實驗**：筆電離線，幾分鐘，不用重跑 Suricata。threshold 規則改用「每個攻擊者 IP＋第一個 alert 的時間」，flow 層級的規則改用和 full 的交集，不用數量比。
- **影響**：FTP、SSH 兩欄和「隨機抽封包幾乎沒用（6–9%）」量的不是偵測損失；只有 XSS（18 條，2009714）和 SQLi（9 條）是有效的 flow 層級證據，它們支持結論（pkt 2/18）。

### pi4-2（README 沒標）：「截斷類只送 10–21% 封包（bytes 2–6%）」對 SSH 不成立
- tue_ssh 的 first20、cut4k、dpa 送了 45–57% 的封包、23–26% 的 bytes（`kept.tsv`）。SSH-Patator 的 flow 很短，20 個封包或 4 KB 就涵蓋大部分。改措辭即可；截斷的成本和工作負載有關。

### pi4-3（README 沒標）：「HPA 在真實流量（有重送、亂序）上沒有出問題」沒有被測到
- 三個切片的攻擊都在 flow 的第一個 message，`mpos` 從 0 開始，第一個 message 不管解析器狀態都會保留；重送造成的解析失步只會影響後面的 message，而那裡沒有有 label 的攻擊。`hpa()` 也套到 FTP、SSH 等所有 TCP 的 c2s，沒有 `\r\n\r\n` 時等於「每條 flow 前 2000 bytes」。方向用看到的第一個封包決定，從中途接上的 flow 會反過來。過濾後的 pcap 已刪，查不了更多。
- **實驗**：筆電約 1 小時。在 `hpa()` 裡數每條 flow 的 message 邊界，和 Zeek http.log 的交易數比（thu_web），或用實驗 5 的方式把攻擊插到真實 CIC 的 keep-alive flow 後段。重過濾要寫約 33 GB，要用 `systemd-run` 限記憶體。
- **影響**：HPA 是 README 認為最能防規避的策略。

### pi5-1（README 沒標）：實驗 5 的隨機稽核（≈ a）依賴合成連線的 window scale 7（8 MiB window）
- `late_mix.py` 每條連線 wscale=7、閒置 2 秒、回應中位數 30 KB；10 秒一格之間跳過的 bytes 遠小於 8 MiB，所以實驗 3 的「同一個 session、gap < window」條件一定成立。實驗 3b 在真的 TCP 上看到 autotuning 後 Suricata 的 window 是舊的：跳過 1 MB 後 R1／R2 就漏了。
- **實驗**：(1) 筆電離線幾分鐘：`wscale=None`、大回應重跑實驗 5（`late_mix.py`＋`run_late.sh`），預測 obs20_win、dpa_win 會掉到 a 以下。(2) Docker 約 1 小時：真的長連線上做稽核窗（改 `live_docker.sh`，每 10 秒 `trust del`）。
- **影響**：結論 2「隨機稽核 ≈ a 且不受規避影響」。

### pi5-2（README 沒標）：實驗 5 的良性誤報欄依定義一定是 0
- `eval_late.py` 的 web sid 是「full 時攻擊連線上看到的 sid」減掉「full 時良性連線上看到的所有 sid」，所以 full 永遠不會有良性誤報，其他策略只有在部分輸入讓 web sid 在良性流量上觸發時才會有。要改成數每種策略在良性 port 上的全部 alert（筆電，幾分鐘）。

### pi5-3（小）
連線長度中位數重算是 54.6 秒（README 寫約 52 秒），T 的中位數 26；攻擊多樣性低（40 個 XSS payload 都是 585 bytes，SQLi 只有 3 種）；cut4k「後段 88%」的解釋驗證過（從請求大小預測 106／120，實際 106）。

### pi3-1（README 沒標）：ips 時一個 EVIL 最多發 41 個 alert
- m_full ips：PUBLISH 60 裡的一個 EVIL，R3、R4、R8 在 pcap_cnt 126–206 每個 c2s 封包都發（41 個），ids 只有 1–2 個；HTTP 每次出現 2–3 個 alert。
- **原因（沒驗證）**：inline 模式的 raw stream 檢查每個封包都重掃舊的 bytes；MQTT 封包小，EVIL 一直留在視窗裡。
- **實驗**：筆電 Docker 幾分鐘（`run_cases.sh`）：改 `stream.reassembly.depth`、chunk size、`stream.inline`，數 alert；再在真的 NFQ 上看。
- **影響**：ips 模式的 alert 量、送雲端的量、alert 比率統計；表裡的「R3×2」掩蓋了漏抓（下一項）。

### pi3-2（README 沒標）：E1 i（ips）不只漏 R1，tx15 的 R3／R4 也漏了
- R3 = [11, 12]、R4 = [11, 12]，都是 tx16 那一次發兩次；tx15 在 pcap_cnt 1 的 EVIL，所有 established 規則都漏了（第一個封包不是 established，和 E2 一致）。強化了「ips 要從 s2c 接手」。

### pi3-3（README 沒標）：不該有影響的設定改了，ips 的 alert 數卻變了
- e1_i ips（每種設定都 0 drop）：R3 在 res 是 2、noinv 是 1；h_full ips（完整握手，`async-oneside` 應該沒作用）：R3 在 res 是 2、async 是 3。每個案例只跑一次，分不出是不確定性還是設定真的影響 raw 檢查。
- **實驗**：`RES=res` 再跑 `run_cases.sh` 兩次比 diff，筆電 Docker 約 5 分。在用任何 alert 數比較之前要先做。

### pi3-4（README 沒標）：`stream.async-oneside=true` 會弄壞兩個方向都有的 midstream flow 的 HTTP 配對
- e1_i_req_start.ips：http_tx 從 6 變 9，兩次 `request_uri_not_seen`、`/upload` 配到錯的回應、`/evil?q=EVIL` 沒有 status；R1 延後（pcap_cnt 34 → 44）、R5 延後（11 → 24）。機制沒驗證。不要把 `async-oneside` 當成單向流量的通用解法。
- **實驗**：E1 的案例開 async，ids、ips 各跑，再用 Docker 真的 NFQ，幾分鐘。

### pi3-5（README 沒標）：ids 開 `stream.inline=yes` 時，新 session 的情況也會漏 R1
- `exp3_res_inline.md`：e5b_2m_gap60s、e5b_20m_gap60s、e1_i 在 ids 開 inline 時都漏 R1，和 ips 一樣；README 只列了「單一封包」「沒有握手」兩種代價。實驗 3b 的「ids 模式完整偵測（靠新 session）」只在 ids 不開 `stream.inline` 時成立。

### pi3-6（README 沒討論）：e5_* 案例（tx10–12／tx150–152）
- HTTP 一次都沒被認出（app_proto 是「-」），連 100k（握手後只跳過約 7 KB，小於 64 KB window）也是；R10（seq gap）發 10–13 次；R1 只在 60 秒後的新 session 被抓到。協定辨識之前就有 gap，整個 session 沒有 app layer（機制沒驗證）。要加到設計條件 1：Suricata 看到 SYN 但漏了第一個 message 的開頭時，整個 session 都沒有 app layer。

### pi3-7（README 部分有標）：dpa_big 送到了 BADRESP，R9（回應 body）還是沒觸發
- BADRESP 在 body offset 60、每約 107 bytes 重複一次，送出的 2,000 bytes 裡有很多次，R9 都沒觸發；ids 的 R5 也要等 R10 之後才發（pcap_cnt 4875，ips 是 4174，晚約 700 個封包）。README 說原因是「截斷」。
- **原因（沒驗證）**：Suricata 要等 `response-body-minimal-inspect-size`（預設約 40 KB）或交易結束。
- **實驗**：筆電幾分鐘，dpa_big_ack10 加 `EXTRA_SET` 把這個值設成 1000 重跑。如果是設定問題，DPA 對惡意下載規則的限制可以調整，不是本質。

### pi3-8（小）：midstream 時 stats 的計數不可靠
- `app_layer.flow.http` 一條 flow 算 2（e1_ii、iii、iv：flow 被反向接上）；m_mid ips 沒有 `app_layer.flow.mqtt`、ids 有；m_two_gap60s 的 mqtt_flow ids 2、ips 1，但 flow 紀錄相同。之後要數 flow 用 eve 的 flow 紀錄，不要用 stats.log。

### pi3b-1（小，總結不精確）：「每個設定 2 輪，兩輪相同」對原始計數不成立
- ids 64 MB 加 ACKSYNC：acksync_pkts 6 對 32、R7 11 對 37；alert 結果（漏 R1／R2）相同。改措辭。

### pi3b-2（README 沒標）：「veth GSO 讓每個 ACK 確認約 64 KB」和計數對不上
- 計數器在 `numgen mod 10` 之後，所以純 ACK 總數 ≈ 10 × acksync_pkts：64 MB 時約 220–320 個，每個 ACK 約 200–300 KB，不是 64 KB；1 MB 時約 35 KB。每個同步的 ACK 都多一個 R7，表示同步的 ACK 都已經超出 Suricata 的 window。
- **原因（沒驗證）**：GRO／GSO 合併得更大；帶 SACK、超過 64 bytes 的 ACK 被 `ip length le 64` 排除。
- **實驗**：Docker 約 15 分。`live_docker.sh` 對信任的純 ACK 加一個無條件的計數，以及改 `mod 1`。README 說的「ACK 同步要每個 ACK 都給」沒測過。

### pi3b-3（README 沒標）：同樣 64 MB、沒有信任，ips 送檢查的封包是 ids 的約 19 倍
- ids_pkts_before_untrust：ips 24,814／25,106，ids 1,287／1,298；傳輸時間 0.42–0.45 對 0.06 秒。
- **原因（沒驗證）**：NFQ 判決延遲改變 TCP 的節奏，GRO 合併得少；或進 queue 前被切段；也不確定 `head -1` 讀的是哪條規則的計數。
- **實驗**：Docker 約 15 分，`live_docker.sh NOTRUST=1`，讀每條規則的 `nft list chain` 和 NFQ 的 GSO 設定。
- **影響**：ips 模式每封包 IDS 成本的估計。

### pi3b-4（README 部分有標）：丟掉的 4 個封包是什麼、midstream_pickups 為什麼是 2
- ips 每次信任的 run 都丟 4 個（stream_error），但 `evil=ok:2000:0.00`；如果丟的是資料，至少要等 200 ms 的 RTO，所以大概是純 ACK（支持 README 的猜測，但沒證明）。TIMEOUT=10 HOLD=20 時一條連線 midstream=2（沒標）。容器裡的 log 每次啟動都被刪，查不了。
- **實驗**：Docker 約 15 分，一次 run 在 gw 兩個介面 tcpdump，加 eve 的 flow／drop log。
- **影響**：ips 模式下解除信任會不會傷到流量。

### 缺少或要重跑的
1. 實驗 3 的可重現性：每個案例只跑一次，用 alert 數比較前先重跑（pi3-3）。
2. 實驗 3 README 自己列的沒測條件：重送、亂序、TLS、真的 NFQ（不是 `--simulate-ips`）。
3. 實驗 3b 每個 ACK 都同步（`mod 1`）和它的 NFQ 成本，Docker 約 15 分。
4. 實驗 3b 在 Pi 上（實體網卡的 GRO 不同、Pi 上 Suricata 的時間）；只測了 TIMEOUT=10／HOLD=20、1／64 MB。
5. 實驗 4 重新計分（pi4-1），筆電幾分鐘。
6. 實驗 4 的涵蓋：只有 3 個切片，FTP、SSH、XSS 各只有 1 條規則有偵測；Web Brute Force 連 full 都是 0／73，所以不在表裡，README 沒說；只有 ids 語意、offline、沒有過載；重跑要先做 33 GB 的過濾。
7. HPA 在真實 keep-alive 流量上的穩健性（pi4-3）。
8. 實驗 5：只有一個種子；不用 window scale 或用真的 TCP 重跑（pi5-1）；body 深處和 POST body 的攻擊沒測；良性誤報指標要修（pi5-2）。
9. 成本：「送出封包%」只是代理指標；DPA／HPA 過濾器（eBPF）在 Pi 上每封包的 CPU、Suricata 負載減少多少，都沒量。
10. pi3-7：用比較小的 `response-body-minimal-inspect-size` 重測 R9。

### 查不了的
這組都在筆電或 Docker 跑，Pi 上沒有相關資料。實驗 3b 的原始 Suricata log 沒留（只有 kvl），實驗 4 過濾後的 pcap 已刪。Suricata 內部的原因（inline raw window、async-oneside 配對、body 檢查大小）要短時間重跑才能確認。

---

## inline IDS（`tests/ids_inline/`，DECISIONS §0–4、§16）

從筆電上的 kvl／pcap 重算；11/03 那批每次 run 的 log 只在 Pi 上。背景：測試設定（make_configs.sh）是 `when_unavailable="drop"`，所以 11/03 的 wnc-gw 給 Suricata 的是 FORCED_SETTINGS（`stream.midstream=true` 等）、`nfq.fail-open=no`、`exception-policy=drop-flow`、`app-layer.error-policy=drop-flow`；**memory 記的「exception-policy ignore、fail-open」對這些 run 是錯的**。「直接 NFQ」（trial.sh `IMPL=nfq`）沒有這些設定、也沒有 conntrack。trial.sh 的 `processed` 是交給 Suricata 的封包數，沒算判決丟掉的或轉送的。

### ids-1（README 有標）：wnc-gw ÷ 直接 NFQ = 0.81–1.21，是兩個不同的效應
- **重算**（compare2 worker µs，wnc-gw／NFQ）：60-1 empty 33.49／41.46（0.81）、full 35.95／43.90（0.82）；Honeypot-7-1 full 67.26／55.52（1.21）；其他 0.96–1.08。compare1（7.0.10）是 0.97–1.01。可重現：inline2 wnc-gw 60-1 9 次 33.4–36.9、nflog2 直接 NFQ 60-1 40.8–43.3。全速時 60-1 的差消失（mq2 wnc-gw 32.5 對 sym2／addr2 直接 32.0–32.4），Honeypot-7-1 還在（66.9–69.0 對 53.3–55.1）。
- **Honeypot-7-1（+12 µs）**：`stream.midstream=true`（**現有資料支持，但沒和 conntrack 分開**）：主要的 TLS flow（18.195.134.106:443，96% 的 IP 封包）在切片裡沒有 SYN；trust_cost.sh 的 C1 是直接 NFQ＋midstream＋conntrack（exception-policy 還是 ignore），Honeypot-7-1 的 Suricata CPU 7.0.10 65.7、8.0.7 68.7 µs，沒有 midstream 的直接 NFQ 是 57.6／55.5。版本排除（7.0.10 也一樣跳）；exception policy 排除（C1 用 ignore 也跳）。
- **60-1（worker −8 µs、整台 −15 µs）**：60-1 98% 是一條單向 UDP 到 port 80、1 byte payload，midstream 無關；wnc-gw 的非 Suricata CPU 也低 7.5 µs（31.0 對 38.5 µs／送出封包），雖然 wnc-gw 多了 conntrack。沒驗證：drop-flow 政策下 Suricata 把 flow 丟掉、封包不用轉送（只能解釋 worker 那邊）；喚醒／IPI 模式不同。
- **實驗**：先在 Pi 上 grep `~/ids_inline/runs/{inline2,compare2}/*/run.log` 的 `Verdict:`、`Treated:`。再 Pi 約 1 小時：trial.sh `IMPL=nfq` 跑 60-1、Honeypot-7-1，一次加一個差別：(a) `--set stream.midstream=true`、(b) drop-flow 政策、(c) 一條永遠不符合的 `ct state` 規則（開 conntrack）、(d) wnc-gw 用 `when_unavailable=accept`，各 2 輪；記每顆 CPU 的 rq_cpu_time、worker 的喚醒次數（schedstat 第 3 欄）、轉送數（t-lan／t-wan 的 rx）。Honeypot-7-1 可以先在筆電用 Suricata 8 `-r` 開關 midstream 比 tls flow 數和 ticks。
- **影響**：wnc-gw 真正的每封包成本（在 8.0.7 不是「和直接 NFQ 一樣」）；§16 的版本比較（ids-2）；長的中途接手 TLS 上 `midstream=true` 是不是貴約 20%。

### ids-2（總結歸因錯，驗證過）：§16 把 wnc-gw 設定的改變算成 8.0.7 的效果
- 10/26 到 11/03 之間 wnc-gw 本身改了（midstream、exception policy、conntrack＋ct mark 的 table）。直接 NFQ 才能分出版本效果，full 規則 7.0.10 → 8.0.7：60-1 42.48 → 43.90（+3%）、Honeypot-7-1 57.64 → 55.52（−4%）、42-1 81.46 → 84.14（+3%）、17-1 45.82 → 38.81（−15%）、39-1 62.60 → 62.80。所以 §16 的 −15%（60-1）、+16%（Honeypot-7-1）來自 wnc-gw 的改變，17-1 的 −15% 才是真的版本效果。inline1 42 格裡 23 格 n=1。改文字即可（引用 compare1／2 的直接 NFQ）；影響「8.0.7 比較便宜」和簡報的各 scenario 數字。

### ids-3（總結錯，驗證過）：inline2 的 34-1 進 queue 的封包少了 38,326 個（kernel 重組分片）
- inline1：195,532 個進 queue = 200,000 − 4,468 個非 IP；inline2：9 次裡 8 次 157,206。pcap 有 57,489 個 IP 分片（19,163 個第一片），195,532 − 57,489 + 19,163 = 157,206，剛好。11/03 時 conntrack（ct mark 規則帶來的）在進 queue 前重組了分片。以原始 IP 封包算，inline2 full 51.0 對 65.3 µs（−22%），不是「持平」。影響 §16 和 34-1 的 inline／offline 比（offline 的 Suricata 自己重組全部 20 萬個）。

### ids-4（README 沒標，pcap 層級驗證過）：3-1 的 inline 只看到 LAN→WAN 方向
- t-wan 送 42,044 個封包，其中 40,882 個 IP，**40,881 個 IP header checksum 是 0（錯的）**（tcpdump -v），兩批都沒有一個進 queue；LAN 側 0 個錯。offline 處理全部 20 萬個。可能是 br_netfilter 驗 header 時丟掉（沒驗證，drop 計數沒讀）。
- **實驗**：Pi 1 分（要 sudo，請開發者跑）：一次 trial.sh S_m3 前後 `ip netns exec wgw nstat -az IpInHdrErrors`；然後 `tcprewrite --fixcsum` 修好重跑 3-1（約 10 分），或把 3-1 從 inline 表拿掉。
- **影響**：3-1 的 inline／offline 比（0.56）和 µs／封包是不同的流量組成。（G10 的 demo-2 也提到 br_netfilter 會默默丟 checksum 0 的封包，其他 IoT-23 切片要查。）

### ids-5（README 沒標）：開 conntrack 時進 queue 前有零星的封包遺失（不算在 loss_pct）
- 每個 pcap 確定數量之外沒進 queue 的：S_m39 5–533（13 次裡 7 次）、S_m44 976（一次）、S_m48 1,083（一次）、S_m34 分片之外 +519（一次）、mq2 S_m60 2,091、mq2 S_m39 586–637、compare2 wnc-gw S_m39 533（同一個 session 的直接 NFQ 是 0）。inline1（沒有 conntrack）一次都沒有。都發生在 flow 很多的 run 之後（S_m39 18.2 萬、S_m36 19.9 萬、S_m17 10 萬條）：通常是連續第 2–3 次 S_m39，或三次 S_m36／S_m17 之後的第一次。loss_pct 都報 0。
- **原因**：65,536 筆的 conntrack 表被之前的 trial 塞滿、early_drop 失敗（沒驗證，但符合模式）；bridge FDB 排除（S_m39 只有 24 個非 IP、沒有 LAN 本地幀）。
- **實驗**：看 Pi 上 wnc-gw run.log 的 ConntrackMonitor `Dropped drop=…`／`NearlyFull`（11/03 版每 10 秒記）；trial.sh 加 `/proc/net/stat/nf_conntrack` 的 drop／early_drop 差，或 trial 之間 flush conntrack。
- **影響**：只算 queue／網卡 drop 的容量定義會漏掉這些；trial 之間不獨立。（和 cpu4-1(b)、ct-11 的 533 同一類。）

### ids-6（README 沒標）：S_m1 在 inline2 9 次裡 8 次少了 2,391 個多播封包（inline1 0／9）
- 剛好是 b8:27:eb:c7:e9:c9 送到 01:00:5e:* 的 2,391 個 IP 幀；每封包 µs 幾乎不受影響。和 **ct-1** 是同一件事（G08 的推論：conntrack＋NFQ 時 bridge 複製的廣播／多播幀被 `nf_ct_drop_unconfirmed()` 丟掉）；這組提的另一個候選是 session 之間 bridge 的 multicast snooping 狀態（mdb）不同，沒驗證。Pi 上可在 netns 裡 `bridge -n wgw mdb show`、`cat /sys/class/net/br0/bridge/multicast_snooping`。

### ids-7（小）：§3 的 7.0.10 address-hash 那列混了檔案
- 「5／7／88%、12.9 kpps、46.8%」是 mq1.kvl 第 11 列（wnc-gw、10/27、queue num 0-2）；文字說的 addr1.kvl（直接 NFQ）是 5／7／87%、12.94 kpps、**48.2%**。其他三列和 addr2／sym1／sym2 相符。「symhash +0.7–1.8 µs／封包」：addr1／sym1 沒有 CPU 欄位，用 tcpreplay send_s（各一次）重算 7.0.10 是 +0.5–3.0 µs；sym2 對 addr2 一個 queue 時 +0.9–2.5（send_s）、+1.2–2.3（整台）。結論不變。

### ids-8（README 沒標）：「整台」指標有 ±9 µs 依 scenario 和設定變動的非 Suricata 成分
- 非 Suricata CPU（µs／送出封包）：NFQ workers 17-1 28.2–29.0、39-1 empty 29.5、60-1／1-1／Honeypot-7-1／42-1／39-1 full 35–42.6；NFLOG（全部）36–39；autofp NFQ（全部）36–39。所以 §2 的「整台機器省 4–25 µs」裡 17-1 的 4–6 µs 來自這個沒解釋的 9 µs 低谷（Suricata 執行緒在 17-1 省 14 µs）。輪間不一致：nflog2 NFQ 60-1 full 87.1 對 81.2（非 Suricata 42.6 對 37.7）。NFQ 判決後的轉送算在 worker，所以非 Suricata 部分應該到處都比 NFLOG 低約 8 µs，實際只有 17-1、39-1 empty 是。
- **原因（沒驗證）**：喚醒／IPI 成本在 CPU 之間移動；veth peer 的 softirq 在哪裡跑。
- **實驗**：Pi 約 20 分，trial.sh 加每顆 CPU 的 rq_cpu_time、`/proc/schedstat` 的 ttwu、`/proc/interrupts` 的 IPI，重跑 run_nflog.sh 的 17-1／60-1 × nfq／nflog × 2 輪。
- **影響**：§2 ids 對 ips 整台節省的大小。

### ids-9（方法缺口）：§2 的 NFLOG 節省是對直接 NFQ 量的，不是對 wnc-gw 的 NFQ
- 60-1 整台：直接 NFQ 80–87、wnc-gw NFQ 65.6–68.9（inline2）、NFLOG 56–60 µs，所以對 wnc-gw 只省約 10 µs，不是 25；nflog2 也沒有 wnc-gw ids 模式會有的 conntrack 和 ct mark 規則。Pi 約 30 分：wnc-gw `protection=ids` 對 `ips` 跑 60-1／1-1／17-1、10 kpps（trial.sh 要加 `ids` 設定變體）。

### ids-10（小）：autofp 輪間不一致（nflog2）
- NFQ autofp 60-1 empty：path 72.3 對 57.8 µs、整台 112.7 對 95.1；輪 1 的 empty 還比 full 貴。§4「RX＋TX 43–54 µs」的 54 來自這個離群值，其他格 43.3–48.1。三個執行緒（RX、W、TX）共用兩顆綁定的 CPU（沒驗證）。影響低（反正選了 workers）。

### ids-11（小）：af-packet 在 10 kpps 丟 7.16%（compare2 S_m39 full）
- 200,000 個轉送 185,675 個；compare1 同一格丟 0.125%、m42 full 0.49%。af-packet 的 `processed` 包含 NFQ 看不到的非 IP 幀（Honeypot-7-1、42-1 有 7%），所以 af-packet／NFQ 的比稍微偏低。影響低（af-packet 因為別的原因被排除）。

### ids-12（README 部分有標，解釋和資料矛盾）：plan B 的 conntrack insert_failed（10/28，`~/datasets/throughput/planb/planb.kvl`、decisions.md O14）
- 17-1 在 NFQ：10–120 kpps 每個速率約 24–28%，5 kpps 時 42.7%（5 kpps 永遠是掃描的第一個速率，每次掃描 wnc-gw 重啟）；1-1 不單調（5k 5.6–6.2%、10k 0.1%、40–70k 3–5%、100–120k 0.5–1.2%）；全部信任的 17-1：48%（第一個速率）→ 17% → 5%。輪 1 的 17-1 q1／q2 列 insert_failed = 0 但 pi_in − pi_out = 5.4–5.6 萬（28%），大概是沒記到計數。17-1、60-1、Honeypot-7-1 有 50.0% 相鄰完全重複的幀，1-1 沒有。README 說只在快速重播時發生、是重播假象，但 17-1 對速率是平的、最低速率最高。
- **原因**：17-1 的重複幀在第一份還在 queue 裡時 confirm 衝突（符合，沒驗證）；第一個速率的啟動效應（模式驗證過、機制沒驗證）。（和 cpu4-1 同一個機制。）
- **實驗**：Pi plan B 約 1 小時，速率倒序掃，或 `start` 後先送一個暖身 pcap；去重（`editcap -D`）的 17-1 在 10／40 kpps 重播（planb_run.sh sweep）。

### ids-13：§0 沒寫、但會改變每封包比較的 dataset 性質
17-1、60-1、Honeypot-7-1 有 50% 重複幀；非 IP 幀：Honeypot-4-1 22%、20-1 18%、Honeypot-7-1 7.5%、42-1 7%；3-1 一半 checksum 0（ids-4）、34-1 的分片（ids-3）。summarize.py 的 inline／offline 比分母不同（offline 算全部 20 萬，inline 只算進 queue 的）。memory 說 60-1「98% 是一條 TCP 連線」，其實是 UDP（DECISIONS §0 是對的）。

### 缺少或要重跑的
1. 把 inline2、compare2、mq2、sym2、addr2、trust2 每次 run 的 log 從 Pi（`~/ids_inline/runs/...`）拿到 `~/datasets`：筆電只有 inline1 的，ids-1、ids-5 需要的判決和 conntrack monitor 行都在裡面。
2. wnc-gw 對直接 NFQ 的單變數拆解（ids-1），帶轉送和判決丟包數。
3. compare2 每格只跑一次、只有 5 個 scenario × 2 種規則，重跑 2–3 輪。
4. inline1（7.0.10）約 1.5 輪（42 格裡 23 格 n=1），版本比較建立在它上面。
5. trial.sh 要記 conntrack 統計差、轉送封包、判決丟包，trial 之間 flush conntrack 或隨機順序加間隔。
6. 3-1 修 checksum 後重跑。
7. veth 上 wnc-gw ids 對 ips、10 kpps（ids-9）。
8. §1 的 veth 轉送表（10/24）：腳本不在 repo、沒有原始資料，「3 輪 < 2%」查不了也重跑不了。
9. 沒測的說法：§4「剩一顆核心時 autofp 比較差」（沒找到資料）；「autofp 單 queue 容量」（有寫沒量）；symhash 非 0 的 offset（有寫沒測）。
10. plan B：掃描順序和暖身的控制、去重的 pcap（ids-12）。
11. 實體網卡（plan B）上 wnc-gw 對直接 NFQ：veth 會把測試端的工作算進 worker 的 CPU。

### Pi 上要看的（不用 sudo）
`~/ids_inline/runs/{inline2,compare2,mq2,sym2,addr2,trust2}/*/run.log`（判決 Accepted／Dropped、ConntrackMonitor 的 Dropped／NearlyFull／Evicted、Suricata 的 exception-policy 警告）；`~/ids_inline/results` 對 repo（筆電的 night_20261103 副本和 repo 逐位元組相同）；`/tmp/wncgw/m/suricata-*.yaml` 和 system.dump，確認 make_configs 的 sed 真的對到 8.0.7 的預設 yaml（tmpfs，大概沒了）；nf_conntrack_max、bridge 的 multicast_snooping。nflog1.kvl 的整台欄位已知是錯的（/proc/stat），沒用。

---

## ct mark 信任、純 SYN 清信任、ctnetlink、3d（自動信任、讀 EVE）

從 repo 的 `tests/ids_inline/results/{trust1,trust2,synclear,autotrust_cost,compare1,compare2,inline1,inline2}.kvl`、`tests/eve_output/results/eve_cost_pi.kvl`、`~/datasets/throughput/night_20261103/`、`func_20261104/`、本機 pcap 重算（本機 pcap 和 Pi 上的沒對 sha256）。對得上的：§5 的信任表（5 列、兩個版本）、§6 每條規則的成本（52–159 ns）、§19 的 EVE poll／inotify 表、§19 的節省和檢查數字（固定 7.4 ms、每條 9.4–9.8 µs、85.5 ms／秒、每封包 21.4 µs）、§20 compare 的比值（8.0.7 0.81–1.21、7.0.10 0.975–1.011）、EVE file／unix 的成本（每個事件 103.5／94.7 µs）、allocator 的平均。

### ct-1（README 沒標，新發現）：bridge＋NFQ＋conntrack 時，每條 L2 廣播／多播 IP flow 的第一個封包都到不了 Suricata
- **重算**：S_m1 C1（全部送 queue）：nft 的 `queued` 計數 196,694，Suricata `Treated` 194,303，4 次（2 輪 × 7.0.10、8.0.7）都是，差剛好 2,391；S_m1 剛好有 2,391 個 L2 目的是廣播／多播的 IPv4 封包（`ip and (ether broadcast or ether multicast)`），每個都是自己的 flow（隨機的 239.x）。S_h5 C1 差 8：pcap 有 137 個這種封包、9 條 flow（DHCP 到 255.255.255.255、mDNS、192.168.2.255、IGMP），約每條掉一個。inline2（wnc-gw ips，11/03）S_m1 的 `to_queue` 是 194,303（`/proc/net/netfilter/nfnetlink_queue` 的 `id_sequence + queue_dropped`），所以 kernel 根本沒送進 queue，`loss_pct=0.000` 把它們藏起來了。inline1（10/26，ct mark 之前、沒有 conntrack）196,694 全部送進並處理；C2／C3（在 prerouting 就信任、不進 queue）沒有差：S_m1 C3 treated = queued + l2。
- **原因**：只在 conntrack 開著時，封包在 nft 的 queue 判決和 NFQ 入列之間消失（計數驗證過）。機制（沒驗證，是讀 kernel 的推論）：bridge 為了 flooding 和送本機把廣播／多播幀複製，複本共用同一個還沒 confirm 的 conntrack entry，nfnetlink_queue 的 `nf_ct_drop_unconfirmed()` 就把送 queue 的那份丟掉。封包之後是被丟掉還是照樣轉送沒驗證。
- **實驗**：先 Docker（同機制、筆電 kernel，約 30 分）：bridge 模式 wnc-gw ips，從 cli 送廣播和多播 UDP（類 DHCP 到 255.255.255.255、mDNS），srv 上 tcpdump，前後讀 `nfnetlink_queue` 的 id_sequence，和 ids 模式比（重用 `protection_docker.sh`）。再 Pi：`PCS=S_m1 CFGS=C1 trust_cost.sh` 加 egress 封包計數（約 15 分）。
- **影響**：ips 模式下新的 DHCP／mDNS／SSDP flow 會失去第一個封包或從沒被檢查；NFQ 的 `loss_pct` 和容量數字沒算這些封包。影響 §2、§11（`when_unavailable`／fail-open 都不涵蓋這種情況）。

### ct-2（README 說是雜訊，其實穩定）：44-1 和 Honeypot-5-1 上「全部信任」（C2）比「只轉送」（C0）便宜 4.4–4.9 µs
- S_m44：C0 37.47、37.57、37.53、37.69；C2 33.57、32.87、32.78、32.74。S_h5：C0 36.85、36.86、36.90、38.05；C2 32.91、32.76、33.09、33.02。兩個版本 × 兩輪都不重疊，輪間差 ≤ 1.2 µs；其他 pcap +0.7～+3.5 µs。和實體網卡矛盾：cpu_alloc 實驗 1 的 B0（只有 bridge）9.5 µs、B2（ct mark 信任、S_m60，像 44-1 一樣以 UDP 為主）14.1 µs，信任反而 +4.6 µs。
- **原因**：輪間雜訊、混輪、打錯排除；沒驗證：`/proc/schedstat` 的 rq_cpu_time 不含 CPU idle 時做的 softirq，C0 和 C2 可能把工作在 task 和 idle 之間移動；或 bridge＋br_netfilter 下 conntrack 對少 flow 流量的真實效果。
- **實驗**：Pi veth 約 40 分，`trust_cost.sh` `CFGS="C0 C2"`、`PCS="S_m44 S_h5 S_m1"`、5 輪，加每顆 CPU 的 schedstat 和 `/proc/stat`（經過時間 − idle）交叉比對；可選 C0b = C0＋一條假的 `ct state` 規則（開 conntrack、不設 mark）。
- **影響**：§5「信任的封包和不檢查一樣便宜」，以及所有用 veth 的「信任省 X µs」數字。

### ct-3（README 有標 H5，沒標 1-1）：Honeypot-5-1「信任＋L2」雙峰（67,916 對 26 個封包送 queue）
- C3／C4／C5 的 12 次裡 10 次送了 67,904–67,931 個非 L2 封包（每封包 +14 µs），trust2 r1 C3 和 synclear r1 C3 只送 26 個。pcap 唯一的大 flow（198,880 個封包）只有一個 SYN、一個 SYN-ACK，沒有 FIN／RST。S_m1 C3 也送了 3,002–3,430 個非 L2 封包（C2 是 5），S_m1 有 3,024 個 ICMP error，可能是 SYN 在 NFQ 裡等的時候它們的 RELATED master 不見了（沒標）。
- **原因**：重播壓縮了時間，SYN-ACK 在 queue 裡的 SYN 被 confirm 之前就經過 conntrack（合理，機制沒驗證）；window scaling 遺失讓之後的封包超出 window、變成沒有 ct mark 的 INVALID（假說）。README 引用的 500 pps 那次和「INVALID」的說法不在任何存下來的檔案。
- **實驗**：Pi 約 30 分，`PCS=S_h5 CFGS=C3` 在 10 kpps 和 500 pps 各 5 輪，記 `conntrack -S`（invalid），開 `nf_conntrack_log_invalid`。
- **影響**：§6 的 L2 成本（長連線 +1 µs；1-1 的 +22 µs 因為 ICMP error 多了約 0.7 µs）。也顯示 NFQ 延遲超過封包間隔時，L2 會讓控制封包和信任的資料亂序。

### ct-4（小）：§5／§6 的文字和資料小差異
「長連線控制封包只有 0.01–0.04%」：H5 是 119／199,990 = 0.06%；L2「長連線約 +1 µs」只在 7.0.10 成立（44-1 +0.87、H7 +0.99），8.0.7 是 −0.33～+0.48；synclear.kvl 沒記規則集（§6 說是 empty，和資料相符：39-1 C3 80.2 對 full 96–97，但從檔案追不到）；synclear C5 39-1 的 wall 22.4 對 20.5 秒，500 條規則時沒維持住 10 kpps。kvl 要記 `RULESET`。

### ct-5（總結歸因錯）：§19 conntrack 讀取成本的歸因不對
- bench 的「dump」計時的是 `w.list(0,0)`，也就是 wnc-gw 自己的解析器建 entry 的 Vec，所以 7.10／7.25 µs 已經包含 user space 解析，9.4 − 7.25 = 2.15 µs 只有觀察表。60k 筆的表做過濾的 list：每個不符合的 entry 0.63 µs（60k 筆 37.7 ms），所以 §19 的「固定 7 ms、和 entry 數無關」只在整個表幾乎是空的時候成立。README 的「dump 7.1 對 10/25 UDP 3.2 µs／筆，沒查」還是沒解（10/25 的工具和資料不在筆電）。
- **實驗**：Pi 約 20 分，ctnetlink bench 對 list 用 getrusage 分 user／sys，用 glibc／mimalloc 版，TCP 對 UDP entry。
- **影響**：§19 的 conntrack 讀取成本模型和「6 萬條 flow ≈ 0.57 秒卡住」的估計。

### ct-6（README 部分有標）：自動信任的成本點都只跑一次，有些列沒有腳本，大表的情況是外插的
- 每列 n = 1；`test=wakeups`、`test=ctdump`（每秒 1966 次喚醒、6.6 ms）不是 `autotrust_cost_pi.sh` 產生的，找不到指令或 log；poll 閒置時每秒 4 次喚醒（預期 0.5 秒 poll 的 2 次＋約 1 次基準 = 3，沒解釋）；`check` 最多只能建 20,000 條 flow（server 只丟 dport 20000–39999），6 萬的「0.57 秒」是外插（有標）；flows=10000 報 `conntrack_count=10000`（16 個基本 entry 應該是 10,016，可能 10k 一次爆發在 veth backlog 掉了，沒驗證）；延遲測試鎖相了（送的週期 1 秒、0.1 秒整除 500 ms 的 poll，所以 poll 延遲的 {240}、{49 + k·100} 是假象），隨機到達（0–500 ms）的真實分布沒量；inotify rate=1 有一次 210.7 ms 的離群（p95 2.6 ms）沒解釋。
- **實驗**：Pi 約 1 小時，`autotrust_cost_pi.sh check` 擴到 3 萬／6.5 萬條（加大 port 範圍或用多個目的 IP）、3 輪；用 Poisson 送的時間量延遲；把 wakeups／ctdump 的指令存下來。
- **影響**：§20「讀 conntrack 會卡住事件迴圈」的決定（另開執行緒對 NEW／DESTROY 事件），和被掃描塞滿表時自動信任的成本。

### ct-7（README 沒標）：自動信任的「節省」只算了 Suricata 和 wnc-gw 的 CPU
- Suricata 100.45 → 13.55 ms／秒、wnc-gw 0.487 → 1.861 ms／秒，淨 85.5 ms／秒 = 每封包 21.4 µs；沒算 kernel 的 NFLOG 複製（在送端 context 的 softirq），只跑一次、一種流量（8 條 TCP × 250 msg／秒、1000 B）。真正的節省可能更大。Pi 約 20 分，同樣的測試用整台的 `/proc/schedstat`，加小封包的流量、3 輪。影響「每封包省 21 µs」這個標題數字。

### ct-8（README 有標）：ids 模式的 alert 在信任之後才到（chunk size 是猜的）
- `func_20261104/autotrust_ids.txt`：信任的連線 23626 之後因為 sid 1000202 被撤銷。原因 `toserver-chunk-size` 2560 沒驗證。
- **實驗**：Docker 約 30 分，`protection_docker.sh autotrust` ids 模式：(a) `--set stream.reassembly.toserver-chunk-size=256`、(b) 標記後再送超過 2560 B、(c) 預設，記錄 alert 時間對信任時間；再在 Pi 跑一次。
- **影響**：ids 模式自動信任的安全性：現在被標記的連線可能在 alert 之前就被信任。

### ct-9（README 沒標）：「early」的 SYN 重用讓新連線失敗，「和信任無關」沒測
- skill 的 `decisions.md`（391–392 行）有、DECISIONS §6 沒提；`func_20261104/synreuse_early.txt`：TimeoutError、新連線 0 行、Suricata 以 `ips.drop_reason.stream_error` 丟了 7 個 SYN。「不是信任造成的」沒有對照 run。
- **實驗**：Docker 約 20 分，`synreuse_docker.sh early` 不做 `trust add`；也量預設 established 逾時（不是 5 秒）下，重開機的裝置在 ips 下多久不能用同一個 port 重連。
- **影響**：ips 的可用性；§6 要不要加說明或緩解。

### ct-10（README 部分有標）：EVE 的 flow 事件在 Pi 上約 100 µs（筆電的 14 倍，封包處理只差 9 倍），live 的成本沒量
- none 2.883 秒、regular 13.206、unix 12.332（各 5 次、差 < 1%），每個事件 103.5／94.7 µs；筆電 7 µs。user 時間的 JSON 產生是主因（user 11.26 對 sys 1.9 秒，驗證過）；只有開 flow logger 時才有的 recycler／flow 表效應沒驗證。
- **實驗**：Pi 約 30 分，S_m17 的 live NFQ／NFLOG，eve flow 開對關（trial.sh 兩份 yaml），3 輪。
- **影響**：§20 要不要關 EVE flow 事件；之前 live 的每封包數字可能含這個成本。（和 ids-tp-1、ids5-3 的 flow 清理有關。）

### ct-11（README 有標比值，沒標 533）：compare2，8.0.7 下 wnc-gw 在 S_m60 便宜了約 7 µs，NFQ 直接接沒有
- S_m60 wnc-gw 40.32／42.87（7.0.10）→ 33.49／35.95（8.0.7），現在和 af-packet（33.3／35.1）差不多；NFQ 直接 39.9／42.5 → 41.5／43.9。Somfy full：wnc-gw 57.46 → 67.26，NFQ 57.6 → 55.5。沒標的：compare2 S_m39 full 的 wnc-gw `to_queue` 199,443，nfq 和 wnc-gw empty 是 199,976，有 533 個沒進 queue。
- **原因（沒驗證）**：wnc-gw 強制的設定（midstream、exception policy）；533 個：conntrack 表滿（39-1 到 65,536）加上 full 規則比較慢、NFQ 裡壓著沒 confirm 的 entry（信任 C1 有 conntrack 時一個都沒掉）。
- **實驗**：Pi 約 1.5 小時，`run_compare.sh` `PCS="S_m60 S_somfy02 S_m39"`、3 輪，加一個把 wnc-gw 強制的 `--set` 也給 NFQ 直接接的變體，記 `conntrack -S`。
- **影響**：wnc-gw 本身是增加還是減少每封包成本。

### 缺少或要重跑的
1. ct-1 廣播／多播被丟：先 Docker 再 Pi；也要重查有廣播流量的 pcap 上的所有 NFQ `loss_pct`／容量。
2. ct-2 C0 對 C2，分每顆 CPU，5 輪。
3. trust_cost 系列（§5、§6）只有 2 輪、只有 veth、只有 10 kpps；實體網卡上的信任只在 cpu_alloc 有。
4. H5 在 500 pps 和 INVALID 計數（ct-3）：有引用但沒存。
5. 10/28 的 ctnetlink bench（§7 的 A／A'／B 表、「1,000 筆的表」、untrust_all 636 ms）和 10/25 的 `conntrack -U` 資料，原始輸出不在筆電；bench 預設是 60,000 筆不是 1,000。重跑並存檔。
6. `ctfull_pi.sh`（§5 表滿的說法）沒找到存下來的結果。
7. 自動信任 `check` 超過 2 萬條、隨機到達的延遲、比較小的 `eve_interval` 的成本（「成本沒量」）、wakeups／ctdump 的腳本（ct-6）。
8. live 模式的 EVE 成本（ct-10）。
9. ids alert 延遲的原因（ct-8）和 `min_packets`／`min_age` 的預設值（有標「沒有實驗依據」）。
10. synreuse early 不信任的對照（ct-9）。
11. §15 的「一次讀取 ≈ 340 µs」和 §10 的 segfault 次數：沒存原始資料（§10 說沒留腳本）。

### Pi 上要看的
`~/ids_inline/trust.log` 和 synclear 的 log（規則集、500 pps 的 H5）；`~/ids_inline/runs/compare2/*/run.log`；`~/ctbench/`（10/25 的資料）和 10/28 ctnetlink bench 的完整輸出；ctfull 的輸出、`/home/wnc/eo`（eve_cost 的 suri.txt）；`/home/wnc/ids_throughput/data/pcaps/{S_m1,S_h5}.pcap` 對筆電的 sha256（ct-1 依賴它）；6.18 的 kernel config 和 nfnetlink_queue 的行為。被丟的廣播封包有沒有被轉送、ct-2 的每顆 CPU 拆分，都要新的 run。

---

## cpu_alloc 實驗 1（含 1b、1c、1d）、實驗 2（含 2b）、量法、整體結論

從 `alloc.kvl`（789 行、0 無效）和 log 重算；`tests/cpu_alloc/results/` 和 NAS 副本 sha256 相同。README 表裡每個容量格用 `pcap=` 過濾後都和 `alloc.py cap` 相同（不過濾的話 B1、B3–B9 會混 S_m1 和 S_m17）。問題大多在解讀。

### cpu1-1（README 沒標）：實驗 2／2b 裡吃記憶體的 AI 造成的「Suricata 丟包 %」，大多是收包 CPU 上的網卡丟包，不是 Suricata 的 queue 丟包
- **重算**：那一欄是 `cap_loss_pct`，算全部的 drop。α mem：nfq 6,337／10,274 對 nic 57,048／53,557；δ mem：nfq 約 2.78 萬對 nic 3.0–3.1 萬；α mem duty 25%、50% 的 4 列 nfq_drop 都是 0，損失（0.96–5.8%）全是網卡丟包。收包 CPU 每封包成本（扣掉沒流量時量到的背景）：α（CPU0）none 14.3／15.3 µs、mlp 19.8／20.0、mem duty 25 18.2／19.2、duty 50 21.6／22.8、mem 33.7／30.6（CPU0 飽和，約 107%，是下限）；δ（CPU1）16 → 29。收包路徑變貴（×2.1–2.4）比 worker 還多；duty 25% 時 CPU0 有流量期間平均只約 73% 忙，還是會丟。
- **原因**：記憶體頻寬爭用讓 IRQ CPU 上的 softirq 收包路徑變慢（計數驗證過）；是硬體「missed」（DMA／FIFO）還是 AI 25 ms 工作爆發時 ring 滿，沒驗證（kvl 只存 miss0＋drop0＋drop1 的和）。
- **實驗**：Pi 約 15 分，`alloc_run.sh ai alpha mem 40000` DUTY = 25、50、100，分開存 miss0、drop0、每顆 CPU 的 softirq 計數（`alloc.py` 要保留原始計數欄位），可選每 10 ms 取樣 CPU0。
- **影響**：整體結論「綁核心就夠了嗎」「要依 Suricata 的負載調整 AI」說 AI 要配合 Suricata 節流，資料顯示也要配合收包路徑節流；δ 也避不開。

### cpu1-2（總結算錯）：Suricata worker 的 µs／封包除以全部收到的封包，包含在 NFQ queue 被丟的
- `alloc.py` 的 `sur_w_us_per_pkt` 分母是 `pi_in`。改成 worker 實際處理的封包（README → 修正）：β cpu 26.3／26.4 → **37.2／36.9**（和沒有 AI 的 37 一樣，README 的「26（被搶走時間）」是分母造成的）；β mem 27 → 51.9／45.6；α mem 71 → 74.8／74.6；δ mem 60（+63%）→ 72.1／72.5（+96%），所以 δ 和 α 一樣差，不是比較好；γ cpu 42 → 54.5／50.1；γ mem ×3 49 → 85.7／91.5，是最差的，不是「介於中間」。修正後 duty 系列是 +16%／+32%／+100%；README 自己的 duty 100% +92% 也不成比例（線性是 +64%）。
- 不用新實驗，離線除以 `pi_in − nfq_drop`。影響實驗 2b 的策略比較（δ 看起來比 α 好、γ「介於中間」）。

### cpu1-3（README 有標推測）：SCHED_IDLE（β）下，有流量時 Suricata worker 只拿到 CPU2／3 約 50%
- β cpu worker 5.27 秒、β mem 5.46 秒，需求是 7.44、10.4 秒，流量持續約 5.2 秒 × 2 顆 CPU；兩者都約 0.5 × 5.2 × 2，和需求無關。AI 少掉的剛好是 worker 拿到的（(1.997 − 1.323) × 7.88 = 5.3 秒）；每個處理的封包成本沒變（37.2），不是 cache 被洗掉。
- **原因（沒驗證，但資料很符合群組公平）**：Suricata／wnc-gw 和 burner 從不同的 ssh session 啟動（planb_pi.sh 用 `&` 啟動 wnc-gw、alloc_pi.sh 用 `nohup` 啟動 burner），在 sched autogroup 或 session scope 的 cgroup v2 cpu controller 下，SCHED_IDLE 只在 burner 自己的群組內有效，兩個群組各分每顆 CPU 的 50%。喚醒延遲解釋不了 cpu 和 mem 同樣的上限。
- **實驗**：先做 Pi 唯讀檢查（下面），再讓 burner 和 wnc-gw 在同一個 cgroup／session，或 burner 的 cgroup 設 `cpu.idle=1`，重跑 `ai beta cpu 40000`（約 10 分）。
- **影響**：整體結論「SCHED_IDLE 也不行」可能是啟動方式造成的，不是排程器的性質。

### cpu1-4（總結低估）：「AI 被拖慢」被量測窗稀釋
- 窗 7.8–9 秒、流量只 5 秒。有流量期間的修正：β cpu 34% → 約 53%、β mem 23% → 41%、α mem 13% → 23%、γ cpu 20% → 31%、α mem duty 25／50 13%／15% → 21%／24%。低估約 1.6–1.8 倍。離線修正，或讓 burner 只報 tcpreplay 期間的 ops。（同樣的稀釋：E1-1、cpu14-8。）

### cpu1-5（README 標了推測，歸因沒標）：kernel 沒開 IRQ_TIME_ACCOUNTING，worker CPU 包含 softirq，所以「多開 queue／group 讓 worker 變貴」部分是歸錯
- ips 4q S_m17 @50k：worker 49.3（A0）、50.1（I1），T1（threaded NAPI）只 37.2；整台幾乎一樣（60.9–61.7）。ids R123 @50k 1 → 4 group：worker +13.6（15.6 → 29.2），整台只 +7.5（41.5 → 49.0），非 worker −6.1。ids A0 @30k：worker 幾乎不變（17.8 → 19.0），整台 +4.2、CPU0 25.8 → 27.6。所以真正多的是 kernel 每封包的工作（symhash／vmap），不是 worker 的批次。
- **實驗**：Pi 約 1 小時，ids R123 1–4 group、ips 2–4 queue，worker 綁在 RX／RPS 以外的 CPU（pin_suricata）或用 T1；或用 tracepoint 量每顆 CPU 的 softirq 時間（`alloc_run.sh sweep`）。
- **影響**：所有 worker 和 RX／RPS 共用 CPU 時的 worker µs（γ、R123、A0／I1 的 4 queue）。

### cpu1-6（總結寫錯大小）：每個量測窗的背景約 0.6–0.8 CPU 秒，不是「幾十 ms」
- 沒流量、沒 AI 的窗（實驗 2 ai=none、traffic=none）：6.7 秒內 0.76–0.85 CPU 秒；窗比平常長 7–10 秒的點只多約 0.03 CPU 秒／秒，所以背景是每個窗約 0.6 秒的固定成本（推測是快照本身）＋每次掃描的第一個點。B0 第一個點（50k）在不處理封包的 CPU 上多約 1.1 秒（1.78 對 100k 時 0.68）。對數字的影響：B0@100k 約 +1 µs（≈10%）、B1@40k +3–4.5 µs（6–8%）、B2@50k +1.5 µs。「低速時偏高」大多是這個。
- **實驗**：Pi 約 5 分，什麼都不跑時連續快照，加每次掃描開始前一個 10 秒閒置窗。（G10 的 cpu-bg 從另一組資料得到同樣結論：每點約 1.0–1.5 秒。）

### cpu1-7（總結定義錯）：ids「檢查容量 ≥50／≥60」（A0／I1）用的是送出速率，實際到 Suricata 的少很多
- Suricata 收到、複本不丟的最高速率：S_m17 A0／I1 36.7–41.5 kpps（表寫 ≥50／≥60）；S_m1 A0 34–37、I1 48.5–52.4；R123 的值是真的（50／70／80）。網卡丟包讓到 Suricata 的速率變低（`copies`／`sent` × 速率，驗證過）。改報網卡收到的速率即可；沒有設計列直接依賴它。

### cpu1-8（README 沒標）：輪間不一致和不單調的掃描來自零星的小爆發
- 這些格由 0.10–0.25%、133–507 個封包的爆發決定：B1 I1 r2（507 @60k）、B1 T1 r1（313 @60k）、B2 R1 r2（0.111% @80k，輪 1 是 0.081%）、B5 T1 r2、B6 A0 r1（0.108% @40k）、B3 R123 r1（0.202% @120k）、B9 I1 r2、B4／B5 R123 S_m1 r2（0.111／0.110%）。不單調：B1 T1 r2 40k 0.231%、45–60k 0，容量報 60；B1 R1 r2 55k nfq_drop 2.37%、60k 0，報 60；S_m1 B6 I1 r1 40k 複本丟 2.7%（5,384 個）、50／60k 0。`cap()` 取「沒丟包的最高速率」，實驗 4 之後用的 `capacity()` 取「第一次失敗前的速率」，**兩個定義不一致**。
- **實驗**：Pi 約 1 小時，第 3、4 輪，邊界的點各重複 3 次。
- **影響**：好幾組「輪 1／輪 2」（例如 B1 R1 50／60、B2 R1 80／50）是 0.1% 門檻附近的雜訊，不是真的差別。

### cpu1-9（README 提到階距、結論沒保留）：速率階距誇大了容量的增益
- B2 A0 在 80k 丟 0.565%；收包 CPU 每封包 12.2 µs（A0）、11.6（I1），預測約 80（A0）、86 kpps（I1），不是 50 → 80。B0：CPU0 8.6 µs → 約 115 kpps（A0），R123 約 300+，約 2.6 倍不是 3 倍。
- **實驗**：Pi 約 30 分，B2 A0／I1／T1 60–100k 每 5k 一階，B0 A0／R1 100–200k 每 10k 一階。
- **影響**：「把收包移出 CPU0，單一信任 flow +60%」對 I1／T1 大概只有 +5–10%。（cpu4-3、E1-1 說的 S_m60 在 A0 的丟包下限也有關。）

### cpu1-10（README 有寫，S_m1 數字錯）：啟動後第一次送的判決丟包，以及之後交替的模式
- S_m17 第一次 47.5–48.9%、之後 25.3–28.9%，相符；S_m1 第一次 1 個 queue 29–37%，但 2–4 個 queue 只 14–23%；S_m1 之後 0.7–7.0%（README 寫 4–13%），依送的次數交替：第 2 次 ≈ 4%、第 3 次 ≈ 0.9%、第 4 次 ≈ 5.7%、第 5 次 ≈ 1.0%。實驗 2 的每個點都是第一次送。
- **原因（沒驗證）**：重播之間殘留的 flow 狀態（Suricata flow 表／conntrack）。
- **實驗**：Docker 或 Pi 約 30 分，S_m17／S_m1 對同一個 Suricata 送 5 次，每次比 `ips.drop_reason.*`（`drop_check.sh`、planb_pi.sh 的 stats 複製）。
- **影響**：掃描內速率和送的次數混在一起；實驗 2 的基準是「第一次送」的條件。（G10 的 cpu4-1 也指出這可能是新狀態效應，不是速率效應。）

### cpu1-11（總結標錯）：丟包原因標錯
B0 R1 @200k：short = 0、softnet 11.5 萬；ids R123 S_m17 @120–150k：short = 0、softnet 2–3.4 萬。這些是目標 CPU 上的 RPS backlog drop，因為 rx_dropped 包含 backlog drop 才顯示成「nic_drop」；README 寫「網卡收不完」。影響低。（cap_loss 的重複計算見 cpu13-4。）

### cpu1-12（README 有標推測）：S_m1 ids 在 60k 時網卡丟包，CPU0 沒飽和
- CPU0 的 squeeze 60k 時 330，50k 時已經 46–99 但沒丟；有流量時 CPU0 只約 69% 忙；kvl 分不出是 eth0 還是 eth1 丟的。Pi 約 20 分：B6／B7 R123 S_m1 50–70k 加每張網卡的計數，再加 eth1 也開 RPS。影響整體結論「ids 有 eth1 流量時要另外處理 eth1 的中斷」。

### cpu1-13（README 沒標）：「信任每封包省 41 µs」比的是不同的 pcap
- 檢查的成本來自 S_m17（B1）、信任的來自 S_m60（B2）。實驗 10 的 U1（S_m60 全部檢查、1 queue、I1，`e3.kvl`）@30k 48.1–48.6 µs，對信任 13.9 µs 約省 35 µs（實驗 10 用的是比較新的 wnc-gw）。Pi 約 10 分補：B1 用 S_m60 同樣的速率。影響 edge AI 的空間估計（80% 信任時 2.2 → 0.9 顆核心，是算的不是量的）。

### cpu1-14（小）
實驗 1b「@50k」欄混了速率和輪次（4q A0 60.4 是 @55k 的值，@50k 是 61.0；4q I1 是 61.1 不是 59.8；3q T1 是 59.55 不是 59.9）；品質檢查說 1c＋1d 有 392 個點，kvl 和 log 有 155＋304 = 459 個（都符合 throttled 0x0、1000 MHz、swap 0、PAUSE 0、最高 67.6 °C）；「ips 1 queue S_m1 A0 56.5」標成兩輪平均，其實只有一輪（輪 2 在 30k 掉資料）。

### cpu1-15（無害）
35 個實驗 1 的點窗長了 4–22 秒（大概是沒記錄的快照／ssh 重試，影響 ≤ 1 µs／封包）；exp1d.log 有兩次 `alloc_run.sh: line 163: syntax error`：實驗 1d 跑的時候腳本被改了，錯誤發生在每個 case 結束之後，沒掉資料，但 repo 裡的腳本可能和跑的那份不同。

**已解決**：B0、B1 固定 0.109% 的端到端損失是每次 218 個在 LAN 側兩台主機之間的幀（34:d0:b8:c0:1f:f1 ↔ b8:27:eb:dc:93:d0：136＋82），從 Pi 的同一個 port 送出，bridge 不轉送（`S_m17.pcap` 驗證過）。

### 缺少或要重跑的
1. 實驗 2 多量幾個速率：只在 40k、一個 5 秒的第一次送、只有 S_m17（README 有承認）；mlp 和 mem duty 25 掃 20–60k，看 +15% 在哪裡變成丟包（解讀 1 說了但沒測）。Pi 約 1 小時。
2. 推薦的 ids 配置下的 edge AI：整體結論推薦 ids 用 RPS 到 CPU1–3＋3 個 group，那樣沒有空的核心給 AI，這個組合從沒量過（實驗 2 只有 ips 2 queue）。Pi 約 30 分。
3. 流量從 eth1 進來時的 δ：CPU0 和 AI 共用 USB 網卡的中斷，S_m17 只有 0.2% 在那一側；用 S_m1 或雙向 bulk 重跑。Pi 約 20 分。
4. SCHED_IDLE／cgroup 測試（cpu1-3）和記憶體干擾計數（cpu1-1）。
5. worker 歸因（cpu1-5）：綁 worker 或 T1 重跑（README：「批次變小…沒有量」）。
6. eth1 的 RPS（README：「可能有幫助，沒有量」）。
7. B0、B2 細的速率階距（cpu1-9）；邊界和不單調的格跑第 3、4 輪（cpu1-8）。
8. 每次送的判決丟包模式的原因（cpu1-10）。
9. γ mem ×1 只跑一次（輪 1）。
10. 2 queue 時 S_m60 的檢查成本（cpu1-13）。
11. 這裡量不了的：真的 edge AI 模型；正式設備的 CPU 有沒有 MPAM（README：要查規格）；RT-Gang 10.33× 的文獻數字沒重查。
12. **每個點存每張網卡的計數**（miss0、drop0、drop1）和 softnet 計數：好幾個問題因為只存了加總而無法回答。

### Pi 上要看的（唯讀）
`cat /proc/sys/kernel/sched_autogroup_enabled`；`/sys/fs/cgroup/user.slice/user-1000.slice/cgroup.subtree_control` 和 `/sys/fs/cgroup/cgroup.subtree_control`；`zcat /proc/config.gz | grep -E 'IRQ_TIME_ACCOUNTING|SCHED_AUTOGROUP|FAIR_GROUP_SCHED'`；`/tmp/wncgw/planb/stats-*.log`（11/02–03，/tmp 大概重開機後沒了）；`~/cpu_alloc/alloc_pi.sh`、`~/cpu_alloc/burner` 對 repo 的 sha256；bcmgenet missed／dma-fail 的 ethtool 計數名稱。

---

## cpu_alloc 實驗 3（acct）、4（routed 對 bridge）、5–8（ids 多份複本）、demo 演練紀錄

README 實驗 3、4、5 和 DECISIONS §1（實驗 4 的表）每個數字都和 `~/datasets/throughput/cpu_alloc/{alloc,night1104,diag}.kvl` 相符；repo 的 `tests/cpu_alloc/results/` 和原始檔 sha256 相同；night1104 的 776 個點都符合 throttled 0x0、1000 MHz、swap 0、PAUSE 0（最高 68.1 °C）。問題在解讀，加上幾個沒人標的。

### cpu-bg（總結低估）：「µs／封包（全機）」的背景 CPU 比總結說的大 10–30 倍
- 實驗 2 `traffic=none ai=none` 的 8 個閒置點（wnc-gw ips＋Suricata 在跑、沒流量）用 0.113–0.126 CPU 秒／秒；實驗 4／5 的窗 8–13 秒，每點約 1.0–1.5 秒，每點 20 萬個封包時每個全機 µs／封包多約 5–6 µs（S_m17 @30k：9.6 × 0.12／20 萬 ≈ 5.8 µs），60 萬個時約 1.8 µs。量法說「每點約幾十 ms」。B0（沒有 Suricata）的閒置成本沒量過。
- **影響**：所有百分比（routed −15–20%、複本 +13–22%、acct +0.8–2.1%、−2～−9%）的分母被灌大；兩邊背景相同的話絕對的 µs 差不受影響。每次掃描加一個閒置快照即可修正百分比（Pi 每次約 1 分，`alloc_run.sh ai_only`）。（同結論：cpu1-6。）

### cpu4-1（README 有標，另有兩點沒標）：B7 A0 routed 少送 21–42% 的封包
- **重算**：S_m17 有 99,999 個完全重複的幀（50.00%）；原始錄製的重複間隔中位數 2.15 µs、平均 7.3 µs（README 說約 12 µs，但 tcpreplay `--pps` 會把封包間隔拉成 1／pps = 33–50 µs，所以影響不大）。CPU0 每次 NET_RX softirq 處理 8.25（20k）、12.2（30k）、13.3（40k）個封包，兩份通常落在同一次 poll。「一對只有跨到批次邊界才逃過」的模型預測丟掉 1 − 1/8.25 = 88% 的重複，實際 83,732／99,999 = 84%：定量支持 README 的推測，但不是證明。
- **(a) 沒標：丟包隨速率上升反而下降**：20k 41.9%、30／40／50k 23.3%、24.0%、21.5%，兩輪相同。這是狀態不是速率：`planb_pi.sh stop` 每次掃描最後 `conntrack -F`，只有第一個點從空表開始；之後的點 99.7k 個 tuple 裡約 65.5k 已經有 entry（65,534／65,536），它們的重複不會衝突。30k 的 46,328 次衝突符合「約一半 tuple 是新的 × 92%」。和 ips「第一個點」的效應同一個特徵（B1 47.5–47.9% 對 26–28%），量法的解釋（Suricata 在第一個點的判決丟包）可能也是新狀態效應而不是速率效應。
- **(b) 沒標：每個 S_m17 點 conntrack 表都是滿的**：S_m17 有 99,744 個 tuple，比 nf_conntrack_max 65,536 多，diag 顯示每點 early_drop 3.4–5.3 萬。所以所有 S_m17 的 µs（B1、B7、K*）都包含逐出的工作。只在 routed 顯示過，bridge 應該也一樣。
- **實驗**：Pi 30–45 分。routed A0 重播去重的 S_m17（預期 insert_failed ≈ 0）；原始的同一速率送兩次，每點前有無 `conntrack -F`；nf_conntrack_max = 262144 再跑一次（`alloc_run.sh sweep B7 A0`）。產生 `routed_ct_diag.txt` 的 `ct_diag.sh` 在 scratchpad、不在 repo。
- **影響**：B7 A0 routed 不能比較（已寫）；所有 S_m17 的成本底下有表滿的條件；量法對 ips 第一個點的解釋要查。

### cpu4-2（總結呈現錯）：「veth 35% → 實體 15–20%」比的基準不同，也用錯了 veth 的列
- 35% 是「bridge 比 routed 貴」，15–20% 是「routed 比 bridge 便宜」。實體的 bridge／routed 比：B0 A0 1.24、B0 R123 1.18（100k）／1.19（300k）、B2 A0 1.26。veth 的 bridge＋nft＋conntrack 是 10.7／7.9 = 1.35；B0 沒有 nft 規則，對應的 veth 列是沒有規則的 bridge＋br_netfilter 對 routed，6.9／4.0 = 1.72。絕對差：veth 2.8–2.9 µs，實體 B0 1.95、B2 2.85（B2 和 veth 幾乎一樣）。只影響簡報和 DECISIONS 的措辭；預設模式是依部署考量決定的。

### cpu4-3（README 沒標）：S_m60（B2）在 A0／R123 約 80k 開始丟包，CPU0 沒飽和
- 有流量期間的忙碌比例（busy ÷ (pi_in／rate)）：B2 A0 routed 80k CPU0 70%、丟 0.27%；B2 R123 bridge 80k CPU0 32%、CPU1 70%、丟 0.09–0.11%；e1 的 B0（只有 bridge、沒有 nft）S_m60 A0 80k CPU0 69%、丟 0.086–0.092%。對照：B0 S_m17 A0 routed 150k 99% 忙也不丟。S_m60 A0／R123 每個 80k 的點 CPU0 time_squeeze 52–56，S_m17 每點 0，I1（IRQ 29 在 CPU1）也是 0；I1 下 e1 的 B0、B2 到 120k、80k 都不丟。
- **原因**：(1) USB 網卡 eth1 收 S_m60 的 1%（20 萬個裡 1,947 個，S_m17 只有 188），它的 xhci IRQ 30 固定在 CPU0，可能延遲 eth0 的 NAPI 讓 ring 溢出（沒驗證，和 I1 消除丟包一致）；(2) 丟在 eth1 本身（查不了：`alloc.py` 把 miss0＋drop0＋drop1 加在一起、原始快照沒存）；(3) tcpreplay `--loop` 爆發（削弱：B0 S_m17 也用 `--loop` 卻不丟）；(4) CPU 飽和（排除）。
- **實驗**：Pi 約 45 分，B0／B2 S_m60 A0 60–120k，分開記 miss0、drop0、drop1、IRQ 30（小改 `alloc.py`），再用拿掉 eth1 方向封包的 S_m60 重複（`alloc_run.sh sweep`、`alloc_pi.sh snap`）。
- **影響**：B2 的容量「A0 兩種模式都 50、容量一樣」和 R123「80／50」來自這個丟包下限，不是每封包成本；50 → 80 的 30k 階距分不出兩種模式。實驗 1 的「信任單一 flow 50 → 80」大概也是同一個下限。（和 E1-1、E1-2、cpu1-9 同一個現象。）

### cpu4-4（README 沒標）：B1 A0 @40k 的「−2%」由一個離群值決定
- routed 輪 1 58.30、輪 2 52.10 µs；相鄰速率 52.0（30k）、51.45（45k）。只用輪 2 是 −8%。原因沒驗證（輪 1 的 util1／util3 有爆發）。用中位數或重跑那個點；影響「−2～−9%」的下限。

### cpu4-5（離線驗證過，已解決）：每種模式的基本損失是 pcap 造成的，不是轉送
- bridge 少 S_m17 的 218／20 萬（0.109%）：pcap 剛好有 136＋82 = 218 個在 b827ebdc93d0 和 34d0b8c01ff1 之間的幀，兩台都在 LAN 側，bridge 正確地不從同一個 port 送回去；routed 少 57 個，剛好是 57 個 ARP；S_m60 有 752 個 ARP（0.376%，README 寫 0.38%）。

### cpu3-1：實驗 3 的 acct 差異在量測解析度邊緣
- 18 個值都相符；`busy_s` 以 0.01 秒量化 = 20 萬個封包時 0.05 µs，每點約 ±0.2 µs 誤差；B2 +0.13 µs，範圍重疊（acct=0 16.35–16.55、acct=1 16.55–16.70），B2 分不出和 0 的差別，「≤ 2%」的結論成立。汙染排除：每點後 `planb_pi.sh stop` 會 `conntrack -F`；B1 6 個點都 48.7% 的丟包就是新狀態的特徵；但 flush 是 `2>/dev/null || true`，失敗不會被發現。實驗 3 的絕對值不能和其他實驗比（B2 16.5 對實驗 1／4 約 14.0、B1 60.2 對 56.5），因為每個點都是第一個點、窗比較短；只有實驗 3 內部的差有意義。

### cpu5-1（README 沒標）：bulk_fixed 的比較是在 Suricata 飽和時做的，多的複本減少了 Suricata 的檢查
- Suricata worker 的 µs／封包 × 速率在 10k–80k 每個速率都是 1.00 CPU 秒／秒。20k 時 Suricata 實際檢查的複本比例：K0 A0 40.4%、R123 40.0%；K1 37.7%、37.6%；K2 34.4–36.9%；U2 36.0–36.7%；K2h 38.7–39.8%。
- **原因（沒驗證）**：沒有 IRQ_TIME_ACCOUNTING 時，在 Suricata 核心上送複本的 softirq 時間算到 Suricata 的執行緒；或記憶體頻寬干擾。bulk 的差（+7.8、+12.8、+16.2…）是在 Suricata 工作量不同時量的，大概低估了。
- **實驗**：Pi 約 1 小時，bulk 在 2k／5k／8k（低於飽和）重跑，或把 Suricata 綁在沒有 IRQ／RPS 的核心（`alloc_run.sh exp5` 換速率清單）。
- **影響**：實驗 5 第 1–3 項的 bulk 數字和 DECISIONS §20。

### cpu5-2（README 沒標）：「user space 分發在大封包時比較貴（fanout 又複製兩次）」更適合用 fanout 固定的 polling 成本解釋
- U2 − K2 的每封包 µs 隨速率變小：bulk A0 10k +3.7、20k +3.4、30k +1.5；R123 10k +5.0、20k +3.1、30k +1.3、40k −0.4、50k −0.2、60k +1.7。等於大約固定 37–68 ms／秒，和 fanout 的閒置成本相符（實驗 8 K0g3 對實驗 6 K0g3 約 63 ms／秒；讀取端欄 69–75 ms／秒）。README 提到 70 ms／秒，但沒說它在 U2 的數字裡；每 byte 複製的解釋沒驗證、而且更不符合資料。
- **實驗**：Pi 約 1 小時，bulk 上 U2 對 K2 多掃幾個速率，fanout 改成阻塞式喚醒（或改 poll 間隔）；fanout 的邏輯可以先在 Docker 查。
- **影響**：實驗 5 第 3 項、整體結論「大封包時 kernel 複製比較省」、DECISIONS §20；U2 在小封包的優勢也被低估。

### cpu5-3（小）：「多 2 份讓每個封包貴 13–22%」的 13 重現不出來
K2／K0 和 K2g3／K0g3：15.6%（S_m17 R123）、20.3%（g3）、21.8%（A0）、15.7%、18.2%、18.3%（bulk），範圍 15.6–21.8%；扣掉背景（cpu-bg）約 18–25%。

### cpu5-4（README 有標推測）：R123 下讀取端的時間比整台的差還大
K2 讀取端 9.6 µs 對整台 +6.5 µs，沒驗證。可把 RPS 放 CPU 1–2、讀取端綁 CPU 3，比執行緒 schedstat 和整台差。影響低。

### demo-1（總結過時）：demo README 第 3 步引用了過時的節省數字
`tests/demo/README.md` 第 3 步「Pi 上量過，信任的封包每個省 38–68 µs」：照 11/09 簡報審稿（`slides/20261109_*/驗證報告.md:453`），那是 C2：Suricata NFQUEUE 直接跑、veth、ips、沒有 SYN／FIN／RST 規則，審稿已經把它移到補充；demo 跑的是經過 wnc-gw 的 ids。同一份 README 的「被問到時」給的是每封包 21 µs（§19）。`DOCKER.md:130` 引 §19 給 38–68，但那張表在 DECISIONS §5。

### demo-2：演練紀錄無法查
`demo.sh` 寫 `$D/run.log`、每次覆寫，repo 和 `~/datasets` 都沒有演練的 log，所以 `uninspected_ms` 1092／1284／1295、`startup_ms=41052`、「5 個 alert = offline `suricata -r`」、「封包 60／60、59／59」都無法驗證。repo 的 `tests/demo/pcaps/{muhstik,mirai,somfy}.pcap` 沒有 checksum 是 0 或錯的 IPv4 header，所以不是已經修過，就是不是重播來源（預設是 `~/datasets/throughput/pcaps`），「checksum 0」的發現無法確認。**跨組提醒**：br_netfilter 會默默丟掉 checksum 0 的封包（IP_INHDR）；S_m17、S_m60、bulk_fixed 都是 0 個錯 checksum，實驗 1–5 不受影響，但其他在 Pi 上重播的 IoT-23 切片（偵測的 run、實驗 13 的切片）要查（ids-4 的 3-1 就中了）。

### 缺少或要重跑的
1. 實驗 4 B7 A0 routed：用去重的 S_m17 重跑，才有 ids A0 可用的 routed 對 bridge；加一次 nf_conntrack_max 大於 tuple 數的 run（所有 S_m17 點都是表滿的）。
2. 實驗 4 B2：50 → 80 的階距太粗，50–100k 每 10k 一階、分網卡的 drop 計數重跑（cpu4-3）。
3. ips 第一個點效應：同一個速率跑兩次、順序倒過來，分開「新的 conntrack／Suricata 狀態」和「第一個速率」。
4. 實驗 5 bulk：在 Suricata 飽和以下（≤ 8k）重跑，或 Suricata 放在沒有 IRQ 的核心（cpu5-1）。
5. U2：不用 1 ms polling、多幾個速率重跑；共用 buffer 的變體沒做過（README 有寫）。
6. 完全沒量的：真的處理資料的讀取端（edge AI 或特徵，README 和 todo-multi-copy-ids 已記）；選擇性或抽樣複製；三份額外複本（K3）；routed 模式的複本；A0 的 3 個 group。
7. 實驗 3：只有 A0、bridge、每種工作負載一個速率；沒有 routed、R123、S_m1；B2 的差在解析度極限，要精確的話用更長的窗。
8. 閒置背景：每次掃描加閒置快照（包括沒有 Suricata 的 B0），修正百分比。
9. 原始資料：`alloc.py` 要分開存 miss0、drop0、drop1，並保存原始快照行。
10. demo：下次演練存 run log。

### Pi 上要看的
`~/demo/run/run.log`（演練剩下的）；`/proc/sys/net/netfilter/nf_conntrack_max`、`nf_conntrack_tcp_timeout_syn_sent`、`nf_conntrack_udp_timeout_stream` 的預設；`/home/wnc/ctbench/root/usr/sbin/conntrack` 存在（`planb_pi.sh stop` 的靜默 flush 依賴它）；`/proc/interrupts` 的 IRQ 30（xhci）計數；`~/cpu_alloc/fanout`（poll 迴圈）、遺留的 `ct_diag.sh`。B0 bridge（沒有規則）時 conntrack hook 有沒有啟動沒記錄。

---

## eBPF A1–A3、E1、E2（`tests/ebpf/README.md` 前半、`cpu_alloc` 實驗 9）

原始資料：`~/datasets/throughput/ebpf/cost.kvl`、`run.log`；`~/datasets/throughput/cpu_alloc/e1.kvl`、`e1.log`。README 的表和原始資料都對得上，問題在解讀。A1、A2、E2、verifier 那段筆電上沒有原始輸出，查不了。

### ebpf-A3-1：V0 的「慢慢升」其實是跳階，而且每個版本一起跳
- **重算**：每次減掉自己版本的平均，seq 1–6 都約 −0.85 µs，seq 7 之後 +0.2～+0.8，一次跳約 1.05 µs（20 秒的 run 多約 210 ms，約 10 ms／秒）。V0、V1 同步分三階：輪 1–2 32.7、輪 3–4 33.8、輪 5 34.8。也會往下跳（輪 5 的 V2 從 35.5 掉回 34.26；stats 模式也有 ±1 µs 的跳動）。
- **README 有標**：有，但寫成「慢慢升」，和資料不符。
- **原因**：時脈或 throttling 排除（每次開始都是 1000 MHz，1800 MHz 會快約 45%，不是 3%）；kernel 裡累積（map、JIT）大致排除（會降回來）；沒驗證：背景工作每秒約 10 ms 開開關關（kworker、journald、rpi-swap/zram）、tcpreplay `-T nano` 自己的計時成本變動。
- **實驗**：Pi，約 15 分。只跑 V0 約 20 次，每次記每顆 CPU 的 rq_cpu_time、經過時間 − idle、tcpreplay 自己的 schedstat、整台 `/proc/*/task/*/schedstat` 前後快照，每次之間空 20 秒。看哪個 task 跳了約 200 ms。改 `cost_pi.sh` 的版本清單。

### ebpf-A3-2：整台 CPU 的雜訊比 V2、V3 的差還大，「V3 ≈ 1.0 和 +1.05 一致」是巧合
- **重算（每輪）**：V2 − V0 = 0.54／2.90／1.73／1.65／**−0.55**；V3 − V0 = 0.94／2.08／1.14／0.95／0.17；V3 − V2 平均 −0.20，5 輪裡 3 輪 V3 比 V2 便宜（V3 包含 V2 的計數，程式碼確認過）。輪 5 的 V2 比沒有程式還便宜。V1 − V0 很穩（0.44–0.63），因為每輪 V0、V1 都排在相鄰 2 個位置內，落在同一階。
- **README 有標**：部分（說 V2、V3 小於誤差），但仍把 +1.05 當成印證、把 V1 − V0 說成「量準」。
- **狀態**：真的；README 高估了精度。bpf_stats 的 +47、+449 ns 不受影響（但 stats 輪 1 和輪 2–3 不同：只用輪 2–3 是 +39、+475 ns）。
- **實驗**：Pi，20–30 分。`cost_pi.sh cpu` 10–15 輪，版本交錯（每個版本旁邊都有一個 V0），同時用經過時間 − idle 交叉比對（`cost_pi.sh` 只用 rq_cpu_time，`alloc_pi.sh` 註記它會漏掉 idle 時處理的 IRQ）。
- **影響**：「進 TCX 約 0.5 µs」「wnc-gw 程式約 0.57 µs」只靠 5 對剛好相鄰的數字。另外實驗 14 量到 ctmark 時核心程式 bridge +1 µs、routed +0.3 µs，和 A3 的 0.57（veth、10 kpps）對不上。

### ebpf-E1-1：A0 在 80 kpps 丟包，README 引用的 CPU0 使用率被稀釋了
- **重算**：使用率是用兩次快照之間的時間算的，裡面包含 `sleep 2`＋ssh 約 3 秒沒有流量。80k 時有流量的 5 秒只佔 63%。換算成有流量時的 CPU0：F2 約 51%（丟 0.36–0.38%）、B0 約 67%（0.09%）、**B2 約 94–96%（0.54%）**。這個換算在每個已經飽和的點都得到 100–105%，所以是對的。
- **README 有標**：有，但「CPU0 平均只用了 33–60%」是稀釋後的數字。B2 的丟包其實是 CPU0 快滿了。
- **原因**：F2、B0 不是 CPU 不夠（排除）；沒驗證但具體的候選：WAN 是 USB 網卡（eth1.20），它的 xhci IRQ 固定在 CPU0，A0 時 USB 的收送完成和 eth0 的 IRQ 29 擠在 CPU0；I1 時沒有。哪張網卡丟的查不了：`alloc.py` 把 miss0＋drop0＋drop1 加成 nic_drop，原始快照沒留。
- **實驗**：Pi＋筆電，約 30 分。先改 `alloc.py`（或保留快照），分開記 miss0、drop0、drop1、xhci IRQ、每顆 CPU 的 NET_TX；`alloc_run.sh sweep F2|B0 A0 S_m60 <輪> 60000 70000 80000 90000 100000`；可加只從 eth0 單向送的對照，排除 USB 收包。
- **影響**：A0 的容量列（80／50／50）分不出三種工作負載；選 TC fast path 靠的是 I1 和每封包 CPU，不受影響。

### ebpf-E1-2（README 沒標）：A0 時 F2 的丟包隨速率增加，CPU0 還有餘裕，而且比 B0 丟得多
- **重算**（括號是有流量時的 CPU0）：F2 80k 0.36–0.38%（51%）、100k 0.70–0.73%（62%）、120k 1.07–1.13%（73%）、150k 1.66–1.67%（89%）；B0 80k 0.09%（67%）、100k 0.45%（84%）、120k 0.74–0.81%（97%）、150k 13%（飽和）。F2 每個封包的 CPU0 少約 25%，卻多丟 2–4 倍；丟包都在 rx_packets 之前（short ≈ nic_drop）。I1 時 F2 到 150k 都不丟。兩輪差不到 0.06 個百分點。
- **原因（都沒驗證）**：`bpf_redirect` 讓 eth0 的 NAPI poll 變短、和 CPU0 上 USB 的 TX／xhci 工作交錯的方式不同；redirect 到 eth1.20（usbnet 上的 VLAN）時在 eth0 的 softirq 裡被 TX backpressure 卡住。
- **實驗**：和 E1-1 一起；100k 時 F2 對 B0 記 `/proc/softirqs` 每顆 CPU 的 NET_RX／NET_TX（或短時間 `perf record -C0`，Pi 的 perf_event_paranoid=4 要先調）。Pi，約 30 分。
- **影響**：中斷和 USB 網卡在同一顆 CPU 時，fast path 會穩定丟 0.4–1.7%。和 Pi（或任何 WAN 是 USB 網卡的機器）預設放置有關。

### ebpf-E1-3（README 沒標，小）：F2 的 TCP flow 大多在第一個 SYN 就失去 TC 信任
- **重算**：`e1.log` 每次 F2 掃描後都是 `flows=102`、`trust_entries=16`。放了 204 筆（102 條 × 2 方向），剩 16 筆，94 條被 V4 的純 SYN 路徑刪掉。
- **README**：說沒 redirect 的 1.1–1.4% 是「TCP 控制封包等」，其實是那些 TCP flow 的全部封包（退回 B2 的 ct mark）。
- **影響**：E1 量的是一條大 UDP flow 的好處；信任的 TCP flow 在 E1 沒有涵蓋（之後 wnc-gw 本身在實驗 13 的 `.fp`、實驗 10／12 的 T1k 有量到）。

### ebpf-E1-4（README 沒標，小）：「低速率時整台比較高是固定背景」的解釋不完整
- **重算**：最忙那顆 CPU 自己的每封包成本也隨速率下降（B0 A0 9.8 → 8.6 → 8.5 µs；B0 I1 8.9–9.4 → 8.1 → 7.8）。B0 在 50k 時其他 CPU 多了 0.05–0.06 秒／秒（B2、F2 沒有）。用「固定背景＋每封包」擬合 B0 I1 得到背景 0.365 秒／秒，但沒流量的 CPU 只量到 0.10–0.16，而且模型把 100k／120k 低估 10–15%。
- **原因（沒驗證）**：NAPI 的批次；B0 開始時 `pkill -INT wnc-gw`，前一個 Suricata 可能還在結束、壓到第一個點。
- **實驗**：Pi，約 10 分。B0 第一個點前等 30 秒，或 50k 重複兩次（`alloc_run.sh sweep B0 I1 S_m60`）。結論「只比同一個速率」不變。

### ebpf-E1-5（小）：收到但沒轉送的封包隨 loop 數增加
- B0 的 pi_in − pi_out ≈ 0；B2、F2 每個點 131–441，loop 越多越多（loop 2 約 150，loop 4–7 約 530–670）；F2 A0 輪 2 在 80／100／120k 是 645／812／609，輪 1 是 178／162／222。可能是 Suricata 在 ips 對重送的 TCP 判決丟掉（`cpu_alloc/README.md` 說 loss_pct 包含這些），Suricata 的 stats 沒存，查不了。不影響 cap_loss 和容量。

### 缺少或要重跑的
1. A3 在 Pi 上 10–15 輪交錯、加經過時間 − idle 和每個 task 的 schedstat（A3-1／2），約 30 分。
2. A3 在實體網卡上量核心程式 V1／V2（I1、50–100k），對上實驗 14 的 bridge +1、routed +0.3 µs，約 30 分。
3. A3 的 V3 用有資料的 map（README 說「C 要再量」），範圍內沒找到後來有量。
4. E1 的 A0：60–100k 細的速率點、丟包分網卡、xhci IRQ、單向對照（E1-1／2），30–45 分。
5. E1 很多條信任 flow（README 說「要另外量」）：wnc-gw 本身在實驗 10／12 的 T1k 有，V4 對 ct mark 的比較沒有。
6. E1 的信任 TCP flow：用沒有 SYN 的 `.fp` 式 pcap（E1-3）。
7. E2：沒有原始輸出，要重跑並存檔（Pi 約 5 分）；3 萬筆只跑一次，要 3 次；加 `BPF_MAP_UPDATE_BATCH`（ctnetlink 批次 2.4 µs 比 map 不批次 2.8 µs 還便宜，「map 比較便宜」只在不批次時成立）；加接近滿的 map（6 萬／65,536），對齊 ctnetlink 14.5 µs 的條件。
8. E1 兩輪在同一次開機、17 分鐘內；實驗 14 發現不同天會漂移，要換一天再跑。

### Pi 上要看的（這次 Pi 關機）
`~/ebpf/results/cost.kvl` 的 sha256；E2 的 `ebpf-bench mapbench` 輸出或 shell history；`core_pi.sh` 的輸出（A1、A2）；11/14 A3 期間的 `journalctl`（找每秒約 10 ms 的週期工作）；`~/cpu_alloc/S_m60.flows` 的協定組成；`/proc/interrupts` 裡 xhci 的 IRQ 編號。E1 的原始快照沒留，丟包無法分網卡；A3 沒記溫度。

---

## cpu_alloc 實驗 10–12（wnc-gw 的 TC fast path：bridge 對 routed、routed 的送法、下一跳）

從 `e3／e4／e5(+_try).kvl`、`e1.kvl` 重算，加上對 `~/datasets/throughput/pcaps/S_m60.pcap` 的 Python 模擬，以及 4083a14／dd8ed62（11/14 的版本）的 bench 和 wnc-gw eBPF 原始碼。表和容量都和原始資料對得上（±0.01）；231 個點都是 throttled 0x0、1000 MHz、swap 0、PAUSE 0、59.9–70.1 °C。routed 的 loss_pct 剛好 0.376% 是 ARP（752／200,000 幀，實驗 4 解釋過）。util1 在飽和時停在約 67%，不是 CPU1 的上限，而是忙碌時間除以整個 `dt_s`、流量只佔 0.64–0.65。

### rt-1（README 有標）：wnc-gw 比「同樣送法」的 bench 每個封包貴 0.3–0.6 µs，大部分是兩邊條件不同
- **重算**：exp11 routed T1 − F5n：0.50／0.51／0.58／0.64／0.43 µs（50／80／100／120／150k）；exp12 T1 routed（帶下一跳）− F5h：0.38／0.48／0.39／0.37／0.36；bridge T1 − F2（I1）：0.18／0.20／0.25／0.28／0.28（README 的「約 0.3」高估了低速率）。
- **原因**：
  1. **驗證過（程式碼＋pcap 模擬＋計數）：bench v5 遇到純 SYN 不刪信任，wnc-gw 和 v4 會刪**。`routed_path`（`tests/ebpf/bench/ebpf/src/main.rs`）只在 SYN／FIN／RST 時回傳 None，沒有 `TRUST.remove`；README 說 v5 是「v4 的 routed 版」，掩蓋了這點。S_m60 重送時：v5 有 99.33% 走 fast path（和 README 的 98.9–99.3% 一致），wnc-gw／v4 穩定時 98.54%（和 e1.log 量到的 F2 98.57–98.88% 一致），所以 T1 每一輪多送 **1,582 個封包（0.79%）** 進 netfilter 和 Suricata。Suricata worker 的 CPU 也對得上：T1 0.29–0.47 對 F5n 0.09–0.16 µs／封包，T1 0.28–0.36 對 F5h 0.09–0.12；差約 0.2 µs ÷ 每個檢查封包約 31 µs ≈ 多檢查 0.65%。估計整台約 0.25–0.3 µs，解釋 exp11 差距的一半、exp12 的約 70%。
  2. **bridge 驗證過：F2 的基準不同**。F2 = B2＋bench，它沒走 fast path 的約 1.1% IP 封包是 ct mark 信任、不進 Suricata；T1 = U1＋信任，那些封包會被檢查。Δsur_w 約 0.19，預測約 0.24 µs，大約就是 bridge 的整個差距。
  3. **沒驗證**：routed 剩下的 0.1–0.35 µs。候選：wnc-gw 程式每個封包多做的事（routed 時查兩次 CONFIG、generation 檢查、比較大的 FlowStats）；我的估計誤差。不是固定背景成本（差距不隨速率變小）。202 筆時 wnc-gw user space 的成本應該很小（照實驗 13 的 8,360 條 130 ms／秒比例約 1.6 ms／秒），沒量。
  4. **查不了**：哪一條 flow `trust add` 失敗（「1 條 TCP 在暖身時已經結束」）。exp10–12 的掃描輸出沒存，沒有 e3／e4／e5.log。
- **實驗**：Pi，routed、I1、2 輪，約 1–1.5 小時。條件一致地比：(a) T1 對 F5h 用 `X_udp1000`（只有 UDP，SYN 規則無關）；(b) 可選：會刪信任的 v5 跑 S_m60。每個點記 `bpftool prog show` 的 run_time_ns／run_cnt（`kernel.bpf_stats_enabled=1`，像 A3 的 `cost_pi.sh`）、wnc-gw 自己的 schedstat（`trust_diag_gwcpu.sh`／`core_counters.sh`）、`trust_flows` 的輸出、wnc-gw 的 COUNTERS。重用 `alloc_run.sh sweep`、`alloc_pi.sh fastpath_start`（`pi_start F5*` 寫死 S_m60.flows，要改成 `$WARM_PC.flows`）。
- **影響**：exp11 的「帶下一跳的 routed（7.91）和 bridge fast path（7.80）差不多」是拿不刪信任的 bench 比會刪的 wnc-gw；條件一致的答案是 exp12：8.28 對 7.79，差 0.5 µs。三種送法的排名仍然有效（都是 v5、規則相同），下一跳的決定 exp12 有確認。

### rt-2（總結寫錯）：exp10 說 T1 bridge 和 E1 F2 一致（「9.01 對 F2 9.02」），但 9.02 是 A0 的數字
- e1.kvl：F2 在 **A0** 50k 兩輪都是 9.02；在 **I1** 50k 是 8.80／8.87（平均 8.84）。T1 是在 I1 跑的，所以 T1 − F2 = +0.18（50k）、+0.20（80k，F2 8.53 這個數字正確）。也和 exp11 自己寫的「bridge 時 exp10 的 T1 對 E1 的 F2 也貴約 0.3 µs」矛盾。比較還跨了基準（rt-1 原因 2）。改文字即可。

### rt-3（README 沒標）：T1 端到端丟 0.6–0.8%，bench 和 T1k 約 0（不算在 cap_loss 裡）
- **重算**：T1 bridge 0.62–0.67%（每輪約 1,250–1,340 個，exp10、exp12 都是）；T1 routed 扣掉 ARP 0.376% 後 exp10 0.61–0.66%、exp11 0.61–0.66%、**exp12 0.76–0.79%**；F5n／h／f 不含 ARP 0.02–0.08%；T1k 兩種模式 0.000%；F2 0.04–0.10%。
- **原因**：最可能（沒驗證）：純 SYN 刪掉信任之後，重送 flow 的 TCP 封包被 Suricata（ips）判決丟掉；exp12 的 0.77% 接近每輪 1,582 個這種封包（0.79%）。排除：fast path 本身丟包（T1k 是 0）、nft 丟 `ct state invalid`（程式裡沒有這條規則）。沒驗證：routed 的 exp12 為什麼比 exp10 多丟 0.14%，bridge 卻沒變。
- **實驗**：Pi 約 20 分。T1 在 bridge 和 routed、S_m60、80k 各跑一個點，同時收 Suricata 的 `ips.drop_reason.*`（`drop_check.sh`）。
- **影響**：µs／封包的數字都不受影響。但在這種重送下，wnc-gw ips 會丟掉信任為主的流量約 0.6%，routed 帶下一跳又多一點；只透過 cap_loss（排除了這部分）影響 exp12「T1 routed 180k 丟 0.13–0.18%」的容量解讀。

### rt-4（README 沒標）：「1,000 條信任 flow… map 2,000 筆時看不出查表變貴」有混雜因素
- **重算**：T1 − T1k bridge 0.19–0.22 µs（exp10）、0.19–0.31（exp12）。但 T1 每輪送 2,176 個 IP 封包（1.09%）給 Suricata（sur_w 0.31），T1k 一個都沒有（sur_w 0.00），光這個就預測 T1 貴約 0.35–0.45 µs。封包大小相近（S_m60 平均 60.6 bytes、X_udp1000 60 bytes）。修正後 T1k 的 fast path 每個封包可能貴約 0.1–0.2 µs（沒驗證：2,000 筆輪流查 cache miss 比較多，或估計誤差）。
- **實驗**：Pi 約 1 小時。用 `make_flows_pcap.py` 做 `X_udp1`、`X_udp1000`、`X_udp16000`，T1k 式的 wnc-gw（或 bench v4）在 I1、80–150k 跑 2 輪，開 bpf_stats。
- **影響**：trust map 的擴展性（TRUST 上限 32,768 筆，實驗 13 有到 8,360 條）。

### rt-5（文件部分過時）：帶下一跳之後，routed 的 fast path 仍比 kernel 單純 routing 貴
- **重算**：120k 時 T1k routed 帶下一跳 8.29 µs，對 routed B0（沒有 wnc-gw）7.37、F5h 7.91，仍比單純 routing 高 0.5–0.9 µs；bridge 的 fast path 比 bridge B0 低 1.4 µs。帶下一跳之後 bridge − routed 剩 0.37–0.69 µs，TTL／checksum 和 neighbor 輸出各佔多少沒量。§17 的 C3 段和 exp10 的文字還寫著「可改成 map 記下一跳 MAC＋bpf_redirect（沒試）」，但後面一段和 exp11 已經說排除了。
- **實驗**：Pi routed 約 40 分。bench v5 拿掉 TTL／checksum 寫入的變體（只量成本，不是正確的轉送），重用 `alloc_run.sh exp11`。
- **影響**：bridge 對 routed 的交叉點；87% 的門檻建立在只量過端到端的 0.5 µs 差上。

### 缺少或要重跑的
1. rt-1 在條件一致下重跑（只有 UDP 的 pcap 和／或會刪信任的 v5），加 bpf_stats 和 wnc-gw 的 schedstat。
2. exp10–12 沒存掃描的 stdout：`trust_flows` 結果（哪條成功、哪條失敗）、wnc-gw 的 fast path 計數、bench 的命中數都沒了。之後的掃描要像 e1.log 一樣存 .log。
3. map 大小的擴展性：1／1,000／16,000 條（rt-4）。
4. 只有 I1、只有 S_m60 和一個合成 pcap、2 輪；wnc-gw fast path 從沒在 A0、R123 量過；E1 說的「很多條信任 flow 在 RPS 下要另外量」。
5. 70%／87% 的交叉點是從 U1（10–30k）和 T1（50–150k）外插的，沒在同一個速率、混合信任比例下量過（實驗 13 的真實切片部分支持：S_m60 T bridge 8.8 對 routed 9.2 @50k）。
6. §17 標了沒量的：大路由表、很多目的地、頻繁改路由時的成本（「之後做」）；Pi 上 generic XDP 對 TC（「沒有在 Pi 上量過」）；支援的硬體上 native XDP 對 TC。
7. routed fast path 成本拆解（rt-5）；T1 的 Suricata drop 原因（rt-3）。
8. Docker routed testbed 沒測 IPv6（「gw 不轉送 IPv6」）。

### Pi 上要看的
`~/cpu_alloc/S_m60.flows` 的數量和順序；`~/cpu_alloc/ebpf-bench` 的 sha256 對 4083a14 編出來的，確認跑的是沒刪 SYN 的 v5；`/dev/shm/fastpath.out` 最後的命中數；`/tmp/wncgw/planb/*.log`、`/tmp/wncgw/`（exp10 的 `trust add` 失敗）；11/14 20:00–22:10 的 journalctl；`/var/log/wnc-gw/suricata` 的 stats（tmpfs，重開機後大概沒了）。wnc-gw 程式和 bench v5 每個封包的執行時間從沒記錄。

---

## trust_sim（四個 dataset 的信任模擬）

沒有重跑模擬。單元測試 37／37 通過；`results/` 和 `summarize.py ~/datasets/trust_sim2` 重新產生的逐位元組相同（只有 `idle_resumed_top_ports` 同分時的順序不同，無害）；344 個檔的前 25 欄在 trust_sim 和 trust_sim2 完全相同；README 的表和 summary.tsv 一致；封包總數和 detection README 一致；alert 對齊的計數全部 0；conntrack 峰值的說法也對。另外寫了一個連結 trust_sim library 的合成時間軸程式（scratchpad `anomaly/G13/synth/`）。

### ts-1（README 沒標）：沒有任何閒置清除的檔，TC 的 fast path 也比 ct mark 低（IoT-23 20-1：−3.0 個百分點）
- **重算**：20-1 ct mark 34,939 個 fast 封包、158 次信任；TC 33,442、97 次，`idle_ended`=0、`idle_resumed`=0。同樣情況（沒有閒置清除，TC 卻信任得比較少）：IoT-23 7-1（−38 次、−973 個）、36-1（−14、−309），CIC-IDS2017 五天每天少 33–43 次（約 530–770 個）。README 把 ct mark 和 TC 的差全部歸給閒置清除。
- **原因**：**驗證過（20-1、合成測試 D）**：週期性的 UDP flow 在 TC 下失去信任後再也拿不回來。那條是 NTP 192.168.100.103:123 ↔ 217.30.75.147:123：一開始每 2 秒一陣，之後每 64–68 秒一對請求／回覆（回覆在幾 ms 內）。ct mark 時每個封包都刷新 conntrack，entry 保持 120 秒，每次 TTL 到期後又被信任；TC 時 fast path 的封包跳過 conntrack，entry 在信任後約 120 秒消失，TTL 到期後每個新 entry 2 秒內就看到回覆、維持 30 秒的逾時，下一對 65 秒後才來時已經消失，永遠到不了每個方向 10 個封包。合成 D：ct mark 14 次信任、354 個 fast 封包；TC 1 次、26 個，idle_ended=0。數字對得上：TC 的 97 次 ≈ 兩條 TCP 443 flow 自己的 TTL 循環，ct mark 多的 61 次對上多的 1,497 個封包。真的 gateway 應該也一樣（TC 也跳過 conntrack），沒在真的 kernel 上驗證。7-1、36-1、CIC-IDS2017 是不是同一個機制沒驗證（pcap 在 NAS）。
- **實驗**：筆電不到 10 分：trust_sim 加每個 key 的信任 log，跑 20-1（本機）、7-1、36-1、一天 CIC-IDS2017。Docker 約 40 分：讓一個類似 NTP、每 65 秒一次的 UDP 交換經過 tc backend 的 wnc-gw，看 `conntrack -L` 和 trust map（`fastpath_docker.sh` 或 `core_pi.sh auto`）。
- **影響**：「搬到 TC 比例不變」的說法；IoT 的心跳流量（30–120 秒週期）正是 gateway 的目標，在 TC backend 下可能只被信任一次就再也沒有。和計時器對齊的待辦（trust-timeout-alignment）有關。

### ts-2（README 沒標）：344 個檔裡有 208 個，TC 的 fast path 反而比 ct mark 高
- **重算**：206 個 CICIoT2023 檔和 2 個 IoT-23 檔（48-1、H5-1）TC 比較多；分組來看 CICIoT DDoS +94、DoS +1,189、Mirai +116、Web +1（DoS 的 bytes 2.391% 對 2.387%）；單檔最多 DDoS-UDP_Fragmentation8 +2,257、DoS-TCP_Flood +1,055、DDoS-TCP_Flood9 +971。README 說 TC「大多稍低」。
- **原因**：**驗證過（合成 B、F）**：TC 的信任在 FIN、RST 之後還在。gw-ebpf（和模擬）只在純 SYN 時刪 trust map；ct mark 的 mark 跟著 conntrack entry 消失（RST 後 10 秒、FIN 後 120 秒）。RST 後 30 秒的資料：ct mark 170 個 fast 對 TC 570；FIN 後 150 秒：170 對 270。排除：閒置清除每 10 秒的粒度讓 121–129 秒的 UDP 空檔活下來（合成 E：三種都被清掉、兩版一樣）。沒驗證：UDP 為名的檔的增益也來自這個（可能是裡面的背景 TCP）。
- **實驗**：和 ts-1 一起的逐 key 重跑；Docker 10 分：信任一條連線、送 RST、再送資料，看 trust map 的封包計數是不是繼續增加。
- **影響**：README 的方向敘述逐檔來看是錯的。**安全**：TC 下已經關閉的 5-tuple 上的非 SYN 封包，在 600 秒閒置清除或 TTL 之前都會繞過 Suricata；README 沒討論，DECISIONS §17 只提到信任在 UDP 逾時或新 entry 時保留。

### ts-3（解讀錯誤）：`idle_resumed_packets`（「因此多送檢查的封包」）高估了閒置清除的代價
- **重算**（resumed 對 ct mark − TC 的實際差）：CIC-IDS2017 10,581 對 3,090；CIC-DDoS2019 17,744 對 0（兩個檔都一樣）；CICIoT Spoofing 110,168（2.25%）對 6,346（0.13 個百分點）；Recon 145,878（2.08%）對 16,464（0.23）；Benign 13,322 對 10,476。IoT-23 的總數剛好對上（3,433 對 3,402），但差最多的檔（20-1、7-1、36-1）resumed 是 0，是巧合。README 說這一欄「解釋」了比例差不到 0.5 個百分點，還說 Spoofing、Recon 最高；11/23 的簡報也有同一張表。
- **原因（讀程式碼＋合成 C 驗證過）**：計數從恢復一直算到再次被信任或看到純 SYN，包含原本 TTL 到期之後的封包（ct mark 也會檢查）、以及 conntrack entry 在 ct mark 下也會過期的 UDP flow（空檔 > 120 秒）。合成 C（UDP、130 秒空檔）：TC 算了 1,390 個 resumed，但兩版的 fast 封包都是 1,320。CIC-DDoS2019 的 23 條 port 53 flow 也是：ct mark 下代價相同。
- **實驗**：筆電加一個計數「恢復時 agent 還是 Trusted、而且 ct mark 的 entry 還會有 mark」，重跑本機檔和 CICIoT Benign、Spoofing、Recon（NAS 約 12 GB、經 Wi-Fi 約 10 分）。
- **影響**：簡報和 README 對閒置清除代價的說法；閒置清除對 TTL 的待決選擇。

### ts-4（總結寫錯）：「被閒置清除的連線，99% 以上之後不再有流量」只在 2 個 dataset 成立
- 從沒回來的比例：CIC-IDS2017 99.86%、CIC-DDoS2019 99.57%、IoT-23 98.6%（27／1,950）、**CICIoT2023 90.2%**（7,541／76,844；Spoofing 57%、Recon 67%、Web 45%、BruteForce 84%）。README 的例子（CIC-IDS2017）對，一般化的說法不對；README 和簡報要改措辭。

### ts-5（README 部分有標）：CICIoT2023 單一檔的時間戳跨了最多 91 天
- `duration_s`：29 個檔跨超過 1 天，最大 DDoS-SYN_Flood14 7,866,164 秒、DDoS-UDP_Flood19 7,427,014、DDoS-ICMP_Flood25 6,649,976；README 只提 Flood7 的 253,536 秒。每次跳躍 conntrack、信任、alert 都會過期，這些檔的信任數略低。是幾個時間戳錯的封包還是倒退跳躍，用 last − first 分不出（沒驗證）。筆電從 NAS 串流掃這 29 個檔的時間戳（最大／最小、超過 1 小時的跳躍次數）。影響低（CICIoT DDoS 的比例本來就 < 0.5%）。

### ts-6（引用，屬於實驗 13）
routed I23_Benign_Final TC 貴 2.3 µs，見 cpu14-1。README 推算的節省（CIC-IDS2017 43.1% × −4.5 ≈ −1.9 µs、CICIoT Benign 55.5% × −3.9 ≈ −2.2）算術正確，但假設每個 dataset 一個 20 萬封包的切片有代表性（沒驗證），而且 U 已知不可靠。

### 小的
- ct mark 的 `peak_trusted` 永遠是 0，因為沒算，沒寫在文件裡。
- `refused` 數的是拒絕的事件（tracked 的 entry 會重建），不是連線數；README 寫「487,051 條連線」。

### 缺少或要重跑的
1. **模擬從沒和真的 wnc-gw 對照過**：同樣的流量下，模擬的 fast path 數和 wnc-gw 的 TC map 統計或 nft 計數比較。用 Docker 或 Pi 以兩種 backend 重播實驗 13 的 7 個切片，再用重播後的時間戳跑 trust_sim（tcpreplay 會改時間）。Docker 約 1 小時。
2. 逐 key 的重跑，把 ct mark − TC 的差拆成三個機制（閒置清除／TC 下 UDP 的 conntrack 過期／信任活過 FIN、RST）。筆電不到 30 分。涵蓋 ts-1、2、3。
3. 在真的 kernel 上確認 ts-1（週期 UDP 不再被信任）和 ts-2（信任活過 RST／FIN）。Docker 再 Pi，約 1 小時。
4. 只模擬了預設政策（10 個封包、5 秒、900 秒 TTL），沒有敏感度掃描（「用信任省資源」的研究方向會需要）。筆電，CICIoT 受 NAS 限制，四個 dataset 約 3–4 小時。
5. README 承認沒模擬的：conntrack 表滿（65,536）或 trust map 滿（32,768；TC 的 entry 在 FIN 後最多留 600 秒，會讓 `peak_trusted` 偏高，最大 17,718 在 DoS-UDP_Flood4）；ids 模式的 EVE 延遲；kernel TCP 關閉子狀態的逾時（近似成一個 120 秒）。
6. 漏掉的 alert 的 SID（Win32 reverse shell、cmd.exe banner、BeEF 等）沒用其他政策（更大的 min_age、payload bytes 門檻）重新檢查。

### 查不了的
IoT-23 7-1、36-1 和 CICIoT 的 pcap 只在 NAS 或 tar 裡，ts-1 的機制只在 20-1 確認。速度的說法（5.4 秒、0.71 M 封包／秒、272 秒）沒重新計時。這組是離線模擬，Pi 上沒有資料。

---

## cpu_alloc 實驗 13（U／C／T，7 個切片）

從 `trust.kvl`（1,003 行、0 無效、168 次掃描）、probe／top／run log、`~/datasets/throughput/planb/trust/` 的切片 pcap 重算；`alloc.py trust … 20 50 80` 重現了 README 50 kpps CPU 表和容量表的每一格。

### cpu13-1（README 有標，位置寫錯）：routed I23_Benign_Final 的 T 比 C 貴
- **重算**：T − C 在 20k +12.7／+13.0、50k +2.3／+2.4 µs（確認）。新的：routed T − bridge T 的**絕對 CPU 不隨速率變**（20k +0.135 顆核心、50k +0.123），幾乎全是 task 時間（schedstat rq：+0.14、+0.15）；在 NET_RX = 0 的 CPU2／CPU3 上（20k 時 CPU2＋3：routed T 23.8%、bridge T 14.0%、C 約 7%），CPU1 只差 +1.25 個百分點。README 的「多出來的在 CPU1（網卡中斷）」來自 probe4，但 probe4 的 CPU1 增加也是 task 時間（rq1 11.2% 對 2.7%），是排程器剛好放在 CPU1 的 task，不是中斷。丟包隨速率上升而下降，只在這組（80k → 100k：6.06 → 3.01、5.60 → 2.64、6.31 → 3.18，4 次掃描裡 3 次），表示有一段在掃描中結束的暫態。top_T.log（routed T probe、第 9 輪）：wnc-gw daemon（PID 459083）在 20:14:51–20:15:45 用了 37 秒 CPU（每 5 秒窗 0.5–0.85 顆核心），之後穩定在約 0.12 顆。
- **原因**：(a) 只有 routed 的下一跳工作：`agent/nexthop.rs` 的 PER_TICK=100、INTERVAL 1 秒，8,360 條要約 84 秒，符合「只有 routed」「flow 最多」（沒驗證，而且 D12 的 6,336 條沒有 routed 多出來的，削弱）；(b) daemon 回應 `trust_flows … hops` 等待迴圈的 `trust list` 輪詢，可能解釋 top_T 的爆發，但應該在量測開始前就結束（沒驗證，kvl 沒有時間戳）；(c) 每封包的 `bpf_redirect_neigh`：排除為主因（多出來的是每秒固定、不是每封包，而且在不收封包的 CPU）；(d) kernel worker：沒看到（top_T 裡 kworker < 2%）。（G15 的 cpu14-1 從另一組資料得到同樣的 CPU2／3 結論。）
- **實驗**：Pi 約 1.5 小時（`trust_run.sh sweep`、`trust_diag_gwcpu.sh`）：I23_Benign_Final 和 D12 兩種模式跑 T，hops 等待後再等 0、90、180 秒才掃；從第一個 `trust add` 到結束每秒取樣每個執行緒的 schedstat 和 `/proc/schedstat`；每個 kvl 點寫時間戳；wnc-gw 的 nexthop、idle 模組開 RUST_LOG=debug。
- **影響**：實驗 13、14 的 routed I23 例外（T − K +1.49）、這個切片 routed T 的容量 50、bridge 對 routed 的預設。

### cpu13-2（README 有標，「bridge = routed」寫錯）：信任 8,360 條後 wnc-gw 用約 130 ms／秒
- probe2 routed 129.8／129.4／143.0／130.2 ms／秒（相符）；**bridge 129.5／145.4／160.2／127.7**，約高 15 ms／秒，不是「一樣」。主要掃描裡 bridge 看不到 130 ms／秒：I23 bridge T − C 在 CPU2＋3、20k 只約 +75 ms／秒，routed 約 +167。T − C 多的 rq 時間（20k、一顆核心的 %）：S_m60 0、S_h5 約 −1、C17_FTP +0.3、I23_DNS +2.6（bridge）／+1.6（routed）、C17_Benign +5.9／+6.2、D12 +8.8／+9.4、I23_Benign +5.0 bridge／+19.3 routed，大致隨 flow 數增加（rq 含 ksoftirqd，是近似）。爆發之後 top_T 每 5 秒在約 6% 和 20% 之間交替，也就是約 10 秒一個週期。
- **原因（都沒驗證）**：IdleSweep（INTERVAL 10 秒、經 `privd.trusted()` 讀整個 trust map）符合 10 秒週期；5 秒一次的信任檢查；routed 的 NextHops（cpu13-1）。
- **實驗**：Pi 約 1 小時，合成 UDP flow，信任 N = 0、1k、2k、4k、8k、16k 條、沒有流量、兩種模式，每秒記每個執行緒的 CPU 120 秒，每個週期工作加 debug 時間戳（`trust_diag_gwcpu.sh`、`alloc_pi.sh trust_flows`）。
- **影響**：低速率、多 flow 時的節省（README 的「T 省得少」）和 DECISIONS 582 行的成本模型（「每 5 秒…可以忽略」）。

### cpu13-3（README 有標，有新證據）：T 在約 100 kpps 丟包 > 0.1%（C17_Benign、D12，I23_* 也是），C 停在 80
- T 和 C 在這些切片第一次丟包的點都是 nfq=0、nic=0、qdisc=0，softnet_drop 等於 short（例如 C17_Benign bridge ips T r1 100k：1171 = 1171），所以是 Pi 的 USB 網卡（eth1）收包路徑上的 backlog drop，在 eth1.20 計數之前。100k 時真正的損失是 cap_loss 的一半（cpu13-4）：C17_Benign T 0.22–0.53%、D12 1.3–2.0%；C 在 100k 用同樣的方式丟 12–27%，所以 C 的「80」上限是同一個機制。會失敗的切片從 WAN 側進來的幀小（WAN 側平均：I23_Benign 157 B、I23_DNS 421、D12 435、C17_Benign 780），不會失敗的大（S_h5 1,471、C17_FTP 1,445 B，eth1 約 84 kpps 也不丟；C17_Benign 失敗時 eth1 約 50 kpps）。80k → 100k 時 rq0（CPU0 的 task 時間，大概是 ksoftirqd/0）從 14.7% 到 28%。
- **原因**：USB 收到一陣小幀造成 netdev_max_backlog 溢出（沒驗證，Pi 關機）；很多 flow 時的每封包 trust map 成本（削弱：80k 時 C17_FTP 和 C17_Benign 的 CPU0 成本相近 11.3 對 11.7 µs，但 C17_FTP 跑到 195k 都乾淨）；softirq 被推到 CPU0 的 ksoftirqd（沒驗證）。
- **實驗**：Pi 約 1 小時，讀 eth1 的 driver 和 net.core.netdev_max_backlog；C17_Benign、D12 的 T 在 backlog 1000 對 10000 重掃，pcap 拆成只有 LAN、只有 WAN；加一個封包大小 × flow 數的合成格。
- **影響**：這些切片上 C 對 T 的容量量的是測試平台的 USB 網卡，不是信任機制，不會延續到有兩個原生網卡的正式設備。

### cpu13-4（腳本錯誤，README 沒標）：cap_loss 把 backlog drop 算了兩次
- `alloc.py diff` 第 64 行：`nfq + qd + max(short + snd, nic)`。softnet_drop > 0 的 215 行裡 178 行 short = softnet_drop（1% 內），其餘 short ≈ softnet + nic；那些行 cap_loss 剛好是 loss_pct 的 2 倍。程式註解的假設（「rx_dropped 包含 backlog drop」）在這裡不成立：backlog drop 發生在 eth1，快照沒讀 eth1 的 rx_dropped，nic 包含的是 eth1.20 的 rx_dropped（drop1）。改成 `max(short, nic)`：實驗 13 的容量都不變，trust14.kvl 有 3 次掃描從 50 變 80 kpps（bridge ids O D12 r1、bridge ips O C17_Benign r1、bridge ips T I23_DNS r1）。
- **實驗**：筆電幾分鐘修公式、重算所有 alloc.py 的表；Pi 上確認哪個裝置的 rx_dropped 會算到這些 drop。
- **影響**：所有用 `alloc.py diff`、有 USB 側 backlog drop 的實驗（1–15）；0.1% 的門檻實際上一直是 0.05%。（另見 G17 的 cap-2：bcmgenet 的 0xC000 重複計數。）

### cpu13-5（README 沒標）：I23_DNS_Spoofing 上 C 每個速率都丟 20.88%（ids）／27.65%（ips），T 丟 0%／6.755%
- C ids 每一輪送 138,971 個、收 138,971、轉送 109,953；少的 29,018 個剛好是 `.fp.pcap` 裡超過 1500 B 的幀。檔頭 snaplen 1500（其他切片 262144），記錄最大到 34,818 B，所以這些幀被截到 1500 B 送出；其他切片超過 1514 B 的幀則是送不出去（例如 C17_Benign 145,116 個送了 135,770 個）。routed 的 `.fp.rt.pcap` 有 29,018 筆 caplen < origlen。kernel 路徑（C、U、實驗 14 的 K，也是 20.881%）會丟掉截斷的封包，TC fast path（T、O）會轉送。T ips 的 6.755%（每輪 9,387 個，Suricata 報「Dropped 231,776」）可能是 `trust add` 加不上的 37 條 flow（Suricata 的 drop-flow 讓它們進不了 conntrack），沒驗證：失敗的 tuple 沒記。（和 ids5-2、cpu14-3 同一個問題。）
- **實驗**：筆電幾分鐘用正確的 snaplen 重建切片（或丟掉 > 1514 B 的幀），再 Pi 約 1 小時重跑這個切片的 C／T（和 K／T／O），記錄 `trust add` 失敗的 tuple。
- **影響**：I23_DNS 的 T − C（bridge −2.6／−3.1、routed −0.6／−1.9）、實驗 14 的 T − K（−3.72／−0.83）、它的 U，都不是對等比較。安全旁註：TC fast path 會轉送 kernel 會丟的畸形（截斷）IPv4 封包。

### cpu13-6（README 部分有標）：routed U 丟掉 directed broadcast；bridge U ids 也掉一些
- I23_Benign_Final.gw.rt.pcap 有 12,565 個送到 x.x.x.255 的封包；bridge 的 .gw 裡它們是廣播 MAC（那裡 15,685 個多播／廣播 MAC 幀，.rt 是 3,120），routed 改寫後變成 unicast MAC，Pi 收到但不 route：U ids routed 收 136,485、轉送 121,966（−10.6%），bridge 掉 844。`ROUTED_MULTICAST` 只修正了 3,120 個多播 MAC 幀。bridge U ids 在 I23／D12 也掉 0.6–0.9%，雖然 ids 時 Suricata 不丟（沒解釋）。D12.fp 有 34.5% 背靠背重複封包、S_m60.fp 50%（實驗 4 發現重複會造成 conntrack insert_failed）。併進計畫的 U 重量：routed .gw pcap 拿掉廣播／多播、去重。影響 U 的 bridge 對 routed 和 5k 的 U µs。

### cpu13-7（總結和資料不符）
「T 80–197 kpps」：T 的最小是 **50**（routed I23_Benign 4 次掃描都是、D12 bridge ips r2、D12 routed ips r1、I23_DNS bridge ips r1）；「I23_Benign_Final bridge 20 kpps 只差 −0.3～+1.3」：平均 ips −2.11、ids +1.26，各輪 ips −0.30／−3.92、ids +0.10／+2.42，T ips 20k 兩輪差 3.6 µs（41.31 對 37.69）；「兩種模式 CPU 一樣」「CPU1 中斷」見 cpu13-1、2；兩輪容量差一個速率階的有 9 格（S_h5 bridge ips C 50／80；D12 bridge ips T 80／50；D12 routed ips T 50／100；C17_Benign routed ips T 80／120；C17_FTP C 80／100、120／100、100／120；I23_DNS bridge ips T 50／80）。

### cpu13-8（README 沒標）：routed 暖身時的 conntrack insert_failed
run_T.log 和 run_C.log（routed I23_Benign_Final、probe 第 9 輪）暖身前 20 秒有 2,530＋25,973 個封包以 insert_failed 被丟（約暖身封包的 14%），C、T 都有；`.fp` 沒有背靠背重複。原因沒驗證（可能是兩顆 CPU（eth0 在 CPU1、USB 在 CPU0）同時為沒有 SYN 的 flow 建同一個 conntrack entry）。影響低：影響哪些連線能被信任（C 標了 8,362 條裡 8,350 條、T 失敗 2 條）；bridge 沒有這個 log。

### 缺少或要重跑的
1. 修 cap_loss 公式、重算所有容量表（筆電幾分鐘，影響實驗 1–15）。
2. 正確 snaplen 的 I23_DNS_Spoofing：重跑 C／T／K／O（Pi 約 1 小時）。
3. routed I23 的暫態：延後掃描、每秒每個執行緒取樣、點加時間戳（Pi 約 1.5 小時）。bridge T 掃描完全沒有 top／schedstat 的紀錄。
4. wnc-gw 固定成本對信任 flow 數，找出是哪個週期工作（Pi 約 1 小時）。
5. USB backlog 測試：backlog 大小、單向 pcap、大小 × flow 數（Pi 約 1 小時）。
6. U 重量：沒有大幀、沒有廣播、沒有重複，單一網卡或低速率（README 已計畫）。
7. 容量跑第 3 輪（9 格差一階）。
8. kvl 每行加時間戳、記錄 `trust add` 失敗的 tuple（腳本都沒做）。
9. 「套到 dataset」的估計是每個 dataset 一個切片 × trust_sim 的比例；混合的 .gw pcap 加 T 信任從沒直接量過。只測了 I1、1000 MHz。

### Pi 上要看的
eth1 的 driver、是否用 netif_rx；net.core.netdev_max_backlog；CONFIG_IRQ_TIME_ACCOUNTING（決定 rq 含不含 softirq）；`IpInTruncatedPkts` 和 kfree_skb 的 drop reason；`/tmp/wncgw/planb` 的 Suricata `stats-*.log`（T ips I23_DNS 的 drop 原因）；Pi 上 `~/cpu_alloc/trust/*.fp.flows` 和筆電的是否相同。離線無法還原的：每個點相對 top_T 爆發的時間（kvl 沒時間戳）、哪 37／2／1 條 flow `trust add` 失敗、bridge 掃描有沒有同樣的信任後爆發。

---

## cpu_alloc 實驗 14（`[trust] backend`：ctmark K、tc T、舊版 tc O）

原始資料：`trust14.kvl`（1,156 行、沒有無效行）、`trust.kvl`（實驗 13）、`trust14_run.log`、`probe*.log`、`~/datasets/throughput/planb/trust/` 的 pcap。`alloc.py trust14 … 50 120` 重現了 README 表裡每個 K／T／O、T−K、T−O；21／28 格 T−O 在 ±0.2 內、K − C、168 次掃描、`trust add` 失敗數、1,576,791 的 trusted accept 計數都對；每行 1000 MHz、throttled 0x0、swap 0、PAUSE 0；T／O 的 forward chain 計數只等於暖身封包，掃描期間沒有掉信任。小錯：「T 和 O 容量一樣」在 28 格裡有 7 格不成立（某一輪差一個速率階，例如 bridge ids D12 T 80／50 對 O 50／80），這個階距加 2 輪的容量不可重現。

### cpu14-1（README 有標，位置寫錯）：routed I23_Benign_Final 的「反轉」來自 CPU2／3 上的 task CPU，不是轉送路徑
- **重算**（50 kpps 每封包 µs 拆 CPU）：CPU0＋1（NET_RX 全在這裡，netrx2／3 是 0）上 **28 格 T 全部比 K 便宜**，routed I23_BF 的 T − K 是 −3.17（ids）、−3.50（ips）。多出來的全部在 CPU2＋3：T 約 220 ms／秒、K 54–60 ms／秒，rq2＋rq3 ≈ util2＋util3，所以是 task 的時間、不是中斷。實驗 13 的 C 對 T 也一樣（CPU2＋3：C 1.8–1.95 µs、T 6.5–7.3 µs）。README 說多出來的在「CPU1」，只有另外跑的 probe4（20 kpps）是那樣，掃描時是在 CPU2／3。
- **原因**：**驗證過**：和速率無關、隨信任連線數增加的背景 task CPU：T／O 的 CPU2＋3 在 31–589 條連線時 45–66 ms／秒（和 K 一樣），C17_B、D12（5–6 千條）130–180 ms／秒，I23_BF（8.4 千條）bridge 94–101、routed 220 ms／秒；K 一直 54–70。**沒驗證**：這個背景就是 wnc-gw 自己（probe2 量 wnc-gw 兩種模式都 130–160 ms／秒，解釋不了 routed 比 bridge 多約 110 ms／秒）。排程器把工作放在哪顆 CPU（CPU1 對 CPU2／3）和 rq1 的跳動有關（驗證過），但解釋不了總量的差。
- **實驗**：Pi 約 1 小時。`alloc_pi.sh snap` 加每個 TID、每個 comm 的 `/proc/*/task/*/schedstat`（wnc-gw、ksoftirqd/N、kworker、suricata、sshd），T、O、K 跑 I23_BF、D12、C17_B，兩種模式、20 和 50 kpps、2 輪，再加一次把 wnc-gw 綁在 CPU3。重用 `trust_run.sh`、`trust_diag_gwcpu.sh`。
- **影響**：DECISIONS §22 和 README 的「ctmark 每個信任封包比 tc 貴 3.7–8.5 µs（bridge）、0.8–4.4 µs（routed）」和「routed I23_BF 的例外」，把 kernel 的每封包成本和 tc backend 每條連線的固定成本混在一起。

### cpu14-2（README 有標）：T−O 的離群值是背景 CPU 的雜訊
- **重算**（Δ總計＝ΔCPU0＋1＋ΔCPU2＋3）：bridge ids I23_BF 輪 1 −2.45＝+0.74−3.16；routed ids D12 輪 1 +2.80＝−0.03+2.85；routed ids I23_BF 輪 2 +1.91＝−2.68+4.63（O 輪 2 的背景跑在 CPU1：util1 34.4、rq1 13.4）；routed ids DNS 輪 1 −1.18＝+0.10−1.29；bridge ips I23_BF 輪 2 −1.14（CPU0＋1 −1.86，T 和 O 都有雙峰：約 21 對 23，高的那個伴隨 rq1 升 5–7%）。只有 routed ips DNS 輪 1（+1.18）歸不了因（O 那次本身低，util1 21.6）。
- **原因**：背景 task 的位置和大小每次不同（7 格裡 5 格驗證過）；轉送路徑變慢排除（這些格的 CPU0＋1 T−O 在 ±0.75 內）。「加選項沒讓 tc 變慢」仍成立，只算 CPU0＋1 更明確。實驗同 cpu14-1（綁 wnc-gw、每個 task 計帳、3–4 輪）。

### cpu14-3（README 沒標）：I23_DNS_Spoofing 上 ctmark（和 C、U）默默丟掉 20.88% 的封包，tc 會轉送；這些幀是被截斷的
- **重算**：K 和 C 的 `loss_pct` ids 20.88%、ips 27.65%，bridge、routed、每個速率都一樣，cap_loss 0；T 和 O ids 0.00%、ips 6.75%（Suricata 丟掉 36–38 條沒能信任的 flow，所有工作負載都有）。pi_in − pi_out = 58,036 = 2 × 29,018。`.fp.pcap` 的檔頭 snaplen 是 **1500**（其他切片 262144），有 29,018 個超過 1500 bytes 的幀（最大 34,818）；libpcap 讀的時候截到 1500，送出去的 IP tot_len 比幀大。`.rt.pcap` 剛好把這 29,018 個存成 caplen < origlen（20.88%）。K 的 nft 計數 trusted accept 1,576,791 ≈ pi_in × 0.791＋暖身尾巴，截斷的幀根本沒進 forward chain。
- **原因**：snaplen=1500 的檔頭造成截斷幀（數字完全對上，**驗證過**，和 ids5-2 同一個原因）；kernel 在哪裡丟（IP input 的長度檢查或 br_netfilter 的驗證）沒驗證，要 Pi 或 netns 的計數。
- **實驗**：Docker（筆電約 30 分，`fastpath_docker.sh` 有無 `BACKEND=ctmark`）重播這個 pcap、讀 `IpInTruncatedPkts`／`nstat`；Pi（約 20 分）重建拿掉超大幀的切片（其他切片實際上就是這樣），重跑 K 對 T。
- **影響**：ctmark 對 tc 範圍的下限來自這個切片（bridge 3.72、routed 0.83）：K 在這裡比較便宜只是因為它早早丟掉 21%。不算 DNS 的話範圍是 bridge 4.23–8.46、routed ips 1.98–4.38（不算 I23_BF）。**設計和安全**：TC fast path 會轉送 kernel 路徑會丟掉的畸形（長度被截斷的）IP 封包。

### cpu14-4（總結寫錯）：切片實際送出的封包和寫的大小不同，超大的 offload 幀從沒被送出
- **重算**：超過 1514 bytes 的幀在送端就失敗，數字完全對上：FTP sent = 2 × (197,304 − 50,211)、D12 2 × (168,232 − 32,329)、C17_B 2 × (145,116 − 9,346)、I23_BF 3 × (103,042 − 3,545)。實際送出的比例和平均大小（括號是 pcap 平均）：FTP 74.6%、659 B（1,273）；D12 80.8%、292 B（984）；C17_B 93.6%、463 B（612）；I23_BF 96.6%、201 B（301）。
- **影響**：每個收到的封包的 µs 不用重跑；但實驗 13 的「大封包（FTP）、少連線時 T 的容量是 C 的 1.5–2.4 倍」和之後任何依 bytes 的推論要改。改寫大小的說法，或把超大幀切成 MTU 大小重建切片再重跑（筆電做 pcap 約 1 小時，Pi 用 `trust_run.sh`）。

### cpu14-5（README 沒標）：K 的容量比 C 低，比 +0.8 µs 暗示的還多
- **重算**：28 格裡 16 格 K 至少一輪比 C 低一個速率階，沒有一格比較高（例如 bridge C17_B、D12、I23_BF 從 80／80 到 50／50；routed S_h5 100 → 80；FTP 100–120 → 80）。bridge 80 kpps 時 K 丟 0.5–9.4%、C 是 0.00，全部是 softnet backlog 的 drop。100 kpps 時 K 實際轉送的比 C 低 4–10%（bridge C17_B 68.7k 對 74.0k；routed C17_B 77.6k 對 86.4k），連 50 kpps 時 K − C 約 0 的 routed 也是。實驗 14 的 T 容量和實驗 13 相同、T 還稍微變快，所以不是天與天的漂移。
- **原因（都沒驗證）**：核心 eBPF 查表的成本只在瓶頸 CPU 上顯現；forward chain 多的規則（每個信任封包在 accept 前多 5 條規則、2 個 counter）；跨天比較。
- **實驗**：Pi 約 1.5 小時，同一天交錯跑 C、K、不掛核心程式的 K、T，S_m60、C17_B、I23_BF，ids，兩種模式，50–100 kpps 每 10k 一階，2 輪（`trust_run.sh WORKLOADS="C K T" FAST_RATES=…`）。沒確認有沒有「K 不掛核心程式」的開關。
- **影響**：DECISIONS §22 說 ctmark 加 eBPF 程式「+1 µs，比 C／T 的差小一個數量級」，低估了 ctmark 當退路時的容量代價。

### cpu14-6（README 有標）：K − C（bridge +1、routed +0.3 µs）沒拆、而且每個切片不同
- bridge K − C 從 +0.19（S_h5）到 +1.54（S_m60），幾乎都在 CPU0＋1（平均 +0.74／+0.81）；固定的每封包 map 查詢應該接近常數。S_h5 的 K 和 C 大部分 softirq 都在 ksoftirqd 做（rq ≈ 22 µs／封包，S_m60 是 2.6）。現有資料查不了；天與天的漂移修正假設 tc 路徑的漂移也適用 netfilter 路徑（沒驗證）。實驗同 cpu14-5。

### cpu14-7（README 有標）：T 和 O 在 11/16 和 11/17 之間差 −0.2～−0.5 µs
- 11/17 的 O 和 11/16 的 T 實際上是同一份程式（46a96d2 對 7382d43，中間只搬了測試）：bridge 14 格裡 13 格差 −0.22～−0.47，routed −0.13～−0.37（除了離群值）；bridge 的差在 CPU0＋1（平均 −0.51）。
- **原因**：中斷批次排除（每封包 irq29_1 0.307 對 0.308、netrx 不變、dt 相同 9.29–9.31 秒）；溫度排除（11/17 反而高 3–4 °C）；throttling、時脈排除；沒驗證：兩天之間 Pi 重開機或換 kernel、送端改變。
- **實驗**：Pi 唯讀約 5 分：`journalctl --list-boots`、`uname -r` 的歷史；可選同一天重跑 O 和實驗 13 的執行檔（約 30 分）。
- **影響**：所有跨天的比較（K 對 C）。

### cpu14-8（方法，README 沒標）：每秒固定的 CPU 被算成每封包時，分母被稀釋
- `trust_run.sh` 的 `point()` 和 `alloc.py diff`：dt 包含重播＋`sleep 2`＋SSH 快照，「50 kpps」時實際 pi_in／dt 只有 32–36 kpps，所以和速率無關的 CPU（K 約 55–65 ms／秒的基準、T 每條連線 130–220 ms／秒的背景）每封包被放大約 1.5 倍。README 的「20 kpps 時每個封包多 6.5 µs」用掃描自己的算法是 10.6 µs（實際 12.3k pps）。
- **實驗**：每次掃描加一個 0 pps（信任後閒置）的點，報告扣掉這個基準後的每封包成本，加上每 1 千條連線的背景 ms／秒。成本很低，併進下次 Pi 的 run。
- **影響**：所有幾千條連線的切片上 T 對 K 的數字。（同樣的稀釋在 E1-1、rt 組也看到。）

### 缺少或要重跑的
1. 每次快照都做每個 task 的 CPU 計帳，加一次綁 wnc-gw 的 run（cpu14-1、2），Pi 約 1 小時。
2. wnc-gw 的背景對信任連線數（0、1k、2k、4k、8k）、沒有流量、兩種模式、兩種 backend（README 說從沒量過），Pi 約 30 分；擴充 `trust_diag_gwcpu.sh`，它現在把所有執行緒算成一個「wnc-gw」，要改成每個 TID。
3. 同一天的 C、K、不掛 eBPF 的 K、T，速率階距細一點（cpu14-5、6），Pi 約 1.5 小時。
4. 重建 I23_DNS_Spoofing（snaplen 檔頭），決定所有切片的超大 offload 幀要怎麼處理，再重跑這個切片的 K 對 T。先 Docker 確認截斷幀的轉送（約 30 分），再 Pi（約 20 分）。
5. 只有 2 輪和粗的階距（50、80、100、120），容量不可重現（T 對 O 有 7／28 格差一階）；要引用容量的話用 10 kpps 階距、3 輪以上重跑。
6. 120 kpps 那欄沒有 K 的資料（K 在那之前就飽和），三者要比只能在 80 kpps 以下。

### Pi 上要看的
`/tmp/wncgw/{wnc-gw,old/wnc-gw,ctmark/wnc-gw}` 的 sha256 對 9d1826a、46a96d2、16137e0（/tmp 是 tmpfs，大概沒了）；`~/ids_inline/planb_pi.sh` 的 `TRUST_BACKEND`、`FEATURE` 處理；11/16、11/17 的 `journalctl --list-boots`、`uname -r`（cpu14-7）；`~/cpu_alloc` 有沒有每個執行緒的 log。截斷幀在哪裡被丟要 netns 的計數（要 sudo）；routed 多的約 110 ms／秒是哪個 task，掃描沒有每個 task 的資料。

---

## tls_idle（Docker、Pi）、hook_docker、DECISIONS §11–12

原始資料：`~/datasets/throughput/tls_idle_*.{kvl,log}`，對照 `src/agent/{trust,idle}.rs`、`src/datapath/firewall.rs`。Docker 容器 11/19 重建過，11/17 的 pcap、run.log、eve.json 都沒了。

### tls-1（README 沒標，**可能是 wnc-gw 的 bug**）：閒置清除之後，tc 再也沒有重新信任這條連線；ctmark 在 ttl 到期約 10 秒後就重新信任
- **重算**：tc 的 6 次 idle（Docker、Pi）都是約 620–643 秒後 trusted = 0 一直到結束（990 秒），ids chain 每 10 秒 +30，只有一行「connection trusted」；`ips.accepted` 1104–1197 ≈ 3 個封包 × 330 行，閒置之後的 330 秒全部被檢查。ctmark 每次都是「trust expired」之後又一行「connection trusted」（Pi：915 秒 trusted 1、925 秒 0、935 秒又 1），只檢查了約 10 秒。README 只說 ctmark「到 ttl 才送檢查」，沒提重新信任，也沒提 tc 之後一直全部檢查。
- **原因**：照程式碼 tc 也應該重新信任：`IdleSweep` 刪掉 map 但沒告訴 `TrustAgent`，它還是 `Trusted{until}`；到 ttl 時 `Expire` 拿到 `NotTrusted`、默默忽略、回到 `Watching`，約 10 秒後應該再信任一次，但沒有發生。候選（都沒驗證）：(a) conntrack 不再計數：tc 信任的封包跳過 conntrack，空了一段之後兩個方向的 ACK 都超出 `td_end`，`nf_conntrack_tcp_be_liberal=0` 時每個封包都 INVALID、計數凍結、永遠到不了 `min_packets`；(b) conntrack 的 tcp_state 不是 ESTABLISHED 了；(c) `privd.trust` 失敗（會記成「cannot trust connection」，腳本的 grep 沒抓這句）。
- **實驗**：Docker，`tls_idle.sh idle tc ids`（17 分），同時每 10 秒記 `conntrack -L -p tcp --orig-port-src $SPORT`（計數、狀態）和 `conntrack -S`（invalid），保留完整 run.log。快的版本（約 3 分）要改腳本：ttl 改 60、不閒置，`trust del` 後看 conntrack 計數有沒有動。
- **影響**：有閒置的長連線在 tc 下之後整個壽命都被檢查，影響論文「用信任省資源」。如果 (a) 成立，tc 信任的連線的 FIN 在 conntrack 也是 INVALID，entry 會停在 ESTABLISHED 5 天（影響 §15 的 conntrack 表監控），有 `ct state invalid drop` 的規則（OpenWrt fw4）會把連線切斷。

### tls-2（README 部分有標）：ctmark 的 FIN 被丟還有另一個解釋（重新信任造成的空隙），FIN 被丟可能不限於中途接手
- **重算**：因為 tls-1，ctmark 每次的 FIN 送到 Suricata 時，前面有 55–75 秒信任期間它沒看到的資料（L2 會把 FIN 送檢查）。`partial_inspect` 3b 已經發現：信任造成空隙後，ips 就算 Suricata 還記得這條 flow 也會以 `stream_error` 丟封包。Pi ctmark 的 `est_invalid_ack=19`（約每秒 2 個 c→s × 10 秒）、`ack_unseen_data=9`（約 10 行 − 1），所以那 10 秒的檢查窗裡 ACK 也對不上。
- **原因**：(a) 接手後 ACK 一直對不上（沒驗證，10 秒窗裡有）；(b) FIN 在重新信任的空隙之後才到（沒驗證，和 3b 一致）；(c) 只因為 `APPLAYER_WRONG_DIRECTION_FIRST_DATA`：**排除**（Pi tc idle 也有這個 anomaly，但沒有 invalid ACK、FIN 也送到）。
- **實驗**：(1) Docker 再 Pi，ips × tc／ctmark：一條自動信任、**在信任中就關掉**的 TLS 連線（`tls_idle.py client ... 30:0.2`，不閒置），CAPTURE=1，數 `fin_invalid_ack`，每個 case 約 2 分。(2) memory 裡記的：ctmark 用 ttl < 640（17 分）。
- **影響**：如果 (b) 成立，ips 模式下**每一條**在信任中關閉的 TCP 連線都可能丟 FIN，和計時器怎麼對齊無關；會改變計時器對齊的實驗計畫，可能也影響 §6（L2）和 `stream.drop-invalid` 的選擇。

### tls-3（README 有標）：Docker 的 tc 有 est_invalid_ack 和 FIN 被丟，Pi 的 tc 沒有
- **重算**：Docker tc `est_invalid_ack=659`（= 接手後每個 c→s 封包，除了第一個；2×330−1）、`fin_invalid_ack=6`、`ack_unseen_data=329`；Pi tc 兩次都沒有。s→c 的回音沒有被標記，所以 README 的「每個封包」應該是「每個 c→s 封包」，錯在 Suricata 對伺服器序號的模型。Docker ctmark 也有 `ack_unseen_data=9`（和 Pi ctmark 一樣），但它的 `est_*` 沒記錄（只有 cap2 開了 stream-events）。和 `partial_inspect` 3b（Docker、TIMEOUT=10 HOLD=20）矛盾：那裡中途接手是 0 drop。
- **原因（都沒驗證）**：Suricata 從哪個封包接手（partial_inspect 說 ips 最好從 s→c 接手）；接手時對 window scale 的假設（payload 很小）；環境（kernel 7.0 對 6.18、routed 對 bridge）。11/17 Pi 上 Suricata 的 build 沒記在 log。
- **實驗**：Docker tc 和 Pi tc 各抓 gateway 兩側的 pcap（`CAPTURE=1`＋gw port 的 tcpdump），在筆電用同一個 Suricata 8.0.7 離線重播（`suricata -r`、`stream.midstream=true`、`--simulate-ips`、開 stream-events）。Docker 的 pcap 離線也重現的話，原因在封包順序、不在主機。約 1 小時（兩次 17 分的抓包）。另外記 Pi 的 `suricata --build-info`。
- **影響**：實機上「中途接手後 FIN 被丟」會不會發生；README 結論的「兩個環境都一樣的部分」。

### tls-4（總結寫錯）：README 說 Pi tc ips 兩次相同，其實不同
- 第 1 次（`tls_idle_pi.kvl`，sport 39920）：`sessions=2, pickups=1, established=1`，沒有 `closed`；第 2 次（pi_cap，sport 32330）：`sessions=3, pickups=2, closed=1, pkt_spurious_retransmission=1`；ips/drop 那次也是 `sessions=2`。「FIN 有送到」只有第 2 次有有效的抓包（第 1 次的抓包是共用同一個檔的無效比對）。影響小，但 Pi tc 的 FIN 結論只靠一次有效抓包。

### tls-5（README 沒標）：ids 模式出現多的中途接手 session（特別是 gap ctmark ids）
- gap ctmark ids：Docker 和 Pi 都是 `sessions=2, midstream_pickups=1, app_layer.flow.tls=2`；gap tc ids、gap ctmark ips 是 `sessions=1`。這和 gap 的定義（「Suricata 還記得這條 flow」）矛盾。idle tc ids 兩個環境都是 3 個 session／2 次接手；idle ctmark ids Docker 3／2、Pi 2／1。
- **原因（沒驗證）**：有封包開了新 flow（NFLOG 複本的順序、關閉後的封包）；TLS 計數表示第二個 session 有看到資料。
- **實驗**：Docker 約 2 分，`tls_idle.sh gap ctmark ids` CAPTURE=1，讀 eve.json 前先停 Suricata，讓每個 flow 紀錄都帶開始時間和封包數寫出來。
- **影響**：`trust del` 之後 ids 模式是不是真的保留舊的上下文（計時器對齊計畫裡 gap 對 midstream 的判斷）。

### tls-6（小）：Suricata 的 drop 數被 stats 的時間窗截掉
- FIN 的 case：抓包看到少了 7 個 FIN，`ips.blocked=6`；Pi gap tc drop：少了 15 個，`blocked=13`。stats 在用戶端結束後約 10 秒讀、間隔 8 秒，RTO 重傳持續到約 25 秒，所以 drop 數偏少（是下限）。README 的「被丟 7＋8」也小錯：`del` 之後用戶端第一個資料段**有送到伺服器**（伺服器的回音 ack 了 1263513280），被丟的是它的 7 次重傳和回音的 8 份。Docker 有一次（ctmark ips drop，sport 22098）`blocked=10`、`flow.end.state.new=1`，和重複那次（6）不同，只跑一次、沒抓包，沒解釋。要在 `stop` 之後或等約 30 秒再讀 stats（要改腳本）。

### hook-1：hook_docker 沒有原始資料，也只涵蓋 §23 表的一部分
- 沒有任何輸出檔（`~/datasets`、repo 都沒有），20／20／20／40、40／40 無法重算。`tcx_count.py` 的 bytecode、掛載旗標（`BPF_F_AFTER`＋`relative_fd=0` = 最後）、342 bytes 都正確。只跑一次、一個方向（LAN→WAN）、routed、IPv4 UDP。沒測：§23 的 `xdp` 列、「被丟掉的封包」欄（ips／ban 在 tc-egress 的 drop）、GRO 欄、bridge 的 `bpf_redirect`（DECISIONS 自己寫「Pi 上要確認」）、回程方向。
- **實驗**：Docker 重跑 hook_docker.sh tc／ctmark 並存輸出（1 分）；Pi bridge 版（`bpf_redirect`，要寫 Pi 版腳本，約 30 分）；加 xdp 的計數和 Suricata 丟封包的 case（alert 規則＋ips）。

### dec-1：§11、§12 沒有原始資料，Pi 的數字是 Suricata 7.0.10
- §11 的 exception policy（Docker 2203／2797、Pi 2101／2899）和 kill（120／120、96–98／120），§12 的 segfault 表（27 行、5 個 drop）和「39-1 26%」，repo 和 `~/datasets` 都沒有 kvl／log，只在 DECISIONS 的文字裡。Pi 那列是 7.0.10，現在 Pi 跑 8.0.7。§11 的 kill 測試（`protection_docker.sh kill`）是 **ids** 模式，但同一段用來解釋 ips queue 的損失（「每秒 20 個 ping 掉 2 個」），那個 ips 數字沒有腳本或結果。96–98／120 和 20 pps 下重啟 1.1–1.2 秒一致。
- **實驗**：Pi 用 8.0.7 跑 `exception_policy_pi.sh accept|drop` 2 輪（約 5 分）；`protection_pi.sh kill` 跑 ids 和 ips × accept／drop、存輸出（約 10 分）；Docker 的 §12 中途接手 segfault 矩陣（沒找到專用腳本）。

### 缺少或要重跑的
1. tls-1 的 conntrack／重新信任診斷（Docker 17 分）。
2. tls-2「信任中關閉」的 FIN 測試，ips × tc／ctmark（Docker 再 Pi，約 10 分）。
3. memory 記的計時器矩陣（Pi：ttl 300 對 900 × backend × accept／drop × idle／gap，約 1.5 小時）和 ctmark ttl < 640；解讀要等 1、2。
4. 離線 pcap 重播，分開封包順序和環境（tls-3）。
5. tls_idle 每個 case 只跑一次（Pi tc ips idle 兩次、三個 Pi case 抓包兩次）；Docker 除了 cap2 都沒有 `stream.*` 計數；腳本每個 case 都覆寫 cap-c／cap-s.pcap，pcap 沒留。
6. Pi 的 tls_idle 用的是 veth／bridge netns（fcli–wgw–fsrv），不是實體網卡。
7. hook_docker：存輸出、Pi bridge、xdp 列、被丟封包欄、回程方向。
8. §11 用 Pi 8.0.7 重量；ips kill 的損失；§11、§12 保留原始輸出。

### Pi 上要看的
最後一個 case（idle ctmark ips，sport 28950）的 `/tmp/tlsidle/{run.log,timeline.local,cap-c.pcap,cap-s.pcap}`、`/var/log/wnc-gw/suricata/{eve.json,stats.log}`（tmpfs，重開機後大概沒了）；run.log 裡有沒有藏起來的「cannot trust connection」；`suricata -V`；11/17 的 `journalctl`。

---

## 特徵程式（DECISIONS §23、`tests/features/`）和 cpu_alloc 實驗 15

Pi 整段都關機，以下來自筆電資料、repo 程式碼和筆電的 journald。

### feat-1（README 有標 50k 丟包，其他沒標）：實驗 15 的測試平台和實驗 13／14 不同——筆電 LAN 的 USB 網卡跑在 USB 2.0
- **重算**：S_m60 在 50k 時實驗 15 每次掃描都丟（兩個檔都是）：T 21.5–22.1%（bridge）、23.4–23.8%（routed），Fe／Fx 28–31%，全部是網卡丟包、softnet 0；實驗 13／14 的 40 次 T／C／K／O 掃描在 50k 時 nic_drop 都是 0。**總結的「80 kpps 反而不丟」是錯的**：80k 時 32 次 S_m60 掃描有 26 次超過 0.1%（0.085–0.29%），100k 29／32、120k 32／32；實驗 13／14 在 80–150k 剛好 0 個丟包。eth0 的中斷改變了：S_m60 T 每次 IRQ29 的封包數，實驗 13／14 20k 23、50k 36、80–120k 37–39；實驗 15 20k **105**、50k **135–146**、80–120k 38（20k 的原始數：CPU1 約 1,890 次 IRQ、7,640 次 NET_RX，實驗 13／14 是 8,690、25,220）。**T 的基準也移了**：S_m60 T 20k 10.9–11.5（實驗 13／14 12.3–13.1）、C17 T 20k 34.8–35.6（36.2–37.6）、C17 T 80k 18.4–18.9 且丟 0.94–1.88%（20.3–21.0、0%）。C17 T 容量從 80／80（實驗 13）掉到 50／50，S_m60 T 從 180 掉到 20。
- **原因**：**筆電的 USB 網卡以 USB 2.0 列舉（相關性驗證過）**：實驗 15 那次開機（boot −1，11/19，10:07 重插）`usb 3-4: new high-speed USB device … AX88179B … cdc_ncm`；實驗 13／14 和 11/18 的開機是 `usb 4-3: new SuperSpeed USB device`。實驗 15 的兩次 run（kvl 寫於 12:12、21:55，產生器容器建於 10:29）都在那次開機內，網卡到 11/20 08:07 才斷線。這張網卡送 S_m60 約 99% 的封包進 Pi 的 eth0。cdc_ncm 把封包批成 16 KiB 一塊、送出的爆發讓 256 個 descriptor 的 genet ring 溢出——機制沒驗證。排除：pcap 改變（`.fp` 的 mtime 11/16，封包和 flow 數相符：S_m60 197,990 個／117 條方向 flow，C17 145,116 個、135,770 個送得出）；測試腳本改變（`git diff 46b5798 0b32ca7` 只加了 FEATURE／PROTS，T 沒變）；tcpreplay 或產生器 image（同一個，10/28 建）；時脈、throttling、swap、PAUSE。沒驗證：Pi 端的改變（coalescing／DIM、gro_flush_timeout、重開機、kernel）。
- **實驗**：把 AX88179 插到 USB 3 port、確認 `new SuperSpeed`；同一個點 USB 3 和 USB 2 各跑一次：`FAST_RATES="20000 50000 80000" bash trust_run.sh sweep T ids S_m60 1`（筆電＋Pi，約 10 分）；Pi 上讀 `ethtool -c eth0`、`/sys/class/net/eth0/{gro_flush_timeout,napi_defer_hard_irqs}`、開機紀錄。如果 USB 3 消除丟包，重跑實驗 15（兩個 kvl，每輪約 100 分）。
- **影響**：實驗 15 內部的 Fe／Fi／Fx − T 差是一致的（兩次都是 USB 2）；但實驗 15 的容量和 T 基準不能和實驗 13／14 比；「有沒有特徵程式容量一樣」是在劣化的平台量的；更大的爆發也改變 NAPI 批次，可能影響每封包成本（沒驗證）。

### feat-2（README 沒標）：網卡 drop 計數剛好多算 0xC000（49,152）；有些損失 Pi 上沒有任何計數看得到
- `alloc.py diff()` 的 cap_loss = `max(short+snd, nic)`，nic = eth0 `rx_missed_errors`＋eth0 `rx_dropped`＋eth1.20 `rx_dropped`。實驗 15 有 13 行（trust15 5、trust15_plan 8）、實驗 13／14 有 5 行 nic − short = 49,152＋2…198（兩行是 2 × 49,152）。用 `short` 重算解釋了大的輪間不一致：S_m60 Fe 50k r2（trust15）報 40.51% → 28.07%（另一輪 27.80%）；Fi 50k r2 34.21% → 21.80%（21.83%）；Fx 50k r1（plan）42.14% → 29.71%（29.39%）；Fe 50k r2（plan）40.21% → 27.76%；C17 Fx 100k r1（plan）21.16% → 12.10%（11.88%）；C17 Fx 80k r1（trust15、routed）20.09% → 8.03%（7.99%）。報告的容量都不變（受影響的點本來就 > 1%）。反過來的情況也有：好幾行 C17 80k／100k nic = 0 但 short = 3,800–32,000（例如 plan bridge T 80k r1／r2），有些少約 5k–8k，那些損失 Pi 上沒算到。
- **原因**：bcmgenet driver 的 16 bit discard 計數到 0xC000 會被清掉（rpi-6.18.y 的 `bcmgenet_desc_rx`：`if (ring->old_discards >= 0xC000) … writel(0, RDMA_PROD_INDEX)`），和指紋完全符合，競賽本身沒驗證；只有 short 的損失在 Pi 的 USB eth1（它的實體 rx 計數沒快照，只有 eth1.20 的）或筆電端（C17 在 80k 以上時 USB 2 網卡的 TX 接近飽和），都沒驗證。
- **實驗**：離線改 `alloc.py`，nic − short ≈ k × 49152 時用 `short`，重新彙整（幾分鐘）；下次 run 快照 Pi 的 eth1 rx_dropped／rx_missed、`ethtool -S eth0` 的 `rxq*_missed`、筆電兩張網卡 `ip -s link` 的 TX drop。（和 cpu13-4 的重複計數是不同的問題，兩個都要修。）
- **影響**：實驗 13–15 表裡高損失點的丟包百分比，以及把損失歸到哪張網卡。

### feat-3（README 沒標）：測試的特徵程式每個封包做的事比「更新 FLOWS」多很多
- 程式碼（`tests/features/prog/src/main.rs` 的 `record()`，planb_pi.sh 載入 prog.o 的 flows_tc／flows_xdp）：每個 IPv4 TCP／UDP 封包都更新 FLOWS（hash）、PFLOWS（per-CPU hash）、LEGACY，並呼叫 `EVENTS.output`。LEGACY 最多 1,024 筆；EVENTS 是 64 KiB 的 ring、約 4,096 筆，實驗 15 沒人讀，滿了之後每次 output 都失敗。照暖身順序算 pcap：C17 送出的 135,770 個封包裡 122,845 個（90.5%）屬於前 1,024 個之後的 key，對滿的 LEGACY 是查不到＋插入失敗；S_m60（117 個 key）是 0%。總結把「C17 每封包比較貴」解釋成 cache miss（沒驗證）。
- **C17 比 S_m60 貴的原因**（Fe 2.6–3.0 對 1.5–1.7 µs）：90.5% 的封包走滿的 LEGACY 查不到＋插入路徑（比例驗證過、成本沒驗證）；hash 工作集大、cache miss（沒驗證）；估計的雜訊（驗證過，見 feat-4）。
- **實驗**：做 prog 的變體：只有 FLOWS；全部 map 但 LEGACY 16,384、沒有 EVENTS。用 BPF_PROG_TEST_RUN 在 117 和 9,741 個 key 下計時（擴充 `tests/features/bench`，它已經用 test_run 填 map），只要 Pi、1 小時內；可選用 trust_run.sh 對每個變體重跑 C17 的 Fe 20k／50k。
- **影響**：每種 hook 的每封包成本（Fe 1.5–3.0、Fx 2.3–4.3 µs）是一支做 3 次 map 更新＋一次 ringbuf 呼叫的程式，高估了單一 map 的使用者程式；「generic XDP 約 +1 µs」也是在這支程式量的。

### feat-4（README 有標「沒拆開量」，雜訊沒標）：改之後的固定成本（0.065–0.105 秒／秒）比 bench（0.050）高 0.015–0.055，大多在雜訊內，估計方法本身也可疑
- 每輪各自兩點擬合（F 秒／秒、c µs）：Fe bridge F 0.101／0.053、routed 0.098／0.100、bridge c 2.12／3.86；Fi 0.088／0.041、0.075／0.074、−0.88／1.07；Fx 0.089／0.062、0.089／0.120、3.36／5.13。**bridge 第 2 輪等於或低於 bench**（0.041–0.062 對 0.050），「比 bench 高」主要靠 bridge 第 1 輪和 routed。Fe、Fi、Fx 的 user space 工作完全相同（同樣 9,741 筆；Fi 的 map 在暖身時填滿），F 卻差 0.041–0.120，所以 hook 和模式之間的差是雜訊或模型的假象。平均後的差和 README 相符，除了 Fx bridge c：(8.03 − 5.76)／30 → c = 4.25，四捨五入是 4.2 不是 4.3；「8–11 倍」其實是 7.4–11.7 倍。
- **原因**：2 個點 × 2 輪不足以分開 F 和 c（驗證過）；c + F／r 模型把隨速率變的每封包效應折進 F（有支持，見 feat-5）；Fe 和 T 的 NAPI 批次差大致排除（50k 時每次 IRQ29 2.81 對 2.71 個封包，約 0.05 µs）；cold cache（bench 是 gap_ms=0，run 每秒讀一次）、同時有流量、tokio 喚醒、tmpfs 寫入（沒驗證）。
- **實驗**：Pi 1–1.5 小時。在 20k、50k 點直接量 wnc-gw 執行緒的 CPU（`alloc_pi.sh snap` 加 `/proc/<wnc-gw>/task/*/schedstat`，或用 `trust_diag_gwcpu.sh` 配 s=C17_Benign、FEATURE=…）；加 10／30／40k 和第 3 輪；bench 用 gw 模式、gap_ms=1000、同時有流量跑。
- **影響**：DECISIONS §23 寫讀取成本「0.07–0.10 秒／秒」、和 bench 的差沒解釋；真正的 in-process 成本可能就等於 bench。

### feat-5（README 沒標，資料已在磁碟上）：改之前那約 0.2 秒／秒沒解釋的部分不在 wnc-gw 的執行緒裡
- `trust15_threads_Fe_C17.txt`、`trust15_perf_Fe_C17.txt`（11/19 04:15–04:23 UTC，trust15.kvl 之後）：wnc-gw 主執行緒（單執行緒 tokio）穩定時約 0.60 秒／秒（1.18 秒取樣 0.43–0.97）；perf：`features::runtime::Running::step` 佔 90.3%，約 0.54 秒／秒，和 bench 的 0.56 相符；IdleSweep 約 9.6%（T 也有）。兩點模型給 0.72–0.79 秒／秒，所以「固定」項裡約 0.15–0.2 秒／秒在 wnc-gw 執行緒之外。檔案裡也有一些垃圾行（沒加引號的 glob 印出 Pi 的家目錄清單，紀錄的問題）。但取樣是在暖身／閒置階段，不是 20k／50k 的窗。
- **原因（沒驗證）**：讀取端在 kernel 側的效應（cache 汙染讓其他 CPU 的 softirq 變貴）；隨速率變的 eBPF 成本被擬合吸收。
- **實驗**：同 feat-4：兩個執行檔都在量測窗內記執行緒 schedstat；再加 Fe 用 `interval = 3600`（只有 eBPF、不讀）對 T。Pi 約 1 小時。
- **影響**：40 µs → 6.8 µs 的改善怎麼歸因，以及剩下的是不是 user space 的工作。

### feat-6（README 有標）：`tests/features/prog` 的 per-CPU `first_ns` bug
- 程式碼確認：PFLOWS 的 `get_ptr_mut` 拿到這顆 CPU 清零的副本，設了 packets 和 last_ns 但 first_ns 留 0；record.rs 只跳過全 0 的副本，所以 min 合併得到 0。FLOWS 也用非原子的 `+=`，在實驗 15 無害（每個方向的 key 都從同一顆 CPU 進來：eth0 IRQ 綁 CPU1、xhci 在 CPU0）。實驗 15 讀的是 FLOWS，數字不受影響；但 PFLOWS `span_s`「衍生值都和手算相同」（run_docker.sh、features_pi.sh）只在一顆 CPU 寫一個 key 時成立。修法：副本 packets == 0 時設 first_ns；讓流量分散到多顆 CPU 重跑 run_docker.sh（Docker 約 10 分）。

### feat-7：功能測試（doctor／run／test／Pi 確認）沒存原始輸出
手算得到的都一致（40 × 342 = 13,680、40 × 342² = 4,678,560、5 × 74 = 370 在 bucket 1、平均 342、std 0），從 pcap 重算的方向 flow 數也符合（9,741、117）；但筆電上沒有 jsonl 或 run.log（Pi 的 /tmp/wncgw 是 tmpfs）。bench 表：各環節和平均都能從 step2–4.kvl 精確重算，只有 batch256 的總計 4,982 是兩次的平均、各環節來自一次（加起來 4,971）。

### 缺少或要重跑的
1. **筆電網卡插 USB 3 重跑實驗 15**（T、Fe、Fi、Fx × C17、S_m60 × bridge／routed），先做 10 分鐘的 USB 2 對 USB 3 A／B，再對照實驗 13 的容量（feat-1）。
2. 在量測窗內量 wnc-gw 執行緒的 CPU（兩個執行檔），加 Fe 用 `interval=3600`（feat-4／5），重用 `trust_diag_gwcpu.sh`。
3. 更多速率點、3 輪，驗證 c + F／r 的拆法（bridge 的 F 輪間差 2 倍）。
4. 實際的單一 map 程式的每封包成本：prog 變體（只有 FLOWS；LEGACY ≥ 16k；沒有 EVENTS）在 117 和 9,741 個 key 用 test_run 計時（feat-3）。
5. 在接近 run 的條件下跑 bench：gw 模式、gap_ms=1000、同時有流量（step2–4 每一行都是 gap 0）。
6. 每次讀取卡住事件迴圈多久：9,741 和 16,384 筆（DECISIONS 待決）；bench 推算 C17 每次讀約 50 ms，wnc-gw 裡沒量過。
7. 從沒在 Pi 的 live run 量過：ring buffer 的特徵（每筆記錄還是配置一次記憶體）、per-CPU map 的讀取、ips 保護模式（實驗 15 只有 ids）。
8. 實驗 13–15 的損失用 0xC000 修正離線重新彙整；快照加 eth1 實體和筆電 TX 的計數（feat-2）。
9. 還開著的：C17 裡 T 自己的固定成本（兩點擬合給 5,079 條信任 flow 約 0.30 秒／秒，混了 NAPI 批次）；實驗 14 C17 routed T r1 20k = 49.05 µs 對 36.75 的離群值（屬於實驗 14 組）。

### Pi 上要看的
`ethtool -c eth0`、`/sys/class/net/eth0/{gro_flush_timeout,napi_defer_hard_irqs,threaded}`、`journalctl --list-boots` 和 11/17–11/19 的 kernel 版本；`~/cpu_alloc`、`/tmp/wncgw` 的 run.log（G011–G014、`bad_records`）、特徵 jsonl（每次讀 9,741 和 117 筆）、features_pi.sh 和 doctor 的輸出、bench 用的 prog.o（確認是 4 個 map 的版本）；實驗 14 和 15 之間 Pi 有沒有重開機。C17「只有 short」的損失是哪個計數或哪一端（eth1 實體和筆電 TX 從沒記錄）；0xC000 的確切競賽和 USB 2 的 cdc_ncm 爆發機制都只有指紋和 log 支持，沒重現。

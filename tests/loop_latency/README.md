# tests/loop_latency — feature 的記錄來得快時，`wnc-gw run` 的迴圈多久才回應

問題：`run` 的迴圈是單執行緒的，讀 alert、撤銷 trust、處理訊號、回應 `wnc-gw trust`、讀 feature 的 map 和 ring buffer、寫 feature 的輸出都在同一個迴圈。筆電的整合測試（`security_gateway/tests/integration/scenarios/feature_starve.sh`）看到 ring buffer 一直有資料時迴圈停住 18–25 秒。這裡量 Pi 上會不會發生、在什麼條件下發生。

名詞：
- **探針**：每 0.25 秒執行一次 `wnc-gw trust list`，記它多久回來。它經 control socket 由 `run` 的迴圈回答，client 等 5 秒沒有回應就放棄（算一次「沒回應」）。
- **map 最長沒被讀**：排在第二個的 map feature（`interval = 1`）兩次輸出之間最長的間隔。
- **ring 丟掉**：perpacket 範例記錄裡的 `drops`（eBPF 端 `reserve` 失敗的累計次數）在這段時間增加多少。

## 做法（2026-12-07）

- Pi 4 Model B 4 GB、鎖 1000 MHz、kernel 6.18.50+rpt-rpi-v8、Suricata 8.0.7、aarch64 release 版 wnc-gw（commit 53a3751 的程式）。全程 throttled 0x0、57–63 °C。
- 拓樸是方案 B 的 bridge（`tests/ids_inline/planb_pi.sh up`）：筆電 USB 網卡 → Pi eth0 →［wgw：br0］→ eth1.20；eth0 的 PAUSE 關掉。
- wnc-gw：`protection = "ids"`（4 條 canary 規則）、`auto = false`、log 等級 info，兩個 feature 都掛 `tc-egress`：第一個是 ring buffer（每個封包一筆），第二個是 check fixture 的 `reads_tc`（hash map、`interval = 1`）。feature 的輸出在 tmpfs。
- 流量：`make_pcap.py` 的 `udp.pcap`（214 bytes 的 UDP，50 條連線，目的 MAC 沒有人有，bridge 會 flood 到另一個 port），筆電用 `wnc-lab-gen` 容器的 tcpreplay 從 USB 網卡送，每個速率 15 秒；探針視窗從流量前 3 秒開始。
- 「trusted」：先以 2,000 pps 送著，對 50 條連線各執行一次 `wnc-gw trust add`（50／50 成功），之後封包走 TC 的 fast path。

```bash
# 筆電：檔案放到 Pi 的 /tmp/sgt（見 loop_pi.sh 開頭），pcap 放 $X
python3 -I make_pcap.py $X
docker run -d --name wnc-gen-loop --network host --cap-add NET_ADMIN --cap-add NET_RAW -v $X:/ext:ro --entrypoint sleep wnc-lab-gen:latest infinity
ssh wnc@10.254.254.2 'sudo bash /tmp/sgt/loop_pi.sh up && sudo bash /tmp/sgt/loop_pi.sh start info'
# 每個速率 R：
ssh wnc@10.254.254.2 'sudo setsid nohup bash /tmp/sgt/loop_pi.sh probe 24 rR > /dev/null 2>&1 < /dev/null &'; sleep 3
docker exec wnc-gen-loop tcpreplay -i enx9c69d3241bd9 --pps=R --loop=$((R * 15 / 1000)) /ext/udp.pcap
ssh wnc@10.254.254.2 'sudo bash /tmp/sgt/loop_pi.sh summary rR'      # 探針結束之後
# 收尾
ssh wnc@10.254.254.2 'sudo bash /tmp/sgt/loop_pi.sh stop; sudo bash /tmp/sgt/loop_pi.sh down; sudo ip link set eth0 up'
docker rm -f wnc-gen-loop
```

上面的命令是這次實際下的命令整理出來的，沒有包成一支腳本重跑過；`loop_pi.sh` 和 `make_pcap.py` 是實際用的檔案。

## 結果

每列一次、15 秒。「wnc-gw CPU」是整個探針視窗（24 或 40 秒，其中流量 15 秒）的平均，流量期間的數字要再乘上 視窗 ÷ 15。

**perpacket 範例**（`tests/features/examples`，每筆 56 bytes、2 個 derived），探針視窗 24 秒

| 流量 | 送的速率 | Pi 轉送的封包 | 網卡丟掉 | ring 丟掉 | 探針 中位數／最大 | 沒回應 | map 最長沒被讀 | wnc-gw CPU |
|---|---|---|---|---|---|---|---|---|
| 未 trust | 20 kpps | 300,006 | 0 | 0 | 15／44 ms | 0 | 1.0 秒 | 38% |
| 未 trust | 50 kpps | 460,732 | 289,273 | 0 | 16／19 ms | 0 | 1.0 秒 | 58% |
| 未 trust | 100、150、200 kpps | 460,293–461,932 | 1.04–2.69 M | 0 | 16／20–27 ms | 0 | 1.0 秒 | 59–60% |
| trusted | 50 kpps | 750,000 | 0 | 0 | 20／25 ms | 0 | 1.0 秒 | 35% |
| trusted | 100 kpps | 1,500,000 | 0 | 0 | 19／97 ms | 0 | 1.0 秒 | 61% |
| trusted | 150、200、300 kpps | 1,600,467–1,617,831 | 0.70–3.00 M | 0 | 19／21–53 ms | 0 | 1.0 秒 | 62–64% |

- 未 trust 的流量，Pi 的轉送在約 30.7 kpps（460 k ÷ 15 秒）就到頂，多的在網卡就掉了；trusted 的到約 107 kpps。
- 兩種情況 ring buffer 都沒有滿過，迴圈一直有回應。trusted 107 kpps 時 wnc-gw 的 CPU 換算成流量期間約 100%（64% × 24 ÷ 15），已經在邊緣。

**較重的 definition**（`security_gateway/tests/integration/programs/ring.o`、`ring.json`：每筆 8 bytes、41 個 derived），trusted，探針視窗 40 秒

| 送的速率 | Pi 轉送的封包 | 探針 中位數／最大 | 沒回應 | map 最長沒被讀 | wnc-gw CPU |
|---|---|---|---|---|---|
| 10 kpps | 150,018 | 18／22 ms | 0 | 1.0 秒 | 10% |
| 20 kpps | 300,021 | 17／26 ms | 0 | 1.0 秒 | 16% |
| 50 kpps | 750,002 | 17／37 ms | 0 | 1.0 秒 | 33% |
| 100 kpps | 1,478,399 | 17／1,707 ms | 3 次（各 5 秒） | 19.1 秒 | 47% |

- 100 kpps 時迴圈停了約 19 秒（流量 15 秒加上之後把 ring buffer 讀完的時間）。
- 同樣的條件，流量進行到第 5 秒時對 wnc-gw 送 SIGINT：15.0 秒後才結束（平常約 2 秒）。

**輸出在 SD 卡**（`security_gateway/tests/integration/measure_loop.sh`，Pi 上 netns 裡自己產生的流量，perpacket、20 kpps、60 秒）：6 次沒回應、map 最長 36.0 秒沒被讀，91 次取樣有 6 次 wnc-gw 在 D 狀態。輸出在 tmpfs 時同樣的流量沒有任何一次沒回應。那一組的 wnc-gw 是用 `--log-level debug` 跑的（每批記錄一行 log），CPU 的數字偏高，不要和上面的表比。

## 結論與沒有量的

- 迴圈停住的條件是「ring buffer 的記錄來得比 wnc-gw 寫得快」，或「輸出的磁碟慢」。perpacket 範例在 Pi 的轉送上限內不會發生第一種；每筆記錄比較貴的 definition 在 100 kpps 的 trusted 流量下會。
- 停住的時候，同一個迴圈裡的讀 alert、撤銷 trust、trust 到期、處理訊號都不會做。筆電的 `feature_starve.sh` 量到 alert 寫進 EVE 後 15–22 秒才被讀到；Pi 上沒有另外量 alert 的延遲（用 `trust list` 代表）。
- 原因用對照實驗確認過（`security_gateway/tests/integration/README.md`「O4 的原因」，筆電）：ring buffer 每次都讀滿 10,000 筆時 `Features::step` 立刻完成，`run` 的 `select!` 迴圈不會回到 runtime；每批之後讓出一次，`trust list` 和 alert 的讀取就恢復。排在後面的 feature 讀不到是另一個原因（`select_all` 依順序 poll），讓出也沒有用。Pi 上沒有重做這個對照。
- 每個條件只跑 1 次。沒有量：50–100 kpps 之間從哪裡開始停住、SD 卡加上外部流量、真的 dataset 流量（這裡是 50 條 UDP）。

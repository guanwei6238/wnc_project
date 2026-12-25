# 整合測試（netns）

在一個 privileged 容器裡用 network namespace 搭 `cli — gw — srv`（有的情境再加一個網段），在 gw 裡跑真的 `wnc-gw run` 和 Suricata 8.0.7，送流量，每項檢查印 PASS、FAIL 或 SKIP。寫法照 kernel `tools/testing/selftests/net/netfilter/lib.sh`：每個情境自己建 namespace、結束時刪掉；判斷方式照 suricata-verify 的 `live/` 測試（canary 封包），另外加封包守恆的計數（`research/literature/testing/SYNTHESIS.md` §1）。

```bash
# 在 security_gateway/ 裡
cargo build --target x86_64-unknown-linux-musl
bash tests/integration/run_docker.sh            # 全部情境，約 6 分鐘
bash tests/integration/run_docker.sh nat        # 只跑一個
```

## 檔案

| 檔案 | 內容 |
|---|---|
| `run_docker.sh` | 在主機上執行：用 `wnc-lab-gw` image 開 privileged 容器，掛上 musl 版 `wnc-gw`、這個目錄和 `src/features/check/tests/fixture/` |
| `run.sh` | 容器裡依序跑情境、印總結 |
| `run_pi.sh` | 在 Pi 上執行（Pi 沒有 Docker）：用獨立的 mount namespace 提供 `/it`、`/opt/sg`、`/fixture`，並把 `/var/log/wnc-gw`、`/run/wnc-gw` 換成空的 tmpfs（`LOGDIR` 可以改成 SD 卡上的目錄），再跑 `run.sh`；`--` 後面可以接別的命令 |
| `measure_loop.sh` | 量測，不是情境：ring buffer 的 feature 在不同封包速率下，`wnc-gw trust list` 多久有回應（要 tcpreplay） |
| `lib.sh` | 建 namespace 和拓樸（routed、bridge、第三個網段）、寫 `setting.toml`、啟動／停止 `wnc-gw run`、echo server 和 client、從 `trust list`、log、EVE、nft counter 讀數字 |
| `checks.sh` | routed 和 bridge 共用的基本檢查（`baseline` 在 ids、ips 各跑一次） |
| `traffic.py` | UDP／TCP echo：server 記每個 client 收到幾則、幾 bytes、內容的 sha256 和看到的 canary；client 送固定內容的訊息，可以把第 k 則換成 canary |
| `suricata.yaml`、`canary.rules` | 只載入 4 條 canary 規則（`WNC-ALERT-CANARY` 是 alert、`WNC-DROP-CANARY` 是 drop），Suricata 約 0.1 秒就緒 |
| `fixture_flows.json` | `doctor.sh` 用的 feature definition（對應 check fixture 的 `FLOWS` map） |
| `threshold.yaml`、`threshold.rules` | `threshold.sh` 用：同一條 alert canary 規則加上 `threshold: type limit, track by_src, count 1, seconds 300` |
| `programs/` | 兩支測試用的 feature 程式（aya-ebpf，`build.sh` 重編；編好的 `pinned.o`、`ring.o` 和它們的 definition 一起放）：`pins` 的 map 宣告成 pinned，`emits` 每個封包送一筆 ring buffer 記錄（definition 有 41 個 derived，讓每筆記錄夠貴） |
| `scenarios/*.sh` | 一個情境一個檔案，見下表 |

## 情境

| 情境 | 檢查 | 對應 |
|---|---|---|
| `routed.sh` | `checks.sh` 的全部：ping；TCP 串流（500 則）被 trust（看 log：連線關閉時 FIN 會刪掉 trust，結束後的 `trust list` 已經沒有它）且內容完整；UDP 流被 trust、200 則完整、**封包守恆**（Suricata 的 flow 記錄 `pkts_toserver`／`pkts_toclient` ＋ core 轉送的 ＝ 實際送達的，兩個方向）；有 alert canary 的流不被 trust、每個封包 Suricata 都看過；ips 的 drop canary 不會到 server；alert 和 trust 的競賽 | 不變式 1、2、3；A9 |
| `bridge.sh` | 同上，LAN、WAN 在同一個 bridge | 同上 |
| `nat.sh` | backend tc、ctmark 各跑 ids、ips。masquerade：tc 不 trust、ctmark 會 trust，兩種都是 300 則都到、srv 只看到 10.0.2.1、沒有內網位址的封包出去；port forward（DNAT）：alert canary 有 alert、這條流不被 trust、300 則都到 | A1、A2 |
| `half_close.sh` | ids、ips：TCP 連線被 trust 之後，cli 先關自己這一邊（FIN），srv 再送 100 則才關：100 則和 srv 的 FIN 都要到，連線結束後不在 trust map 裡 | A6 |
| `third_port.sh` | gw 多一個網段 dmz0：cli 到 dmz 的連線不被 trust、200 則都到 dmz、沒有封包從 wan0 出去 | A5 |
| `trust_end.sh` | ttl 10 秒、UDP stream timeout 5 秒：trust 結束後 UDP、TCP 都要再被 trust，conntrack 沒有 INVALID，TCP 內容完整；再用 `nf_conntrack_tcp_be_liberal = 1` 跑一次當對照組 | A8 |
| `table.sh` | 執行中 `nft delete table inet wnc_gw`：12 秒內 log 要有 WARN／ERROR，之後的 alert canary 要在 EVE | C1 |
| `doctor.sh` | 兩個 feature（tc-ingress、XDP native）掛上後跑 `wnc-gw doctor`，結束碼要是 0；run 之前的 doctor 是對照組 | B11 |
| `vlan.sh` | bridge 模式，cli 和 srv 走 VLAN 100：帶 tag 的 alert canary 要有 alert，ips 的 drop canary 不能到；最後設 `bridge-nf-filter-vlan-tagged = 1` 再跑一次當對照組 | C3 |
| `bridge_members.sh` | bridge 多一個成員 dmz0：cli 到它的連線不能被 trust、300 則都要到、不能有封包從 wan0 出去；doctor 要報第三個成員和 hairpin | REVIEW C9（note §3） |
| `hairpin.sh` | lan0 開 hairpin、後面有兩台主機（macvlan VEPA）：它們之間的連線不能被 trust、300 則都要到、不能有封包從 wan0 出去 | REVIEW C9（note §3） |
| `stalled.sh` | ids：用 SIGSTOP 讓 Suricata 停住，這時送帶 alert canary 的流不能被 trust；再用 ICMP 洪水把 NFLOG 塞滿（複本被丟），同樣不能被 trust | note T1 |
| `threshold.sh` | 規則有 `threshold: type limit, track by_src`：同一個來源第二條符合規則的流不能被 trust | note T2 |
| `route_change.sh` | routed：流量途中把路由從 wan0 改到 dmz0，之後不能再有 trusted 封包從 wan0 出去；先跑一次沒有 trust 的對照組 | note T7 |
| `exit.sh` | `when_unavailable = "drop"`，ids、ips：wnc-gw 被 SIGINT、SIGKILL 結束之後，帶 alert canary 的流不能沒經檢查就被轉送 | note S5 |
| `ttl.sh` | `ttl = 10`、`check_interval = 20`：log 上從 trusted 到 expired 不能超過 10 秒 | note S3 |
| `access.sh` | 規則檔 owner nobody、mode 666，log 目錄 owner nobody 且裡面有指向 root 檔案的 symlink：doctor 要給 A001，run 不能經 symlink 寫檔 | note S6 |
| `features_config.sh` | 同一支 XDP 程式讀兩個 map（doctor 要接受）；兩個 feature 讀同一個 map（只載入一份，或 doctor 要說）；ring buffer 設了 `interval`（doctor 要說） | note F1、F2、F3 |
| `feature_starve.sh` | ring buffer 的記錄來得比 wnc-gw 寫得快（`ping -f`）時：排在後面的 map 照樣每秒被讀、`trust list` 1 秒內有回應、alert 寫進 EVE 後 2 秒內被讀到 | note O4 |
| `feature_records.sh` | ladder、window、flowend、connend 四份範例 spec 一起跑；到期輸出；map 滿時的 G016 | — |
| `feature_scan.sh` | 每秒 5,000 條只有一個 SYN 的新 flow：`ladder`、`flowend` 有過期設定時 map 不會滿、不輸出一個封包的 flow；拿掉設定是對照組，會有 G016 | — |
| `pinned.sh` | feature 的 map 宣告成 pinned：doctor 要說、run 停止後 bpffs 不能留東西、下一次 run 不能讀到上一次的計數、兩個 feature 不能寫到同一份 | note O2 |
| `wide_range.sh` | `queue = "0-63"`、`"0-255"`、`group = "10-265"`：Suricata 要能開始檢查，否則設定要被拒絕（約 2 分鐘） | note S1 |

會失敗的檢查在說明裡寫 `REVIEW <編號>`（`REVIEW.md` 只在本機，不 commit）或 `NOTE <代號>`（repo 根目錄的 `note.md` §7，同樣只在本機）。全部情境約 15 分鐘。

## 2026-12-07：note.md §7 的問題

2026-12-07 的 review（`note.md` §7）找到的問題各寫一個情境，先確認會失敗（筆電 kernel 7.0，routed）。下面是量到的；測試本身沒有修任何東西。

| 項目 | 量到的 |
|---|---|
| T1 | Suricata 停住時帶 alert canary 的流被 trust，恢復後才有 alert、才撤銷；NFLOG 複本被丟（S022 有記）時也被 trust，之後沒有 alert、沒有撤銷。第一天跑 14 次，12 次如此；另外 2 次判成沒被 trust（見下面「T1 的 2 次不一致」） |
| T2 | 第二條流 EVE 沒有 alert，被 trust（300 則的流 3 次都是） |
| T7 | 對照組：路由改了之後 354 個封包全到 dmz。有 trust：356 個全部還是從 wan0 出去，dmz 0 個 |
| S5 | ids：SIGINT、SIGKILL 之後都是 20／20 送達、0 個 alert（SIGKILL 後 table 留著 `log group 10 accept`）。ips：SIGINT 之後 20／20 送達；SIGKILL 之後 0／20（table 留著 `queue to 0`） |
| S3 | trusted 到 expired 是 19.4 秒 |
| S6 | doctor 的 A001 沒有提規則檔和 log 目錄；run 之後 root 的 0600 檔案多了 18–20 行 feature 記錄 |
| F1、F2、F3 | F2 是 G015 error；F1 掛了 2 支程式、doctor 沒說；F3 印「read every 3600 s」、沒有 finding |
| O4 | 洪水 15 秒加上之後把 ring buffer 讀完的時間，map 有 23.9–25.4 秒沒被讀；`trust list` 5 秒逾時（平常 3–4 ms）；洪水中寫進 EVE 的 alert 過了 20.7–22.3 秒才被 wnc-gw 讀到。這段時間 wnc-gw 佔滿一顆 CPU，寫檔時進入 D 狀態 2–3 秒（輸出檔約每 3 秒輪替一次 64 MiB）。release 版也一樣（map 18.3–21.6 秒沒被讀，alert 晚 15.1–18.4 秒）。原因有兩個，用對照實驗分開確認過（下面「O4 的原因」）；另外寫檔是同步的，磁碟慢時整個迴圈一起等。記錄比較便宜（沒有 derived）或每秒 26,000 筆時 wnc-gw 讀得完，三項檢查都通過 |
| O2 | doctor 只有 G007；`PINNED` 留在 bpffs；第二次 run 沒送流量就讀到 114 個封包；兩個 hook 各 100 個封包，兩個 feature 都讀到 200 |
| S1 | 64 個 queue：Suricata 305 MiB、70 條 thread，會就緒。256 個 queue 或 group：`failed to setup/expand stream session pool`，60 秒內啟動 6 次、結束 6 次，一直沒有檢查 |

**O4 的原因**（2026-12-07 對照實驗）：在 scratchpad 的副本裡，`Features::step()` 的 `select_all(waits).await` 後面加一行由環境變數開關的 `tokio::task::yield_now().await`（repo 的程式沒有改），同一個 release 執行檔跑 `feature_starve.sh`，開、關各 2 次：

| | map 在洪水中被讀 | `trust list` | alert 多久被讀到 |
|---|---|---|---|
| 不讓出（現在的行為） | 0 次，最長 19.6、22.7 秒沒讀 | 5 秒逾時 | 16.4、19.5 秒 |
| 每批之後讓出一次 | 0 次，最長 19.6、21.1 秒沒讀 | 1 秒內 | 2 秒內 |

所以是兩件事：(1) ring buffer 每次都讀滿時 `step()` 立刻完成，`run` 的 `select!` 迴圈從不回到 runtime，其他分支（alert、trust、control、訊號）等不到事件，讓出一次就恢復；(2) `step()` 裡的 `select_all` 依 feature 的順序 poll，前面的 ring buffer 一直有資料時後面的 feature 輪不到，這一點讓出也沒有用。

**T1 的 2 次不一致**：那 2 次的流跑了 10.7 秒（正常 6.15 秒），判斷時 log 裡還沒有「connection trusted」，事後的 log 卻有、時間戳是流開始後 3 秒；同一次執行裡 wnc-gw 每 10 秒的檢查也晚了約 1 秒，所以 wnc-gw 的迴圈在那段時間有延遲。兩次都落在筆電上另一個專案的測試工作執行期間（系統 log：15:35:18–15:39:39 用了 4 分 2 秒 CPU，15:40:27–15:41:30 用了 1 分 4 秒，還會啟動、移除容器）。之後加上每 0.2 秒取樣的診斷版跑了 55 次，沒有那個工作時 44 次、自己製造負載時 11 次（fsync 加編譯 5 次，I/O 壓力 41%；反覆啟動移除 postgres 容器 6 次），全部正常：流 6.10–6.17 秒、300／300 回音、判斷和 log 一致。結論：和別的工作同時執行有關，機制沒有重現出來。

寫這組測試時踩到的：
- `ip netns exec` 給每個命令自己的 `/sys`，裡面沒有 bpffs；`pinned.sh` 另外掛一個 bpffs，用包裝腳本 bind 到 `/sys/fs/bpf`。
- 用字串比對 doctor 輸出時，feature 的名稱、檔名、map 名稱都可能剛好含有要找的字（`pinned.o`、`"PINNED"`），誤判成通過；只比對 `[G...]` 的 finding，並先去掉 map 名稱。
- echo server 回應的來源位址是出口網卡的位址；目的地是掛在 `lo` 上的位址時要在路由上指定 `src`，否則 conntrack 看到的是兩條連線、不會被 trust（`route_change.sh`）。
- `traffic.py send` 每一則沒收到回音會等 0.2 秒，回音收不到時整個流會慢很多。
- `check` 的條件裡不能直接 `exit`，會結束整個情境；包在 `( )` 裡。
- `feature_starve.sh` 的洪水每秒寫約 20–30 MB 的 JSON，連續跑會讓筆電的 I/O 壓力升高，影響其他情境的時間。

## Pi（2026-12-07）

Pi 4 Model B 4 GB、鎖 1000 MHz、kernel 6.18.50+rpt-rpi-v8、Suricata 8.0.7，aarch64 release 版的 wnc-gw，系統的 suricata.service 先停掉，用 `run_pi.sh`（輸出在 tmpfs）。

- 白箱：aarch64 的單元測試執行檔 498 過、28 失敗（和筆電相同的 27 個，另 1 個是 `issue::tests::every_warning_and_error_log_has_a_code` 要讀原始碼目錄）；用 root 跑 `--ignored` 40 個：38 過，失敗的 2 個是這次新加的 T3、T6。
- 情境：`routed`、`nat`、`half_close`、`trust_end`、`third_port`、`bridge`（載入 br_netfilter 之後）全部通過；`table`、`doctor`、`vlan` 和筆電一樣只在 REVIEW C1、B11、C3 失敗。12/07 新加的情境結果和筆電相同（T1、T2、T7 358 個封包、S5、S3 19.2 秒、S6、F1–F3、O2、S1：64 個 queue 299 MiB），只有兩個不同：
  - `bridge_members.sh`（筆電沒有 br_netfilter，只在 Pi 跑）：doctor 沒有報第三個成員和 hairpin；cli 到 dmz0 的連線被 trust，300 則只到 104 則，196 則出現在 srv 的介面。
  - `hairpin.sh`（同樣只在 Pi 跑）：同一側兩台主機的連線被 trust，300 則只到 103 則，197 則出現在 srv 的介面。
  - `feature_starve.sh` 在 Pi 上通過：netns 裡 Pi 自己產生的流量（`ping -f`、tcpreplay）最多約 16–20 kpps，release 版每筆都即時讀完。
- `measure_loop.sh`（`PROGRAM` 是 `tests/features/examples` 的 perpacket，每個封包一筆 56 bytes）：

  | 輸出位置 | 速率（要求的） | `trust list` 中位數／最大 | 沒回應 | map 最長沒被讀 | wnc-gw CPU |
  |---|---|---|---|---|---|
  | tmpfs | 2,000–20,000 pps，各 10 秒 | 15–17／15–18 ms | 0 | 1.0 秒 | 12、28、47、89% |
  | tmpfs | 40,000 pps（實際約 20 kpps） | 16／26 ms | 0 | 1.0 秒 | 98%（386,212 批，中位數每批 1 筆） |
  | SD 卡（`LOGDIR`） | 20,000 pps，60 秒 | 22／30 ms | 6 次（各 5 秒逾時） | 36.0 秒 | 42%（91 次取樣有 6 次在 D 狀態） |

  輸出在 tmpfs 時迴圈一直有回應；寫到 SD 卡時，同樣的流量讓 map 有 36 秒沒被讀。之前在 Pi 上量 feature 成本的 harness（`tests/features/examples/pi/feat_run.sh`）都把輸出掛在 tmpfs，所以沒有遇過。這張表的 wnc-gw 是 `--log-level debug`（`lib.sh` 的預設，每批記錄一行 log），CPU 偏高。用筆電當外部流量產生器的量測在 `tests/loop_latency/README.md`：perpacket 範例到 Pi 的轉送上限（trusted 約 107 kpps）都沒有停住；每筆記錄比較貴的 definition 在 100 kpps 時 map 有 19.1 秒沒被讀、SIGINT 15 秒後才結束。
- 跑完還原：suricata.service 重新啟動、解除鎖頻、`rmmod br_netfilter`、刪掉 `/tmp/sgt`；`bridge` 模組留著。Pi 原本的 `/var/log/wnc-gw` 沒有被動到。

## 2026-12-06：A1–A9 修好之後

A 類相關的情境（`nat.sh`、`routed.sh` 的 `alert_race`、`third_port.sh`、`trust_end.sh`、`half_close.sh`）全部通過；修之前每個都在對應的檢查失敗（`half_close.sh`、`nat.sh` 的 ctmark 是這次新寫的，先在修之前的程式上跑過、確認失敗）。`bridge.sh`、`vlan.sh` 要 `br_netfilter`，這次沒跑。

這次改的測試本身：
- `server_report` 是在 `$( )` 裡呼叫的，server 不是那個 subshell 的子程序，`wait` 會立刻回來，偶爾在 server 寫完報告之前就 `cat`，讀到空的（`routed.sh`、`trust_end.sh` 偶發的 JSONDecodeError）。改成等程序消失，報告先寫到 `.tmp` 再改名。
- A9 之後信任晚 0.5–1 秒，3 秒的 TCP 串流、2 秒的半關閉有時在信任之前就結束了；串流改成 500 則、半關閉 200 則。

## 結果（2026-11-22，筆電 kernel 7.0）

routed、bridge 兩種模式、ids、ips 都跑過（bridge 要先 `sudo modprobe br_netfilter`）。不屬於 REVIEW 項目的檢查全部通過；失敗的都是 REVIEW 的問題：

| 項目 | 量到的 |
|---|---|
| A1 | masquerade 的流 trust 後，core 把 167–216 個沒轉換的封包（來源 10.0.1.2）從 wan0 送出，srv 的 rp_filter 全部丟掉，300 則只到 84–133 則（ids、ips 都是，跑了 2 次） |
| A2 | port forward 的流有 alert 照樣被 trust；trust 後的封包沒經 DNAT 被送進 LAN，300 則只到 60–138 則 |
| A5 | 到 dmz 的連線被 trust，115 則被送到 wan0，dmz 只收到 85 則 |
| A8 | TCP trust 結束後 1769 個封包是 INVALID、沒再被 trust；對照組（be_liberal = 1）INVALID 是 0、會再被 trust，原因確認是 TCP 的窗追蹤。UDP 通過 |
| A9 | 10 條已在觀察中的連線，每次 3–4 條在 alert 之後被 trust（ids、ips 都是）。寫這組測試時新發現的 |
| B11 | doctor 報自己的 XDP feature 是 G015 error、tc feature 是 D006 warning，結束碼不是 0 |
| C1 | 刪掉 table 後 log 沒有任何 WARN／ERROR，之後的流量沒經檢查 |
| C3 | bridge 模式下走 VLAN 100 的流量照常通過，但 alert canary 不在 EVE、ips 的 drop canary 送到了 server（ids、ips 都是）；同樣的流程在 gw 設 `bridge-nf-filter-vlan-tagged = 1` 當對照組，alert 就出現，原因確認是這個 sysctl 的預設值 0 |

寫這組測試時踩到、已經改掉的：
- conntrack 的 entry 在 wnc-gw 重啟後還在（同一個 gw namespace），重用同一組五元組會帶著上一次的計數，所以每項檢查用自己的 port。A9 就是這樣發現的。
- 「沒被 trust」不能只看最後的 `trust list`（撤銷之後就不在了），要看 log 有沒有記過「connection trusted」。
- 流太短時 trust（開始後 1–2 秒）來得太晚，core 幾乎沒轉送，A1 一開始因此通過；`nat.sh` 改成 300 則，並先檢查 core 確實轉送了一部分。
- `check` 的條件在 `check` 自己的範圍裡執行，條件裡不能用呼叫者的 `$1`、`$2`。
- `fwd` 是 nft 的保留字，不能當 chain 名稱；規則上的 counter 要用 `nft reset rules` 歸零。
- echo server 用 `ss` 確認 port 已經 bind 才送；改之前偶爾整個 report 是空的（原因推測是 server 還沒起來，沒直接確認）。

## 和 Pi 的差別

- 共用筆電的 kernel（7.0），Pi 是 6.18。kernel 需要時自己載入的 module（nft_queue、nfnetlink_log、nft_nat、8021q 等）跑完會留著；不會卸載任何 module。
- veth 沒有真的網卡的 offload、驅動的行為；XDP native 是 veth 自己的實作。數字只代表邏輯正確，不代表效能。
- bridge 模式要 br_netfilter（`sudo modprobe br_netfilter`）。載入後主機上所有 bridge（包括 Docker 的網路）的流量都會經過 iptables／nft，所以由開發者決定什麼時候載入。
- namespace 的 sysctl 預設值來自主機，例如 rp_filter = 2（A1 的封包就是被它丟掉的）；Pi 的預設值可能不同。

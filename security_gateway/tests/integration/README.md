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
| `lib.sh` | 建 namespace 和拓樸（routed、bridge、第三個網段）、寫 `setting.toml`、啟動／停止 `wnc-gw run`、echo server 和 client、從 `trust list`、log、EVE、nft counter 讀數字 |
| `checks.sh` | routed 和 bridge 共用的基本檢查（`baseline` 在 ids、ips 各跑一次） |
| `traffic.py` | UDP／TCP echo：server 記每個 client 收到幾則、幾 bytes、內容的 sha256 和看到的 canary；client 送固定內容的訊息，可以把第 k 則換成 canary |
| `suricata.yaml`、`canary.rules` | 只載入 4 條 canary 規則（`WNC-ALERT-CANARY` 是 alert、`WNC-DROP-CANARY` 是 drop），Suricata 約 0.1 秒就緒 |
| `fixture_flows.json` | `doctor.sh` 用的 feature definition（對應 check fixture 的 `FLOWS` map） |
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

會失敗的檢查在說明裡寫 `REVIEW <編號>`（`REVIEW.md` 只在本機，不 commit）。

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

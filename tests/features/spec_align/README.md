# 特徵 spec 和手寫 eBPF 程式的逐筆比對

同一份 pcap、同樣的 pcap 時間（`features test --pcap-time`），比對 `security_gateway/spec_examples/` 的 spec 和 `../examples/` 的手寫程式輸出的每一筆紀錄。都在 Docker 裡跑（只給 CAP_BPF、CAP_NET_ADMIN），用 BPF_PROG_TEST_RUN，不經過網卡。

| 檔案 | 比什麼 |
|---|---|
| `hand.sh` | 跑 `ladder`、`window`、`flowend` 三個 spec（約 2 分鐘），再呼叫 `hand_compare.py`。`ladder`、`flowend` 會先拿掉過期設定，因為手寫程式沒有 |
| `hand_compare.py` | 三個 spec 的逐欄位比對；有不在下面清單裡的差異，exit code 就不是 0 |
| `connend.sh` | 跑 `connend` spec（IoT-23 整份 pcap），再呼叫 `connend_compare.py` |
| `connend_compare.py` | `connend` 的整筆比對 |

```bash
BIN=<wnc-gw 執行檔> bash hand.sh     # 輸出在 ~/datasets/feature_align/spec_record/
```

手寫程式的輸出：window、flowend 的 ddos0112_p0 和 wed60 沿用 `~/datasets/feature_align/` 裡的舊檔，其他由 `hand.sh` 重跑。

## 結果（2026-12-24）

| spec | 資料 | 相同／總筆數 |
|---|---|---|
| window（N＝10） | 5 個 CICIoT2023 案例，7 份 pcap | 15,823／15,823 |
| window（N＝100） | 4 個 CICIoT2023 案例 | 1,567／1,567 |
| ladder | ids2017_wed、C17_Portscan | 135,082／135,082 |
| flowend | ddos0112_p0 | 15,936／15,936 |
| flowend | wed60 | 1,924／1,928，另 4 筆是時間倒退 |
| flowend | ids2017_wed | 40,483／40,540，另 57 筆是時間倒退 |

- window 比 72 個欄位（不含 `proto_mode`）。舊輸出的 std、var 是 12/07 改算法之前算的，所以推導欄位容許 1e-9 的相對誤差；XSS 用現在的 wnc-gw 重跑手寫程式，2,812 筆的 72 個欄位完全相同。
- wed60 的舊輸出用另一種 std 公式，只比 eBPF 寫的 78 個欄位。
- ladder 的手寫程式沒有讀 pcap 時間的版本，`ipd_min_ns` 改和直接從 pcap 算的值比；`last_ns` 沒有比。

## 和手寫程式不同的地方

比對時會換算或允許的：

- **ladder**：spec 不能比較位址大小，所以給的是第一個封包的方向，不是「小的位址在前」。長度分布是 8 個欄位，不是陣列。
- **window**：沒有 `proto_mode`，只有各協定的封包數。N 寫死在 spec 裡，N＝100 要改檔案。
- **flowend**：手寫程式把沒有 port 的封包以位址對合成一條 flow，spec 照協定分開（這三份 pcap 沒有因此產生差異）。
- **還沒有值的 min**：spec 是 null，手寫程式是型別的最大值或 -1；max 是 0。
- **時間倒退的封包**：spec 的間隔是無號數，會變成很大的值，所以那條 flow 的 min、max、mean、std 不同；總和換算成有號數後相同。

這些 pcap 沒有測到的：

- TCP／UDP header 被截斷、IPv4 header 長度小於 5。
- 平方和溢位（手寫程式停在最大值，spec 會繞回）。
- 超過 65,536 條 flow 的 flowend（手寫程式可放 1,048,576 條）。

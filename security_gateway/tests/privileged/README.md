# 需要權限的單元測試

wnc-gw 裡標了 `#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]` 的單元測試，要把 eBPF 程式載入 kernel，一般的 `cargo test` 會跳過。`run_docker.sh` 編出 lib 的測試執行檔，放進只有 `CAP_BPF`、`CAP_NET_ADMIN` 的容器裡跑（和之後的 privd 一樣沒有 `CAP_PERFMON`，verifier 比較嚴）。

```sh
bash tests/privileged/run_docker.sh                    # 全部（在 security_gateway/ 裡執行）
bash tests/privileged/run_docker.sh datapath::ingress  # 只跑 core eBPF 程式的
```

容器共用筆電的 kernel（7.0），Pi 是 6.18：verifier 和 `BPF_PROG_TEST_RUN` 的行為可能不同（例如 7.1 起 L3 header 不完整的封包會直接 EINVAL），發布前要把 aarch64 的測試執行檔拿到 Pi 上用 sudo 跑一次（還沒做）。

## core eBPF 程式（`src/datapath/ingress/tests/`）

用 `BPF_PROG_TEST_RUN` 對只載入、沒掛上的 core 程式送造好的封包，檢查回傳值、TRUST map 和 COUNTERS 的變化、程式改過的封包（TTL、checksum）。做法照 Katran 的 fixture（封包＋預期回傳值＋預期輸出封包）；依據見 `research/literature/testing/SYNTHESIS.md` §2.1。

- test_run 從 loopback（ifindex 1）送進來，所以測試把 LAN、WAN 設成 1 和 2，`PEER[1] = 2`。
- redirect 只回傳 7（`TC_ACT_REDIRECT`），不會真的送出，看不到往哪張網卡送；往哪送由 netns 整合測試負責。
- tag 在封包裡的 VLAN 測得到；rx-vlan-offload 時 tag 在 metadata 的情況測不到。

| 檔案 | 測什麼 |
|---|---|
| `packet.rs` | 造封包（Ethernet、IPv4／IPv6、TCP／UDP、VLAN、IP option、分片）、載入 core、跑一次 |
| `fast_path.rs` | 信任的連線兩個方向都 redirect 並計數；沒信任、沒有 PEER、別的協定、multicast、分片、VLAN、IPv6 extension header 交回 kernel；IP option 之後找得到 port |
| `control.rs` | 純 SYN 刪掉兩個方向；SYN-ACK 不刪；FIN、RST 交回 kernel 並刪掉信任（A6） |
| `malformed.rs` | 截斷、IHL < 5、版本不是 4、IPv6 長度不符（A7）；Ethernet padding 可以 |
| `routed.rs` | routed 減 TTL／hop limit、checksum 正確、只改這兩處；TTL ≤ 1 交回 kernel；bridge 不動 TTL |
| `keys.rs` | 五元組和 key 互轉；IPv4 和同前綴的 IPv6 不撞 key（A3） |
| `capacity.rs` | TRUST 放滿 16,384 條連線後回報 full、不留半筆 |

## 結果（2026-11-22，筆電 7.0、容器只有 CAP_BPF＋CAP_NET_ADMIN）

34 個裡 27 個通過、7 個失敗，失敗的都是 `security_gateway/REVIEW.md` 列的問題（修好後應該通過）：

| 測試 | REVIEW |
|---|---|
| `keys::an_ipv6_packet_does_not_hit_an_ipv4_trust`：src `a00:102::`、dst `a00:202::` 的 IPv6 封包被 10.0.1.2 → 10.0.2.2 的信任 redirect | A3（原本是推論，這裡確認） |
| `control::a_fin_ends_trust`、`control::an_rst_ends_trust` | A6 |
| `malformed::an_ipv4_header_length_below_5_is_not_redirected`、`an_ipv4_ethertype_with_another_ip_version_is_not_redirected`、`an_ipv4_packet_longer_than_the_frame_is_not_redirected`、`an_ipv6_packet_longer_than_the_frame_is_not_redirected` | A7 |

另外不用權限的 `keys::an_ipv6_key_whose_low_words_are_zero_*` 兩個（A3）在一般的 `cargo test` 就會失敗。

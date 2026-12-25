//! A connection as the core's connection program (gw-ebpf's `conn`) keeps and sends it, and how
//! wnc-gw loads that program (DECISIONS.md §26).

/// `drops` is only set in a record that is sent; `o_`: the originator's side, `r_`: the responder's.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Conn {
    pub first_ns: u64,
    pub last_ns: u64,
    pub drops: u64,
    pub close_at: u64,
    pub attempt_at: u64,
    pub expire_at: u64,
    pub reset_at: u64,
    pub deadline_ns: u64,
    pub hist_lo: u64,
    pub hist_hi: u64,
    pub o_pkts: u64,
    pub o_ip_bytes: u64,
    pub o_payload: u64,
    pub o_size: u64,
    pub o_start_seq: u64,
    pub o_hist_last_syn: u64,
    pub o_hist_last_fin: u64,
    pub o_hist_last_rst: u64,
    pub o_last_seq: u32,
    pub o_ack_seq: u32,
    pub o_seq_wraps: u32,
    pub o_ack_wraps: u32,
    pub o_fin_cnt: u32,
    pub o_rxmt_cnt: u32,
    pub o_rxmt_thresh: u32,
    pub o_zw_cnt: u32,
    pub o_zw_thresh: u32,
    pub o_state: u8,
    pub o_prev_state: u8,
    pub o_did_close: u8,
    pub o_active: u8,
    pub r_pkts: u64,
    pub r_ip_bytes: u64,
    pub r_payload: u64,
    pub r_size: u64,
    pub r_start_seq: u64,
    pub r_hist_last_syn: u64,
    pub r_hist_last_fin: u64,
    pub r_hist_last_rst: u64,
    pub r_last_seq: u32,
    pub r_ack_seq: u32,
    pub r_seq_wraps: u32,
    pub r_ack_wraps: u32,
    pub r_fin_cnt: u32,
    pub r_rxmt_cnt: u32,
    pub r_rxmt_thresh: u32,
    pub r_zw_cnt: u32,
    pub r_zw_thresh: u32,
    pub r_state: u8,
    pub r_prev_state: u8,
    pub r_did_close: u8,
    pub r_active: u8,
    pub orig_h: u32,
    pub resp_h: u32,
    pub orig_p: u16,
    pub resp_p: u16,
    pub hist_len: u32,
    pub hist_seen: u32,
    pub proto: u8,
    pub conn_state: u8,
    pub reason: u8,
    pub cause: u8,
    pub re_state: u8,
    pub tcp_active: u8,
    pub inact_on: u8,
    pub flags: u8,
}

/// The connection map's key.
pub const KEY_LEN: usize = 16;

/// CN_STATS: connections not kept because the map was full, records the ring could not take.
pub const STAT_MAP_FULL: u32 = 0;
pub const STAT_RING_FULL: u32 = 1;
pub const STATS: u32 = 2;

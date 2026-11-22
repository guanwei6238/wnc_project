//! Entries a feature program may have (`reads_*`) and entries that change where packets go or
//! what they contain, which a feature program must not do (REVIEW B1, B2, B13).

#![no_std]
#![no_main]

use aya_ebpf::bindings::tcx_action_base::{TCX_DROP, TCX_NEXT, TCX_PASS};
use aya_ebpf::bindings::xdp_action::{XDP_PASS, XDP_TX};
use aya_ebpf::btf_maps::HashMap;
use aya_ebpf::helpers::bpf_redirect;
use aya_ebpf::macros::{btf_map, classifier, map, xdp};
use aya_ebpf::maps::{HashMap as LegacyHashMap, ProgramArray};
use aya_ebpf::programs::{TcContext, XdpContext};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key {
    saddr: u32,
    sport: u16,
    pad: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Value {
    packets: u64,
    bytes: u64,
}

#[btf_map]
static FLOWS: HashMap<Key, Value, 1024> = HashMap::new();

#[map]
static LEGACY: LegacyHashMap<Key, Value> = LegacyHashMap::with_max_entries(1024, 0);

#[map]
static JUMP: ProgramArray = ProgramArray::with_max_entries(1, 0);

fn count(saddr: u32, len: u64) {
    let key = Key { saddr, sport: 0, pad: 0 };
    match FLOWS.get_ptr_mut(&key) {
        Some(v) => unsafe {
            (*v).packets += 1;
            (*v).bytes += len;
        },
        None => {
            let _ = FLOWS.insert(&key, &Value { packets: 1, bytes: len }, 0);
        }
    }
    let _ = LEGACY.insert(&key, &Value { packets: 1, bytes: len }, 0);
}

fn saddr(ctx: &TcContext) -> u32 {
    ctx.load::<u32>(26).unwrap_or(0)
}

#[classifier]
pub fn reads_tc(ctx: TcContext) -> i32 {
    count(saddr(&ctx), u64::from(ctx.skb.len()));
    TCX_NEXT
}

#[classifier]
pub fn redirects(ctx: TcContext) -> i32 {
    count(saddr(&ctx), 0);
    unsafe { bpf_redirect(1, 0) as i32 }
}

#[classifier]
pub fn stores_bytes(ctx: TcContext) -> i32 {
    let _ = ctx.store(26, &0u32, 0);
    TCX_NEXT
}

#[classifier]
pub fn tail_calls(ctx: TcContext) -> i32 {
    unsafe { JUMP.tail_call(&ctx, 0) };
    TCX_NEXT
}

#[classifier]
pub fn returns_pass(ctx: TcContext) -> i32 {
    count(saddr(&ctx), 0);
    TCX_PASS
}

#[classifier]
pub fn drops(ctx: TcContext) -> i32 {
    count(saddr(&ctx), 0);
    TCX_DROP
}

#[xdp]
pub fn reads_xdp(ctx: XdpContext) -> u32 {
    count(0, (ctx.data_end() - ctx.data()) as u64);
    XDP_PASS
}

#[xdp]
pub fn transmits(ctx: XdpContext) -> u32 {
    count(0, (ctx.data_end() - ctx.data()) as u64);
    XDP_TX
}

#[xdp]
pub fn xdp_redirects(_ctx: XdpContext) -> u32 {
    unsafe { bpf_redirect(1, 0) as u32 }
}

#[xdp(map = "devmap")]
pub fn on_devmap(_ctx: XdpContext) -> u32 {
    XDP_PASS
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

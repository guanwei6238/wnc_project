//! A feature program that sends one ring buffer record per packet (scenarios/feature_starve.sh).

#![no_std]
#![no_main]

use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::btf_maps::RingBuf;
use aya_ebpf::macros::{btf_map, classifier};
use aya_ebpf::programs::TcContext;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    saddr: u32,
    len: u32,
}

#[btf_map]
static EVENTS: RingBuf<Event, { 1 << 22 }> = RingBuf::new();

#[classifier]
pub fn emits(ctx: TcContext) -> i32 {
    if let Some(mut entry) = EVENTS.reserve(0) {
        entry.write(Event { saddr: ctx.load::<u32>(26).unwrap_or(0), len: ctx.skb.len() });
        entry.submit(0);
    }
    TCX_NEXT
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

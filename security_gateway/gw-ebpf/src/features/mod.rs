mod connend;
mod firstn;
mod flowend;
mod ladder;
mod perpacket;
mod shared;
mod spec_tail;
mod spec_vm;
mod timewindow;
mod window;

use core::ptr::{NonNull, read_volatile};

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::__sk_buff;
use aya_ebpf::programs::TcContext;

// Written by wnc-gw before loading (.rodata), so the verifier drops the code of features left at 0.
#[unsafe(no_mangle)]
static FEAT_PERPACKET: u32 = 0;
#[unsafe(no_mangle)]
static FEAT_FIRSTN: u32 = 0;
#[unsafe(no_mangle)]
static FEAT_LADDER: u32 = 0;
#[unsafe(no_mangle)]
static FEAT_TIMEWINDOW: u32 = 0;
#[unsafe(no_mangle)]
static FEAT_WINDOW: u32 = 0;
#[unsafe(no_mangle)]
static FEAT_FLOWEND: u32 = 0;
#[unsafe(no_mangle)]
static FEAT_CONNEND: u32 = 0;

#[inline(always)]
fn on(switch: &u32) -> bool {
    unsafe { read_volatile(switch) != 0 }
}

// Each feature is its own subprogram, so the stack the fast path uses in the caller and a feature's own
// stack add up only along one call chain (the verifier allows 512 bytes in total).
#[inline(never)]
fn perpacket(skb: NonNull<__sk_buff>) -> u64 {
    perpacket::perpacket(&TcContext::new(skb))
}

#[inline(never)]
fn timewindow(skb: NonNull<__sk_buff>, gap: u64) {
    timewindow::timewindow(&TcContext::new(skb), gap)
}

#[inline(never)]
fn firstn(skb: NonNull<__sk_buff>) {
    firstn::firstn(&TcContext::new(skb))
}

#[inline(never)]
fn firstn_nth(skb: NonNull<__sk_buff>, n: u64) {
    firstn::firstn_nth(&TcContext::new(skb), n)
}

#[inline(never)]
fn ladder(skb: NonNull<__sk_buff>) -> u64 {
    ladder::ladder_count(&TcContext::new(skb))
}

#[inline(never)]
fn window(skb: NonNull<__sk_buff>) {
    window::window(&TcContext::new(skb))
}

#[inline(never)]
fn flowend(skb: NonNull<__sk_buff>) {
    flowend::flowend(&TcContext::new(skb))
}

#[inline(never)]
fn connend(skb: NonNull<__sk_buff>) {
    connend::connend(&TcContext::new(skb))
}

#[inline(never)]
fn spec(skb: NonNull<__sk_buff>) {
    spec_vm::run(&TcContext::new(skb))
}

/// Before anything else: the program generated from feature specs, if there is one (tail call).
#[inline(always)]
pub fn generated_specs(ctx: &TcContext) {
    if spec_tail::on() {
        spec_tail::hand_over(ctx);
    }
}

/// The features computed on every packet, before the fast path: the feature specs' program, then
/// the built-in features. perpacket hands its gap to
/// timewindow (one last-seen map for both); with ladder on, firstn uses ladder's packet count.
#[inline(always)]
pub fn every_packet(ctx: &TcContext) {
    let skb = unsafe { NonNull::new_unchecked(ctx.as_ptr() as *mut __sk_buff) };
    // First: called after the built-in features, the verifier would go through it once for each
    // state they leave (they and the specs use different maps, so the order changes nothing else).
    if spec_vm::on() {
        spec(skb);
    }
    let gap = if on(&FEAT_PERPACKET) { perpacket(skb) } else { shared::last::ASK };
    if on(&FEAT_LADDER) {
        let n = ladder(skb);
        if on(&FEAT_FIRSTN) {
            firstn_nth(skb, n);
        }
    } else if on(&FEAT_FIRSTN) {
        firstn(skb);
    }
    if on(&FEAT_TIMEWINDOW) {
        timewindow(skb, gap);
    }
    if on(&FEAT_WINDOW) {
        window(skb);
    }
    if on(&FEAT_FLOWEND) {
        flowend(skb);
    }
    if on(&FEAT_CONNEND) {
        connend(skb);
    }
}

/// The features computed only on packets the core hands back to the kernel (not trusted, or
/// SYN/FIN/RST): none yet (DECISIONS.md §25).
#[inline(always)]
pub fn handed_back(_ctx: &TcContext) {}

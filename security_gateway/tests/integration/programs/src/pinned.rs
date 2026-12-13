//! A feature program whose map is declared pinned by name (scenarios/pinned.sh).

#![no_std]
#![no_main]

use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::macros::{classifier, map};
use aya_ebpf::maps::HashMap;
use aya_ebpf::programs::TcContext;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Key {
    saddr: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Value {
    packets: u64,
    bytes: u64,
}

#[map]
static PINNED: HashMap<Key, Value> = HashMap::pinned(1024, 0);

#[classifier]
pub fn pins(ctx: TcContext) -> i32 {
    let key = Key { saddr: ctx.load::<u32>(26).unwrap_or(0), pad: 0 };
    let len = u64::from(ctx.skb.len());
    match PINNED.get_ptr_mut(&key) {
        Some(v) => unsafe {
            (*v).packets += 1;
            (*v).bytes += len;
        },
        None => {
            let _ = PINNED.insert(&key, &Value { packets: 1, bytes: len }, 0);
        }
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

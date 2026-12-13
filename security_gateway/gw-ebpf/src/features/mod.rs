mod shared;
mod spec_tail;

use aya_ebpf::programs::TcContext;

/// Before anything else: the program generated from feature specs, if there is one (tail call).
#[inline(always)]
pub fn generated_specs(ctx: &TcContext) {
    if spec_tail::on() {
        spec_tail::hand_over(ctx);
    }
}

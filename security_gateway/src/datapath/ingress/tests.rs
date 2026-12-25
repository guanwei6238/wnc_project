use super::*;

mod capacity;
mod control;
mod elf;
mod fast_path;
mod keys;
mod listing;
mod malformed;
mod packet;
mod routed;
mod spec;
mod spec_edge;
mod spec_record;

fn tuple(protocol: Protocol, src: &str, dst: &str) -> FiveTuple {
    FiveTuple::new(protocol, src.parse().unwrap(), dst.parse().unwrap()).unwrap()
}

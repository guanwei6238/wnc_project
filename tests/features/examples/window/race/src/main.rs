//! Several CPUs updating the window example's single WIN entry at the same time: BPF_PROG_TEST_RUN from one
//! thread per CPU (each pinned), packets dealt round-robin, the main thread draining WINDOWS meanwhile.
//!
//!   window-race <prog.o> <entry> <pcap> <threads> <repeat> <N>

use std::os::fd::{AsFd, AsRawFd};
use std::sync::atomic::{AtomicUsize, Ordering};

use aya::maps::{Array, MapData, RingBuf};
use aya::programs::SchedClassifier;
use aya::Ebpf;

#[repr(C)]
#[derive(Clone, Copy)]
struct Window {
    seq: u64,
    packets: u32,
    min_len: u32,
    max_len: u32,
    proto_mode: u32,
    len_sum: u64,
    len_sumsq: u64,
    ts_min: u64,
    ts_max: u64,
    iat_sum: i64,
    prev_ns: u64,
    counters: [u32; 31],
}

unsafe impl aya::Pod for Window {}

const BPF_PROG_TEST_RUN: libc::c_long = 10;

fn test_run(fd: i32, packet: &[u8]) -> u32 {
    let mut attr = [0u8; 128];
    attr[0..4].copy_from_slice(&(fd as u32).to_ne_bytes());
    attr[8..12].copy_from_slice(&(packet.len() as u32).to_ne_bytes());
    attr[16..24].copy_from_slice(&(packet.as_ptr() as u64).to_ne_bytes());
    attr[32..36].copy_from_slice(&1u32.to_ne_bytes());
    let r = unsafe { libc::syscall(libc::SYS_bpf, BPF_PROG_TEST_RUN, attr.as_mut_ptr(), attr.len() as u32) };
    assert!(r == 0, "error: BPF_PROG_TEST_RUN failed: {}", std::io::Error::last_os_error());
    u32::from_ne_bytes(attr[4..8].try_into().unwrap())
}

fn pin(cpu: usize) {
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        assert!(libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &set) == 0, "error: cannot pin to cpu {cpu}");
    }
}

fn packets(path: &str) -> Vec<Vec<u8>> {
    let b = std::fs::read(path).expect("error: cannot read the pcap");
    assert!(b[..4] == [0xd4, 0xc3, 0xb2, 0xa1] || b[..4] == [0x4d, 0x3c, 0xb2, 0xa1], "error: only little-endian classic pcap");
    let (mut off, mut out) = (24, Vec::new());
    while off + 16 <= b.len() {
        let incl = u32::from_le_bytes(b[off + 8..off + 12].try_into().unwrap()) as usize;
        if off + 16 + incl > b.len() {
            break;
        }
        out.push(b[off + 16..off + 16 + incl].to_vec());
        off += 16 + incl;
    }
    out
}

#[derive(Default, Debug)]
struct Seen {
    windows: u64,
    packets: u64,
    not_n: u64,
    len_outside_min_max: u64,
    seq_repeated: u64,
}

fn check(s: &mut Seen, w: &Window, n: u32, seqs: &mut Vec<u64>) {
    s.windows += 1;
    s.packets += u64::from(w.packets);
    s.not_n += u64::from(w.packets != n);
    let (lo, hi) = (u64::from(w.min_len) * u64::from(w.packets), u64::from(w.max_len) * u64::from(w.packets));
    s.len_outside_min_max += u64::from(w.len_sum < lo || w.len_sum > hi);
    seqs.push(w.seq);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert!(a.len() == 7, "usage: window-race <prog.o> <entry> <pcap> <threads> <repeat> <N>");
    let (threads, repeat, n): (usize, usize, u32) = (a[4].parse().unwrap(), a[5].parse().unwrap(), a[6].parse().unwrap());
    let mut ebpf = Ebpf::load(&std::fs::read(&a[1]).expect("error: cannot read the program")).expect("error: load");
    let prog: &mut SchedClassifier = ebpf.program_mut(&a[2]).expect("error: no such entry").try_into().unwrap();
    prog.load().expect("error: verifier");
    let fd = prog.fd().unwrap().as_fd().as_raw_fd();
    let mut ring = RingBuf::try_from(ebpf.take_map("WINDOWS").unwrap()).unwrap();
    let win: Array<MapData, Window> = Array::try_from(ebpf.take_map("WIN").unwrap()).unwrap();
    let pkts = packets(&a[3]);
    let ipv4_or_arp = pkts.iter().filter(|p| p.len() >= 14 && (p[12..14] == [8, 0] || p[12..14] == [8, 6])).count();
    let done = AtomicUsize::new(0);
    let (mut seen, mut seqs) = (Seen::default(), Vec::new());
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        for t in 0..threads {
            let (pkts, done) = (&pkts, &done);
            scope.spawn(move || {
                pin(t);
                for _ in 0..repeat {
                    for p in pkts.iter().skip(t).step_by(threads) {
                        test_run(fd, p);
                    }
                }
                done.fetch_add(1, Ordering::SeqCst);
            });
        }
        loop {
            let finished = done.load(Ordering::SeqCst) == threads;
            while let Some(item) = ring.next() {
                let w: Window = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
                check(&mut seen, &w, n, &mut seqs);
            }
            if finished {
                break;
            }
            std::thread::yield_now();
        }
    });
    let elapsed = started.elapsed().as_secs_f64();
    let last = win.get(&0, 0).unwrap();
    seqs.sort_unstable();
    seqs.dedup();
    seen.seq_repeated = seen.windows - seqs.len() as u64;
    let sent = (ipv4_or_arp * repeat) as u64;
    println!(
        "threads={threads} repeat={repeat} N={n} test_runs={} ipv4_or_arp={sent} windows={} counted={} (+{} in the unfinished window) lost={} ({:.4}%) windows_not_N={} len_outside_min_max={} seq_repeated={} last_seq={} seconds={elapsed:.2}",
        pkts.len() * repeat,
        seen.windows,
        seen.packets,
        last.packets,
        sent as i64 - (seen.packets + u64::from(last.packets)) as i64,
        100.0 * (sent as f64 - (seen.packets + u64::from(last.packets)) as f64) / sent as f64,
        seen.not_n,
        seen.len_outside_min_max,
        seen.seq_repeated,
        last.seq,
    );
}

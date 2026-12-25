use std::cell::Cell;

use super::*;

#[repr(C, align(8))]
struct Aligned<T: ?Sized>(T);

/// Its FLOWS hash map: 8-byte key (saddr, sport, pad), 16-byte value (packets, bytes).
static FIXTURE: &Aligned<[u8]> = &Aligned(*include_bytes!("../../../features/check/tests/fixture/fixture.o"));

fn key(n: u32) -> [u8; 8] {
    let mut k = [0u8; 8];
    k[..4].copy_from_slice(&n.to_le_bytes());
    k
}

fn value(deadline: u64) -> [u8; 16] {
    let mut v = [0u8; 16];
    v[..8].copy_from_slice(&deadline.to_le_bytes());
    v
}

fn deadline(t: &Table, i: usize) -> u64 {
    u64::from_le_bytes(t.value(i, 0)[..8].try_into().unwrap())
}

fn flows() -> (UserProgram, Table, RawFd) {
    let mut program = UserProgram::load(&FIXTURE.0, "reads_tc", Attach::TcxEgressLast).expect("the fixture loads");
    let table = program.take_table("FLOWS", 8, 16, false).expect("FLOWS is a hash map");
    let fd = table.data.fd().as_fd().as_raw_fd();
    (program, table, fd)
}

fn has(fd: RawFd, n: u32) -> bool {
    lookup(fd, &key(n), &mut [0u8; 16], 0).unwrap()
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn take_expired_keeps_and_deletes_only_the_expired_entries() {
    let (_program, mut table, fd) = flows();
    for (n, d) in [(1, 100), (2, 200), (3, 0), (4, 150)] {
        assert!(update(fd, &key(n), &value(d), 0).unwrap());
    }
    table.read(16).unwrap();
    table.take_expired(|t, i| (1..=150).contains(&deadline(t, i))).unwrap();
    let mut kept: Vec<u8> = (0..table.len()).map(|i| table.key(i)[0]).collect();
    kept.sort_unstable();
    assert_eq!(kept, [1, 4]);
    assert_eq!([1, 2, 3, 4].map(|n| has(fd, n)), [false, true, true, false]);
}

#[test]
#[ignore = "needs CAP_BPF and CAP_NET_ADMIN"]
fn an_entry_updated_after_the_read_goes_back_unless_the_program_made_a_new_one() {
    let (_program, mut table, fd) = flows();
    for n in [1, 2] {
        assert!(update(fd, &key(n), &value(100), 0).unwrap());
    }
    table.read(16).unwrap();
    // The first check sees the read; the second, after the delete, sees a packet that moved the
    // deadline on. For key 2 the program has also made a new entry in between.
    let checks = Cell::new(0);
    table
        .take_expired(|t, i| {
            checks.set(checks.get() + 1);
            if checks.get() % 2 == 1 {
                return true;
            }
            if t.key(i)[0] == 2 {
                assert!(update(fd, &key(2), &value(7), 0).unwrap());
            }
            false
        })
        .unwrap();
    assert_eq!(checks.get(), 4);
    assert_eq!((0..table.len()).map(|i| table.key(i)[0]).collect::<Vec<_>>(), [2]);
    let mut v = [0u8; 16];
    assert!(lookup(fd, &key(1), &mut v, 0).unwrap(), "key 1 is put back");
    assert!(lookup(fd, &key(2), &mut v, 0).unwrap());
    assert_eq!(u64::from_le_bytes(v[..8].try_into().unwrap()), 7, "the program's new entry for key 2 stays");
}

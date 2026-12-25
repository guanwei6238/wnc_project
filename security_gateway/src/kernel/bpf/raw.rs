//! Programs wnc-gw writes itself (the feature specs' generated program, DECISIONS.md §26), loaded
//! without an object file.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use super::user::{BpfMap, bpf_syscall, update};

const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_BTF_LOAD: libc::c_long = 18;
const BPF_MAP_TYPE_HASH: u32 = 1;
const LOG_SIZE: usize = 4 << 20;

#[derive(Debug, thiserror::Error)]
pub enum RawProgramError {
    #[error("the verifier refused program {name:?}: {error}{log}")]
    Load { name: String, error: io::Error, log: String },
    #[error("cannot put program {name:?} in slot {index} of its program array: {error}")]
    Slot { name: String, index: u32, error: io::Error },
}

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[derive(Debug, thiserror::Error)]
#[error("cannot create map {name:?}: {error}")]
pub struct CreateMapError {
    name: String,
    error: String,
}

#[repr(C)]
#[derive(Default)]
struct BtfLoadAttr {
    btf: u64,
    log_buf: u64,
    btf_size: u32,
    log_size: u32,
    log_level: u32,
    _pad: u32,
}

#[repr(C)]
#[derive(Default)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
    map_ifindex: u32,
    btf_fd: u32,
    btf_key_type_id: u32,
    btf_value_type_id: u32,
}

const LOCKED_KEY: u32 = 5;
const LOCKED_VALUE: u32 = 6;

/// The BTF of a map whose value is `struct { struct bpf_spin_lock lock; u32 status; u8 data[]; }`:
/// the kernel only lets programs lock a value whose BTF says where the lock is.
fn locked_btf(key_size: usize, value_size: usize) -> Vec<u8> {
    fn name(strings: &mut Vec<u8>, s: &str) -> u32 {
        let at = strings.len() as u32;
        strings.extend(s.bytes().chain([0]));
        at
    }
    const INT: u32 = 1;
    const ARRAY: u32 = 3;
    const STRUCT: u32 = 4;
    let mut strings = vec![0u8];
    let mut words: Vec<u32> = Vec::new();
    let s = &mut strings;
    words.extend([name(s, "u32"), INT << 24, 4, 32]);
    words.extend([name(s, "u8"), INT << 24, 1, 8]);
    words.extend([name(s, "bpf_spin_lock"), STRUCT << 24 | 1, 4, name(s, "val"), 1, 0]);
    words.extend([0, ARRAY << 24, 0, 2, 1, (value_size - 8) as u32]);
    words.extend([0, ARRAY << 24, 0, 2, 1, key_size as u32]);
    words.extend([name(s, "record"), STRUCT << 24 | 3, value_size as u32]);
    words.extend([name(s, "lock"), 3, 0, name(s, "status"), 1, 32, name(s, "data"), 4, 64]);
    let types: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let mut out = Vec::new();
    out.extend(0xeb9fu16.to_ne_bytes());
    out.extend([1, 0]);
    for w in [24, 0, types.len() as u32, types.len() as u32, strings.len() as u32] {
        out.extend(w.to_ne_bytes());
    }
    out.extend(types);
    out.extend(strings);
    out
}

/// A hash map whose values start with a lock and a status (8 bytes), then `value_size - 8` bytes.
pub fn create_locked_hash(name: &str, key_size: usize, value_size: usize, entries: u32) -> Result<BpfMap, CreateMapError> {
    let failed = |error: String| CreateMapError { name: name.to_string(), error };
    let btf = locked_btf(key_size, value_size);
    let mut attr = BtfLoadAttr { btf: btf.as_ptr() as u64, btf_size: btf.len() as u32, ..Default::default() };
    let btf_fd = bpf_syscall(BPF_BTF_LOAD, &mut attr).map_err(|e| failed(format!("its BTF: {e}")))?;
    // SAFETY: BPF_BTF_LOAD returned a new fd that nothing else owns.
    let btf_fd = unsafe { OwnedFd::from_raw_fd(btf_fd as i32) };
    let mut map_name = [0u8; 16];
    for (d, s) in map_name.iter_mut().zip(name.bytes().take(15)) {
        *d = s;
    }
    let mut attr = MapCreateAttr {
        map_type: BPF_MAP_TYPE_HASH,
        key_size: key_size as u32,
        value_size: value_size as u32,
        max_entries: entries,
        map_name,
        btf_fd: btf_fd.as_raw_fd() as u32,
        btf_key_type_id: LOCKED_KEY,
        btf_value_type_id: LOCKED_VALUE,
        ..Default::default()
    };
    let fd = bpf_syscall(BPF_MAP_CREATE, &mut attr).map_err(|e| failed(e.to_string()))?;
    // SAFETY: BPF_MAP_CREATE returned a new fd that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let data = aya::maps::MapData::from_fd(fd).map_err(|e| failed(super::error_chain(&e)))?;
    Ok(BpfMap::HashMap(data))
}

pub fn map_fd(map: &BpfMap) -> Option<BorrowedFd<'_>> {
    match map {
        BpfMap::HashMap(data) => Some(data.fd().as_fd()),
        _ => None,
    }
}

pub struct RawProgram {
    name: String,
    fd: OwnedFd,
    instructions: usize,
}

impl RawProgram {
    /// Loads a TC classifier from its instructions (8 bytes each, as the kernel takes them). When
    /// the verifier refuses it, loads it again with the verifier's log, whose end the error carries.
    pub fn load_classifier(name: &str, insns: &[u64], license: &str) -> Result<Self, RawProgramError> {
        let license = CString::new(license).expect("the license has no NUL");
        let mut prog_name = [0u8; 16];
        for (d, s) in prog_name.iter_mut().zip(name.bytes().take(15)) {
            *d = s;
        }
        let attr = |log: Option<&mut Vec<u8>>| ProgLoadAttr {
            prog_type: BPF_PROG_TYPE_SCHED_CLS,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr() as u64,
            license: license.as_ptr() as u64,
            log_level: u32::from(log.is_some()),
            log_size: log.as_ref().map_or(0, |l| l.len() as u32),
            log_buf: log.map_or(0, |l| l.as_mut_ptr() as u64),
            prog_name,
            ..Default::default()
        };
        let error = match bpf_syscall(BPF_PROG_LOAD, &mut attr(None)) {
            Ok(fd) => {
                let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
                return Ok(Self { name: name.to_string(), fd, instructions: insns.len() });
            }
            Err(e) => e,
        };
        let mut log = vec![0u8; LOG_SIZE];
        if let Ok(fd) = bpf_syscall(BPF_PROG_LOAD, &mut attr(Some(&mut log))) {
            drop(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        }
        let text = String::from_utf8_lossy(&log[..log.iter().position(|&b| b == 0).unwrap_or(0)]).into_owned();
        let tail: Vec<&str> = text.lines().rev().take(12).collect();
        let log = if tail.is_empty() { String::new() } else { format!("\n{}", tail.into_iter().rev().collect::<Vec<_>>().join("\n")) };
        Err(RawProgramError::Load { name: name.to_string(), error, log })
    }

    pub fn instructions(&self) -> usize {
        self.instructions
    }

    /// The instructions the verifier went through, and the size after JIT (bytes).
    #[cfg(test)]
    pub(crate) fn verifier_cost(&self) -> (Option<u32>, Option<u32>) {
        #[repr(C)]
        #[derive(Default)]
        struct InfoAttr {
            bpf_fd: u32,
            info_len: u32,
            info: u64,
        }
        const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;
        let mut info = [0u8; 232];
        let mut attr = InfoAttr { bpf_fd: self.fd.as_raw_fd() as u32, info_len: info.len() as u32, info: info.as_mut_ptr() as u64 };
        if bpf_syscall(BPF_OBJ_GET_INFO_BY_FD, &mut attr).is_err() {
            return (None, None);
        }
        let word = |at: usize| u32::from_ne_bytes(info[at..at + 4].try_into().unwrap());
        // struct bpf_prog_info: jited_prog_len at 16, verified_insns at 216.
        (Some(word(216)), Some(word(16)))
    }

    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Puts the program in slot `index` of a program array.
    pub fn put_in(&self, array: BorrowedFd<'_>, index: u32) -> Result<(), RawProgramError> {
        put_program(array, index, self.fd(), &self.name)
    }
}

pub fn put_program(array: BorrowedFd<'_>, index: u32, program: BorrowedFd<'_>, name: &str) -> Result<(), RawProgramError> {
    let value = program.as_raw_fd() as u32;
    update(array.as_raw_fd(), &index.to_ne_bytes(), &value.to_ne_bytes(), 0)
        .map(drop)
        .map_err(|error| RawProgramError::Slot { name: name.to_string(), index, error })
}

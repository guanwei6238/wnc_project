//! Programs wnc-gw writes itself (the feature specs' generated program, DECISIONS.md §26), loaded
//! without an object file.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use super::user::{bpf_syscall, update};

const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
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

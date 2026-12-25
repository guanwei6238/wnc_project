use std::collections::{BTreeMap, HashMap};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, BorrowedFd};

pub mod raw;
pub mod user;

use aya::{Ebpf, EbpfLoader};
use aya::maps::{Array, HashMap as BpfHashMap, Map, MapError, PerCpuArray};
use aya::programs::{LinkOrder, SchedClassifier, TcAttach, TcAttachType, loaded_programs};
use aya::sys::SyscallError;
use gw_common::{FlowKey, FlowStats};

const BPF_PROG_QUERY: libc::c_long = 16;
const BPF_TCX_INGRESS: u32 = 46;
const BPF_MPROG_MAX: usize = 64;
const BPF_EXIST: u64 = 2;

#[derive(Debug, thiserror::Error)]
pub enum BpfError {
    #[error("cannot load the eBPF object: {0}")]
    Object(String),
    #[error("the eBPF object has no program {0:?}")]
    NoProgram(&'static str),
    #[error("the eBPF object has no map {0:?}")]
    NoMap(&'static str),
    #[error("cannot load program {name:?} into the kernel: {error}")]
    Load { name: &'static str, error: String },
    #[error("cannot attach program {name:?} to tcx ingress of interface {ifindex}: {error}")]
    Attach {
        name: &'static str,
        ifindex: u32,
        error: String,
    },
    #[error("cannot use map {name:?}: {error}")]
    Map { name: &'static str, error: String },
    #[error("map {name:?} is full")]
    MapFull { name: &'static str },
    #[error("cannot load the program generated from feature specs: {0}")]
    Generated(String),
    #[error("cannot list the loaded eBPF programs: {0}")]
    List(String),
    #[error("cannot test-run program {name:?}: {error}")]
    TestRun { name: &'static str, error: String },
}

/// u32 globals and map sizes written into an object before it is loaded.
#[derive(Debug, Clone, Copy, Default)]
pub struct ObjectOptions<'a> {
    pub globals: Option<&'a BTreeMap<String, u32>>,
    pub max_entries: Option<&'a BTreeMap<String, u32>>,
}

impl<'a> ObjectOptions<'a> {
    pub(crate) fn loader(&self) -> EbpfLoader<'a> {
        let mut loader = EbpfLoader::new();
        for (name, value) in self.globals.into_iter().flatten() {
            loader.override_global(name.as_str(), value, true);
        }
        for (name, size) in self.max_entries.into_iter().flatten() {
            loader.map_max_entries(name.as_str(), *size);
        }
        loader
    }
}

pub struct TcxProgram {
    ebpf: Ebpf,
    name: &'static str,
    id: u32,
}

impl TcxProgram {
    pub fn load(elf: &[u8], name: &'static str) -> Result<Self, BpfError> {
        Self::load_with(elf, name, ObjectOptions::default())
    }

    pub fn load_with(elf: &[u8], name: &'static str, options: ObjectOptions<'_>) -> Result<Self, BpfError> {
        let mut ebpf = options.loader().load(elf).map_err(|e| BpfError::Object(error_chain(&e)))?;
        let load_error = |e: &dyn std::error::Error| BpfError::Load {
            name,
            error: error_chain(e),
        };
        let program: &mut SchedClassifier = ebpf
            .program_mut(name)
            .ok_or(BpfError::NoProgram(name))?
            .try_into()
            .map_err(|e| load_error(&e))?;
        program.load().map_err(|e| load_error(&e))?;
        let id = program.info().map_err(|e| load_error(&e))?.id();
        Ok(Self { ebpf, name, id })
    }

    /// The instructions the verifier went through, and the program's size after JIT (bytes).
    #[cfg(test)]
    pub(crate) fn verifier_cost(&self) -> (Option<u32>, Option<u32>) {
        let program: &SchedClassifier = self.ebpf.program(self.name).and_then(|p| p.try_into().ok()).expect("the program is loaded");
        let info = program.info().expect("its info can be read");
        (info.verified_instruction_count(), Some(info.size_jitted()))
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    /// Loads another classifier of the same object (not attached), sharing its maps.
    pub fn load_program(&mut self, name: &'static str) -> Result<(), BpfError> {
        let load_error = |e: &dyn std::error::Error| BpfError::Load { name, error: error_chain(e) };
        let program: &mut SchedClassifier =
            self.ebpf.program_mut(name).ok_or(BpfError::NoProgram(name))?.try_into().map_err(|e| load_error(&e))?;
        program.load().map_err(|e| load_error(&e))
    }

    pub fn program_fd(&self, name: &'static str) -> Result<BorrowedFd<'_>, BpfError> {
        let program = self.ebpf.program(name).ok_or(BpfError::NoProgram(name))?;
        let fd = program.fd().map_err(|e| BpfError::Load { name, error: error_chain(&e) })?;
        Ok(fd.as_fd())
    }

    /// The same array map again, for another reader.
    pub fn share_array(&self, name: &str) -> Option<Map> {
        let fd = self.map_fd(name)?.try_clone_to_owned().ok()?;
        aya::maps::MapData::from_fd(fd).ok().map(Map::Array)
    }

    /// The fd of a map the object still holds (not taken).
    pub fn map_fd(&self, name: &str) -> Option<BorrowedFd<'_>> {
        let data = match self.ebpf.map(name)? {
            Map::Array(d)
            | Map::HashMap(d)
            | Map::PerCpuArray(d)
            | Map::PerCpuHashMap(d)
            | Map::ProgramArray(d)
            | Map::RingBuf(d)
            | Map::LruHashMap(d)
            | Map::PerCpuLruHashMap(d) => d,
            _ => return None,
        };
        Some(data.fd().as_fd())
    }

    pub fn attach_ingress_first(&mut self, ifindex: u32) -> Result<(), BpfError> {
        let name = self.name;
        let attach_error = |e: &dyn std::error::Error| BpfError::Attach {
            name,
            ifindex,
            error: error_chain(e),
        };
        let program: &mut SchedClassifier = self
            .ebpf
            .program_mut(name)
            .ok_or(BpfError::NoProgram(name))?
            .try_into()
            .map_err(|e| attach_error(&e))?;
        let order = TcAttach::Tcx {
            attach_type: TcAttachType::Ingress,
            order: LinkOrder::first(),
        };
        program.attach(ifindex, order).map_err(|e| attach_error(&e))?;
        Ok(())
    }

    /// Runs the loaded program once on `packet` with BPF_PROG_TEST_RUN, as if it arrived on the
    /// loopback interface, and returns the return value and the packet as the program left it.
    /// Redirects only set the return value; nothing is sent.
    #[cfg(test)]
    pub(crate) fn test_run(&self, packet: &[u8]) -> Result<(u32, Vec<u8>), BpfError> {
        use aya::programs::{TestRun, TestRunOptions};
        let name = self.name;
        let failed = |e: &dyn std::error::Error| BpfError::TestRun { name, error: error_chain(e) };
        let program: &SchedClassifier =
            self.ebpf.program(name).ok_or(BpfError::NoProgram(name))?.try_into().map_err(|e| failed(&e))?;
        let mut out = vec![0u8; packet.len() + 256];
        let opts = TestRunOptions {
            data_in: Some(packet),
            data_out: Some(&mut out),
            ..TestRunOptions::new()
        };
        let result = program.test_run(opts).map_err(|e| failed(&e))?;
        out.truncate(result.data_size_out as usize);
        Ok((result.return_value, out))
    }

    /// Runs the loaded program once on `packet` (BPF_PROG_TEST_RUN); returns its return value.
    pub fn run_once(&self, packet: &[u8]) -> Result<u32, BpfError> {
        use aya::programs::{TestRun, TestRunOptions};
        let name = self.name;
        let failed = |e: &dyn std::error::Error| BpfError::TestRun { name, error: error_chain(e) };
        let program: &SchedClassifier =
            self.ebpf.program(name).ok_or(BpfError::NoProgram(name))?.try_into().map_err(|e| failed(&e))?;
        let opts = TestRunOptions { data_in: Some(packet), ..TestRunOptions::new() };
        Ok(program.test_run(opts).map_err(|e| failed(&e))?.return_value)
    }

    /// Runs the program `repeat` times on one packet in the kernel; returns its average time per run (ns).
    #[cfg(test)]
    pub(crate) fn test_run_repeat(&self, packet: &[u8], repeat: u32) -> Result<u32, BpfError> {
        use aya::programs::{TestRun, TestRunOptions};
        let name = self.name;
        let failed = |e: &dyn std::error::Error| BpfError::TestRun { name, error: error_chain(e) };
        let program: &SchedClassifier =
            self.ebpf.program(name).ok_or(BpfError::NoProgram(name))?.try_into().map_err(|e| failed(&e))?;
        let opts = TestRunOptions { data_in: Some(packet), repeat, ..TestRunOptions::new() };
        Ok(program.test_run(opts).map_err(|e| failed(&e))?.duration.as_nanos() as u32)
    }

    pub fn per_cpu_sum(&self, map: &'static str, index: u32) -> Result<u64, BpfError> {
        let array: PerCpuArray<_, u64> = self.map(map)?.try_into().map_err(|e| map_error(map, &e))?;
        let values = array.get(&index, 0).map_err(|e| map_error(map, &e))?;
        Ok(values.iter().fold(0u64, |sum, v| sum.wrapping_add(*v)))
    }

    pub fn set_u32(&mut self, map: &'static str, index: u32, value: u32) -> Result<(), BpfError> {
        let mut array: Array<_, u32> = self.map_mut(map)?.try_into().map_err(|e| map_error(map, &e))?;
        array.set(index, &value, 0).map_err(|e| map_error(map, &e))
    }

    pub fn insert_u32(&mut self, map: &'static str, key: u32, value: u32) -> Result<(), BpfError> {
        let mut hash: BpfHashMap<_, u32, u32> = self.map_mut(map)?.try_into().map_err(|e| map_error(map, &e))?;
        hash.insert(&key, &value, 0).map_err(|e| map_error(map, &e))
    }

    pub fn insert_flow(&mut self, map: &'static str, key: &FlowKey, value: &FlowStats) -> Result<(), BpfError> {
        let mut hash: BpfHashMap<_, FlowKey, FlowStats> =
            self.map_mut(map)?.try_into().map_err(|e| map_error(map, &e))?;
        hash.insert(key, value, 0).map_err(|e| match errno(&e) {
            Some(libc::E2BIG) => BpfError::MapFull { name: map },
            _ => map_error(map, &e),
        })
    }

    pub fn update_flow(&mut self, map: &'static str, key: &FlowKey, value: &FlowStats) -> Result<bool, BpfError> {
        let mut hash: BpfHashMap<_, FlowKey, FlowStats> =
            self.map_mut(map)?.try_into().map_err(|e| map_error(map, &e))?;
        match hash.insert(key, value, BPF_EXIST) {
            Ok(()) => Ok(true),
            Err(e) if errno(&e) == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(map_error(map, &e)),
        }
    }

    pub fn remove_flow(&mut self, map: &'static str, key: &FlowKey) -> Result<bool, BpfError> {
        let mut hash: BpfHashMap<_, FlowKey, FlowStats> =
            self.map_mut(map)?.try_into().map_err(|e| map_error(map, &e))?;
        match hash.remove(key) {
            Ok(()) => Ok(true),
            Err(e) if errno(&e) == Some(libc::ENOENT) => Ok(false),
            Err(e) => Err(map_error(map, &e)),
        }
    }

    pub fn get_flow(&self, map: &'static str, key: &FlowKey) -> Result<Option<FlowStats>, BpfError> {
        let hash: BpfHashMap<_, FlowKey, FlowStats> = self.map(map)?.try_into().map_err(|e| map_error(map, &e))?;
        match hash.get(key, 0) {
            Ok(stats) => Ok(Some(stats)),
            Err(MapError::KeyNotFound) => Ok(None),
            Err(e) if errno(&e) == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(map_error(map, &e)),
        }
    }

    pub fn flows(&self, map: &'static str) -> Result<Vec<(FlowKey, FlowStats)>, BpfError> {
        let hash: BpfHashMap<_, FlowKey, FlowStats> = self.map(map)?.try_into().map_err(|e| map_error(map, &e))?;
        Ok(hash.iter().filter_map(Result::ok).collect())
    }

    /// Moves a map out, for a reader that keeps it after this handle stops using it.
    pub fn take_map(&mut self, map: &str) -> Option<Map> {
        self.ebpf.take_map(map)
    }

    fn map(&self, map: &'static str) -> Result<&aya::maps::Map, BpfError> {
        self.ebpf.map(map).ok_or(BpfError::NoMap(map))
    }

    fn map_mut(&mut self, map: &'static str) -> Result<&mut aya::maps::Map, BpfError> {
        self.ebpf.map_mut(map).ok_or(BpfError::NoMap(map))
    }
}

fn map_error(name: &'static str, e: &dyn std::error::Error) -> BpfError {
    BpfError::Map {
        name,
        error: error_chain(e),
    }
}

fn errno(e: &MapError) -> Option<i32> {
    match e {
        MapError::SyscallError(SyscallError { io_error, .. }) => io_error.raw_os_error(),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcxChain {
    pub revision: u64,
    pub prog_ids: Vec<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum TcxQueryError {
    #[error("listing tcx programs needs CAP_NET_ADMIN")]
    NotPermitted,
    #[error("the kernel rejected the tcx query (tcx needs Linux 6.6 or later)")]
    Unsupported,
    #[error("interface {0} no longer exists")]
    NoDevice(u32),
    #[error("bpf(BPF_PROG_QUERY) failed: {0}")]
    Io(io::Error),
}

#[repr(C)]
#[derive(Default)]
struct QueryAttr {
    target_ifindex: u32,
    attach_type: u32,
    query_flags: u32,
    attach_flags: u32,
    prog_ids: u64,
    prog_cnt: u32,
    _pad: u32,
    prog_attach_flags: u64,
    link_ids: u64,
    link_attach_flags: u64,
    revision: u64,
}

pub fn tcx_ingress(ifindex: u32) -> Result<TcxChain, TcxQueryError> {
    let mut ids = [0u32; BPF_MPROG_MAX];
    let mut attr = QueryAttr {
        target_ifindex: ifindex,
        attach_type: BPF_TCX_INGRESS,
        prog_ids: ids.as_mut_ptr() as u64,
        prog_cnt: BPF_MPROG_MAX as u32,
        ..Default::default()
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_QUERY,
            &mut attr as *mut QueryAttr,
            size_of::<QueryAttr>() as libc::c_uint,
        )
    };
    if ret < 0 {
        return Err(query_error(io::Error::last_os_error(), ifindex));
    }
    let count = (attr.prog_cnt as usize).min(BPF_MPROG_MAX);
    Ok(TcxChain {
        revision: attr.revision,
        prog_ids: ids[..count].to_vec(),
    })
}

fn query_error(e: io::Error, ifindex: u32) -> TcxQueryError {
    match e.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => TcxQueryError::NotPermitted,
        Some(libc::EINVAL) => TcxQueryError::Unsupported,
        Some(libc::ENODEV) => TcxQueryError::NoDevice(ifindex),
        _ => TcxQueryError::Io(e),
    }
}

pub fn program_names() -> Result<HashMap<u32, String>, BpfError> {
    let mut names = HashMap::new();
    for info in loaded_programs() {
        match info {
            Ok(info) => {
                names.insert(info.id(), info.name_as_str().unwrap_or_default().to_owned());
            }
            Err(e) if names.is_empty() => return Err(BpfError::List(error_chain(&e))),
            Err(_) => {}
        }
    }
    Ok(names)
}

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

#[cfg(test)]
mod tests;

/// Writes new key and value sizes into the legacy map definitions (section `maps`, `struct
/// bpf_map_def`) of a 64-bit little-endian ELF object; aya has no way to change them at load.
pub fn resize_legacy_maps(elf: &[u8], sizes: &BTreeMap<String, (u32, u32)>) -> Result<Vec<u8>, BpfError> {
    let bad = |what: &str| BpfError::Object(format!("cannot resize maps: {what}"));
    let u16_at = |at: usize| elf.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]])).ok_or_else(|| bad("truncated object"));
    let u32_at = |at: usize| elf.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).ok_or_else(|| bad("truncated object"));
    let u64_at = |at: usize| elf.get(at..at + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()) as usize).ok_or_else(|| bad("truncated object"));
    if elf.get(..6) != Some(&[0x7f, b'E', b'L', b'F', 2, 1][..]) {
        return Err(bad("not a 64-bit little-endian ELF object"));
    }
    let (shoff, shentsize, shnum, shstrndx) = (u64_at(0x28)?, usize::from(u16_at(0x3a)?), usize::from(u16_at(0x3c)?), usize::from(u16_at(0x3e)?));
    let section = |i: usize| shoff + i * shentsize;
    let name_at = |table: usize, off: usize| -> Result<&[u8], BpfError> {
        let start = table + off;
        let rest = elf.get(start..).ok_or_else(|| bad("truncated object"))?;
        Ok(&rest[..rest.iter().position(|b| *b == 0).unwrap_or(rest.len())])
    };
    let shstr = u64_at(section(shstrndx) + 0x18)?;
    let (mut maps, mut symtab) = (None, None);
    for i in 0..shnum {
        let h = section(i);
        let name = name_at(shstr, u32_at(h)? as usize)?;
        if name == b"maps" {
            maps = Some((i, u64_at(h + 0x18)?));
        }
        if u32_at(h + 4)? == 2 {
            symtab = Some((u64_at(h + 0x18)?, u64_at(h + 0x20)?, u32_at(h + 0x28)? as usize));
        }
    }
    let (maps_index, maps_offset) = maps.ok_or_else(|| bad("no maps section"))?;
    let (sym_offset, sym_size, strtab_index) = symtab.ok_or_else(|| bad("no symbol table"))?;
    let strtab = u64_at(section(strtab_index) + 0x18)?;
    let mut out = elf.to_vec();
    let mut done = 0;
    for k in 0..sym_size / 24 {
        let sym = sym_offset + k * 24;
        if usize::from(u16_at(sym + 6)?) != maps_index {
            continue;
        }
        let name = String::from_utf8_lossy(name_at(strtab, u32_at(sym)? as usize)?).into_owned();
        if let Some((key, value)) = sizes.get(&name) {
            let def = maps_offset + u64_at(sym + 8)?;
            out.get_mut(def + 4..def + 12).ok_or_else(|| bad("truncated object"))?.copy_from_slice(&[key.to_le_bytes(), value.to_le_bytes()].concat());
            done += 1;
        }
    }
    if done != sizes.len() {
        return Err(bad("a map to resize is not in the object"));
    }
    Ok(out)
}

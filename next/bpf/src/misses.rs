//! Runs of programs the kernel skipped.
//!
//! The kernel runs a program only if the program isn't already running on
//! the CPU. A run that was preempted keeps it marked as running, so every
//! other run on that CPU is skipped meanwhile, and only counted in
//! `bpf_prog_info.recursion_misses` (Linux 5.12+). Nothing reaches the ring,
//! so these losses are invisible otherwise.

use std::{
    io, mem,
    os::fd::{AsFd, AsRawFd, BorrowedFd},
};

use aya::programs::ProgramFd;
use aya_obj::generated::{bpf_cmd, bpf_prog_info};

use crate::loader::LoadedProbe;

/// The programs of loaded probes, to read how many of their runs were
/// skipped.
pub struct Misses {
    programs: Vec<(String, ProgramFd)>,
}

impl Misses {
    /// Every loaded program of `probes`.
    pub fn new<'a>(probes: impl IntoIterator<Item = &'a LoadedProbe>) -> io::Result<Self> {
        let mut programs = Vec::new();
        for probe in probes {
            for (name, program) in probe.ebpf().programs() {
                // Programs of another kernel variant are never loaded.
                if let Ok(fd) = program.fd() {
                    programs.push((format!("{}/{name}", probe.name()), fd.try_clone()?));
                }
            }
        }
        Ok(Self { programs })
    }

    /// The runs skipped so far, per program, in the order of [`Misses::new`].
    /// Always 0 before Linux 5.12.
    pub fn read(&self) -> io::Result<Vec<u64>> {
        self.programs
            .iter()
            .map(|(_, fd)| recursion_misses(fd.as_fd()))
            .collect()
    }

    /// The name of the program at `index` of [`Misses::read`].
    pub fn name(&self, index: usize) -> &str {
        &self.programs[index].0
    }
}

/// The `info` member of `union bpf_attr`, for `BPF_OBJ_GET_INFO_BY_FD`.
#[repr(C)]
struct InfoByFd {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

fn recursion_misses(fd: BorrowedFd<'_>) -> io::Result<u64> {
    // SAFETY: bpf_prog_info holds only integers, for which zero is valid.
    let mut info: bpf_prog_info = unsafe { mem::zeroed() };
    let attr = InfoByFd {
        bpf_fd: fd.as_raw_fd() as u32,
        info_len: mem::size_of_val(&info) as u32,
        info: &raw mut info as u64,
    };
    // SAFETY: `attr` is a valid `info` member of `union bpf_attr`, and its
    // `info` points to `info_len` writable bytes that outlive the call. A
    // kernel with a smaller bpf_prog_info writes less and leaves the rest
    // zero.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            bpf_cmd::BPF_OBJ_GET_INFO_BY_FD as libc::c_long,
            &raw const attr,
            mem::size_of_val(&attr),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.recursion_misses)
}

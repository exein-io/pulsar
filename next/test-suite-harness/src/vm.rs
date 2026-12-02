//! Running as the init of a VM (see `vm.sh`): mount what a booted system would
//! have, run the suite as a child, print its exit code and power off.

use std::{
    fs,
    io::Error,
    mem,
    net::{Ipv4Addr, UdpSocket},
    os::fd::AsRawFd,
    process::Command,
};

use anyhow::Context;
use nix::{
    libc,
    mount::{MsFlags, mount},
    sys::reboot::{RebootMode, reboot},
};

/// `vm.sh` reads the exit code of the suite from the line starting with this.
const EXIT_LINE: &str = "test-suite-next exit code:";

/// File system types and where they go.
const MOUNTS: &[(&str, &str)] = &[
    ("proc", "/proc"),
    ("sysfs", "/sys"),
    ("bpf", "/sys/fs/bpf"),
    ("cgroup2", "/sys/fs/cgroup"),
    // Where BPF LSM support is detected: without it, probes fall back to
    // kprobes.
    ("securityfs", "/sys/kernel/security"),
];

pub fn init() -> std::process::ExitCode {
    let code = run().unwrap_or_else(|err| {
        eprintln!("{err:#}");
        1
    });
    println!("{EXIT_LINE} {code}");
    // If this fails, init exits, the kernel panics and the VM stops anyway.
    let Err(err) = reboot(RebootMode::RB_POWER_OFF);
    eprintln!("powering off: {err}");
    std::process::ExitCode::FAILURE
}

fn run() -> anyhow::Result<i32> {
    for (fstype, target) in MOUNTS {
        fs::create_dir_all(target)?;
        mount(
            Some(*fstype),
            *target,
            Some(*fstype),
            MsFlags::empty(),
            None::<&str>,
        )
        .with_context(|| format!("mounting {fstype} on {target}"))?;
    }
    loopback_up().context("bringing lo up")?;
    // procspawn keeps its sockets there.
    fs::create_dir_all(std::env::temp_dir())?;
    let status = Command::new(std::env::current_exe()?)
        .args(std::env::args_os().skip(1))
        .status()?;
    eprintln!("test-suite-next: {status}");
    Ok(status.code().unwrap_or(1))
}

/// Brings the loopback interface up, as a booted system has it.
fn loopback_up() -> anyhow::Result<()> {
    // Any socket takes interface requests.
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // SAFETY: an ifreq is plain data, valid zeroed.
    let mut request: libc::ifreq = unsafe { mem::zeroed() };
    for (name, byte) in request.ifr_name.iter_mut().zip(b"lo") {
        *name = *byte as libc::c_char;
    }
    // SAFETY: both requests take an ifreq, and only read and write its flags.
    // The request is an int with musl and an unsigned long with glibc.
    unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut request) < 0 {
            return Err(Error::last_os_error().into());
        }
        request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS as _, &request) < 0 {
            return Err(Error::last_os_error().into());
        }
    }
    Ok(())
}

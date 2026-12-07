//! Tests of shedding in `pulsar/ring.bpf.h`: as the ring fills up, the
//! probes shed packets first, then file operations and connections, and never
//! the process lifecycle.
//!
//! Each test floods a ring of one page from a helper, which forks a child
//! after every burst. The processor can't keep up with a burst, so the ring
//! is full or close to it while the children start and exit.

use std::{
    fs,
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

use anyhow::Context;
use nix::unistd::{SysconfVar, sysconf};
use pulsar_next_core::{
    CoreConfig,
    payload::OssPayload,
    probe::{FileProbe, NetworkProbe, Probe, ProcessProbe},
};
use pulsar_next_test_suite_harness::{
    Test, TestResult,
    daemon::{Recording, TestDaemon},
    expect::{Pattern, Shedding, expect_lost, expect_shed},
    helper::{self, Helper},
    pattern::{Bind, Exit, Fork},
};
use serde::{Serialize, de::DeserializeOwned};

pub fn tests() -> Vec<Test> {
    vec![
        Test::new("shed_packets_first", || {
            Box::pin(shed_packets_first("127.0.0.1:18400"))
        }),
        Test::new("shed_control_before_lifecycle", || {
            Box::pin(shed_control_before_lifecycle())
        }),
        Test::new("lost_without_shedding", || {
            Box::pin(lost_without_shedding("127.0.0.1:18410"))
        }),
    ]
}

/// Bursts in a flood, each followed by a child.
const BURSTS: usize = 10;

/// Packets sent, or files opened, in a burst.
const BURST: usize = 1000;

/// Bytes of data in a packet of the flood: a few packets fill half a page.
const PAYLOAD: usize = 256;

/// Bytes in the name of the file opened by the flood: a few opens fill three
/// quarters of a page.
const NAME_LEN: usize = 200;

type Patterns = Vec<Box<dyn Pattern<OssPayload>>>;

/// Runs `f(args)` in a helper while a daemon with the process probe and
/// `probe` watches, through a ring of one page. `configure` changes the rest
/// of the configuration. Returns what the daemon saw, and the children `f`
/// returns.
async fn flood<A, F>(
    probe: impl Probe<OssPayload>,
    configure: impl FnOnce(&mut CoreConfig),
    args: A,
    f: F,
) -> anyhow::Result<(Recording, Vec<u32>)>
where
    A: Serialize + DeserializeOwned,
    F: Fn(A) -> Vec<u32>,
{
    let page = sysconf(SysconfVar::PAGE_SIZE)?.context("no page size")?;
    let page = u32::try_from(page)?;
    let helper = Helper::spawn(args, f)?.run_timeout(Duration::from_secs(60));
    let daemon = TestDaemon::start_with(
        |config| {
            config.loader.ring_size = page;
            configure(config);
        },
        |pulsar| pulsar.probe(ProcessProbe).probe(probe),
    )
    .await?;
    let pid = helper.pid();
    let children = helper.finish().await?;
    let recording = daemon.stop_after_exit(pid).await?;
    Ok((recording, children))
}

/// Sends bursts of packets to `address`, and after each burst forks a child
/// that binds a socket. Returns the children.
fn flood_packets(address: SocketAddr) -> Vec<u32> {
    // Never read: once its buffer is full, the kernel drops what arrives,
    // after the probe saw it.
    let _receiver = UdpSocket::bind(address).expect("binding the receiver");
    let any_port = SocketAddr::new(address.ip(), 0);
    let sender = UdpSocket::bind(any_port).expect("binding the sender");
    let payload = [0; PAYLOAD];
    (0..BURSTS)
        .map(|_| {
            for _ in 0..BURST {
                sender.send_to(&payload, address).expect("sending");
            }
            helper::fork_and_wait(|| {
                UdpSocket::bind(any_port).expect("binding");
                0
            })
        })
        .collect()
}

/// Opens `path` in bursts, and after each burst forks a child. Returns the
/// children.
fn flood_opens(path: String) -> Vec<u32> {
    (0..BURSTS)
        .map(|_| {
            for _ in 0..BURST {
                fs::File::open(&path).expect("opening the file");
            }
            helper::fork_and_wait(|| 0)
        })
        .collect()
}

/// The fork and the exit of every child, around what `between` expects of it.
fn each_child(children: &[u32], between: impl Fn(u32) -> Patterns) -> Patterns {
    children
        .iter()
        .flat_map(|&child| {
            let mut patterns: Patterns = vec![Box::new(Fork::of(child))];
            patterns.extend(between(child));
            patterns.push(Box::new(Exit::of(child)));
            patterns
        })
        .collect()
}

fn refs(patterns: &Patterns) -> Vec<&dyn Pattern<OssPayload>> {
    patterns.iter().map(Box::as_ref).collect()
}

/// Packets are shed while connections and the lifecycle go on: every child is
/// seen, with the socket it binds.
async fn shed_packets_first(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let (recording, children) = flood(NetworkProbe, |_| {}, address, flood_packets).await?;
    let patterns = each_child(&children, |child| vec![Box::new(Bind::of(child))]);
    Ok(expect_shed(
        &recording,
        Shedding {
            control: false,
            bulk: true,
        },
        &refs(&patterns),
    ))
}

/// File operations are shed while the lifecycle goes on: every child is seen.
async fn shed_control_before_lifecycle() -> TestResult {
    let dir = std::env::temp_dir().join("pulsar-next-shed");
    fs::create_dir_all(&dir)?;
    let path = dir.join("f".repeat(NAME_LEN));
    fs::write(&path, b"")?;
    let path = path.to_string_lossy().into_owned();
    let (recording, children) = flood(FileProbe, |_| {}, path, flood_opens).await?;
    let patterns = each_child(&children, |_| Vec::new());
    Ok(expect_shed(
        &recording,
        Shedding {
            control: true,
            bulk: false,
        },
        &refs(&patterns),
    ))
}

/// The flood of [`shed_packets_first`] with shedding off loses records: the
/// ring of these tests does fill up.
async fn lost_without_shedding(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let never = |config: &mut CoreConfig| {
        config.loader.shed.control = 100;
        config.loader.shed.bulk = 100;
    };
    let (recording, _) = flood(NetworkProbe, never, address, flood_packets).await?;
    Ok(expect_lost(&recording))
}

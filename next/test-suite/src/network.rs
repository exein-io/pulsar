//! Tests of `probes/network.bpf.c`.
//!
//! Packets and closed connections are attributed to the owner of their
//! socket (#418), not to the task the kernel happened to handle them in. On
//! loopback that task is the sender, so the tests of attribution put the two
//! ends in different processes.

use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    thread,
    time::Duration,
};

use nix::{
    libc,
    sched::{CpuSet, sched_setaffinity},
    sys::{
        signal::{Signal, kill},
        wait::waitpid,
    },
    unistd::Pid,
};
use pulsar_next_core::{
    payload::{DnsAnswer, DnsQuestion, Host, OssPayload},
    probe::NetworkProbe,
};
use pulsar_next_test_suite_harness::{
    Test, TestResult, Verdict, Watched,
    expect::{expect, only},
    helper,
    matcher::contains,
    pattern::{self, Accept, Bind, Close, Connect, DnsQuery, DnsResponse, Listen, Receive},
    watch_with,
};
use serde::{Serialize, de::DeserializeOwned};

pub fn tests() -> Vec<Test> {
    vec![
        Test::new("bind_ipv4", || Box::pin(bind("127.0.0.1:18000", true))),
        Test::new("bind_ipv6", || Box::pin(bind("[::1]:18010", true))),
        Test::new("bind_udp", || Box::pin(bind("127.0.0.1:18001", false))),
        Test::new("listen_ipv4", || Box::pin(listen("127.0.0.1:18035"))),
        Test::new("listen_ipv6", || Box::pin(listen("[::1]:18036"))),
        Test::new("connect_ipv4", || Box::pin(connect("127.0.0.1:18020"))),
        Test::new("connect_ipv6", || Box::pin(connect("[::1]:18030"))),
        Test::new("connect_udp", || Box::pin(connect_udp("127.0.0.1:18021"))),
        Test::new("accept_ipv4", || Box::pin(accept("127.0.0.1:18040"))),
        Test::new("accept_ipv6", || Box::pin(accept("[::1]:18050"))),
        Test::new("tcp_ipv4_send_receive", || {
            Box::pin(tcp_send_receive("127.0.0.1:18080"))
        }),
        Test::new("tcp_ipv6_send_receive", || {
            Box::pin(tcp_send_receive("[::1]:18090"))
        }),
        Test::new("udp_ipv4_send_receive", || {
            Box::pin(udp_send_receive("127.0.0.1:18060"))
        }),
        Test::new("udp_ipv6_send_receive", || {
            Box::pin(udp_send_receive("[::1]:18070"))
        }),
        Test::new("close_ipv4", || Box::pin(close("127.0.0.1:18110"))),
        Test::new("close_ipv6", || Box::pin(close("[::1]:18120"))),
        Test::new("dns_ipv4", || Box::pin(dns("127.0.0.1:18130"))),
        Test::new("dns_ipv6", || Box::pin(dns("[::1]:18140"))),
        Test::new("dns_query_in_cut_packet", || {
            Box::pin(dns_query_in_cut_packet("127.0.0.1:18150"))
        }),
        Test::new("malformed_icmp_header", || {
            Box::pin(malformed(ipv4(libc::IPPROTO_ICMP, &[0; 4]), 18210))
        }),
        Test::new("malformed_tcp_header", || {
            Box::pin(malformed(ipv4(libc::IPPROTO_TCP, &[0; 4]), 18220))
        }),
        Test::new("malformed_tcp_data_offset", || {
            Box::pin(malformed(ipv4(libc::IPPROTO_TCP, &tcp_header(0)), 18230))
        }),
        Test::new("malformed_udp_header", || {
            Box::pin(malformed(ipv4(libc::IPPROTO_UDP, &[0; 4]), 18240))
        }),
        Test::new("receive_attributed_to_owner", || {
            Box::pin(receive_attributed_to_owner("127.0.0.1:18300"))
        }),
        Test::new("receive_before_accept", || {
            Box::pin(receive_before_accept("127.0.0.1:18310"))
        }),
        Test::new("send_after_fork", || {
            Box::pin(send_after_fork("127.0.0.1:18320"))
        }),
        Test::new("unattributed_socket", || {
            Box::pin(unattributed_socket("127.0.0.1:18330"))
        }),
    ]
}

const MESSAGE: [u8; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];

/// Runs `f(args)` in a helper while a daemon with the network probe watches.
async fn watch_network<A, R, F>(args: A, f: F) -> anyhow::Result<Watched<R>>
where
    A: Serialize + DeserializeOwned,
    R: Serialize + DeserializeOwned + Send + 'static,
    F: Fn(A) -> R,
{
    watch_with(|pulsar| pulsar.probe(NetworkProbe), args, f).await
}

fn host(address: SocketAddr) -> Option<Host> {
    Some(Host {
        ip: address.ip(),
        port: address.port(),
    })
}

/// An address of `ip` with a port the kernel chooses.
fn any_port(ip: IpAddr) -> SocketAddr {
    SocketAddr::new(ip, 0)
}

async fn bind(address: &str, tcp: bool) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched { recording, pid, .. } =
        watch_network((address, tcp), |(address, tcp): (SocketAddr, bool)| {
            if tcp {
                TcpListener::bind(address).expect("listening");
            } else {
                UdpSocket::bind(address).expect("binding");
            }
        })
        .await?;
    Ok(expect(
        &recording,
        &[&only(Bind::of(pid).address(host(address)).is_tcp(tcp))],
    ))
}

async fn listen(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched { recording, pid, .. } = watch_network(address, |address: SocketAddr| {
        TcpListener::bind(address).expect("listening");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(Listen::of(pid).address(host(address)))],
    ))
}

async fn connect(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched { recording, pid, .. } = watch_network(address, |address: SocketAddr| {
        let _listener = TcpListener::bind(address).expect("listening");
        TcpStream::connect(address).expect("connecting");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(
            Connect::of(pid).destination(host(address)).is_tcp(true),
        )],
    ))
}

async fn connect_udp(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched { recording, pid, .. } = watch_network(address, |address: SocketAddr| {
        let _receiver = UdpSocket::bind(address).expect("binding");
        let sender = UdpSocket::bind(any_port(address.ip())).expect("binding");
        sender.connect(address).expect("connecting");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(
            Connect::of(pid).destination(host(address)).is_tcp(false),
        )],
    ))
}

/// The source of an accepted connection is the peer.
async fn accept(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched {
        recording,
        pid,
        result: peer,
    } = watch_network(address, |address: SocketAddr| {
        let listener = TcpListener::bind(address).expect("listening");
        let client = thread::spawn(move || TcpStream::connect(address).expect("connecting"));
        let (_connection, peer) = listener.accept().expect("accepting");
        client.join().expect("joining the client");
        peer
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(
            Accept::of(pid)
                .source(host(peer))
                .destination(host(address)),
        )],
    ))
}

/// The source of a packet is this side, whichever way it goes.
async fn tcp_send_receive(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched {
        recording,
        pid,
        result: client,
    } = watch_network(address, |address: SocketAddr| {
        let listener = TcpListener::bind(address).expect("listening");
        let client = thread::spawn(move || {
            let mut stream = TcpStream::connect(address).expect("connecting");
            stream.write_all(&MESSAGE).expect("sending");
            stream.local_addr().expect("reading the address")
        });
        let (mut connection, _) = listener.accept().expect("accepting");
        let mut received = [0; MESSAGE.len()];
        connection.read_exact(&mut received).expect("receiving");
        client.join().expect("joining the client")
    })
    .await?;
    Ok(expect(
        &recording,
        &[
            &pattern::Send::of(pid)
                .source(host(client))
                .destination(host(address))
                .len(MESSAGE.len())
                .is_tcp(true),
            &Receive::of(pid)
                .source(host(address))
                .destination(host(client))
                .len(MESSAGE.len())
                .is_tcp(true),
        ],
    ))
}

async fn udp_send_receive(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched {
        recording,
        pid,
        result: client,
    } = watch_network(address, |address: SocketAddr| {
        let receiver = UdpSocket::bind(address).expect("binding");
        let sender = UdpSocket::bind(any_port(address.ip())).expect("binding");
        sender.send_to(&MESSAGE, address).expect("sending");
        let mut received = [0; MESSAGE.len()];
        receiver.recv(&mut received).expect("receiving");
        sender.local_addr().expect("reading the address")
    })
    .await?;
    Ok(expect(
        &recording,
        &[
            &only(
                pattern::Send::of(pid)
                    .source(host(client))
                    .destination(host(address))
                    .len(MESSAGE.len())
                    .is_tcp(false),
            ),
            &only(
                Receive::of(pid)
                    .source(host(address))
                    .destination(host(client))
                    .len(MESSAGE.len())
                    .is_tcp(false),
            ),
        ],
    ))
}

/// How long a killed process's connection takes to close once its peer
/// closed too: on loopback, the packets are handled before close(2) returns.
const CLOSE_SETTLE: Duration = Duration::from_millis(100);

/// A connection closes after its owner was killed, in another task: the
/// close is still about the owner.
async fn close(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched {
        recording,
        result: (child, peer),
        ..
    } = watch_network(address, |address: SocketAddr| {
        let listener = TcpListener::bind(address).expect("listening");
        let child = helper::fork(|| {
            let _stream = TcpStream::connect(address).expect("connecting");
            loop {
                thread::park();
            }
        });
        let (mut connection, peer) = listener.accept().expect("accepting");
        kill(child, Signal::SIGKILL).expect("killing the client");
        waitpid(child, None).expect("waiting for the client");
        // The end of the stream: the client's side closed.
        connection
            .read_to_end(&mut Vec::new())
            .expect("reading to the end");
        drop(connection);
        thread::sleep(CLOSE_SETTLE);
        (child.as_raw() as u32, peer)
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(
            Close::of(child)
                .source(host(peer))
                .destination(host(address)),
        )],
    ))
}

const DNS_NAME: &str = "example.io";
const DNS_TTL: u32 = 300;

/// A DNS exchange on any port is also a query and a response.
async fn dns(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched { recording, pid, .. } = watch_network(address, |address: SocketAddr| {
        let server = UdpSocket::bind(address).expect("binding");
        let client = UdpSocket::bind(any_port(address.ip())).expect("binding");
        client
            .send_to(&dns_message::query(DNS_NAME, address.ip()), address)
            .expect("sending the query");
        let mut buffer = [0; dns_message::MESSAGE_MAX];
        let (len, from) = server.recv_from(&mut buffer).expect("receiving the query");
        let response = dns_message::response(&buffer[..len], address.ip(), DNS_TTL);
        server
            .send_to(&response, from)
            .expect("sending the response");
        client.recv(&mut buffer).expect("receiving the response");
    })
    .await?;
    let qtype = dns_message::qtype_name(address.ip());
    let question = DnsQuestion {
        name: DNS_NAME.to_owned(),
        qtype: qtype.to_owned(),
        qclass: "IN".to_owned(),
    };
    let answer = DnsAnswer {
        name: DNS_NAME.to_owned(),
        class: "IN".to_owned(),
        ttl: DNS_TTL,
        data: format!("{qtype}(Record({}))", address.ip()),
    };
    Ok(expect(
        &recording,
        &[
            &DnsQuery::of(pid).questions(contains(question.clone())),
            &DnsResponse::of(pid)
                .questions(contains(question))
                .answers(contains(answer)),
        ],
    ))
}

/// `HALF_BUFFER_MASK` of `buffer.bpf.h`: packet data this long or longer is
/// cut to one byte less.
const HALF_BUFFER_MASK: usize = 16384 / 2 - 1;

/// A packet's data keeps its beginning when it is cut: a DNS query padded
/// past what a record holds is still a query.
async fn dns_query_in_cut_packet(address: &str) -> TestResult {
    const PACKET_LEN: usize = 2 * HALF_BUFFER_MASK;
    let address: SocketAddr = address.parse()?;
    let Watched { recording, pid, .. } = watch_network(address, |address: SocketAddr| {
        let server = UdpSocket::bind(address).expect("binding");
        let client = UdpSocket::bind(any_port(address.ip())).expect("binding");
        let mut packet = dns_message::query(DNS_NAME, address.ip());
        packet.resize(PACKET_LEN, 0);
        client.send_to(&packet, address).expect("sending the query");
        let mut buffer = vec![0; PACKET_LEN];
        server.recv_from(&mut buffer).expect("receiving the query");
    })
    .await?;
    let question = DnsQuestion {
        name: DNS_NAME.to_owned(),
        qtype: dns_message::qtype_name(address.ip()).to_owned(),
        qclass: "IN".to_owned(),
    };
    Ok(expect(
        &recording,
        &[
            &pattern::Send::of(pid).len(PACKET_LEN),
            &DnsQuery::of(pid).questions(contains(question)),
        ],
    ))
}

/// Writing DNS messages by hand.
mod dns_message {
    use std::net::IpAddr;

    pub const MESSAGE_MAX: usize = 512;
    const HEADER_LEN: usize = 12;
    const FLAG_RESPONSE: u16 = 1 << 15;
    const FLAG_RECURSION_DESIRED: u16 = 1 << 8;
    const FLAG_RECURSION_AVAILABLE: u16 = 1 << 7;
    const TYPE_A: u16 = 1;
    const TYPE_AAAA: u16 = 28;
    const CLASS_IN: u16 = 1;
    /// A compressed name: the rest of the 16 bits is the offset of the name.
    const NAME_POINTER: u16 = 0b11 << 14;
    const ID: u16 = 0x1234;

    pub fn qtype_name(ip: IpAddr) -> &'static str {
        match ip {
            IpAddr::V4(_) => "A",
            IpAddr::V6(_) => "AAAA",
        }
    }

    fn qtype(ip: IpAddr) -> u16 {
        match ip {
            IpAddr::V4(_) => TYPE_A,
            IpAddr::V6(_) => TYPE_AAAA,
        }
    }

    /// A query for the addresses of `name` of the family of `ip`.
    pub fn query(name: &str, ip: IpAddr) -> Vec<u8> {
        let mut message = Vec::new();
        message.extend(ID.to_be_bytes());
        message.extend(FLAG_RECURSION_DESIRED.to_be_bytes());
        // One question, no answer, authority or additional records.
        message.extend(1u16.to_be_bytes());
        message.extend([0; 6]);
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend(label.as_bytes());
        }
        message.push(0);
        message.extend(qtype(ip).to_be_bytes());
        message.extend(CLASS_IN.to_be_bytes());
        message
    }

    /// The response to `query`, with `ip` as its one answer.
    pub fn response(query: &[u8], ip: IpAddr, ttl: u32) -> Vec<u8> {
        let mut message = query.to_vec();
        let flags = FLAG_RESPONSE | FLAG_RECURSION_DESIRED | FLAG_RECURSION_AVAILABLE;
        message[2..4].copy_from_slice(&flags.to_be_bytes());
        // The answer count.
        message[6..8].copy_from_slice(&1u16.to_be_bytes());
        // The name of the question, which follows the header.
        message.extend((NAME_POINTER | HEADER_LEN as u16).to_be_bytes());
        message.extend(qtype(ip).to_be_bytes());
        message.extend(CLASS_IN.to_be_bytes());
        message.extend(ttl.to_be_bytes());
        let data = match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        message.extend((data.len() as u16).to_be_bytes());
        message.extend(data);
        message
    }
}

/// Packets the kernel lets out, but whose transport header is cut or
/// invalid. Each goes out several times: before records of such packets
/// were kept, they leaked the scratch slot (issue #381), and more packets
/// than slots made every later packet unrecorded.
const BURST: usize = 8;

/// The control packet's data.
const CONTROL_DATA: [u8; 16] = [0xaa; 16];

/// A burst of malformed packets is reported with its addresses missing, and
/// a well formed packet after it is reported whole.
///
/// The kernel accepts few malformed packets from a raw socket: it refuses
/// IPv4 headers shorter than 20 bytes or longer than the packet, and
/// rewrites the length. That leaves a valid IPv4 header over a cut or
/// invalid transport header. Everything is sent from one CPU, since the
/// scratch slots are per CPU.
async fn malformed(packet: Vec<u8>, port: u16) -> TestResult {
    let Watched { recording, pid, .. } =
        watch_network((packet, port), |(packet, port): (Vec<u8>, u16)| {
            let mut cpus = CpuSet::new();
            cpus.set(0).expect("choosing CPU 0");
            sched_setaffinity(Pid::from_raw(0), &cpus).expect("moving to CPU 0");
            let socket = raw_socket();
            for _ in 0..BURST {
                send_raw(&socket, &packet).expect("sending a malformed packet");
            }
            send_raw(&socket, &udp(port, port + 1, &CONTROL_DATA))
                .expect("sending the control packet");
        })
        .await?;
    let localhost = |port| {
        Some(Host {
            ip: IpAddr::from([127, 0, 0, 1]),
            port,
        })
    };
    Ok(expect(
        &recording,
        &[
            &pattern::Send::of(pid).source(None).destination(None),
            &pattern::Send::of(pid)
                .source(localhost(port))
                .destination(localhost(port + 1))
                .len(CONTROL_DATA.len())
                .is_tcp(false),
        ],
    ))
}

const IPV4_HEADER_LEN: usize = 20;
const IPV4_TTL: u8 = 64;

/// An IPv4 header over `payload`, from and to 127.0.0.1. The kernel fills in
/// the length and the checksum.
fn ipv4(proto: i32, payload: &[u8]) -> Vec<u8> {
    const VERSION: u8 = 4;
    const HEADER_WORDS: u8 = (IPV4_HEADER_LEN / 4) as u8;
    let mut packet = vec![0u8; IPV4_HEADER_LEN];
    packet[0] = (VERSION << 4) | HEADER_WORDS;
    packet[8] = IPV4_TTL;
    packet[9] = proto as u8;
    packet[12..16].copy_from_slice(&[127, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[127, 0, 0, 1]);
    packet.extend_from_slice(payload);
    packet
}

/// A TCP header whose data offset is `words` 32-bit words.
fn tcp_header(words: u8) -> [u8; 20] {
    let mut header = [0u8; 20];
    header[12] = words << 4;
    header
}

/// A well formed UDP datagram in an IPv4 packet.
fn udp(source: u16, destination: u16, data: &[u8]) -> Vec<u8> {
    const UDP_HEADER_LEN: usize = 8;
    let mut datagram = Vec::with_capacity(UDP_HEADER_LEN + data.len());
    datagram.extend_from_slice(&source.to_be_bytes());
    datagram.extend_from_slice(&destination.to_be_bytes());
    datagram.extend_from_slice(&((UDP_HEADER_LEN + data.len()) as u16).to_be_bytes());
    // No checksum: optional over IPv4.
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(data);
    ipv4(libc::IPPROTO_UDP, &datagram)
}

/// A socket that sends whole IPv4 packets, headers included.
fn raw_socket() -> OwnedFd {
    // SAFETY: a plain socket(2).
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_RAW) };
    assert!(fd >= 0, "raw socket: {}", std::io::Error::last_os_error());
    // SAFETY: socket() returned a new descriptor.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn send_raw(socket: &OwnedFd, packet: &[u8]) -> std::io::Result<()> {
    // SAFETY: a sockaddr_in is plain data, valid zeroed.
    let mut address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    address.sin_family = libc::AF_INET as libc::sa_family_t;
    address.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
    // SAFETY: the buffer and the address are valid for their lengths.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            std::ptr::addr_of!(address).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// A datagram is received while the kernel runs the sender: the receive is
/// about the process that owns the receiving socket.
async fn receive_attributed_to_owner(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched {
        recording,
        pid,
        result: receiver,
    } = watch_network(address, |address: SocketAddr| {
        let (mut ready, mut ready_writer) = std::io::pipe().expect("making a pipe");
        let receiver = helper::fork(move || {
            let socket = UdpSocket::bind(address).expect("binding");
            ready_writer.write_all(&[0]).expect("saying it's ready");
            socket.recv(&mut [0; MESSAGE.len()]).expect("receiving");
            0
        });
        ready
            .read_exact(&mut [0])
            .expect("waiting for the receiver");
        let sender = UdpSocket::bind(any_port(address.ip())).expect("binding");
        sender.send_to(&MESSAGE, address).expect("sending");
        waitpid(receiver, None).expect("waiting for the receiver");
        receiver.as_raw() as u32
    })
    .await?;
    Ok(expect(
        &recording,
        &[
            &only(
                pattern::Send::of(pid)
                    .destination(host(address))
                    .len(MESSAGE.len()),
            ),
            &only(
                Receive::of(receiver)
                    .source(host(address))
                    .len(MESSAGE.len()),
            ),
        ],
    ))
}

/// Data reaches an accepted connection before accept(2) returns: it is
/// about the owner of the listener, not the client that sent it.
async fn receive_before_accept(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched {
        recording,
        pid,
        result: client,
    } = watch_network(address, |address: SocketAddr| {
        let listener = TcpListener::bind(address).expect("listening");
        let client = helper::fork_and_wait(|| {
            let mut stream = TcpStream::connect(address).expect("connecting");
            stream.write_all(&MESSAGE).expect("sending");
            0
        });
        let (mut connection, _) = listener.accept().expect("accepting");
        connection
            .read_exact(&mut [0; MESSAGE.len()])
            .expect("receiving");
        client
    })
    .await?;
    Ok(expect(
        &recording,
        &[
            &pattern::Send::of(client).len(MESSAGE.len()),
            &Receive::of(pid).source(host(address)).len(MESSAGE.len()),
        ],
    ))
}

/// A child sends on a socket it inherited: it becomes the owner, and the
/// receiving socket stays its parent's.
async fn send_after_fork(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let Watched {
        recording,
        pid,
        result: child,
    } = watch_network(address, |address: SocketAddr| {
        let receiver = UdpSocket::bind(address).expect("binding");
        let sender = UdpSocket::bind(any_port(address.ip())).expect("binding");
        sender.connect(address).expect("connecting");
        let child = helper::fork_and_wait(|| {
            sender.send(&MESSAGE).expect("sending");
            0
        });
        receiver.recv(&mut [0; MESSAGE.len()]).expect("receiving");
        child
    })
    .await?;
    Ok(expect(
        &recording,
        &[
            &only(
                pattern::Send::of(child)
                    .destination(host(address))
                    .len(MESSAGE.len()),
            ),
            &only(Receive::of(pid).source(host(address)).len(MESSAGE.len())),
        ],
    ))
}

/// A socket made before the probe was attached, and not used since, has no
/// known owner: what it receives is unattributed.
async fn unattributed_socket(address: &str) -> TestResult {
    let address: SocketAddr = address.parse()?;
    let receiver = UdpSocket::bind(address)?;
    let Watched {
        recording,
        result: sender,
        ..
    } = watch_network(address, |address: SocketAddr| {
        let sender = UdpSocket::bind(any_port(address.ip())).expect("binding");
        sender.send_to(&MESSAGE, address).expect("sending");
        sender.local_addr().expect("reading the address")
    })
    .await?;
    drop(receiver);
    let receives: Vec<_> = recording
        .events
        .iter()
        .filter(|event| {
            matches!(&event.payload, OssPayload::Receive { source, destination, .. }
                if *source == host(address) && *destination == host(sender))
        })
        .collect();
    let verdict = match receives.as_slice() {
        [event] if event.header.subject.is_none() => Verdict::Passed,
        _ => Verdict::Failed(format!(
            "expected one unattributed receive from {sender} on {address}, found {receives:#?}"
        )),
    };
    Ok(recording.outcome(verdict))
}

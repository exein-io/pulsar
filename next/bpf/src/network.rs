//! The network producer, `probes/network.bpf.c`.
//!
//! Records of packets and of closed connections are about the process that
//! owns the socket, not the task the kernel ran them in. Those of sockets
//! with no known owner are unattributed.

use std::{
    mem::offset_of,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use bpf_features::BpfFeatures;
use nix::libc::{AF_INET, AF_INET6};

use crate::{
    abi::{
        PULSAR_NETWORK_ACCEPT, PULSAR_NETWORK_BIND, PULSAR_NETWORK_CLOSE, PULSAR_NETWORK_CONNECT,
        PULSAR_NETWORK_LISTEN, PULSAR_NETWORK_MISSING_DESTINATION, PULSAR_NETWORK_MISSING_SOURCE,
        PULSAR_NETWORK_RECEIVE, PULSAR_NETWORK_SEND, pulsar_address, pulsar_network_bind,
        pulsar_network_connect, pulsar_network_connection, pulsar_network_listen,
        pulsar_network_message, pulsar_network_message_record,
    },
    loader::{Attach, ProbeSpec},
    objects,
    record::{DecodeError, Field, RecordView, tail_offset},
};

/// The iterator that gives sockets that existed before start their owner.
pub const SEED_OWNERS_ITERATOR: &str = "seed_socket_owners";

pub static SPEC: ProbeSpec = ProbeSpec {
    name: "network",
    objects: objects::NETWORK,
    programs,
    fill: &[(SEED_OWNERS_ITERATOR, "task_file")],
};

fn programs(features: &BpfFeatures) -> Vec<Attach> {
    // Owners first: the records below look them up.
    let mut programs = if features.lsm {
        [
            "socket_post_create",
            "socket_sendmsg",
            "socket_recvmsg",
            "inet_csk_clone",
            "sk_free_security",
            "socket_bind",
            "socket_listen",
            "socket_connect",
            "sock_graft",
        ]
        .map(Attach::Lsm)
        .to_vec()
    } else {
        [
            "security_socket_post_create",
            "security_socket_sendmsg",
            "security_socket_recvmsg",
            "security_inet_csk_clone",
            "security_sk_free",
            "security_socket_bind",
            "security_socket_listen",
            "security_socket_connect",
            "security_sock_graft",
        ]
        .map(Attach::Kprobe)
        .to_vec()
    };
    programs.extend([
        Attach::RawTracePoint("inet_sock_set_state"),
        Attach::CgroupSkbEgress("skb_egress"),
        Attach::CgroupSkbIngress("skb_ingress"),
    ]);
    programs
}

const _: () = assert!(
    tail_offset::<pulsar_network_message>() == offset_of!(pulsar_network_message_record, tail)
);

/// A network record. `None` means the probe couldn't read the address.
/// `proto` is the `IPPROTO_*` of the socket or packet.
#[derive(Debug)]
pub enum NetworkRecord<'a> {
    /// The address asked for: port 0 lets the kernel choose.
    Bind {
        proto: u32,
        address: Option<SocketAddr>,
    },
    Listen {
        address: Option<SocketAddr>,
    },
    Connect {
        proto: u32,
        destination: Option<SocketAddr>,
    },
    /// The source is the peer, the destination this side.
    Accept {
        source: Option<SocketAddr>,
        destination: Option<SocketAddr>,
    },
    /// A TCP connection reached its end. The source is this side, the
    /// destination the peer.
    Close {
        source: Option<SocketAddr>,
        destination: Option<SocketAddr>,
    },
    Send(Message<'a>),
    Receive(Message<'a>),
}

/// A packet. The source is this side and the destination the other, whichever
/// way it went.
#[derive(Debug)]
pub struct Message<'a> {
    pub proto: u32,
    pub source: Option<SocketAddr>,
    pub destination: Option<SocketAddr>,
    /// The start of the data after the transport header. `None` when the
    /// headers couldn't be read or the protocol isn't parsed.
    pub data: Option<Field<'a>>,
    /// The full length of the data.
    pub len: u32,
}

pub fn decode<'a>(view: &RecordView<'a>) -> Result<NetworkRecord<'a>, DecodeError> {
    Ok(match view.kind() {
        PULSAR_NETWORK_BIND => {
            let body: pulsar_network_bind = view.body()?;
            NetworkRecord::Bind {
                proto: body.proto,
                address: source(body.missing, &body.source),
            }
        }
        PULSAR_NETWORK_LISTEN => {
            let body: pulsar_network_listen = view.body()?;
            NetworkRecord::Listen {
                address: source(body.missing, &body.source),
            }
        }
        PULSAR_NETWORK_CONNECT => {
            let body: pulsar_network_connect = view.body()?;
            NetworkRecord::Connect {
                proto: body.proto,
                destination: destination(body.missing, &body.destination),
            }
        }
        PULSAR_NETWORK_ACCEPT => {
            let body: pulsar_network_connection = view.body()?;
            NetworkRecord::Accept {
                source: source(body.missing, &body.source),
                destination: destination(body.missing, &body.destination),
            }
        }
        PULSAR_NETWORK_CLOSE => {
            let body: pulsar_network_connection = view.body()?;
            NetworkRecord::Close {
                source: source(body.missing, &body.source),
                destination: destination(body.missing, &body.destination),
            }
        }
        PULSAR_NETWORK_SEND => NetworkRecord::Send(message(view)?),
        PULSAR_NETWORK_RECEIVE => NetworkRecord::Receive(message(view)?),
        _ => {
            return Err(DecodeError::UnknownKind {
                producer: view.producer(),
                kind: view.kind(),
            });
        }
    })
}

fn message<'a>(view: &RecordView<'a>) -> Result<Message<'a>, DecodeError> {
    let (body, tail) = view.body_and_tail::<pulsar_network_message>()?;
    Ok(Message {
        proto: body.proto,
        source: source(body.missing, &body.source),
        destination: destination(body.missing, &body.destination),
        data: tail.field(&body.data)?,
        len: body.data_len,
    })
}

fn source(missing: u32, address: &pulsar_address) -> Option<SocketAddr> {
    (missing & PULSAR_NETWORK_MISSING_SOURCE == 0)
        .then(|| socket_address(address))
        .flatten()
}

fn destination(missing: u32, address: &pulsar_address) -> Option<SocketAddr> {
    (missing & PULSAR_NETWORK_MISSING_DESTINATION == 0)
        .then(|| socket_address(address))
        .flatten()
}

fn socket_address(address: &pulsar_address) -> Option<SocketAddr> {
    let port = u16::from_be(address.port);
    match i32::from(address.family) {
        AF_INET => {
            let [a, b, c, d, ..] = address.addr;
            Some(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), port).into())
        }
        AF_INET6 => {
            Some(SocketAddrV6::new(Ipv6Addr::from(address.addr), port, 0, address.scope_id).into())
        }
        _ => None,
    }
}

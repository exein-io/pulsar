//! `probes/network.bpf.c`.

use std::net::SocketAddr;

use nix::libc::IPPROTO_TCP;
use pulsar_next_bpf::{
    loader::ProbeSpec,
    network::{self, Message, NetworkRecord},
    record::{DecodeError, RecordView},
};

use super::{Decoded, Probe};
use crate::{
    Schema,
    payload::{DnsAnswer, DnsQuestion, Host, OssPayload},
};

pub struct NetworkProbe;

impl<S: Schema> Probe<S> for NetworkProbe {
    fn spec(&self) -> &'static ProbeSpec {
        &network::SPEC
    }

    /// A packet carrying a DNS message is also a DNS query or response, on
    /// any port.
    fn decode(
        &self,
        record: &RecordView<'_>,
        out: &mut Decoded<S::Payload>,
    ) -> Result<(), DecodeError> {
        let (payload, dns) = match network::decode(record)? {
            NetworkRecord::Bind { proto, address } => (
                OssPayload::Bind {
                    address: address.map(host),
                    is_tcp: is_tcp(proto),
                },
                None,
            ),
            NetworkRecord::Listen { address } => (
                OssPayload::Listen {
                    address: address.map(host),
                },
                None,
            ),
            NetworkRecord::Connect { proto, destination } => (
                OssPayload::Connect {
                    destination: destination.map(host),
                    is_tcp: is_tcp(proto),
                },
                None,
            ),
            NetworkRecord::Accept {
                source,
                destination,
            } => (
                OssPayload::Accept {
                    source: source.map(host),
                    destination: destination.map(host),
                },
                None,
            ),
            NetworkRecord::Close {
                source,
                destination,
            } => (
                OssPayload::Close {
                    source: source.map(host),
                    destination: destination.map(host),
                },
                None,
            ),
            NetworkRecord::Send(message) => (
                OssPayload::Send {
                    source: message.source.map(host),
                    destination: message.destination.map(host),
                    len: message.len as usize,
                    is_tcp: is_tcp(message.proto),
                },
                dns(&message),
            ),
            NetworkRecord::Receive(message) => (
                OssPayload::Receive {
                    source: message.source.map(host),
                    destination: message.destination.map(host),
                    len: message.len as usize,
                    is_tcp: is_tcp(message.proto),
                },
                dns(&message),
            ),
        };
        out.payloads.push(payload.into());
        out.payloads.extend(dns.map(Into::into));
        Ok(())
    }
}

fn host(address: SocketAddr) -> Host {
    Host {
        ip: address.ip(),
        port: address.port(),
    }
}

fn is_tcp(proto: u32) -> bool {
    proto == IPPROTO_TCP as u32
}

/// The DNS query or response in the data of `message`, if it holds one.
fn dns(message: &Message<'_>) -> Option<OssPayload> {
    let data = message.data.filter(|data| !data.bytes.is_empty())?;
    let packet = dns_parser::Packet::parse(data.bytes).ok()?;
    let questions: Vec<_> = packet
        .questions
        .iter()
        .map(|question| DnsQuestion {
            name: question.qname.to_string(),
            qtype: format!("{:?}", question.qtype),
            qclass: format!("{:?}", question.qclass),
        })
        .collect();
    let answers: Vec<_> = packet
        .answers
        .iter()
        .map(|answer| DnsAnswer {
            name: answer.name.to_string(),
            class: format!("{:?}", answer.cls),
            ttl: answer.ttl,
            data: format!("{:?}", answer.data),
        })
        .collect();
    if !answers.is_empty() {
        Some(OssPayload::DnsResponse { questions, answers })
    } else if !questions.is_empty() {
        Some(OssPayload::DnsQuery { questions })
    } else {
        None
    }
}

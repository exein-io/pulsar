//! The TLS client that lettre builds with the `tls-rustls` feature.

#![cfg(feature = "tls-rustls")]

use std::{net::TcpListener, sync::Arc, thread, time::Duration};

use lettre::{
    AsyncSmtpTransport, Tokio1Executor,
    transport::smtp::client::{Certificate, Tls, TlsParameters},
};
use rcgen::CertifiedKey;
use rustls::{
    NamedGroup, ServerConfig,
    crypto::aws_lc_rs,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    server::Acceptor,
};

/// What the server saw in the handshake.
#[derive(Debug)]
struct Handshake {
    /// Groups the client supports, in its order of preference
    offered: Vec<NamedGroup>,
    negotiated: Option<NamedGroup>,
}

/// A TLS 1.3 server that accepts only X25519MLKEM768. It serves one connection.
fn start_server(
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
) -> (u16, thread::JoinHandle<Result<Handshake, String>>) {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().map_err(|err| err.to_string())?;

        let mut acceptor = Acceptor::default();
        let accepted = loop {
            acceptor.read_tls(&mut tcp).map_err(|err| err.to_string())?;
            if let Some(accepted) = acceptor.accept().map_err(|(err, _)| err.to_string())? {
                break accepted;
            }
        };
        let offered = accepted
            .client_hello()
            .named_groups()
            .unwrap_or_default()
            .to_vec();

        let mut conn = accepted
            .into_connection(Arc::new(config))
            .map_err(|(err, _)| err.to_string())?;
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).map_err(|err| err.to_string())?;
        }

        Ok(Handshake {
            offered,
            negotiated: conn
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
        })
    });

    (port, server)
}

#[tokio::test]
async fn offers_x25519mlkem768_first() {
    let CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (port, server) = start_server(
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(signing_key.serialize_der()),
    );

    let tls = TlsParameters::builder("localhost".to_string())
        .add_root_certificate(Certificate::from_der(cert.der().to_vec()).unwrap())
        .build()
        .unwrap();
    let transport: AsyncSmtpTransport<Tokio1Executor> =
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
            .port(port)
            .tls(Tls::Wrapper(tls))
            .timeout(Some(Duration::from_secs(10)))
            .build();
    // The server speaks no SMTP: the connection fails after the handshake
    let _ = transport.test_connection().await;

    let handshake = server
        .join()
        .unwrap()
        .expect("the server rejected the handshake");
    assert_eq!(handshake.offered.first(), Some(&NamedGroup::X25519MLKEM768));
    assert_eq!(handshake.negotiated, Some(NamedGroup::X25519MLKEM768));
}

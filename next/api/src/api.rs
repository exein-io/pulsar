//! Pulsar's API: HTTP/1.1 on a Unix socket, `/var/run/pulsar.sock` by
//! default. There is no authentication: the socket's mode, 0600, lets only
//! root connect.
//!
//! - `GET /status` returns a [`Status`](protocol::Status) as JSON: the
//!   modules, disabled ones included, with their parts, and the counts since
//!   start.
//! - `GET /monitor` streams JSON lines, one [`Line`](protocol::Line) each:
//!   every threat from now on. `GET /monitor?all` streams every event too, in
//!   the order the processor made them.
//!
//! A monitor never slows Pulsar down: one that falls behind loses the oldest
//! items, and a [`Line::Lost`](protocol::Line::Lost) says how many. Without
//! `?all`, only threats count against its queue, so a flood of events can't
//! make it lose threats.
//!
//! The server is behind the `server` feature, so that a client builds
//! without Pulsar's core. The client, behind the `client` feature, runs on a
//! Tokio runtime: `pulsar-next` uses one of a single thread.

#[cfg(feature = "client")]
pub mod client;
pub mod protocol;
#[cfg(feature = "server")]
pub mod server;

/// Where the API listens unless configured otherwise.
pub const DEFAULT_SOCKET: &str = "/var/run/pulsar.sock";

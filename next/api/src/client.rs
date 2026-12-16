//! A client of the API: HTTP/1.1 on the Unix socket, with `hyper`. It runs
//! on any Tokio runtime; `pulsar-next` uses one of a single thread.

use std::{
    io,
    path::{Path, PathBuf},
    pin::Pin,
};

use bytes::Bytes;
use futures_util::{AsyncBufReadExt, Stream, StreamExt, TryStreamExt, future};
use http_body_util::{BodyExt, BodyStream, Empty};
use hyper::{Request, body::Incoming, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

use crate::protocol::{Event, Line, Status, Threat};

/// A client of the API on one socket. Every request has its connection.
pub struct Client {
    path: PathBuf,
}

impl Client {
    /// A client of the API on the socket `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `GET /status`.
    pub async fn status(&self) -> io::Result<Status> {
        let body = self.get("/status").await?;
        let body = body.collect().await.map_err(io::Error::other)?.to_bytes();
        serde_json::from_slice(&body).map_err(io::Error::other)
    }

    /// `GET /monitor`, or `GET /monitor?all` with `all`: the monitor's lines,
    /// as the server sends them, until Pulsar stops. [`parse`] reads one.
    pub async fn monitor(&self, all: bool) -> io::Result<Monitor> {
        let body = self
            .get(if all { "/monitor?all" } else { "/monitor" })
            .await?;
        // The body's data, without its trailers, read as lines.
        let data = BodyStream::new(body)
            .try_filter_map(|frame| future::ready(Ok(frame.into_data().ok())))
            .map_err(io::Error::other);
        Ok(Monitor(Box::pin(data.into_async_read().lines())))
    }

    /// Sends `GET target`, and returns the body of a response 200.
    async fn get(&self, target: &str) -> io::Result<Incoming> {
        let stream = UnixStream::connect(&self.path)
            .await
            .map_err(|err| connect_error(&self.path, err))?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        // Moves the bytes of the connection until its body is read.
        tokio::spawn(connection);
        let request = Request::get(target)
            .header(header::HOST, "localhost")
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        let status = response.status();
        if !status.is_success() {
            let text = response.into_body().collect().await;
            let text = text.map_err(io::Error::other)?.to_bytes();
            return Err(io::Error::other(format!(
                "GET {target}: {status} {}",
                String::from_utf8_lossy(&text).trim()
            )));
        }
        Ok(response.into_body())
    }
}

/// The lines of a monitor, each a [`Line`] in JSON, without its newline.
pub struct Monitor(Pin<Box<dyn Stream<Item = io::Result<String>> + Send>>);

impl Monitor {
    /// The next line, `None` once Pulsar has stopped.
    pub async fn next(&mut self) -> Option<io::Result<String>> {
        self.0.next().await
    }
}

/// Reads a line of a monitor.
pub fn parse(line: &str) -> serde_json::Result<Line<Event, Threat>> {
    serde_json::from_str(line)
}

/// An error of connecting to `path` that says what's wrong.
fn connect_error(path: &Path, err: io::Error) -> io::Error {
    let why = match err.kind() {
        io::ErrorKind::NotFound => "no such socket; is Pulsar running?".to_string(),
        io::ErrorKind::ConnectionRefused => "nothing listens; is Pulsar running?".to_string(),
        io::ErrorKind::PermissionDenied => "permission denied; the API is root's".to_string(),
        _ => err.to_string(),
    };
    io::Error::new(err.kind(), format!("{}: {why}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::{
        env,
        io::{BufRead, BufReader, Write},
        os::unix::net::UnixListener,
        process, thread,
    };

    use super::*;
    use crate::protocol::Stats;

    /// Serves `response` once on a new socket, and returns its path.
    fn serve(test: &str, response: &'static str) -> PathBuf {
        let path = env::temp_dir().join(format!("pulsar-client-{}-{test}.sock", process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            // The request's head, up to its empty line.
            while reader.read_line(&mut line).unwrap() > 2 {
                line.clear();
            }
            (&stream).write_all(response.as_bytes()).unwrap();
        });
        path
    }

    #[tokio::test]
    async fn status_is_read_over_the_socket() {
        let body = r#"{"btf":null,"modules":[],"stats":{"records":1,"invalid":0,"unknown_producer":0,"lost":0,"shed":{"control":0,"bulk":0},"missed":0,"threats":2}}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        let path = serve("status", response.leak());
        let status = Client::new(&path).status().await.unwrap();
        assert_eq!(
            status.stats,
            Stats {
                records: 1,
                threats: 2,
                ..Stats::default()
            }
        );
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn monitor_lines_arrive_in_chunks() {
        let path = serve(
            "monitor",
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n\
             b\r\n{\"lost\":1}\n\r\n\
             b\r\n{\"lost\":2}\n\r\n\
             0\r\n\r\n",
        );
        let mut monitor = Client::new(&path).monitor(false).await.unwrap();
        let mut lines = Vec::new();
        while let Some(line) = monitor.next().await {
            lines.push(line.unwrap());
        }
        assert_eq!(lines, [r#"{"lost":1}"#, r#"{"lost":2}"#]);
        assert!(matches!(parse(&lines[1]).unwrap(), Line::Lost(2)));
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn an_error_carries_the_servers_text() {
        let path = serve(
            "error",
            "HTTP/1.1 404 Not Found\r\ncontent-length: 5\r\n\r\nnope\n",
        );
        let err = Client::new(&path).status().await.unwrap_err();
        assert_eq!(err.to_string(), "GET /status: 404 Not Found nope");
        std::fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn a_missing_socket_says_so() {
        let path = env::temp_dir().join(format!("pulsar-client-{}-none.sock", process::id()));
        let err = Client::new(&path).status().await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(
            err.to_string(),
            format!("{}: no such socket; is Pulsar running?", path.display())
        );
    }
}

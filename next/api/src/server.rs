//! The server: what an [`Observer`] sees, on a Unix socket.
//!
//! It runs on a thread of its own, with a runtime of its own, so that
//! clients never take the threads the pipeline runs on. A monitor's work,
//! such as writing every event as JSON, competes with the pipeline only as
//! another thread of the process.

use std::{
    convert::Infallible,
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, OpenOptionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    thread,
};

use anyhow::{Context, anyhow, bail};
use axum::{
    Json, Router,
    body::Body,
    extract::{Query, State},
    http::header,
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use futures_util::{Stream, stream};
use nix::{
    errno::Errno,
    fcntl::{Flock, FlockArg},
    libc,
    sys::{
        socket::{self, AddressFamily, Backlog, SockFlag, SockType, UnixAddr},
        stat::{Mode, fchmod},
    },
};
use pulsar_next_core::{
    observer::{self, Observer},
    payload::PayloadSet,
    processor::{self, Tapped},
    threat::ThreatKindSet,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{
    broadcast::{
        self,
        error::{RecvError, TryRecvError},
    },
    oneshot,
};

use crate::protocol::{self, Line};

/// The size above which a monitor's chunk takes no more queued items.
const CHUNK: usize = 64 * 1024;

/// A socket bound for the API, before it serves. Made by [`Listener::bind`].
pub struct Listener {
    listener: UnixListener,
    socket: Socket,
}

impl Listener {
    /// Binds `path` with mode 0600, so that only root can connect.
    ///
    /// Pulsars agree on who owns `path` through a lock, `<path>.lock`, which
    /// the listener, then its server, hold until the socket is removed. So a
    /// socket found at `path` was left by a Pulsar that died, and is
    /// replaced. The lock tells nothing about other programs: a socket that
    /// something still listens on is left alone, and so is a path that isn't
    /// a socket. Whoever can write to the directory of `path` can replace the
    /// socket anyway: only root should, as with `/run`.
    pub fn bind(path: &Path) -> anyhow::Result<Self> {
        let lock = lock(path)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => {
                if UnixStream::connect(path).is_ok() {
                    bail!("something already listens on {}", path.display());
                }
                fs::remove_file(path)
                    .with_context(|| format!("removing the stale socket {}", path.display()))?;
                log::info!("removed the stale socket {}", path.display());
            }
            Ok(_) => bail!("{} exists, and it isn't a socket", path.display()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).with_context(|| format!("checking {}", path.display())),
        }
        let fd = socket::socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
            None,
        )
        .context("creating the API's socket")?;
        // Linux gives the file that bind creates the mode of the socket,
        // masked by the umask: set now, it is the file's mode from the start.
        fchmod(&fd, Mode::S_IRUSR | Mode::S_IWUSR).context("setting the socket's mode")?;
        let address = UnixAddr::new(path).with_context(|| format!("{}", path.display()))?;
        // Fails if anything took `path` since: bind never replaces a file.
        socket::bind(fd.as_raw_fd(), &address)
            .with_context(|| format!("binding {}", path.display()))?;
        let socket = Socket {
            path: path.to_owned(),
            _lock: lock,
        };
        socket::listen(&fd, Backlog::MAXCONN).context("listening for the API")?;
        Ok(Self {
            listener: UnixListener::from(fd),
            socket,
        })
    }

    /// Serves what `observer` sees, on a thread of its own, until the
    /// returned server is dropped.
    pub fn serve<P, T, C>(self, observer: Observer<P, T, C>) -> anyhow::Result<Server>
    where
        P: PayloadSet,
        T: ThreatKindSet,
        C: Serialize + Send + Sync + 'static,
    {
        let Self { listener, socket } = self;
        let (stop, stopped) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("pulsar-api".to_string())
            .spawn(move || serve(listener, observer, stopped))
            .context("starting the API's thread")?;
        Ok(Server {
            stop: Some(stop),
            thread: Some(thread),
            _socket: socket,
        })
    }
}

/// The API, serving. Dropping it stops it, closes every connection and
/// removes the socket.
pub struct Server {
    /// Stops the server's thread.
    stop: Option<oneshot::Sender<()>>,
    /// The server's thread.
    thread: Option<thread::JoinHandle<()>>,
    /// Removed after the thread is gone.
    _socket: Socket,
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            log::error!("the API's thread panicked");
        }
    }
}

/// A socket this Pulsar bound, and its lock. Dropping it removes the
/// socket, then releases the lock.
struct Socket {
    path: PathBuf,
    /// Released after `drop` removed the socket: fields are dropped after
    /// `Drop::drop`, and `Flock` unlocks when dropped.
    _lock: Flock<File>,
}

impl Drop for Socket {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.path) {
            log::warn!("removing {}: {err}", self.path.display());
        }
    }
}

/// Takes the lock of the socket `path`, `<path>.lock`, that Pulsars take
/// before they bind it. The kernel releases it when its holder dies, however
/// it dies. The file stays: removed, two Pulsars could each lock a file of
/// that name.
fn lock(path: &Path) -> anyhow::Result<Flock<File>> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let name = PathBuf::from(name);
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&name)
        .with_context(|| format!("opening {}", name.display()))?;
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, errno)| match errno {
        Errno::EWOULDBLOCK => anyhow!("another Pulsar uses {}", path.display()),
        errno => anyhow!("locking {}: {errno}", name.display()),
    })
}

/// Runs the server on this thread until `stopped` completes. Connections
/// still open then are closed.
fn serve<P, T, C>(
    listener: UnixListener,
    observer: Observer<P, T, C>,
    stopped: oneshot::Receiver<()>,
) where
    P: PayloadSet,
    T: ThreatKindSet,
    C: Serialize + Send + Sync + 'static,
{
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            log::error!("starting the API's runtime: {err}");
            return;
        }
    };
    runtime.block_on(async move {
        let listener = match tokio::net::UnixListener::from_std(listener) {
            Ok(listener) => listener,
            Err(err) => {
                log::error!("listening for the API: {err}");
                return;
            }
        };
        let app = Router::new()
            .route("/status", get(status::<P, T, C>))
            .route("/monitor", get(monitor::<P, T, C>))
            .with_state(observer);
        tokio::select! {
            result = axum::serve(listener, app) => {
                if let Err(err) = result {
                    log::error!("serving the API: {err}");
                }
            }
            _ = stopped => {}
        }
    });
    // Dropping the runtime drops every connection's task.
}

/// `GET /status`.
async fn status<P, T, C>(State(observer): State<Observer<P, T, C>>) -> Json<protocol::Status> {
    Json(convert(observer.status()))
}

/// The query of `GET /monitor`: `?all` adds events.
#[derive(Deserialize)]
struct MonitorQuery {
    all: Option<String>,
}

/// `GET /monitor`.
async fn monitor<P, T, C>(
    State(observer): State<Observer<P, T, C>>,
    Query(query): Query<MonitorQuery>,
) -> Response
where
    P: PayloadSet,
    T: ThreatKindSet,
    C: Serialize + Send + Sync + 'static,
{
    let body = if query.all.is_some() {
        observer.tap().map(|tap| {
            Body::from_stream(lines(tap, |tapped, out| match tapped {
                Tapped::Event(event) => write_line(out, &Line::<_, ()>::Event(&**event)),
                Tapped::Threat(threat) => write_line(out, &Line::<(), _>::Threat(&**threat)),
            }))
        })
    } else {
        observer.threats().map(|threats| {
            Body::from_stream(lines(threats, |threat, out| {
                write_line(out, &Line::<(), _>::Threat(&**threat))
            }))
        })
    };
    // Without a body, Pulsar has stopped: the stream is empty.
    let body = body.unwrap_or_else(Body::empty);
    ([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response()
}

/// The items `receiver` gets, written as lines by `write`, until its channel
/// closes. A chunk takes every item already queued, up to [`CHUNK`] bytes:
/// a client that keeps up gets each item at once, and one that falls behind
/// gets fewer, larger writes. The items the receiver lost become a
/// [`Line::Lost`].
fn lines<I, W>(
    receiver: broadcast::Receiver<I>,
    write: W,
) -> impl Stream<Item = Result<Bytes, Infallible>> + Send + 'static
where
    I: Clone + Send + 'static,
    W: Fn(&I, &mut Vec<u8>) + Send + Sync + 'static,
{
    stream::unfold((receiver, write), |(mut receiver, write)| async move {
        let mut chunk = Vec::new();
        match receiver.recv().await {
            Ok(item) => write(&item, &mut chunk),
            Err(RecvError::Lagged(lost)) => write_line(&mut chunk, &Line::<(), ()>::Lost(lost)),
            Err(RecvError::Closed) => return None,
        }
        while chunk.len() < CHUNK {
            match receiver.try_recv() {
                Ok(item) => write(&item, &mut chunk),
                Err(TryRecvError::Lagged(lost)) => {
                    write_line(&mut chunk, &Line::<(), ()>::Lost(lost));
                }
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
        Some((Ok(Bytes::from(chunk)), (receiver, write)))
    })
}

/// Appends `line` and a newline to `out`. A line that fails to serialize is
/// left out, and logged.
fn write_line(out: &mut Vec<u8>, line: &impl Serialize) {
    let start = out.len();
    match serde_json::to_writer(&mut *out, line) {
        Ok(()) => out.push(b'\n'),
        Err(err) => {
            out.truncate(start);
            log::warn!("monitor: serializing a line: {err}");
        }
    }
}

/// The status as the API sends it.
fn convert(status: observer::Status) -> protocol::Status {
    let names = |names: Vec<&'static str>| names.into_iter().map(String::from).collect();
    protocol::Status {
        btf: status.btf.map(|btf| btf.display().to_string()),
        modules: (status.modules.into_iter())
            .map(|module| protocol::Module {
                name: module.name.to_string(),
                enabled: module.enabled,
                probes: (module.probes.into_iter())
                    .map(|probe| protocol::Probe {
                        name: probe.name.to_string(),
                        hooks: names(probe.hooks),
                    })
                    .collect(),
                detectors: names(module.detectors),
                reporters: (module.reporters.into_iter())
                    .map(|reporter| protocol::Reporter {
                        name: reporter.name.to_string(),
                        dropped: reporter.dropped,
                    })
                    .collect(),
            })
            .collect(),
        stats: convert_stats(status.stats),
    }
}

fn convert_stats(stats: processor::Stats) -> protocol::Stats {
    protocol::Stats {
        records: stats.records,
        invalid: stats.invalid,
        unknown_producer: stats.unknown_producer,
        lost: stats.lost,
        shed: protocol::Shed {
            control: stats.shed.control,
            bulk: stats.shed.bulk,
        },
        missed: stats.missed,
        threats: stats.threats,
    }
}

#[cfg(test)]
mod tests {
    use std::{env, os::unix::fs::PermissionsExt, process};

    use futures_util::StreamExt;

    use super::*;

    /// The path of a test's socket. Dropped, it removes the lock the
    /// socket's listeners leave.
    struct TestPath(PathBuf);

    impl TestPath {
        fn new(test: &str) -> Self {
            Self(env::temp_dir().join(format!("pulsar-api-{}-{test}.sock", process::id())))
        }
    }

    impl Drop for TestPath {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.with_extension("sock.lock"));
        }
    }

    #[test]
    fn a_socket_has_mode_0600_and_goes_with_the_listener() {
        let test = TestPath::new("mode");
        let path = &test.0;
        let listener = Listener::bind(path).unwrap();
        let mode = fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        drop(listener);
        assert!(!path.exists());
    }

    #[test]
    fn a_socket_held_by_another_pulsar_is_left_alone() {
        let test = TestPath::new("held");
        let path = &test.0;
        let first = Listener::bind(path).unwrap();
        let err = Listener::bind(path).err().unwrap();
        assert_eq!(
            err.to_string(),
            format!("another Pulsar uses {}", path.display())
        );
        assert!(path.exists());
        drop(first);
        drop(Listener::bind(path).unwrap());
    }

    #[test]
    fn a_stale_socket_is_replaced_and_a_live_one_is_not() {
        let test = TestPath::new("stale");
        let path = &test.0;
        // Not a Pulsar's: it takes no lock.
        let live = UnixListener::bind(path).unwrap();
        let err = Listener::bind(path).err().unwrap();
        assert_eq!(
            err.to_string(),
            format!("something already listens on {}", path.display())
        );
        // The file stays, and nothing listens on it any more.
        drop(live);
        let listener = Listener::bind(path).unwrap();
        drop(listener);
        assert!(!path.exists());
    }

    #[test]
    fn a_path_that_isnt_a_socket_is_left_alone() {
        let test = TestPath::new("file");
        let path = &test.0;
        fs::write(path, "").unwrap();
        assert!(Listener::bind(path).is_err());
        assert!(path.exists());
        fs::remove_file(path).unwrap();
    }

    fn text(chunk: Option<Result<Bytes, Infallible>>) -> String {
        String::from_utf8(chunk.unwrap().unwrap().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn a_chunk_takes_what_is_queued_and_tells_what_was_lost() {
        let (sender, receiver) = broadcast::channel(2);
        let mut threats = Box::pin(lines(receiver, |threat: &u32, out| {
            write_line(out, &Line::<(), _>::Threat(threat))
        }));
        // The queue holds two: the first is lost.
        for threat in 0..3 {
            sender.send(threat).unwrap();
        }
        assert_eq!(
            text(threats.next().await),
            "{\"lost\":1}\n{\"threat\":1}\n{\"threat\":2}\n"
        );
        sender.send(3).unwrap();
        assert_eq!(text(threats.next().await), "{\"threat\":3}\n");
        drop(sender);
        assert!(threats.next().await.is_none());
    }
}

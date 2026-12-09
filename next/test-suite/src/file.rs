//! Tests of `probes/file.bpf.c`.
//!
//! Each test works in a directory of its own, made before the daemon starts,
//! and only what the helper does is watched.

use std::{
    fs, io,
    os::unix::fs::symlink as make_symlink,
    path::{Path, PathBuf},
};

use linux_raw_sys::general::{
    O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_LARGEFILE, O_NOCTTY, O_NONBLOCK, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY,
};
use nix::{
    fcntl::{OFlag, open},
    mount::{MsFlags, mount, umount},
    sys::stat::Mode,
};
use pulsar_next_core::{
    payload::{Cut, FileFlags, Text},
    probe::FileProbe,
};
use pulsar_next_test_suite_harness::{
    Test, TestResult, Watched,
    expect::{expect, only},
    matcher::satisfies,
    pattern::{DirCreated, DirDeleted, FileCreated, FileDeleted, FileLink, FileOpened, FileRename},
    watch_with,
};
use serde::{Serialize, de::DeserializeOwned};

pub fn tests() -> Vec<Test> {
    vec![
        Test::new("create_file", || Box::pin(create_file())),
        Test::new("unlink_file", || Box::pin(unlink_file())),
        Test::new("open_file", || Box::pin(open_file())),
        Test::new("open_file_flags", || Box::pin(open_file_flags())),
        Test::new("open_directory", || Box::pin(open_directory())),
        Test::new("symlink", || Box::pin(symlink())),
        Test::new("symlink_relative_target", || {
            Box::pin(symlink_relative_target())
        }),
        Test::new("hardlink", || Box::pin(hardlink())),
        Test::new("mkdir", || Box::pin(mkdir())),
        Test::new("rmdir", || Box::pin(rmdir())),
        Test::new("rename", || Box::pin(rename())),
        Test::new("create_relative_path", || Box::pin(create_relative_path())),
        Test::new("create_in_mount", || Box::pin(create_in_mount())),
        Test::new("open_deep_path", || Box::pin(open_deep_path())),
        Test::new("open_too_deep_path", || Box::pin(open_too_deep_path())),
        Test::new("open_long_path", || Box::pin(open_long_path())),
    ]
}

/// `MAX_PATH_COMPONENTS` of `get_path.bpf.h`: deeper paths are cut.
const MAX_PATH_COMPONENTS: usize = 100;

/// `HALF_BUFFER_MASK` of `buffer.bpf.h`: a path that reaches it is cut.
const HALF_BUFFER_MASK: usize = 16384 / 2 - 1;

/// Runs `f(args)` in a helper while a daemon with the file probe watches.
async fn watch_files<A, R, F>(args: A, f: F) -> anyhow::Result<Watched<R>>
where
    A: Serialize + DeserializeOwned,
    R: Serialize + DeserializeOwned + Send + 'static,
    F: Fn(A) -> R,
{
    watch_with(|pulsar| pulsar.probe(FileProbe), args, f).await
}

/// An empty directory for the test `test`.
fn test_dir(test: &str) -> anyhow::Result<PathBuf> {
    let dir = std::env::temp_dir().join("pulsar-next-file").join(test);
    match fs::remove_dir_all(&dir) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.into()),
        _ => {}
    }
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn path_in(dir: &Path, name: &str) -> String {
    dir.join(name).to_string_lossy().into_owned()
}

/// What the kernel reports for an open with `flags`: 64-bit kernels add
/// O_LARGEFILE to every open.
fn opened_with(flags: u32) -> FileFlags {
    FileFlags(flags | O_LARGEFILE)
}

/// open(2) creates a file.
async fn create_file() -> TestResult {
    let path = path_in(&test_dir("create_file")?, "file");
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        fs::File::create(path).expect("creating the file");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(FileCreated::of(pid).filename(path.as_str()))],
    ))
}

async fn unlink_file() -> TestResult {
    let path = path_in(&test_dir("unlink_file")?, "file");
    fs::write(&path, b"")?;
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        fs::remove_file(path).expect("removing the file");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(FileDeleted::of(pid).filename(path.as_str()))],
    ))
}

async fn open_file() -> TestResult {
    let path = path_in(&test_dir("open_file")?, "file");
    fs::write(&path, b"hello")?;
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("opening the file");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&FileOpened::of(pid)
            .filename(path.as_str())
            .flags(opened_with(O_RDWR))],
    ))
}

/// Every flag Pulsar names is reported.
async fn open_file_flags() -> TestResult {
    let path = path_in(&test_dir("open_file_flags")?, "file");
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        open(
            path.as_str(),
            OFlag::O_WRONLY
                | OFlag::O_CREAT
                | OFlag::O_EXCL
                | OFlag::O_NOCTTY
                | OFlag::O_TRUNC
                | OFlag::O_APPEND
                | OFlag::O_NONBLOCK,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .expect("opening the file");
    })
    .await?;
    let flags = O_WRONLY | O_CREAT | O_EXCL | O_NOCTTY | O_TRUNC | O_APPEND | O_NONBLOCK;
    Ok(expect(
        &recording,
        &[&FileOpened::of(pid)
            .filename(path.as_str())
            .flags(opened_with(flags))],
    ))
}

async fn open_directory() -> TestResult {
    let path = path_in(&test_dir("open_directory")?, "dir");
    fs::create_dir(&path)?;
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        open(
            path.as_str(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY,
            Mode::empty(),
        )
        .expect("opening the directory");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&FileOpened::of(pid)
            .filename(path.as_str())
            .flags(opened_with(O_RDONLY | O_DIRECTORY))],
    ))
}

/// The source is the new link, the destination what it points to.
async fn symlink() -> TestResult {
    let dir = test_dir("symlink")?;
    let (link, target) = (path_in(&dir, "link"), path_in(&dir, "target"));
    let Watched { recording, pid, .. } = watch_files(
        (link.clone(), target.clone()),
        |(link, target): (String, String)| {
            make_symlink(target, link).expect("making the link");
        },
    )
    .await?;
    Ok(expect(
        &recording,
        &[&only(
            FileLink::of(pid)
                .source(link.as_str())
                .destination(target.as_str())
                .hard_link(false),
        )],
    ))
}

/// The target of a symbolic link is reported as written, not resolved.
async fn symlink_relative_target() -> TestResult {
    let link = path_in(&test_dir("symlink_relative_target")?, "link");
    let Watched { recording, pid, .. } = watch_files(link.clone(), |link: String| {
        make_symlink("../target", link).expect("making the link");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&FileLink::of(pid)
            .source(link.as_str())
            .destination("../target")],
    ))
}

async fn hardlink() -> TestResult {
    let dir = test_dir("hardlink")?;
    let (link, target) = (path_in(&dir, "link"), path_in(&dir, "target"));
    fs::write(&target, b"hello")?;
    let Watched { recording, pid, .. } = watch_files(
        (link.clone(), target.clone()),
        |(link, target): (String, String)| {
            fs::hard_link(target, link).expect("making the link");
        },
    )
    .await?;
    Ok(expect(
        &recording,
        &[&only(
            FileLink::of(pid)
                .source(link.as_str())
                .destination(target.as_str())
                .hard_link(true),
        )],
    ))
}

async fn mkdir() -> TestResult {
    let path = path_in(&test_dir("mkdir")?, "dir");
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        fs::create_dir(path).expect("making the directory");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(DirCreated::of(pid).dirname(path.as_str()))],
    ))
}

async fn rmdir() -> TestResult {
    let path = path_in(&test_dir("rmdir")?, "dir");
    fs::create_dir(&path)?;
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        fs::remove_dir(path).expect("removing the directory");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&only(DirDeleted::of(pid).dirname(path.as_str()))],
    ))
}

async fn rename() -> TestResult {
    let dir = test_dir("rename")?;
    let (source, destination) = (path_in(&dir, "source"), path_in(&dir, "destination"));
    fs::write(&source, b"hello")?;
    let Watched { recording, pid, .. } = watch_files(
        (source.clone(), destination.clone()),
        |(source, destination): (String, String)| {
            fs::rename(source, destination).expect("renaming");
        },
    )
    .await?;
    Ok(expect(
        &recording,
        &[&only(
            FileRename::of(pid)
                .source(source.as_str())
                .destination(destination.as_str()),
        )],
    ))
}

/// A file created by a relative path is reported by its absolute one.
async fn create_relative_path() -> TestResult {
    let dir = test_dir("create_relative_path")?;
    let path = path_in(&dir, "file");
    let Watched { recording, pid, .. } =
        watch_files(dir.to_string_lossy().into_owned(), |dir: String| {
            nix::unistd::chdir(dir.as_str()).expect("changing directory");
            fs::File::create("file").expect("creating the file");
        })
        .await?;
    Ok(expect(
        &recording,
        &[&only(FileCreated::of(pid).filename(path.as_str()))],
    ))
}

/// The path of a file on another file system goes through its mount point.
async fn create_in_mount() -> TestResult {
    let mount_point = test_dir("create_in_mount")?.join("mnt");
    fs::create_dir(&mount_point)?;
    mount(
        Some("tmpfs"),
        &mount_point,
        Some("tmpfs"),
        MsFlags::empty(),
        None::<&str>,
    )?;
    let path = path_in(&mount_point, "file");
    let watched = watch_files(path.clone(), |path: String| {
        fs::File::create(path).expect("creating the file");
    })
    .await;
    umount(&mount_point)?;
    let Watched { recording, pid, .. } = watched?;
    Ok(expect(
        &recording,
        &[&only(FileCreated::of(pid).filename(path.as_str()))],
    ))
}

/// A file `depth` directories below `dir`, made with its directories.
fn deep_file(dir: &Path, depth: usize) -> anyhow::Result<String> {
    let mut path = dir.to_path_buf();
    for _ in 0..depth {
        path.push("d");
    }
    fs::create_dir_all(&path)?;
    let path = path_in(&path, "file");
    fs::write(&path, b"")?;
    Ok(path)
}

/// A path of a few tens of components is read whole.
async fn open_deep_path() -> TestResult {
    const DEPTH: usize = 30;
    let path = deep_file(&test_dir("open_deep_path")?, DEPTH)?;
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        fs::File::open(path).expect("opening the file");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&FileOpened::of(pid).filename(path.as_str())],
    ))
}

/// A path of more components than the probe follows keeps its end, marked as
/// cut at its start, so it doesn't look absolute.
async fn open_too_deep_path() -> TestResult {
    let path = deep_file(&test_dir("open_too_deep_path")?, MAX_PATH_COMPONENTS)?;
    let Watched { recording, pid, .. } = watch_files(path.clone(), |path: String| {
        fs::File::open(path).expect("opening the file");
    })
    .await?;
    Ok(expect(
        &recording,
        &[&FileOpened::of(pid)
            .filename(satisfies(
                "its end, cut at its start",
                move |filename: &Option<Text>| {
                    filename.as_ref().is_some_and(|text| {
                        text.cut == Cut::Start
                            && !text.value.starts_with('/')
                            && path.ends_with(&format!("/{}", text.value))
                    })
                },
            ))
            .flags(opened_with(O_RDONLY))],
    ))
}

/// A path longer than the buffer keeps its beginning, marked as cut at its
/// end.
async fn open_long_path() -> TestResult {
    // Under NAME_MAX, and few enough to follow, but together past the buffer.
    const NAME_LEN: usize = 250;
    const DEPTH: usize = 2 * HALF_BUFFER_MASK / NAME_LEN;
    let dir = test_dir("open_long_path")?.to_string_lossy().into_owned();
    let name = "l".repeat(NAME_LEN);
    let path = format!("{dir}/{}/file", vec![name.as_str(); DEPTH].join("/"));
    // The path is longer than PATH_MAX, so it is built and opened one
    // directory at a time.
    let Watched { recording, pid, .. } =
        watch_files((dir, name), |(dir, name): (String, String)| {
            nix::unistd::chdir(dir.as_str()).expect("entering the test directory");
            for _ in 0..DEPTH {
                fs::create_dir(&name).expect("creating a directory");
                nix::unistd::chdir(name.as_str()).expect("entering a directory");
            }
            fs::write("file", b"").expect("creating the file");
            fs::File::open("file").expect("opening the file");
        })
        .await?;
    Ok(expect(
        &recording,
        &[&FileOpened::of(pid)
            .filename(satisfies(
                "its beginning, cut at its end",
                move |filename: &Option<Text>| {
                    filename.as_ref().is_some_and(|text| {
                        text.cut == Cut::End
                            && text.value.len() < path.len()
                            && path.starts_with(&text.value)
                    })
                },
            ))
            .flags(opened_with(O_RDONLY))],
    ))
}

//! Tests of the scratch slots of `pulsar/ring.bpf.h`, in which variable-size
//! records are built before they enter the ring.

use std::{
    fs,
    time::{Duration, Instant},
};

use pulsar_next_core::{
    payload::OssPayload,
    probe::{FileProbe, ProcessProbe},
};
use pulsar_next_test_suite_harness::{
    Outcome, Test, TestResult, Verdict,
    daemon::{TestDaemon, subject_pid},
    expect::expect,
    helper::{self, Helper},
    pattern::{Exec, FileOpened},
};

pub fn tests() -> Vec<Test> {
    vec![
        Test::new("no_mixed_records", || Box::pin(no_mixed_records())),
        Test::new("one_slot_per_cpu", || Box::pin(slots(1, false))),
        Test::new("shared_slots", || Box::pin(slots(8, true))),
    ]
}

/// Run by [`slots`]: not this binary, so an exec changes the image.
const EXEC_TARGET: &str = "test-suite-next-exec";

/// With `slots_per_cpu` slots per CPU, in a pool of each probe or `shared` by
/// all, a child opens a file and execs: both records are built in slots.
async fn slots(slots_per_cpu: u32, shared: bool) -> TestResult {
    let dir = std::env::temp_dir().join("pulsar-next-slots-config");
    fs::create_dir_all(&dir)?;
    let file = dir.join("file").to_string_lossy().into_owned();
    fs::write(&file, b"")?;
    let target = std::env::current_exe()?
        .with_file_name(EXEC_TARGET)
        .canonicalize()?
        .to_string_lossy()
        .into_owned();
    let helper = Helper::spawn(
        (file.clone(), target.clone()),
        |(file, target): (String, String)| {
            helper::fork_and_wait(|| {
                fs::File::open(&file).expect("opening the file");
                helper::exec(&target, std::slice::from_ref(&target))
            })
        },
    )?;
    let daemon = TestDaemon::start_with(
        |config| {
            config.loader.slots_per_cpu = slots_per_cpu;
            config.loader.shared_slots = shared;
        },
        |pulsar| pulsar.probe(ProcessProbe).probe(FileProbe),
    )
    .await?;
    let pid = helper.pid();
    let child = helper.finish().await?;
    let recording = daemon.stop_after_exit(pid).await?;
    Ok(expect(
        &recording,
        &[
            &FileOpened::of(child).filename(file.as_str()),
            &Exec::of(child).filename(target.as_str()),
        ],
    ))
}

/// Workers per CPU in [`no_mixed_records`]: enough that runs of the file probe
/// get preempted while they hold a slot.
const WORKERS_PER_CPU: usize = 4;

/// How long the workers of [`no_mixed_records`] open files.
const FLOOD: Duration = Duration::from_secs(3);

/// Opens [`no_mixed_records`] must check, for the check to mean something.
const MIN_CHECKED: usize = 1000;

/// Many processes open files whose paths name their pid, faster than the
/// daemon drains. Records get lost, but none may carry the path of another
/// process's open, which a slot taken by two runs at once produces.
async fn no_mixed_records() -> TestResult {
    let dir = std::env::temp_dir().join("pulsar-next-slots");
    match fs::remove_dir_all(&dir) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err.into()),
        _ => {}
    }
    fs::create_dir_all(&dir)?;
    let dir = dir.to_string_lossy().into_owned();
    let workers = std::thread::available_parallelism()?.get() * WORKERS_PER_CPU;
    let flood = Helper::spawn((dir.clone(), workers), |(dir, workers): (String, usize)| {
        let children: Vec<_> = (0..workers)
            .map(|_| {
                helper::fork(|| {
                    let own = format!("{dir}/{}", std::process::id());
                    fs::create_dir(&own).expect("creating the directory");
                    let file = format!("{own}/file");
                    fs::write(&file, b"").expect("creating the file");
                    let end = Instant::now() + FLOOD;
                    while Instant::now() < end {
                        fs::File::open(&file).expect("opening the file");
                    }
                    0
                })
            })
            .collect();
        for child in children {
            nix::sys::wait::waitpid(child, None).expect("waiting for a worker");
        }
    })?
    .run_timeout(FLOOD * 10);
    let daemon =
        TestDaemon::start_with(|_| {}, |pulsar| pulsar.probe(ProcessProbe).probe(FileProbe))
            .await?
            .read_timeout(FLOOD * 10);
    let pid = flood.pid();
    flood.finish().await?;
    let recording = daemon.stop_after_exit(pid).await?;

    let prefix = format!("{dir}/");
    let mut checked = 0;
    let mut mixed = Vec::new();
    for event in &recording.events {
        let OssPayload::FileOpened {
            filename: Some(filename),
            ..
        } = &event.payload
        else {
            continue;
        };
        let Some(rest) = filename.value.strip_prefix(&prefix) else {
            continue;
        };
        checked += 1;
        let owner = rest
            .split('/')
            .next()
            .and_then(|pid| pid.parse::<u32>().ok());
        if owner != subject_pid(event) {
            mixed.push(format!("{}: {:?}", event.header, event.payload));
        }
    }
    let verdict = match (mixed.first(), checked) {
        (Some(first), _) => Verdict::Failed(format!(
            "{} of {checked} opens carry another process's path, the first: {first}",
            mixed.len()
        )),
        (None, ..MIN_CHECKED) => Verdict::Failed(format!(
            "only {checked} opens recorded, at least {MIN_CHECKED} expected"
        )),
        (None, _) => Verdict::Passed,
    };
    // Losses are expected from the flood; records that can't be decoded are
    // mixed records too.
    Ok(Outcome {
        verdict,
        lost: 0,
        shed: 0,
        missed: 0,
        invalid: recording.stats.invalid,
    })
}

//! Tests of the loader's configuration.

use std::{fs, path::PathBuf};

use pulsar_next_test_suite_harness::{
    Outcome, Test, TestResult, Verdict,
    daemon::TestDaemon,
    expect::expect,
    helper::{self, Helper},
    pattern::{Exit, Fork},
};

/// Where the running kernel exposes its BTF.
const KERNEL_BTF: &str = "/sys/kernel/btf/vmlinux";

pub fn tests() -> Vec<Test> {
    vec![
        Test::new("btf_from_file", || Box::pin(btf_from_file())),
        Test::new(
            "btf_from_missing_file",
            || Box::pin(btf_from_missing_file()),
        ),
    ]
}

/// With the kernel BTF read from a file, the probes load and report.
async fn btf_from_file() -> TestResult {
    let btf = std::env::temp_dir().join("pulsar-next-vmlinux.btf");
    fs::copy(KERNEL_BTF, &btf)?;
    let helper = Helper::spawn((), |()| helper::fork_and_wait(|| 0))?;
    let daemon = TestDaemon::start_configured(|config| config.loader.btf_path = Some(btf)).await?;
    let pid = helper.pid();
    let child = helper.finish().await?;
    let recording = daemon.stop_after_exit(pid).await?;
    Ok(expect(&recording, &[&Fork::of(child), &Exit::of(child)]))
}

/// A BTF file that doesn't exist stops the start, with an error that names
/// it.
async fn btf_from_missing_file() -> TestResult {
    let missing = PathBuf::from("/nonexistent/vmlinux.btf");
    let path = missing.to_string_lossy().into_owned();
    let started =
        TestDaemon::start_configured(|config| config.loader.btf_path = Some(missing)).await;
    let verdict = match started {
        Ok(_) => Verdict::Failed("the daemon started".to_owned()),
        Err(err) if format!("{err:#}").contains(&path) => Verdict::Passed,
        Err(err) => Verdict::Failed(format!("the error doesn't name the file: {err:#}")),
    };
    Ok(Outcome {
        verdict,
        lost: 0,
        shed: 0,
        missed: 0,
        invalid: 0,
    })
}

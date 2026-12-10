//! Integration tests of the prototype: real probes and real processes, checked
//! on the events the processor produces.
//!
//! Loading the probes needs root, so run it as root or in a VM (`vm.sh`).

mod file;
mod loader;
mod network;
mod process;
mod shed;
mod slots;

use std::process::ExitCode;

fn main() -> ExitCode {
    pulsar_next_test_suite_harness::run(|| {
        [
            process::tests(),
            file::tests(),
            loader::tests(),
            network::tests(),
            shed::tests(),
            slots::tests(),
        ]
        .into_iter()
        .flatten()
        .collect()
    })
}

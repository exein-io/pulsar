//! `pulsar-next`: the command line of `pulsard-next`'s API.

mod output;

use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use pulsar_next_api::{
    DEFAULT_SOCKET,
    client::{self, Client},
};

#[derive(Parser)]
#[command(about = "Pulsar command line utility", version)]
struct Args {
    /// The API's socket.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET)]
    api_server: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Shows the modules, and the counts since start.
    Status,
    /// Prints every threat from now on, one per line.
    Monitor {
        /// Prints every event too.
        #[arg(long)]
        all: bool,
        /// Prints the JSON lines the API sends.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let args = Args::parse();
    // One thread: the command waits on one connection at a time.
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .and_then(|runtime| runtime.block_on(run(&args)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Closed by a reader such as `head`: nothing more to print.
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pulsar-next: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the command of `args`. A monitor runs until Pulsar stops, which is
/// an error.
async fn run(args: &Args) -> io::Result<()> {
    let client = Client::new(&args.api_server);
    // Drops the styles off a terminal, and with NO_COLOR.
    let mut out = anstream::stdout();
    match args.command {
        Command::Status => output::status(&mut out, &client.status().await?),
        Command::Monitor { all, json } => {
            let mut monitor = client.monitor(all).await?;
            while let Some(line) = monitor.next().await {
                let line = line?;
                if json {
                    writeln!(out, "{line}")?;
                    continue;
                }
                let line = client::parse(&line).map_err(|err| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("a line of the monitor: {err}: {line}"),
                    )
                })?;
                output::line(&mut out, &line, all)?;
            }
            Err(io::Error::other("the monitor ended: Pulsar stopped"))
        }
    }
}

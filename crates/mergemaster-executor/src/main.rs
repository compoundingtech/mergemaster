//! Observation only: this command cannot launch, sign, publish or merge.
use clap::{Parser, Subcommand};
use mergemaster_executor::discovery::{self, Enrollment, Status};
use mergemaster_executor::discovery_http::{Client, CurlTransport};
use mergemaster_executor::storage::Ledger;
use std::io::Read;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "mm-executor",
    about = "Bounded read-only native lane discovery; never execution evidence"
)]
struct Args {
    #[command(subcommand)]
    command: Mode,
}
#[derive(Subcommand)]
enum Mode {
    /// Observe once using anonymous public reads; return 75 for NOT RUN.
    Discover {
        #[arg(long)]
        enrollment: PathBuf,
        #[arg(long)]
        state_dir: PathBuf,
        /// Trusted absolute curl path; packaged command sets an immutable default.
        #[arg(long)]
        curl: Option<PathBuf>,
        #[arg(long, default_value_t=120, value_parser=clap::value_parser!(u64).range(1..=300))]
        deadline_seconds: u64,
    },
}
fn run(args: Args) -> Result<i32, Box<dyn std::error::Error>> {
    match args.command {
        Mode::Discover {
            enrollment,
            state_dir,
            curl,
            deadline_seconds,
        } => {
            let file = std::fs::File::open(enrollment)?;
            let mut bytes = Vec::new();
            file.take(65_537).read_to_end(&mut bytes)?;
            if bytes.len() > 65_536 {
                return Err("enrollment exceeds 64 KiB".into());
            }
            let enrollment: Enrollment = serde_json::from_slice(&bytes)?;
            enrollment.validate()?;
            let curl = curl
                .or_else(|| std::env::var_os("MERGEMASTER_DISCOVERY_CURL").map(PathBuf::from))
                .ok_or("trusted absolute curl path is required")?;
            let transport = CurlTransport::anonymous(curl)?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let deadline = now
                .checked_add(deadline_seconds)
                .ok_or("deadline overflow")?;
            let mut client = Client::new(transport, enrollment.max_requests, deadline);
            let mut ledger = Ledger::open(state_dir)?;
            let report = discovery::poll(&mut ledger, &enrollment, &mut client, now)?;
            println!("{}", serde_json::to_string(&report)?);
            Ok(if report.status == Status::NotRun {
                75
            } else {
                0
            })
        }
    }
}
fn main() -> std::process::ExitCode {
    match run(Args::parse()) {
        Ok(code) => std::process::ExitCode::from(u8::try_from(code).unwrap_or(7)),
        Err(error) => {
            eprintln!("NOT RUN: discovery refused: {error}");
            std::process::ExitCode::from(7)
        }
    }
}

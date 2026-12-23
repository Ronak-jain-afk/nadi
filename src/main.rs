use std::process::ExitCode;

use clap::Parser;
use nadi::cli;

fn main() -> ExitCode {
    let args = cli::Cli::parse();
    if let Err(err) = cli::dispatch(args) {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

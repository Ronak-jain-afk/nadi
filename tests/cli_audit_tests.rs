use clap::Parser;
use nadi::cli::Cli;

#[test]
fn apply_and_json_are_mutually_exclusive_for_mutating_commands() {
    for args in [
        vec!["nadi", "rollback", "--pkg", "pipewire", "--apply", "--json"],
        vec!["nadi", "pin", "pipewire", "--apply", "--json"],
        vec!["nadi", "unpin", "pipewire", "--apply", "--json"],
    ] {
        let err = Cli::try_parse_from(&args).expect_err("--apply and --json must conflict");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "args={args:?}"
        );
    }
}

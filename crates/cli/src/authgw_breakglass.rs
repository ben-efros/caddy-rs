//! `authgw breakglass` CLI subcommands (T-AUTHGW-023).
//!
//! Operator-facing surface for the break-glass credential store in
//! [`caddy_rs_authgw`]:
//!
//! ```text
//! caddy-rs authgw breakglass arm    --state <PATH> [--ttl <SECONDS>] [--max-uses <N>]
//!                                    [--code <CODE>] [--audit <PATH>] [--force]
//! caddy-rs authgw breakglass disarm --state <PATH>
//! caddy-rs authgw breakglass status --state <PATH> [--json]
//! ```
//!
//! # TTY rules
//!
//! `arm` without `--code` generates a fresh break-glass credential. A generated code is
//! printed to stdout, so on a non-TTY stdout (a pipe, a file, a log collector) it would
//! silently land in whatever consumes that stream. Without `--force`, such a non-TTY arm
//! is refused with a located error. An operator-supplied `--code` never generates a code,
//! so the non-TTY refusal does not apply to it. On a TTY the code is printed once and
//! stderr carries a scrollback/shell-history warning.
//!
//! `status` never prints the credential value — only whether one is present.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context};
use caddy_rs_authgw::audit::JsonlAuditSink;
use caddy_rs_authgw::BreakGlassStore;
use clap::{Args, Subcommand};

/// `authgw` subcommands. Currently only `breakglass`.
#[derive(Debug, Subcommand)]
pub enum AuthgwCommand {
    /// Break-glass credential operations.
    Breakglass {
        #[command(subcommand)]
        command: BreakGlassCommand,
    },
}

impl AuthgwCommand {
    pub fn run(self) -> anyhow::Result<()> {
        match self {
            AuthgwCommand::Breakglass { command } => run(command),
        }
    }
}

/// `authgw breakglass` subcommands.
#[derive(Debug, Subcommand)]
pub enum BreakGlassCommand {
    /// Arm a break-glass credential.
    ///
    /// Without `--code` a fresh code is generated and printed to stdout; on a non-TTY
    /// stdout that generated code requires `--force` (or piping to a file you control).
    /// With `--code` the credential is operator-supplied and nothing is generated, so
    /// the non-TTY refusal does not apply. `--audit <PATH>` additionally writes an
    /// append-only JSONL audit record via the generated-code path.
    Arm(ArmArgs),
    /// Disarm the break-glass credential.
    Disarm(DisarmArgs),
    /// Show break-glass status.
    ///
    /// Prints armed state, expiry, remaining uses and whether a credential is present.
    /// The credential value is never printed.
    Status(StatusArgs),
}

/// Arguments for `authgw breakglass arm`.
#[derive(Debug, Args)]
pub struct ArmArgs {
    /// Path of the break-glass state file.
    #[arg(long, value_name = "PATH", env = "BREAKGLASS_STATE")]
    pub state: PathBuf,
    /// Credential time-to-live in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 900)]
    pub ttl: u64,
    /// Maximum number of uses before the credential is exhausted.
    #[arg(long, value_name = "N", default_value_t = 5)]
    pub max_uses: u32,
    /// Operator-supplied break-glass credential.
    ///
    /// Skips code generation; the non-TTY stdout refusal applies only to generated codes.
    #[arg(long, value_name = "CODE")]
    pub code: Option<String>,
    /// Append-only JSONL audit log for the arm event (generated-code path only).
    #[arg(long, value_name = "PATH")]
    pub audit: Option<PathBuf>,
    /// Allow a generated code to be written to a non-TTY stdout.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for `authgw breakglass disarm`.
#[derive(Debug, Args)]
pub struct DisarmArgs {
    /// Path of the break-glass state file.
    #[arg(long, value_name = "PATH", env = "BREAKGLASS_STATE")]
    pub state: PathBuf,
}

/// Arguments for `authgw breakglass status`.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Path of the break-glass state file.
    #[arg(long, value_name = "PATH", env = "BREAKGLASS_STATE")]
    pub state: PathBuf,
    /// Emit machine-readable JSON instead of the human-readable summary.
    #[arg(long)]
    pub json: bool,
}

/// Dispatch entry point called from the top-level `Command::Authgw` arm.
pub fn run(cmd: BreakGlassCommand) -> anyhow::Result<()> {
    match cmd {
        BreakGlassCommand::Arm(args) => run_arm(args),
        BreakGlassCommand::Disarm(args) => run_disarm(args),
        BreakGlassCommand::Status(args) => run_status(args),
    }
}

/// `authgw breakglass arm`: generate or accept a credential, then print it once.
///
/// `--audit` always uses the fail-closed `arm_with_audit` path so the `BreakGlassStart`
/// probe is written even for operator-supplied credentials (`--code`). `--code` without
/// `--audit` uses `arm_with_credential` (no probe needed — no audit sink was requested).
fn run_arm(args: ArmArgs) -> anyhow::Result<()> {
    if args.ttl == 0 {
        bail!(
            "--ttl must be greater than 0 (state file: {})",
            args.state.display()
        );
    }

    let store = open_store(&args.state)?;

    // `--code` is moved in the match below; remember whether it was generated so we can
    // skip the scrollback warning for operator-supplied credentials.
    let is_generated = args.code.is_none();

    let code = match (&args.code, &args.audit) {
        // Operator-supplied code with audit: arm_credential_with_audit (fail-closed probe,
        // stores the operator-supplied code — does not generate a new one).
        (Some(code), Some(audit_path)) => {
            let sink = JsonlAuditSink::open(audit_path)
                .with_context(|| format!("opening audit log {}", audit_path.display()))?;
            store
                .arm_credential_with_audit(
                    code,
                    &sink,
                    Duration::from_secs(args.ttl),
                    args.max_uses,
                )
                .with_context(|| {
                    format!(
                        "arming break-glass credential in {} (audit: {})",
                        args.state.display(),
                        audit_path.display()
                    )
                })?;
            sink.flush()
                .with_context(|| format!("flushing audit log {}", audit_path.display()))?;
            code.clone()
        }
        // Operator-supplied code without audit: arm_with_credential (no probe).
        (Some(code), None) => {
            store
                .arm_with_credential(code, Duration::from_secs(args.ttl), args.max_uses)
                .with_context(|| {
                    format!("arming break-glass credential in {}", args.state.display())
                })?;
            code.clone()
        }
        // Generated code with audit: arm_with_audit (fail-closed probe).
        (None, Some(audit_path)) => {
            // Generated code goes to stdout: refuse a non-TTY stdout unless --force.
            if !args.force && !stdout_is_tty() {
                bail!(
                    "generated break-glass code would be written to a non-TTY stdout; \
                     re-run with --force to allow, or pipe to a file you control \
                     (state file: {})",
                    args.state.display()
                );
            }
            let sink = JsonlAuditSink::open(audit_path)
                .with_context(|| format!("opening audit log {}", audit_path.display()))?;
            let c = store
                .arm_with_audit(&sink, Duration::from_secs(args.ttl), args.max_uses)
                .with_context(|| {
                    format!(
                        "arming break-glass credential in {} (audit: {})",
                        args.state.display(),
                        audit_path.display()
                    )
                })?;
            sink.flush()
                .with_context(|| format!("flushing audit log {}", audit_path.display()))?;
            c
        }
        // Generated code without audit: arm.
        (None, None) => {
            // Generated code goes to stdout: refuse a non-TTY stdout unless --force.
            if !args.force && !stdout_is_tty() {
                bail!(
                    "generated break-glass code would be written to a non-TTY stdout; \
                     re-run with --force to allow, or pipe to a file you control \
                     (state file: {})",
                    args.state.display()
                );
            }
            store
                .arm(Duration::from_secs(args.ttl), args.max_uses)
                .with_context(|| {
                    format!("arming break-glass credential in {}", args.state.display())
                })?
        }
    };

    println!("Break-glass code: {code}");

    let state = store
        .state()
        .with_context(|| format!("reading break-glass state from {}", args.state.display()))?;

    println!(
        "expires: {} ({})",
        state.expires_at,
        format_instant(state.expires_at)
    );
    println!("max_uses: {}", state.max_uses);

    // Only print the scrollback warning for generated codes (operator-supplied codes are
    // already known to the operator).
    if is_generated && stdout_is_tty() {
        eprintln!(
            "warning: the code is now in your terminal scrollback and shell history of \
             this session; consider `clear` after noting it"
        );
    }

    Ok(())
}

/// `authgw breakglass disarm`: disarm and summarize the prior state.
fn run_disarm(args: DisarmArgs) -> anyhow::Result<()> {
    let store = open_store(&args.state)?;

    // Snapshot the prior state first so the summary survives the disarm.
    let prior = store.state().ok();

    store.disarm().with_context(|| {
        format!(
            "disarming break-glass credential in {}",
            args.state.display()
        )
    })?;

    println!("Disarmed.");
    match prior {
        Some(prior) => {
            println!("  prior state:");
            println!("    armed: {}", if prior.armed { "yes" } else { "no" });
            println!(
                "    expires: {} ({})",
                prior.expires_at,
                format_instant(prior.expires_at)
            );
            println!("    max_uses: {}", prior.max_uses);
            println!("    uses_remaining: {}", prior.uses_remaining);
            println!(
                "    armed_at: {} ({})",
                prior.armed_at,
                format_instant(prior.armed_at)
            );
        }
        None => println!("  prior state: unavailable"),
    }

    Ok(())
}

/// `authgw breakglass status`: armed/expires/uses_remaining/armed_at/credential-present.
fn run_status(args: StatusArgs) -> anyhow::Result<()> {
    let store = open_store(&args.state)?;
    let state = store
        .state()
        .with_context(|| format!("reading break-glass state from {}", args.state.display()))?;

    if args.json {
        let json = serde_json::json!({
            "armed": state.armed,
            "expires_at": state.expires_at,
            "expires": format_instant(state.expires_at),
            "max_uses": state.max_uses,
            "uses_remaining": state.uses_remaining,
            "armed_at": state.armed_at,
            "armed_at_iso": format_instant(state.armed_at),
            // Presence only; the credential value is never serialized here.
            "credential_present": credential_present(&state),
        });
        println!("{}", serde_json::to_string_pretty(&json)?);
        return Ok(());
    }

    println!("armed: {}", if state.armed { "yes" } else { "no" });
    println!(
        "expires: {} ({})",
        state.expires_at,
        format_instant(state.expires_at)
    );
    println!("uses_remaining: {}", state.uses_remaining);
    println!(
        "armed_at: {} ({})",
        state.armed_at,
        format_instant(state.armed_at)
    );
    println!(
        "credential: {}",
        if credential_present(&state) {
            "present"
        } else {
            "absent"
        }
    );

    Ok(())
}

/// Open the break-glass store, locating errors on the state path.
fn open_store(path: &Path) -> anyhow::Result<BreakGlassStore> {
    BreakGlassStore::open(path.to_path_buf())
        .with_context(|| format!("opening break-glass state file {}", path.display()))
}

/// Whether a credential is armed in the state file.
///
/// Presence only — the credential value itself is never printed by `status`.
fn credential_present(state: &caddy_rs_authgw::BreakGlassState) -> bool {
    state.credential.is_some()
}

/// `true` when file descriptor 1 (stdout) is a terminal.
fn stdout_is_tty() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `isatty` is a pure query on fd 1 with no preconditions beyond a valid
        // fd; a bad fd simply yields 0.
        unsafe { libc::isatty(libc::STDOUT_FILENO) == 1 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Format a Unix timestamp as a local-ish ISO-8601 string (`YYYY-MM-DDTHH:MM:SS`).
///
/// Uses the platform local timezone under `cfg(unix)` via `localtime_r` and falls back
/// to UTC elsewhere. Deliberately dependency-free (no chrono/tz database in the CLI).
fn format_instant(unix_secs: u64) -> String {
    #[cfg(unix)]
    {
        let mut lt: libc::tm = unsafe { std::mem::zeroed() };
        let secs = libc::time_t::try_from(unix_secs).unwrap_or(libc::time_t::MAX);
        // SAFETY: `lt` is a valid zeroed `tm`; `localtime_r` writes through the pointer
        // and returns it (or null on failure, handled below).
        let ok = unsafe { libc::localtime_r(&secs, &mut lt) };
        if !ok.is_null() {
            return format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                lt.tm_year + 1900,
                lt.tm_mon + 1,
                lt.tm_mday,
                lt.tm_hour,
                lt.tm_min,
                lt.tm_sec
            );
        }
    }

    // UTC fallback (and non-unix path).
    let days = unix_secs / 86_400;
    let secs_of_day = unix_secs % 86_400;
    let (year, month, day) = civil_from_days(days as i64);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60
    )
}

/// Days since the Unix epoch to a proleptic-Gregorian `(year, month, day)` tuple.
///
/// Howard Hinnant's `civil_from_days` algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

//! `sbrctl`: the Mac app's firewall and logs from the command line, for
//! scripts and agents with nobody at the keyboard. It is embedded in the
//! Developer ID app as `sbr.app/Contents/Helpers/sbrctl`, signed by sbr's
//! team, which is what the extension's XPC service lets in. It prints JSON.
//!
//! Exit status: 0 done, 1 failed, 3 turning the app firewall on needs
//! `--yes` (what it would block is printed).

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sbr_control::{Command, Level, Outcome, Rule, parse_duration};

#[derive(Parser)]
#[command(
    name = "sbrctl",
    version,
    about = "Read and change sbr's app firewall, and read its logs",
    after_help = "With the app firewall on, every app without an allow rule (its own, or one it \
                  follows from the app it runs under) is blocked. `firewall on` lists what that \
                  blocks and needs --yes."
)]
struct Cli {
    /// Indented JSON.
    #[arg(long, global = true)]
    pretty: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Whether the app filter and the app firewall are on, and the apps the
    /// filter knows, with their keys and rules.
    Status {
        /// Only apps whose key or name contains this.
        #[arg(long)]
        app: Option<String>,
    },
    /// Allow an app by key while the app firewall is on.
    Allow(RuleArgs),
    /// Block an app by key, and what runs under it, while the app firewall is on.
    Block(RuleArgs),
    /// Remove an app's own rule: it follows the app it runs under again.
    Clear { key: String },
    /// Turn the app firewall on or off.
    Firewall {
        #[arg(value_parser = on_off)]
        state: bool,
        /// Turn it on although it blocks the apps it lists.
        #[arg(long)]
        yes: bool,
    },
    /// Whether macOS's own services are allowed without a rule.
    Services {
        #[arg(value_parser = on_off)]
        state: bool,
    },
    /// The extension's recent log lines, oldest first.
    Logs {
        /// How many of the last lines.
        #[arg(short = 'n', long, default_value_t = 100)]
        count: usize,
        /// The lowest level shown: trace, debug, info, warn or error.
        #[arg(long)]
        level: Option<Level>,
    },
}

#[derive(clap::Args)]
struct RuleArgs {
    /// The app's key, as `status` lists it.
    key: String,
    /// Lift the rule after this long (90, 10m, 1h30m), putting back the one
    /// from before; the extension lifts it even if this script is gone.
    #[arg(long = "for", value_parser = parse_duration)]
    for_secs: Option<u64>,
}

fn on_off(s: &str) -> Result<bool, String> {
    match s {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("on or off".into()),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let command = match cli.command {
        Cmd::Status { app } => Command::Status { matching: app },
        Cmd::Allow(r) => Command::SetRule {
            app: r.key,
            rule: Rule::Allow,
            for_secs: r.for_secs,
        },
        Cmd::Block(r) => Command::SetRule {
            app: r.key,
            rule: Rule::Block,
            for_secs: r.for_secs,
        },
        Cmd::Clear { key } => Command::SetRule {
            app: key,
            rule: Rule::Clear,
            for_secs: None,
        },
        Cmd::Firewall { state, yes } => Command::SetFirewall {
            on: state,
            confirm: yes,
        },
        Cmd::Services { state } => Command::SetServices { on: state },
        Cmd::Logs { count, level } => Command::Logs { count, level },
    };
    let result = execute(command);
    let refused = matches!(&result, Ok(Outcome::Firewall(c)) if c.confirm_needed);
    let failed = result.is_err();
    let value = match result {
        Ok(o) => serde_json::to_value(o),
        Err(e) => Ok(serde_json::json!({ "error": e })),
    }
    .unwrap_or_default();
    let text = if cli.pretty {
        serde_json::to_string_pretty(&value)
    } else {
        serde_json::to_string(&value)
    }
    .unwrap_or_default();
    if failed {
        eprintln!("{text}");
        return ExitCode::FAILURE;
    }
    println!("{text}");
    if refused { ExitCode::from(3) } else { ExitCode::SUCCESS }
}

/// Runs the command against the extension of the app this binary is inside:
/// `sbr.app/Contents/Helpers/sbrctl`, through a symbolic link or not.
#[cfg(target_os = "macos")]
fn execute(command: Command) -> Result<Outcome, String> {
    let app = || {
        let exe = std::env::current_exe()
            .and_then(std::fs::canonicalize)
            .map_err(|e| e.to_string())?;
        let app = exe
            .ancestors()
            .nth(3)
            .filter(|a| a.extension().is_some_and(|e| e == "app"))
            .ok_or("sbrctl runs from inside sbr.app (Contents/Helpers/sbrctl)")?;
        sbr_control::xpc::bundle_at(app)
    };
    let app = app();
    let outcome = match app.as_deref().map_err(Clone::clone).and_then(sbr_control::xpc::client) {
        Ok(client) => sbr_control::run(&client, command),
        // As when the extension does not answer: the status says why.
        Err(e) if matches!(command, Command::Status { .. }) => Ok(Outcome::Status(sbr_control::Status::unreachable(e))),
        Err(e) => Err(e),
    };
    // Only the app may ask macOS which extension is active.
    // Only the app may ask macOS which extension is active; left out when
    // the shipped one is unknown too.
    let embedded = app.as_deref().ok().and_then(|app| {
        let id = std::env::var("SBR_TUNNEL_BUNDLE_ID")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                app.objectForInfoDictionaryKey(&objc2_foundation::NSString::from_str("SbrTunnelBundleIdentifier"))
                    .and_then(|s| s.downcast::<objc2_foundation::NSString>().ok())
                    .map(|s| s.to_string())
            })?;
        sbr_control::xpc::embedded_version(app, &id)
    });
    outcome.map(|o| match o {
        Outcome::Status(mut s) => {
            s.system_extension = embedded.map(|e| sbr_control::ExtensionState {
                embedded: Some(e),
                ..Default::default()
            });
            Outcome::Status(s)
        }
        o => o,
    })
}

#[cfg(not(target_os = "macos"))]
fn execute(_: Command) -> Result<Outcome, String> {
    Err("sbrctl works only on macOS, beside the sbr app".into())
}

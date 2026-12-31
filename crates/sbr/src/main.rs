mod rule_set;

use std::num::{IntErrorKind, NonZeroUsize};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use sbr_engine::sbr_config::Options;
use sbr_engine::{Instance, Settings};

/// Flags mirror `sing-box` so existing service files and scripts keep working.
#[derive(Parser)]
#[command(name = "sbr", version, about = "sing-box compatible proxy, in Rust")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// Configuration path, HTTP(S) URL or - for standard input
    #[arg(short = 'c', long = "config", global = true, default_value = "config.json")]
    config: PathBuf,
    /// Working directory (relative paths in the config resolve against it)
    #[arg(short = 'D', long = "directory", global = true)]
    directory: Option<PathBuf>,
    /// Disable color output
    #[arg(long = "disable-color", global = true)]
    disable_color: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run service
    Run,
    /// Check configuration
    Check {
        /// Configuration path, HTTP(S) URL or - for standard input. Overrides -c.
        source: Option<PathBuf>,
    },
    /// Print version
    Version,
    /// Manage rule-sets
    RuleSet {
        #[command(subcommand)]
        cmd: rule_set::RuleSetCmd,
    },
}

fn load(source: &Path) -> Result<Options> {
    if source == Path::new("-") {
        let text = std::io::read_to_string(std::io::stdin().lock()).context("read config from stdin")?;
        return Options::parse(&text).context("decode config from stdin");
    }
    if let Some((scheme, rest)) = source.to_str().and_then(|raw| raw.split_once("://"))
        && (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
    {
        let raw = format!("{}://{rest}", scheme.to_ascii_lowercase());
        let url = sbr_engine::fetch::Url::parse(&raw).context("invalid profile URL")?;
        let text = sbr_engine::profile::fetch_direct(url).map_err(anyhow::Error::msg)?;
        return Options::parse(&text).context("decode downloaded config");
    }
    let text = std::fs::read_to_string(source).with_context(|| format!("read {}", source.display()))?;
    Options::parse(&text).with_context(|| format!("decode config at {}", source.display()))
}

fn init_log(o: &Options, no_color: bool) {
    if o.log.disabled {
        return;
    }
    let level = match o.log.level.as_deref() {
        Some("trace") => "trace",
        Some("debug") => "debug",
        Some("warn" | "warning") => "warn",
        Some("error" | "fatal" | "panic") => "error",
        _ => "info",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_env("SBR_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let fmt = tracing_subscriber::fmt::layer().with_ansi(!no_color).with_target(false);
    let registry = tracing_subscriber::registry().with(filter);
    if o.log.timestamp {
        registry.with(fmt).init()
    } else {
        registry.with(fmt.without_time()).init()
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Some(dir) = &cli.directory {
        std::env::set_current_dir(dir).with_context(|| format!("chdir {}", dir.display()))?;
    }
    match cli.cmd {
        Cmd::RuleSet { cmd } => rule_set::run(cmd),
        Cmd::Version => {
            println!("sbr version {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Cmd::Check { source } => {
            let o = load(source.as_deref().unwrap_or(&cli.config))?;
            for w in &o.warnings {
                eprintln!("WARN {w}");
            }
            // Build everything short of binding sockets, so rule-set and
            // outbound errors surface here too.
            sbr_engine::Engine::check(&o, &Settings::default())?;
            Ok(())
        }
        Cmd::Run => {
            let o = load(&cli.config)?;
            init_log(&o, cli.disable_color);
            let run = move || {
                // SBR_THREADS=1 runs everything on one thread, as the iOS
                // extension does; SBR_STACK_KIB sets that thread's stack.
                let mut b = if std::env::var("SBR_THREADS").as_deref() == Ok("1") {
                    tokio::runtime::Builder::new_current_thread()
                } else {
                    tokio::runtime::Builder::new_multi_thread()
                };
                // The OpenWrt service sets this (docs/openwrt.md).
                let ssh_channels = std::env::var_os("SBR_SSH_CHANNELS").and_then(|v| {
                    let n = channel_count(&v.to_string_lossy());
                    if n.is_none() {
                        tracing::warn!(value = ?v, "SBR_SSH_CHANNELS is not a number above zero; ignored");
                    }
                    n
                });
                let settings = Settings {
                    ssh_channels,
                    ..Settings::default()
                };
                b.enable_all().build()?.block_on(async {
                    let instance = Instance::start(&o, settings).await?;
                    tracing::info!("sing-box compatible core started");
                    shutdown_signal().await;
                    tracing::info!("shutting down");
                    instance.shutdown();
                    anyhow::Ok(())
                })
            };
            match std::env::var("SBR_STACK_KIB")
                .ok()
                .and_then(|k| k.parse::<usize>().ok())
            {
                Some(kib) => std::thread::Builder::new()
                    .name("sbr".into())
                    .stack_size(kib << 10)
                    .spawn(run)?
                    .join()
                    .map_err(|_| anyhow::anyhow!("engine thread panicked"))?,
                None => run(),
            }
        }
    }
}

/// A number above zero. One too large for this machine is the largest it has.
fn channel_count(v: &str) -> Option<NonZeroUsize> {
    match v.trim().parse::<NonZeroUsize>() {
        Err(e) if *e.kind() == IntErrorKind::PosOverflow => Some(NonZeroUsize::MAX),
        n => n.ok(),
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

/// musl's allocator, which the static Linux builds otherwise use, is slow and
/// serialises threads that allocate at once; glibc's keeps freed memory in
/// per-thread arenas. mimalloc is fast under concurrent load and returns
/// freed memory to the system.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_counts() {
        assert_eq!(channel_count("256"), NonZeroUsize::new(256));
        assert_eq!(channel_count(" 256\n"), NonZeroUsize::new(256));
        assert_eq!(channel_count("99999999999999999999999"), Some(NonZeroUsize::MAX));
        for v in ["", " ", "0", "-1", "1.5", "many"] {
            assert_eq!(channel_count(v), None, "{v:?}");
        }
    }
}

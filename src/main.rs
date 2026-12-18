mod ca;
mod config;
mod proxy;
mod quic;
mod rules;
mod tcp;

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail};
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;

use crate::{ca::Ca, config::Config, proxy::State};

const USAGE: &str = "\
hdr-proxy: a local proxy that rewrites HTTP request headers per domain

Usage: hdr-proxy [--config FILE] [--check | --print-ca]

  -c, --config FILE  the config (default: $XDG_CONFIG_HOME/hdr-proxy/config.toml)
      --check        validate the config and exit
      --print-ca     create the CA if it is missing, print the path of its certificate and exit
  -h, --help         this help
";

enum Mode {
    Run,
    Check,
    PrintCa,
}

fn parse_args() -> Result<(Option<PathBuf>, Mode)> {
    let mut config = None;
    let mut mode = Mode::Run;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-c" | "--config" => {
                config = Some(PathBuf::from(args.next().context("--config needs a file")?));
            }
            "--check" => mode = Mode::Check,
            "--print-ca" => mode = Mode::PrintCa,
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other => bail!("unknown argument {other:?}\n\n{USAGE}"),
        }
    }
    Ok((config, mode))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let (config_path, mode) = parse_args()?;
    let config_path = match config_path {
        Some(path) => path,
        None => config::default_config_path()?,
    };
    let config = Config::load(&config_path)?;
    let ca = Ca::load_or_create(&config.ca_dir()?)?;
    let state = Arc::new(State::new(&config, ca.clone())?);

    match mode {
        Mode::Check => {
            println!("{}: ok", config_path.display());
            return Ok(());
        }
        Mode::PrintCa => {
            println!("{}", ca.cert_path().display());
            return Ok(());
        }
        Mode::Run => {}
    }

    let mut tasks = JoinSet::new();
    tasks.spawn(tcp::run_explicit(config.listen, state.clone()));
    if let Some(addr) = config.listen_tls {
        tasks.spawn(tcp::run_transparent_tls(addr, state.clone()));
    }
    if let Some(addr) = config.listen_quic {
        tasks.spawn(quic::run(addr, state.clone()));
    }

    tokio::select! {
        _ = tokio::signal::ctrl_c() => Ok(()),
        finished = tasks.join_next() => match finished {
            Some(Ok(result)) => result.context("a listener stopped"),
            Some(Err(error)) => Err(error).context("a listener panicked"),
            None => Ok(()),
        },
    }
}

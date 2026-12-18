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

Usage: hdr-proxy [--config FILE] [--check | --print-ca | --new-ca]

  -c, --config FILE  the config (default: $XDG_CONFIG_HOME/hdr-proxy/config.toml)
      --check        validate the config and exit
      --print-ca     create the CA if it is missing, print the path of its certificate and exit
      --new-ca       remove the CA and make a new one, with the name constraints of `ca_domains`
                     (needed when `ca_domains` changes; the browsers have to trust the new certificate)
  -h, --help         this help
";

enum Mode {
    Run,
    Check,
    PrintCa,
    NewCa,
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
            "--new-ca" => mode = Mode::NewCa,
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

    // Before loading the CA: the old one may not match the config, which is why it is replaced.
    if let Mode::NewCa = mode {
        let ca = Ca::renew(&config.ca_dir()?, &config.ca_domains)?;
        let cert = ca.cert_path().display();
        println!("A new CA was created: {cert}\n");
        println!("Chrome and Edge have to forget the old certificate and trust the new one:");
        println!("  certutil -d sql:$HOME/.pki/nssdb -D -n \"hdr-proxy local CA\"");
        println!(
            "  certutil -d sql:$HOME/.pki/nssdb -A -t \"C,,\" -n \"hdr-proxy local CA\" -i {cert}"
        );
        println!(
            "\nThen restart the proxy. (Firefox: remove the old certificate in its preferences, import the new one.)"
        );
        return Ok(());
    }

    let ca = Ca::load_or_create(&config.ca_dir()?, &config.ca_domains)?;
    let state = Arc::new(State::new(&config, ca.clone())?);

    match mode {
        Mode::NewCa => unreachable!("handled above"),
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

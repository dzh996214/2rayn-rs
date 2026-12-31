use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use v2rayn_core::{
    parse_share_link, ProtocolConfig, ProxyConfig, ProxyOutbound, Socks5Auth, Socks5Server,
};

#[derive(Parser)]
#[command(name = "v2rayn", version, about = "v2rayN Rust core local runner")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a local SOCKS5 inbound (CONNECT + UDP ASSOCIATE for DNS 53) through a VLESS/Trojan WS node.
    Serve {
        #[arg(long, default_value = "127.0.0.1:1080")]
        listen: String,
        #[arg(long, help = "vless:// or trojan:// share link")]
        link: Option<String>,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long, help = "vless or trojan")]
        protocol: Option<String>,
        #[arg(long)]
        uuid: Option<String>,
        #[arg(long)]
        trojan_password: Option<String>,
        #[arg(long)]
        no_tls: bool,
        #[arg(long)]
        sni: Option<String>,
        #[arg(long)]
        ws_path: Option<String>,
        #[arg(long)]
        ws_host: Option<String>,
        #[arg(long)]
        early_data: Option<usize>,
        #[arg(long)]
        ca_pem: Option<PathBuf>,
        #[arg(long, help = "SOCKS5 username:password authentication")]
        auth: Option<String>,
        #[arg(long, default_value_t = 10)]
        connect_timeout: u64,
    },
    /// Parse a vless:// or trojan:// share link and print the resolved configuration.
    ParseLink { link: String },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
    match cli.command {
        Commands::ParseLink { link } => {
            let config = parse_share_link(&link).context("parse share link")?;
            println!("{}", describe_config(&config));
            Ok(())
        }
        Commands::Serve {
            listen,
            link,
            server,
            port,
            protocol,
            uuid,
            trojan_password,
            no_tls,
            sni,
            ws_path,
            ws_host,
            early_data,
            ca_pem,
            auth,
            connect_timeout,
        } => {
            let mut config = if let Some(link) = link {
                parse_share_link(&link).context("parse share link")?
            } else {
                let protocol = protocol.context("--protocol is required without --link")?;
                let server = server.context("--server is required without --link")?;
                let port = port.context("--port is required without --link")?;
                let proto = match protocol.to_ascii_lowercase().as_str() {
                    "vless" => ProtocolConfig::Vless {
                        uuid: uuid.context("--uuid is required for vless")?,
                    },
                    "trojan" => ProtocolConfig::Trojan {
                        password: trojan_password.context("--trojan-password is required for trojan")?,
                    },
                    other => bail!("unsupported protocol: {other}"),
                };
                ProxyConfig::new(proto, server, port)
            };
            if no_tls {
                config.tls = false;
            }
            if let Some(sni) = sni {
                config.sni = Some(sni);
            }
            if let Some(ws_path) = ws_path {
                config.ws_path = ws_path;
            }
            if let Some(ws_host) = ws_host {
                config.ws_host = Some(ws_host);
            }
            if let Some(early_data) = early_data {
                config.early_data = Some(early_data);
            }
            if let Some(ca_pem) = ca_pem {
                config.ca_pem = Some(
                    std::fs::read_to_string(&ca_pem)
                        .with_context(|| format!("read CA file {}", ca_pem.display()))?,
                );
            }
            config.connect_timeout = Duration::from_secs(connect_timeout);
            let outbound = Arc::new(ProxyOutbound::new(config.clone()).context("build outbound")?);
            let socks_auth = match auth {
                Some(raw) => {
                    let (username, password) = raw
                        .split_once(':')
                        .context("--auth must be username:password")?;
                    Some(Socks5Auth {
                        username: username.to_string(),
                        password: password.to_string(),
                    })
                }
                None => None,
            };
            let server = Socks5Server::bind(listen.as_str(), socks_auth, outbound)
                .await
                .with_context(|| format!("bind SOCKS5 on {listen}"))?;
            let addr = server.local_addr()?;
            tracing::info!("SOCKS5 listening on {addr}");
            println!("SOCKS5 listening on {addr}");
            server
                .run_with_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .context("socks5 server")?;
            Ok(())
        }
    }
}

fn describe_config(config: &ProxyConfig) -> String {
    let protocol = match &config.protocol {
        ProtocolConfig::Vless { uuid } => format!("vless uuid={uuid}"),
        ProtocolConfig::Trojan { password } => format!("trojan password_len={}", password.len()),
    };
    let (path, early) = config.ws_request_path();
    format!(
        "protocol: {protocol}\nserver: {}:{}\ntls: {}\nsni: {}\nalpn: {}\nws_path: {path}\nws_host: {}\nearly_data: {:?}\n",
        config.server,
        config.port,
        config.tls,
        config.sni.as_deref().unwrap_or("(server host)"),
        config.alpn.join(","),
        config.ws_host.as_deref().unwrap_or("(server host)"),
        early
    )
}

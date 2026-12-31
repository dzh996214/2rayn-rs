use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use v2rayn_core::{
    parse_share_link, parse_subscription_lenient, ProtocolConfig, ProxyConfig, ProxyOutbound,
    Socks5Auth, Socks5Server, SubscriptionFormat,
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
    /// Parse a vless://, trojan:// or ss:// share link and print the resolved configuration.
    ParseLink { link: String },
    /// Parse a subscription payload and print each resolved configuration.
    ParseSub {
        #[arg(long, help = "File containing the subscription payload")]
        file: Option<PathBuf>,
        #[arg(long, help = "Subscription payload as an argument")]
        text: Option<String>,
        #[arg(long, default_value = "auto", help = "auto, base64, plain, clash, surge, sing-box, shadowrocket")]
        format: String,
    },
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
        Commands::ParseSub { file, text, format } => {
            let content = match (file, text) {
                (Some(path), None) => std::fs::read_to_string(&path)
                    .with_context(|| format!("read subscription {}", path.display()))?,
                (None, Some(text)) => text,
                _ => bail!("pass exactly one of --file or --text"),
            };
            let format = match format.to_ascii_lowercase().as_str() {
                "auto" => SubscriptionFormat::Auto,
                "base64" => SubscriptionFormat::Base64,
                "plain" => SubscriptionFormat::Plain,
                "clash" => SubscriptionFormat::Clash,
                "surge" => SubscriptionFormat::Surge,
                "sing-box" | "singbox" | "json" => SubscriptionFormat::SingBox,
                "shadowrocket" => SubscriptionFormat::Shadowrocket,
                other => bail!("unsupported subscription format: {other}"),
            };
            let parsed = parse_subscription_lenient(&content, format);
            for (i, config) in parsed.configs.iter().enumerate() {
                if i > 0 {
                    println!("---");
                }
                println!("{}", describe_config(config));
            }
            for err in &parsed.errors {
                eprintln!("warning: {err}");
            }
            if parsed.configs.is_empty() {
                bail!("no proxies parsed");
            }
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
        ProtocolConfig::Shadowsocks { password, method } => format!(
            "shadowsocks method={} password_len={}",
            method.name(),
            password.len()
        ),
    };
    let transport = match config.transport {
        v2rayn_core::proxy::TransportKind::Ws => "ws",
        v2rayn_core::proxy::TransportKind::Xhttp => "xhttp",
        v2rayn_core::proxy::TransportKind::Grpc => "grpc",
    };
    let (path, early) = config.ws_request_path();
    let request_path = match config.transport {
        v2rayn_core::proxy::TransportKind::Ws => path,
        v2rayn_core::proxy::TransportKind::Xhttp => config.normalized_path(),
        v2rayn_core::proxy::TransportKind::Grpc => config.grpc_path(),
    };
    let ech = config
        .ech
        .as_ref()
        .map(|e| format!("{} via {}", e.sni.as_deref().unwrap_or("(server host)"), e.doh))
        .unwrap_or_else(|| "(none)".to_string());
    format!(
        "protocol: {protocol}\nserver: {}:{}\ntransport: {transport}\ntls: {}\nsni: {}\nalpn: {}\npath: {request_path}\nws_host: {}\nearly_data: {:?}\nech: {ech}\n",
        config.server,
        config.port,
        config.tls,
        config.sni.as_deref().unwrap_or("(server host)"),
        config.alpn.join(","),
        config.ws_host.as_deref().unwrap_or("(server host)"),
        early
    )
}

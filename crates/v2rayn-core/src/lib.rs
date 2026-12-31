pub mod addr;
pub mod dns;
pub mod error;
pub mod geodata;
pub mod inbound;
pub mod link;
pub mod mock_worker;
pub mod outbound;
pub mod protocol;
pub mod proxy;
pub mod ruleset;
pub mod subscription;
pub mod transport;

pub use addr::{Address, TargetAddr};
pub use error::{Error, Result};
pub use inbound::{Socks5Auth, Socks5Server};
pub use link::{format_share_link, parse_share_link};
pub use outbound::{DirectOutbound, Outbound};
pub use protocol::vless::Uuid;
pub use protocol::{Command, ProxyProtocol};
pub use geodata::{
    DomainMatch, DomainRuleKind, DomainSet, GeoIpDatabase, GeoIpSet, GeoSiteDatabase, IpSet,
};
pub use outbound::proxy_ip::parse_preferred_ip_list;
pub use ruleset::{RulesetCache, RulesetLoad, RulesetSource};
pub use proxy::{ProtocolConfig, ProxyConfig, ProxyOutbound};
pub use subscription::{
    parse_subscription, parse_subscription_lenient, SubscriptionFormat, SubscriptionParse,
};

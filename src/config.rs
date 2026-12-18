use core::net::IpAddr;

use ipnet::{AddrParseError, IpNet};

const LOCAL_NETWORKS: [&str; 6] = [
    // IPV4 Loopback
    "127.0.0.0/8",
    // IPV4 Private Networks
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    // IPV6 Loopback
    "::1/128",
    // IPV6 Private network
    "fd00::/8",
];

/// Error returned when a proxy cannot be collapsed
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CollapseError {
    /// The proxy is not an IP address or a CIDR
    InvalidAddress(AddrParseError),
    /// The proxy is not covered by the trusted proxies: only a trusted hop can be collapsed
    NotTrusted,
}

impl core::fmt::Display for CollapseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidAddress(error) => write!(f, "invalid proxy address: {error}"),
            Self::NotTrusted => write!(f, "only a trusted proxy can be collapsed"),
        }
    }
}

impl core::error::Error for CollapseError {}

/// Config for trusted proxies extractor
///
/// By default, it trusts the following:
///   - IPV4 Loopback
///   - IPV4 Private Networks
///   - IPV6 Loopback
///   - IPV6 Private Networks
///
/// It also trusts the `Forwarded` and `X-Forwarded-For` header by default.
///
/// # Example
/// ```
/// use trusted_proxies::Config;
///
/// let mut config = Config::new_local();
/// config.add_trusted_ip("168.10.0.0/16").unwrap();
/// config.trust_x_forwarded_host();
///
/// ```
#[derive(Debug, Clone)]
pub struct Config {
    trusted_ips: Vec<IpNet>,
    collapsed_ips: Vec<IpNet>,
    pub(crate) is_forwarded_trusted: bool,
    pub(crate) is_x_forwarded_for_trusted: bool,
    pub(crate) is_x_forwarded_host_trusted: bool,
    pub(crate) is_x_forwarded_proto_trusted: bool,
    pub(crate) is_x_forwarded_by_trusted: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self::new_local()
    }
}

impl Config {
    /// Create a new TrustedProxies instance with no trusted proxies or headers
    pub fn new() -> Self {
        Self {
            trusted_ips: Vec::new(),
            collapsed_ips: Vec::new(),
            is_forwarded_trusted: false,
            is_x_forwarded_for_trusted: false,
            is_x_forwarded_host_trusted: false,
            is_x_forwarded_proto_trusted: false,
            is_x_forwarded_by_trusted: false,
        }
    }

    /// Create a new TrustedProxies instance with local and private networks ip trusted and FORWARDED / X-Forwarded-For headers trusted
    pub fn new_local() -> Self {
        Self {
            trusted_ips: LOCAL_NETWORKS
                .iter()
                .map(|net| net.parse().unwrap())
                .collect(),
            collapsed_ips: Vec::new(),
            is_forwarded_trusted: true,
            is_x_forwarded_for_trusted: true,
            is_x_forwarded_host_trusted: false,
            is_x_forwarded_proto_trusted: false,
            is_x_forwarded_by_trusted: false,
        }
    }

    /// Add a trusted proxy to the list of trusted proxies
    ///
    /// proxy can be an IP address or a CIDR
    pub fn add_trusted_ip(&mut self, proxy: &str) -> Result<(), AddrParseError> {
        self.trusted_ips.push(parse_net(proxy)?);

        Ok(())
    }

    /// Collapse a trusted proxy in the [`Chain`](crate::Chain) of a request
    ///
    /// The hops added by a collapsed proxy are removed from the end of the chain, so that the proxies in
    /// front of an application appear as a single one. A proxy must be trusted before being collapsed, as
    /// a hop written by an untrusted one could be forged.
    ///
    /// proxy can be an IP address or a CIDR
    pub fn add_collapsed_ip(&mut self, proxy: &str) -> Result<(), CollapseError> {
        let net = parse_net(proxy).map_err(CollapseError::InvalidAddress)?;

        if !self
            .trusted_ips
            .iter()
            .any(|trusted| trusted.contains(&net))
        {
            return Err(CollapseError::NotTrusted);
        }

        self.collapsed_ips.push(net);

        Ok(())
    }

    /// Collapse the local and private networks, see [`Config::add_collapsed_ip`]
    pub fn collapse_local(&mut self) -> Result<(), CollapseError> {
        LOCAL_NETWORKS
            .iter()
            .try_for_each(|net| self.add_collapsed_ip(net))
    }

    /// Check if a remote address is trusted given the list of trusted proxies
    pub fn is_ip_trusted(&self, remote_addr: &IpAddr) -> bool {
        for proxy in &self.trusted_ips {
            if proxy.contains(remote_addr) {
                return true;
            }
        }

        false
    }

    /// Check if a hop is removed from the end of a [`Chain`](crate::Chain)
    ///
    /// Only a trusted proxy is collapsed, even if the list of trusted proxies changed after.
    pub fn is_ip_collapsed(&self, remote_addr: &IpAddr) -> bool {
        self.is_ip_trusted(remote_addr)
            && self
                .collapsed_ips
                .iter()
                .any(|proxy| proxy.contains(remote_addr))
    }

    /// Trust the `Forwarded` header
    pub fn trust_forwarded(&mut self) {
        self.is_forwarded_trusted = true;
    }

    /// Trust the `X-Forwarded-For` header
    pub fn trust_x_forwarded_for(&mut self) {
        self.is_x_forwarded_for_trusted = true;
    }

    /// Trust the `X-Forwarded-Host` header to fetch the host and optionally the port
    ///
    /// It is not recommended to trust this header as it can be easily spoofed, however you can trust
    /// it if you are behind a reverse proxy that **always** sets this header.
    ///
    /// If there is multiple values in the header, the last one is used, even if there is multiple
    /// proxies in the chain.
    ///
    /// If you need to get the original value with multiple proxies in the chain, you can use the
    /// `Forwarded` header that allows to do that in a secure way.
    /// See [RFC7239](https://tools.ietf.org/html/rfc7239) for more information.
    pub fn trust_x_forwarded_host(&mut self) {
        self.is_x_forwarded_host_trusted = true;
    }

    /// Trust the `X-Forwarded-Proto` header to fetch the scheme
    ///
    /// It is not recommended to trust this header as it can be easily spoofed, however you can trust
    /// it if you are behind a reverse proxy that **always** sets this header.
    ///
    /// If there is multiple values in the header, the last one is used, even if there is multiple
    /// proxies in the chain.
    ///
    /// If you need to get the original value with multiple proxies in the chain, you can use the
    /// `Forwarded` header that allows to do that in a secure way.
    /// See [RFC7239](https://tools.ietf.org/html/rfc7239) for more information.
    pub fn trust_x_forwarded_proto(&mut self) {
        self.is_x_forwarded_proto_trusted = true;
    }

    /// Trust the `X-Forwarded-By` header to identify the proxy that sent the request
    ///
    /// It is not recommended to trust this header as it can be easily spoofed, however you can trust
    /// it if you are behind a reverse proxy that **always** sets this header.
    ///
    /// If there is multiple values in the header, the last one is used, even if there is multiple
    /// proxies in the chain.
    ///
    /// If you need to get the original value with multiple proxies in the chain, you can use the
    /// `Forwarded` header that allows to do that in a secure way.
    /// See [RFC7239](https://tools.ietf.org/html/rfc7239) for more information.
    pub fn trust_x_forwarded_by(&mut self) {
        self.is_x_forwarded_by_trusted = true;
    }

    /// Do not trust the `Forwarded` header, trusted by [`Config::new_local`]
    pub fn distrust_forwarded(&mut self) {
        self.is_forwarded_trusted = false;
    }

    /// Do not trust the `X-Forwarded-For` header, trusted by [`Config::new_local`]
    pub fn distrust_x_forwarded_for(&mut self) {
        self.is_x_forwarded_for_trusted = false;
    }

    /// Do not trust the `X-Forwarded-Host` header
    pub fn distrust_x_forwarded_host(&mut self) {
        self.is_x_forwarded_host_trusted = false;
    }

    /// Do not trust the `X-Forwarded-Proto` header
    pub fn distrust_x_forwarded_proto(&mut self) {
        self.is_x_forwarded_proto_trusted = false;
    }

    /// Do not trust the `X-Forwarded-By` header
    pub fn distrust_x_forwarded_by(&mut self) {
        self.is_x_forwarded_by_trusted = false;
    }
}

fn parse_net(proxy: &str) -> Result<IpNet, AddrParseError> {
    proxy
        .parse()
        .or_else(|error| proxy.parse::<IpAddr>().map(IpNet::from).map_err(|_| error))
}

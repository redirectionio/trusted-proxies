use crate::extract::RequestInformation;
use crate::trusted::{bare_address, unquote};
use crate::Config;
use core::net::IpAddr;

/// The header a [`Chain`] was read from
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainSource {
    Forwarded,
    XForwardedFor,
}

/// A node of a [`Chain`], as written by the proxy that added it
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    node: String,
    ip: Option<IpAddr>,
}

impl Hop {
    fn new(node: &str) -> Self {
        Self {
            node: node.to_string(),
            ip: bare_address(node).parse().ok(),
        }
    }

    /// The node without quotes, it may hold a port or be an obfuscated identifier or `unknown`
    pub fn node(&self) -> &str {
        &self.node
    }

    /// The address of the node, if it is one
    pub fn ip(&self) -> Option<IpAddr> {
        self.ip
    }
}

/// The addresses a request went through, from the farthest one to the peer
///
/// It is read from the header the [`Trusted`](crate::Trusted) client comes from, so that a proxy can pass
/// the whole chain on, the hops beyond the trusted client included. Each one may be forged, except for the
/// ones on the right of the trusted client.
///
/// The hops of the [collapsed](Config::add_collapsed_ip) proxies are removed from its end.
///
/// # Example
/// ```
/// use trusted_proxies::{Chain, ChainSource, Config};
///
/// let mut config = Config::new_local();
/// config.collapse_local().unwrap();
///
/// let mut request = http::Request::get("/").body(()).unwrap();
/// request.headers_mut().insert("x-forwarded-for", "1.2.3.4, 5.6.7.8, 10.0.0.2".parse().unwrap());
///
/// let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &config);
///
/// assert_eq!(chain.source(), Some(ChainSource::XForwardedFor));
/// assert_eq!(chain.hops().iter().map(|hop| hop.node()).collect::<Vec<_>>(), ["1.2.3.4", "5.6.7.8"]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    source: Option<ChainSource>,
    hops: Vec<Hop>,
}

impl Chain {
    /// The header the chain was read from, none when only the peer is known
    pub fn source(&self) -> Option<ChainSource> {
        self.source
    }

    /// The hops, from the farthest one to the peer, never empty
    pub fn hops(&self) -> &[Hop] {
        &self.hops
    }

    /// Create a new `Chain` from a peer address, a request and a configuration
    pub fn from<T: RequestInformation>(ip_addr: IpAddr, request: &T, config: &Config) -> Self {
        let peer = Hop {
            node: ip_addr.to_string(),
            ip: Some(ip_addr),
        };

        let (source, mut hops) = match config.is_ip_trusted(&ip_addr) {
            true => Self::resolve(request, config),
            false => (None, Vec::new()),
        };

        hops.push(peer);

        // the trusted client is never collapsed, as it is not trusted
        while hops.len() > 1
            && hops
                .last()
                .and_then(Hop::ip)
                .is_some_and(|ip| config.is_ip_collapsed(&ip))
        {
            hops.pop();
        }

        Self { source, hops }
    }

    /// Picks the header the same way as [`Trusted`](crate::Trusted)
    fn resolve<T: RequestInformation>(
        request: &T,
        config: &Config,
    ) -> (Option<ChainSource>, Vec<Hop>) {
        if config.is_forwarded_trusted {
            let elements: Vec<Option<Hop>> = request
                .forwarded()
                .flat_map(|vals| vals.split(','))
                .map(|element| forwarded_for(element).map(Hop::new))
                .collect();

            // an element without `for` stops Trusted as well
            if resolves(
                elements.iter().map(|hop| hop.as_ref().and_then(Hop::ip)),
                config,
            ) {
                return (
                    Some(ChainSource::Forwarded),
                    elements.into_iter().flatten().collect(),
                );
            }
        }

        if config.is_x_forwarded_for_trusted {
            let hops: Vec<Hop> = request
                .x_forwarded_for()
                .flat_map(|vals| vals.split(','))
                .map(str::trim)
                .map(Hop::new)
                .collect();

            if resolves(hops.iter().map(Hop::ip), config) {
                return (Some(ChainSource::XForwardedFor), hops);
            }
        }

        (None, Vec::new())
    }
}

/// Whether reading the addresses from the right ends on an untrusted one
fn resolves(ips: impl DoubleEndedIterator<Item = Option<IpAddr>>, config: &Config) -> bool {
    ips.rev()
        .find(|ip| !ip.is_some_and(|ip| config.is_ip_trusted(&ip)))
        .is_some_and(|ip| ip.is_some())
}

/// The `for` node of an element of the `Forwarded` header
fn forwarded_for(element: &str) -> Option<&str> {
    element.split(';').find_map(|pair| {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next()?.trim();

        key.eq_ignore_ascii_case("for")
            .then(|| unquote(kv.next().unwrap_or_default().trim()))
    })
}

#[cfg(all(test, feature = "http"))]
mod tests {
    use super::*;
    use crate::{CollapseError, Trusted};
    use http::Request;

    fn request(headers: &[(&str, &str)]) -> Request<()> {
        let mut request = Request::get("/").body(()).unwrap();

        for (name, value) in headers {
            request.headers_mut().append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
        }

        request
    }

    fn nodes(chain: &Chain) -> Vec<&str> {
        chain.hops().iter().map(Hop::node).collect()
    }

    fn collapsing_config() -> Config {
        let mut config = Config::new_local();
        config.collapse_local().unwrap();

        config
    }

    #[test]
    fn an_untrusted_peer_is_the_whole_chain() {
        let request = request(&[("x-forwarded-for", "1.2.3.4"), ("forwarded", "for=5.6.7.8")]);
        let chain = Chain::from("9.9.9.9".parse().unwrap(), &request, &Config::new_local());

        assert_eq!(chain.source(), None);
        assert_eq!(nodes(&chain), ["9.9.9.9"]);
    }

    #[test]
    fn the_hops_beyond_the_trusted_client_are_kept() {
        let request = request(&[("x-forwarded-for", "1.2.3.4, 5.6.7.8")]);
        let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &Config::new_local());

        assert_eq!(chain.source(), Some(ChainSource::XForwardedFor));
        assert_eq!(nodes(&chain), ["1.2.3.4", "5.6.7.8", "10.0.0.1"]);
    }

    #[test]
    fn the_lines_of_a_header_are_read_in_order() {
        let request = request(&[
            ("forwarded", "for=1.2.3.4;proto=http"),
            (
                "forwarded",
                "for=\"[2001:db8::1]:80\", for=5.6.7.8;proto=https",
            ),
        ]);
        let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &Config::new_local());

        assert_eq!(chain.source(), Some(ChainSource::Forwarded));
        assert_eq!(
            nodes(&chain),
            ["1.2.3.4", "[2001:db8::1]:80", "5.6.7.8", "10.0.0.1"]
        );
        assert_eq!(chain.hops()[1].ip(), Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn the_collapsed_hops_are_removed_from_the_end() {
        let request = request(&[("x-forwarded-for", "1.2.3.4, 10.0.0.3, 5.6.7.8, 10.0.0.2")]);
        let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &collapsing_config());

        assert_eq!(nodes(&chain), ["1.2.3.4", "10.0.0.3", "5.6.7.8"]);
    }

    #[test]
    fn a_trusted_proxy_which_is_not_collapsed_stays() {
        let mut config = Config::new_local();
        config.add_trusted_ip("5.6.7.0/24").unwrap();
        config.collapse_local().unwrap();

        let request = request(&[("x-forwarded-for", "1.2.3.4, 5.6.7.8, 10.0.0.2")]);
        let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &config);
        let trusted = Trusted::from("10.0.0.1".parse().unwrap(), &request, &config);

        assert_eq!(trusted.ip(), "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(nodes(&chain), ["1.2.3.4", "5.6.7.8"]);
    }

    #[test]
    fn the_chain_is_never_empty() {
        let chain = Chain::from(
            "10.0.0.1".parse().unwrap(),
            &request(&[]),
            &collapsing_config(),
        );

        assert_eq!(chain.source(), None);
        assert_eq!(nodes(&chain), ["10.0.0.1"]);
    }

    #[test]
    fn an_untrusted_header_is_not_read() {
        let mut config = Config::new_local();
        config.distrust_forwarded();

        let request = request(&[("forwarded", "for=6.6.6.6"), ("x-forwarded-for", "1.2.3.4")]);
        let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &config);
        let trusted = Trusted::from("10.0.0.1".parse().unwrap(), &request, &config);

        assert_eq!(trusted.ip(), "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(chain.source(), Some(ChainSource::XForwardedFor));
        assert_eq!(nodes(&chain), ["1.2.3.4", "10.0.0.1"]);
    }

    /// The same header as Trusted, even when the Forwarded header does not resolve the client
    #[test]
    fn the_header_of_the_trusted_client_is_read() {
        for forwarded in [
            "for=10.0.0.4",
            "proto=https",
            "for=unknown",
            "for=1.2.3.4, proto=https",
        ] {
            let request = request(&[("forwarded", forwarded), ("x-forwarded-for", "5.6.7.8")]);
            let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &Config::new_local());
            let trusted =
                Trusted::from("10.0.0.1".parse().unwrap(), &request, &Config::new_local());

            assert_eq!(
                trusted.ip(),
                "5.6.7.8".parse::<IpAddr>().unwrap(),
                "{forwarded}"
            );
            assert_eq!(
                chain.source(),
                Some(ChainSource::XForwardedFor),
                "{forwarded}"
            );
        }
    }

    #[test]
    fn an_element_without_for_on_the_left_is_skipped() {
        let request = request(&[("forwarded", "proto=https, for=1.2.3.4")]);
        let chain = Chain::from("10.0.0.1".parse().unwrap(), &request, &Config::new_local());

        assert_eq!(chain.source(), Some(ChainSource::Forwarded));
        assert_eq!(nodes(&chain), ["1.2.3.4", "10.0.0.1"]);
    }

    #[test]
    fn a_proxy_must_be_trusted_to_be_collapsed() {
        let mut config = Config::new();

        assert_eq!(
            config.add_collapsed_ip("10.0.0.0/8"),
            Err(CollapseError::NotTrusted)
        );

        config.add_trusted_ip("10.0.0.0/8").unwrap();

        assert_eq!(config.add_collapsed_ip("10.1.0.0/16"), Ok(()));
        assert_eq!(
            config.add_collapsed_ip("10.0.0.0/7"),
            Err(CollapseError::NotTrusted)
        );
        assert!(matches!(
            config.add_collapsed_ip("nope"),
            Err(CollapseError::InvalidAddress(_))
        ));
    }
}

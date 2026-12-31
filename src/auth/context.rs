//! What is known about a request besides its signature: where it came from, and
//! over which connection. The conditions of a bucket policy ask for it.

use crate::{S3Error, S3ErrorCode};
use axum::{
    extract::{ConnectInfo, Query, Request, State},
    http::{header, HeaderMap, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// A range of addresses such as `10.0.0.0/8`, or a single address.
#[derive(Debug, Clone, PartialEq)]
pub struct Network {
    address: IpAddr,
    prefix: u32,
}

impl Network {
    pub fn contains(&self, address: IpAddr) -> bool {
        // The upper `prefix` bits have to be the same.
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (a.to_bits() ^ b.to_bits()).leading_zeros() >= self.prefix
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (a.to_bits() ^ b.to_bits()).leading_zeros() >= self.prefix
            }
            _ => false,
        }
    }
}

impl std::str::FromStr for Network {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let invalid = || format!("Invalid address or network: {text}");
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| invalid())?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix.parse().map_err(|_| invalid())?,
            None => longest,
        };
        if prefix > longest {
            return Err(invalid());
        }
        Ok(Self { address, prefix })
    }
}

/// How requests reach the server.
#[derive(Debug, Default)]
pub struct Entrance {
    pub tls: bool,
    /// Whose `X-Forwarded-For` and `X-Forwarded-Proto` are believed.
    pub trusted_proxies: Vec<Network>,
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub source_ip: IpAddr,
    pub secure: bool,
    pub time: DateTime<Utc>,
    pub user_agent: Option<String>,
    pub referer: Option<String>,
    pub prefix: Option<String>,
    pub delimiter: Option<String>,
}

tokio::task_local! {
    static CURRENT: RequestContext;
}

impl RequestContext {
    #[cfg(test)]
    pub fn for_tests() -> Self {
        let (uri, headers) = (Default::default(), Default::default());
        Self::new(&Default::default(), [192, 0, 2, 1].into(), &uri, &headers).unwrap()
    }

    /// The context of the request this task is working on.
    ///
    /// It is not handed from function to function, so that no handler can
    /// forget it: without a context there is no answer.
    pub fn current() -> Result<Self, S3Error> {
        CURRENT
            .try_with(Self::clone)
            .map_err(|_| S3Error::internal(anyhow::anyhow!("The request has no context")))
    }

    pub fn new(
        entrance: &Entrance,
        peer: IpAddr,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Result<Self, String> {
        let trusted = |address: IpAddr| {
            let proxies = &entrance.trusted_proxies;
            proxies.iter().any(|network| network.contains(address))
        };
        // All values of a header that may be there several times, in order.
        let list = |name: &str| -> Vec<String> {
            headers
                .get_all(name)
                .iter()
                .flat_map(|value| {
                    let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
                    value
                        .split(',')
                        .map(|part| part.trim().to_string())
                        .collect::<Vec<_>>()
                })
                .collect()
        };
        let mut source_ip = peer.to_canonical();
        let mut secure = entrance.tls;
        if trusted(source_ip) {
            // Every proxy appends whom it got the request from. What stands
            // before the first address that is not trusted may be invented.
            for hop in list("x-forwarded-for").iter().rev() {
                source_ip = hop
                    .parse::<IpAddr>()
                    .or_else(|_| hop.parse::<SocketAddr>().map(|address| address.ip()))
                    .map_err(|_| "Invalid X-Forwarded-For header".to_string())?
                    .to_canonical();
                if !trusted(source_ip) {
                    break;
                }
            }
            if let Some(proto) = list("x-forwarded-proto").last() {
                secure = proto.eq_ignore_ascii_case("https");
            }
        }

        // As the handlers read it: the first of several counts.
        let query = Query::<Vec<(String, String)>>::try_from_uri(uri)
            .map_err(|_| "Invalid query".to_string())?
            .0;
        let parameter = |name: &str| {
            let found = query.iter().find(|(known, _)| known == name);
            found.map(|(_, value)| value.clone())
        };
        // These listings do not group by a delimiter, so it must not count.
        let ungrouped = ["versions", "uploads"]
            .map(parameter)
            .iter()
            .any(Option::is_some);
        let header = |name: &str| headers.get(name).map(crate::handlers::header_text);
        Ok(Self {
            source_ip,
            secure,
            time: Utc::now(),
            user_agent: header("user-agent"),
            referer: header("referer"),
            prefix: parameter("prefix"),
            delimiter: parameter("delimiter").filter(|_| !ungrouped),
        })
    }
}

/// HTTP/2 has the name of the host in the address of a request instead of a
/// header. Clients sign it as the header `host` all the same.
fn restore_host(request: &mut Request) {
    if request.headers().contains_key(header::HOST) {
        return;
    }
    let host = request.uri().authority().map(|a| a.as_str().parse());
    if let Some(Ok(host)) = host {
        request.headers_mut().insert(header::HOST, host);
    }
}

/// Middleware that provides `RequestContext::current` to everything behind it.
pub async fn provide(
    State(entrance): State<Arc<Entrance>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    restore_host(&mut request);
    match RequestContext::new(&entrance, peer.ip(), request.uri(), request.headers()) {
        Ok(context) => CURRENT.scope(context, next.run(request)).await,
        Err(message) => S3Error::new(
            S3ErrorCode::InvalidRequest,
            message,
            StatusCode::BAD_REQUEST,
        )
        .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(text: &str) -> Network {
        text.parse().unwrap()
    }

    #[test]
    fn networks_contain_their_addresses() {
        for (range, inside, outside) in [
            ("10.0.0.0/8", "10.255.0.1", "11.0.0.0"),
            ("10.1.2.3/8", "10.0.0.0", "9.255.255.255"),
            ("192.168.1.128/25", "192.168.1.128", "192.168.1.127"),
            ("192.0.2.1", "192.0.2.1", "192.0.2.0"),
            ("0.0.0.0/0", "203.0.113.9", "::1"),
            ("2001:db8::/32", "2001:db8:ffff::1", "2001:db9::"),
            ("::1", "::1", "::2"),
            ("::/0", "2001:db8::1", "10.0.0.1"),
            // How a socket for both kinds of addresses reports IPv4.
            ("10.0.0.0/8", "::ffff:10.0.0.1", "::ffff:11.0.0.1"),
        ] {
            assert!(network(range).contains(inside.parse().unwrap()), "{range}");
            assert!(
                !network(range).contains(outside.parse().unwrap()),
                "{range}"
            );
        }
        for wrong in [
            "",
            "10.0.0.0/33",
            "10.0.0/8",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "host",
        ] {
            assert!(wrong.parse::<Network>().is_err(), "{wrong}");
        }
    }

    fn context(
        entrance: &Entrance,
        peer: &str,
        uri: &str,
        headers: &[(&'static str, &'static str)],
    ) -> Result<RequestContext, String> {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(*name, value.parse().unwrap());
        }
        RequestContext::new(entrance, peer.parse().unwrap(), &uri.parse().unwrap(), &map)
    }

    #[test]
    fn only_trusted_proxies_are_believed() {
        let proxies = Entrance {
            tls: false,
            trusted_proxies: vec![network("10.0.0.0/24"), network("::1")],
        };
        let of = |peer: &str, headers: &[(&'static str, &'static str)]| {
            context(&proxies, peer, "/", headers).map(|c| (c.source_ip.to_string(), c.secure))
        };
        let is = |ip: &str, secure| Ok((ip.to_string(), secure));
        let (forwarded, proto) = ("x-forwarded-for", "x-forwarded-proto");
        assert_eq!(of("10.0.0.1", &[]), is("10.0.0.1", false));
        assert_eq!(
            of("192.0.2.1", &[(forwarded, "10.0.0.9"), (proto, "https")]),
            is("192.0.2.1", false)
        );
        assert_eq!(
            of("10.0.0.1", &[(forwarded, "192.0.2.1"), (proto, "https")]),
            is("192.0.2.1", true)
        );
        // The client sent the first address itself.
        assert_eq!(
            of(
                "::ffff:10.0.0.1",
                &[(forwarded, "172.16.0.1, 192.0.2.1,10.0.0.2")]
            ),
            is("192.0.2.1", false)
        );
        assert_eq!(
            of(
                "::1",
                &[(forwarded, "172.16.0.1"), (forwarded, "192.0.2.1")]
            ),
            is("192.0.2.1", false)
        );
        assert_eq!(
            of("::1", &[(forwarded, "junk, 192.0.2.1:4711")]),
            is("192.0.2.1", false)
        );
        assert_eq!(
            of("::1", &[(forwarded, "[2001:db8::1]:4711")]),
            is("2001:db8::1", false)
        );
        assert_eq!(
            of("::1", &[(proto, "https"), (proto, "http")]),
            is("::1", false)
        );
        assert!(of("::1", &[(forwarded, "192.0.2.1, unknown")]).is_err());

        let direct = Entrance {
            tls: true,
            ..Default::default()
        };
        let c = context(
            &direct,
            "192.0.2.1",
            "/",
            &[(forwarded, "10.0.0.1"), (proto, "http")],
        )
        .unwrap();
        assert!(c.secure && c.source_ip.to_string() == "192.0.2.1");
    }

    /// Regression: signed requests over HTTP/2 were all refused.
    #[test]
    fn a_request_without_a_host_header_gets_one() {
        let host = |uri: &str, header: Option<&str>| {
            let mut request = Request::builder().uri(uri);
            if let Some(header) = header {
                request = request.header("host", header);
            }
            let mut request = request.body(axum::body::Body::empty()).unwrap();
            restore_host(&mut request);
            let host = request.headers().get("host");
            host.map(|value| value.to_str().unwrap().to_string())
        };
        assert_eq!(
            host("https://s3.example:9000/b/k", None).unwrap(),
            "s3.example:9000"
        );
        assert_eq!(
            host("https://other/b", Some("s3.example")).unwrap(),
            "s3.example"
        );
        assert_eq!(host("/b", None), None);
    }

    #[test]
    fn parameters_are_those_the_handlers_use() {
        let of = |uri: &str| {
            let c = context(&Entrance::default(), "::1", uri, &[]).unwrap();
            (c.prefix, c.delimiter)
        };
        let some = |text: &str| Some(text.to_string());
        assert_eq!(of("/b"), (None, None));
        assert_eq!(of("/b?prefix=&Prefix=x"), (some(""), None));
        assert_eq!(
            of("/b?prefix=a%2Fb&prefix=c&delimiter=/"),
            (some("a/b"), some("/"))
        );
        assert_eq!(of("/b?versions&prefix=a&delimiter=/"), (some("a"), None));
    }
}

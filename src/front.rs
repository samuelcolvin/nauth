//! The proxy in front of nauth, which `upstream.behind_proxy` names: the addresses it connects from
//! (`upstream.proxy_addresses`, or the ranges Cloudflare publishes), and the client's address in its headers.

use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use http::{HeaderMap, StatusCode};

use crate::outbound::Http;

/// Where Cloudflare publishes the ranges it connects to an origin from: text with one range a line.
const CLOUDFLARE_RANGES: [&str; 2] = ["https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"];

/// The most of one list of ranges that is read. Cloudflare's are each less than 300 bytes.
const LIST_MAX: usize = 64 * 1024;

/// The headers that Cloudflare sets on each request, whatever its settings are, which `behind_proxy = "cloudflare"`
/// forwards. `CF-IPCountry`, `CF-Connecting-IPv6`, `CF-Pseudo-IPv4` and `True-Client-IP` are not here: each depends on
/// a setting, and Cloudflare's documentation does not say that it removes a client's own while the setting is off.
pub const CLOUDFLARE_HEADERS: [&str; 2] = ["cf-connecting-ip", "cf-visitor"];

/// `upstream.behind_proxy`: whose header has the client's address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BehindProxy {
    /// `CF-Connecting-IP`, which holds one address
    Cloudflare,
    /// the address before the last in `X-Forwarded-For`: Google Cloud's Application Load Balancer adds the client's
    /// address and then its own
    GcpApplicationLb,
    /// the last address in `X-Forwarded-For`, which is the one the proxy in front of nauth added
    XForwardedFor,
}

impl BehindProxy {
    /// The value in the file.
    pub fn name(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::GcpApplicationLb => "gcp-application-lb",
            Self::XForwardedFor => "x-forwarded-for",
        }
    }

    /// The client's address as the proxy gives it, from the headers nauth received. `None` when the header is missing
    /// or its value is not an address, and when `CF-Connecting-IP` is there twice. The two addresses that Google's load
    /// balancer adds must both be addresses, and in the last line of the header.
    pub fn client(self, headers: &HeaderMap) -> Option<IpAddr> {
        match self {
            Self::Cloudflare => {
                let mut values = headers.get_all("cf-connecting-ip").iter();
                match (values.next(), values.next()) {
                    (Some(one), None) => one.to_str().ok()?.trim().parse().ok(),
                    _ => None,
                }
            }
            Self::GcpApplicationLb => {
                let mut added = last_line(headers)?.rsplit(',').map(entry);
                let (_load_balancer, client) = (added.next()??, added.next()??);
                Some(client)
            }
            Self::XForwardedFor => entry(last_line(headers)?.rsplit(',').next()?),
        }
    }
}

/// The last line of `X-Forwarded-For`, which is the one that a proxy adds to.
fn last_line(headers: &HeaderMap) -> Option<&str> {
    headers.get_all("x-forwarded-for").iter().next_back()?.to_str().ok()
}

/// One entry of `X-Forwarded-For` as an address, without the client's port, which Azure Application Gateway adds.
fn entry(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    text.parse().ok().or_else(|| text.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// A range of addresses: `10.0.0.0/8`, or one address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    /// the first address, in which every bit after the prefix is zero
    first: IpAddr,
    /// how many bits every address of the range shares with `first`
    prefix: u8,
}

/// The number of bits in an address, and the address as the low bits of a number.
fn bits(ip: IpAddr) -> (u8, u128) {
    match ip {
        IpAddr::V4(a) => (32, u128::from(u32::from(a))),
        IpAddr::V6(a) => (128, u128::from(a)),
    }
}

impl Network {
    /// Whether `ip` is in the range. An IPv4 address is never in an IPv6 range, or the reverse, so the caller gives
    /// an IPv4-mapped IPv6 address as IPv4.
    fn contains(&self, ip: IpAddr) -> bool {
        let ((len, first), (ip_len, ip)) = (bits(self.first), bits(ip));
        // the shift is the whole of a u128 for `::/0`, which `checked_shr` answers with `None`
        len == ip_len && (first ^ ip).checked_shr(u32::from(len - self.prefix)).unwrap_or(0) == 0
    }
}

impl FromStr for Network {
    type Err = String;

    /// Reads an address, or an address and a prefix length. The error says what is wrong and does not repeat `s`.
    fn from_str(s: &str) -> Result<Self, String> {
        let (address, prefix) = s.split_once('/').map_or((s, None), |(address, prefix)| (address, Some(prefix)));
        let first: IpAddr = address.parse().map_err(|_| "is not an IP address or a range such as 10.0.0.0/8")?;
        if first.to_canonical() != first {
            return Err("is an IPv4 address in IPv6 form: write it as IPv4".into());
        }
        let (len, value) = bits(first);
        let prefix = match prefix {
            None => len,
            // `u8::from_str` takes a sign too
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse().ok().filter(|p| *p <= len).ok_or_else(|| format!("must have a prefix from 0 to {len}"))?
            }
            Some(_) => return Err(format!("must have a prefix from 0 to {len}")),
        };
        let host = 1u128.checked_shl(u32::from(len - prefix)).map_or(u128::MAX, |size| size - 1);
        if value & host == 0 {
            Ok(Self { first, prefix })
        } else {
            Err(format!("has bits set after its first {prefix}, so it is not the start of a range"))
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.first, self.prefix)
    }
}

/// The proxy in front of nauth: `upstream.behind_proxy` and `upstream.proxy_addresses`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Front {
    pub kind: BehindProxy,
    /// Where the proxy connects from. Empty until [`Front::load`] has read Cloudflare's ranges, and then no address
    /// is allowed.
    networks: Vec<Network>,
    /// the URLs of the lists to read when the file gives no addresses; a test puts its own server here
    pub lists: Vec<String>,
}

impl Front {
    /// Checks the two settings together. `None` when neither is set. The error names the setting.
    pub fn parse(kind: Option<BehindProxy>, addresses: Option<&[String]>) -> Result<Option<Self>, String> {
        match (kind, addresses) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err("upstream.proxy_addresses needs upstream.behind_proxy".into()),
            (Some(kind @ BehindProxy::Cloudflare), None) => {
                Ok(Some(Self { kind, networks: Vec::new(), lists: CLOUDFLARE_RANGES.map(str::to_string).to_vec() }))
            }
            (Some(kind @ (BehindProxy::GcpApplicationLb | BehindProxy::XForwardedFor)), None) => Err(format!(
                "upstream.behind_proxy = \"{}\" needs upstream.proxy_addresses, the addresses that the proxy connects \
                 from",
                kind.name()
            )),
            (Some(_), Some([])) => Err("upstream.proxy_addresses is empty, so nauth would refuse every request".into()),
            (Some(kind), Some(addresses)) => {
                let networks = addresses
                    .iter()
                    .map(|a| a.parse().map_err(|e| format!("upstream.proxy_addresses entry {a:?} {e}")))
                    .collect::<Result<_, String>>()?;
                Ok(Some(Self { kind, networks, lists: Vec::new() }))
            }
        }
    }

    /// `upstream.proxy_addresses` as text, or what is used in its place.
    pub fn addresses(&self) -> String {
        if self.lists.is_empty() {
            self.networks.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
        } else {
            "the ranges Cloudflare publishes".into()
        }
    }

    /// Reads Cloudflare's ranges, unless the file gives the addresses. Fails if any list cannot be read, is empty, or
    /// has a line that is not a range: with part of the ranges nauth would refuse some of the site's requests.
    pub async fn load(&mut self, http: &Http) -> Result<(), String> {
        let lists = self.lists.iter().map(|url| async move {
            read_list(http, url).await.map_err(|e| {
                format!(
                    "upstream.behind_proxy: cannot read Cloudflare's addresses from {url}: {e}. \
                     To start without them, set upstream.proxy_addresses"
                )
            })
        });
        let lists = futures_util::future::try_join_all(lists).await?;
        self.networks.extend(lists.into_iter().flatten());
        Ok(())
    }

    /// Whether a connection from `peer` is from the proxy. The system gives an IPv4 peer of an IPv6 socket as an
    /// IPv4-mapped IPv6 address, which is compared as IPv4.
    pub fn admits(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.networks.iter().any(|n| n.contains(peer))
    }
}

/// The ranges at `url`.
async fn read_list(http: &Http, url: &str) -> Result<Vec<Network>, String> {
    let mut r = http.send(http.get(url), None).await.map_err(|e| reason(&e))?;
    if r.status() != StatusCode::OK {
        return Err(format!("it answered {}", r.status()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| reason(&e))? {
        if body.len() + chunk.len() > LIST_MAX {
            return Err(format!("the answer is larger than {LIST_MAX} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    parse_list(&String::from_utf8_lossy(&body))
}

/// The error of a request in one line, without the URL, which the caller's message has.
fn reason(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "no answer in time".into()
    } else if e.is_connect() {
        "could not connect".into()
    } else {
        "the request failed".into()
    }
}

/// The ranges in a list with one a line. An empty line is skipped, and a list with no range is an error.
fn parse_list(text: &str) -> Result<Vec<Network>, String> {
    let lines = text.lines().enumerate().map(|(i, line)| (i + 1, line.trim())).filter(|(_, line)| !line.is_empty());
    let networks: Vec<Network> =
        lines.map(|(n, line)| line.parse().map_err(|e| format!("line {n} {e}"))).collect::<Result<_, String>>()?;
    if networks.is_empty() { Err("the list is empty".into()) } else { Ok(networks) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(s: &str) -> Network {
        s.parse().unwrap()
    }

    #[test]
    fn ranges() {
        for (range, inside, outside) in [
            ("0.0.0.0/0", &["0.0.0.0", "255.255.255.255"][..], &["::", "::1"][..]),
            ("::/0", &["::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"], &["0.0.0.0", "10.0.0.1"]),
            ("10.1.2.3", &["10.1.2.3"], &["10.1.2.2", "10.1.2.4"]),
            ("10.1.2.3/32", &["10.1.2.3"], &["10.1.2.2"]),
            ("2606:4700::1", &["2606:4700::1"], &["2606:4700::", "2606:4700::2"]),
            ("2606:4700::1/128", &["2606:4700::1"], &["2606:4700::2"]),
            ("104.16.0.0/13", &["104.16.0.0", "104.23.255.255"], &["104.15.255.255", "104.24.0.0", "::6810:0"]),
            ("2a06:98c0::/29", &["2a06:98c0::", "2a06:98c7:ffff::1"], &["2a06:98c8::", "2a06:98bf::"]),
            ("128.0.0.0/1", &["128.0.0.0", "255.0.0.0"], &["127.255.255.255"]),
        ] {
            for ip in inside {
                assert!(network(range).contains(ip.parse().unwrap()), "{ip} in {range}");
            }
            for ip in outside {
                assert!(!network(range).contains(ip.parse().unwrap()), "{ip} not in {range}");
            }
        }
        assert_eq!(network("10.1.2.3").to_string(), "10.1.2.3/32");
    }

    #[test]
    fn refused_ranges() {
        for (range, why) in [
            ("", "is not an IP address"),
            ("cloudflare.com", "is not an IP address"),
            ("10.0.0/8", "is not an IP address"),
            (" 10.0.0.0/8", "is not an IP address"),
            ("10.0.0.0/33", "a prefix from 0 to 32"),
            ("::/129", "a prefix from 0 to 128"),
            ("::/256", "a prefix from 0 to 128"),
            ("10.0.0.0/", "a prefix from 0 to 32"),
            ("10.0.0.0/+8", "a prefix from 0 to 32"),
            ("10.0.0.0/-1", "a prefix from 0 to 32"),
            ("10.0.0.0/8/8", "a prefix from 0 to 32"),
            ("10.0.0.1/8", "has bits set after its first 8"),
            ("10.0.0.1/31", "has bits set after its first 31"),
            ("0.0.0.1/0", "has bits set after its first 0"),
            ("::1/0", "has bits set after its first 0"),
            ("2606:4700::1/32", "has bits set after its first 32"),
            ("::ffff:10.0.0.0/104", "write it as IPv4"),
        ] {
            let e = range.parse::<Network>().unwrap_err();
            assert!(e.contains(why), "{range:?}: {e}");
        }
    }

    #[test]
    fn lists() {
        assert_eq!(parse_list("10.0.0.0/8\r\n\n::1").unwrap(), [network("10.0.0.0/8"), network("::1")]);
        for (text, why) in [
            ("", "the list is empty"),
            ("\n \n", "the list is empty"),
            ("10.0.0.0/8\n<html>", "line 2 is not an IP address"),
            ("10.0.0.0/8\n\n10.0.0.1/8\n", "line 3 has bits set"),
        ] {
            let e = parse_list(text).unwrap_err();
            assert!(e.contains(why), "{text:?}: {e}");
        }
    }

    #[test]
    fn settings_that_do_not_go_together() {
        let some = ["10.0.0.0/8".to_string(), "::1".to_string()];
        assert_eq!(Front::parse(None, None), Ok(None));
        for (kind, addresses, why) in [
            (None, Some(&some[..]), "needs upstream.behind_proxy"),
            (Some(BehindProxy::XForwardedFor), None, "\"x-forwarded-for\" needs upstream.proxy_addresses"),
            (Some(BehindProxy::GcpApplicationLb), None, "\"gcp-application-lb\" needs upstream.proxy_addresses"),
            (Some(BehindProxy::GcpApplicationLb), Some(&[][..]), "is empty"),
            (Some(BehindProxy::XForwardedFor), Some(&[][..]), "is empty"),
            (Some(BehindProxy::Cloudflare), Some(&[][..]), "is empty"),
            (Some(BehindProxy::Cloudflare), Some(&["x".to_string()][..]), "entry \"x\" is not an IP address"),
        ] {
            let e = Front::parse(kind, addresses).unwrap_err();
            assert!(e.contains(why), "{kind:?} {addresses:?}: {e}");
        }
        let front = Front::parse(Some(BehindProxy::Cloudflare), Some(&some)).unwrap().unwrap();
        assert_eq!(front.lists, Vec::<String>::new());
        assert_eq!(front.addresses(), "10.0.0.0/8, ::1/128");
        for (peer, admitted) in [("10.9.9.9", true), ("::ffff:10.9.9.9", true), ("::1", true), ("11.0.0.0", false)] {
            assert_eq!(front.admits(peer.parse().unwrap()), admitted, "{peer}");
        }
        // until the lists have been read no address is the proxy's
        let front = Front::parse(Some(BehindProxy::Cloudflare), None).unwrap().unwrap();
        assert_eq!(front.lists, CLOUDFLARE_RANGES);
        assert!(!front.admits("104.16.0.1".parse().unwrap()));
    }

    #[test]
    fn client_addresses() {
        let (cf, gcp, xff) = (BehindProxy::Cloudflare, BehindProxy::GcpApplicationLb, BehindProxy::XForwardedFor);
        for (kind, sent, want) in [
            (cf, &[("cf-connecting-ip", "203.0.113.7")][..], Some("203.0.113.7")),
            (cf, &[("cf-connecting-ip", "2001:db8::7"), ("x-forwarded-for", "6.6.6.6")], Some("2001:db8::7")),
            (cf, &[("cf-connecting-ip", "203.0.113.7"), ("cf-connecting-ip", "203.0.113.7")], None),
            (cf, &[("cf-connecting-ip", "203.0.113.7, 6.6.6.6")], None),
            (cf, &[("cf-connecting-ip", "203.0.113.7:80")], None),
            (cf, &[("cf-connecting-ip", "")], None),
            (cf, &[("x-forwarded-for", "6.6.6.6")], None),
            (xff, &[("x-forwarded-for", "203.0.113.7")], Some("203.0.113.7")),
            (xff, &[("x-forwarded-for", "6.6.6.6, 203.0.113.7")], Some("203.0.113.7")),
            (xff, &[("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "7.7.7.7,203.0.113.7")], Some("203.0.113.7")),
            (xff, &[("x-forwarded-for", "6.6.6.6, 203.0.113.7:4711")], Some("203.0.113.7")),
            (xff, &[("x-forwarded-for", "[2001:db8::7]:4711")], Some("2001:db8::7")),
            // the address before the last is one the client may have sent
            (xff, &[("x-forwarded-for", "6.6.6.6, unknown")], None),
            (xff, &[("x-forwarded-for", "6.6.6.6,")], None),
            (xff, &[("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "")], None),
            (xff, &[("cf-connecting-ip", "6.6.6.6")], None),
            (gcp, &[("x-forwarded-for", "203.0.113.7,34.1.2.3")], Some("203.0.113.7")),
            (gcp, &[("x-forwarded-for", "6.6.6.6, 7.7.7.7,203.0.113.7,34.1.2.3")], Some("203.0.113.7")),
            (gcp, &[("x-forwarded-for", "junk,2001:db8::7, 2001:db8::1")], Some("2001:db8::7")),
            (gcp, &[("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "203.0.113.7,34.1.2.3")], Some("203.0.113.7")),
            // not what the load balancer sends: the address before the last may be the client's own
            (gcp, &[("x-forwarded-for", "203.0.113.7")], None),
            (gcp, &[("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "203.0.113.7")], None),
            (gcp, &[("x-forwarded-for", "6.6.6.6,203.0.113.7,unknown")], None),
            (gcp, &[("x-forwarded-for", "6.6.6.6,203.0.113.7,")], None),
            (gcp, &[("x-forwarded-for", "6.6.6.6,unknown,34.1.2.3")], None),
            (gcp, &[("x-forwarded-for", "")], None),
            (gcp, &[("cf-connecting-ip", "6.6.6.6")], None),
            (gcp, &[], None),
        ] {
            let mut headers = HeaderMap::new();
            for (name, value) in sent {
                headers.append(*name, value.parse().unwrap());
            }
            assert_eq!(kind.client(&headers), want.map(|ip| ip.parse().unwrap()), "{kind:?} {sent:?}");
        }
    }
}

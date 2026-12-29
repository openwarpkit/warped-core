use reqwest::{redirect, Client, Proxy, Url};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

pub(crate) const VIRTUAL: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
const MIME: &str = "application/dns-message";
const MAX: usize = u16::MAX as usize;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

pub(crate) struct Resolver {
    url: Url,
    client: Client,
    failed: AtomicBool,
    available: Semaphore,
}

impl Resolver {
    pub(crate) fn take_from(args: &mut Vec<String>) -> Result<Option<Arc<Self>>, ()> {
        let Some(pos) = args.iter().position(|s| s == "--warped-doh") else {
            return Ok(None);
        };
        let raw = args.get(pos + 1).ok_or(())?;
        let (authority, _) = raw
            .strip_prefix("https://")
            .and_then(|s| s.split_once('/'))
            .ok_or(())?;
        if raw.len() > 2048
            || raw.contains(['\\', '#', '?', ','])
            || !raw.bytes().all(|b| b.is_ascii_graphic())
            || authority.is_empty()
            || authority.contains(['@', '[', ']'])
            || authority.ends_with(':')
        {
            return Err(());
        }
        let url = Url::parse(raw).map_err(|_| ())?;
        let host = authority.split(':').next().ok_or(())?;
        if url.scheme() != "https"
            || !url.host_str().is_some_and(|h| h.eq_ignore_ascii_case(host))
            || url.password().is_some()
            || !url.username().is_empty()
            || matches!(url.port(), Some(0 | 53))
        {
            return Err(());
        }
        args.drain(pos..=pos + 1);
        let mut bindings = args.windows(2).filter(|pair| pair[0] == "--bind");
        let addr = bindings.next().ok_or(())?[1]
            .parse::<SocketAddr>()
            .map_err(|_| ())?;
        if !addr.ip().is_loopback()
            || addr.port() == 0
            || bindings.next().is_some()
            || args.iter().any(|s| s == "--warped-doh")
        {
            return Err(());
        }
        let proxy = Proxy::all(format!("socks5h://{addr}")).map_err(|_| ())?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .proxy(proxy)
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(8))
            .pool_idle_timeout(Duration::from_secs(40))
            .pool_max_idle_per_host(2)
            .build()
            .map_err(|_| ())?;
        Ok(Some(Arc::new(Self {
            url,
            client,
            failed: AtomicBool::new(false),
            available: Semaphore::new(32),
        })))
    }

    pub(crate) fn is_bootstrap(&self, name: &str) -> bool {
        self.url.host_str().is_some_and(|host| {
            host.trim_end_matches('.')
                .eq_ignore_ascii_case(name.trim_end_matches('.'))
        })
    }

    pub(crate) fn refused(&self, query: &[u8]) -> Option<Vec<u8>> {
        let end = question_end(query)?;
        self.failed.store(true, Ordering::Relaxed);
        Some(failed_reply(query, end))
    }

    pub(crate) fn take_failure(&self) -> bool {
        self.failed.swap(false, Ordering::Relaxed)
    }

    pub(crate) async fn query(&self, query: &[u8]) -> Option<Vec<u8>> {
        let end = question_end(query)?;
        let result = self.send(query, end).await;
        if result.is_some() {
            return result;
        }
        self.refused(query)
    }

    async fn send(&self, query: &[u8], end: usize) -> Option<Vec<u8>> {
        let _permit = self.available.try_acquire().ok()?;
        let mut wire = query.to_vec();
        wire[..2].fill(0);
        let mut response = self
            .client
            .post(self.url.clone())
            .header(reqwest::header::ACCEPT, MIME)
            .header(reqwest::header::CONTENT_TYPE, MIME)
            .body(wire)
            .send()
            .await
            .ok()?;
        let mime = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)?
            .to_str()
            .ok()?
            .split(';')
            .next()?
            .trim();
        if response.status() != 200
            || !mime.eq_ignore_ascii_case(MIME)
            || response.content_length().is_some_and(|n| n > MAX as u64)
        {
            return None;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if bytes.len() + chunk.len() > MAX {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        self.accept_reply(query, end, bytes)
    }

    fn accept_reply(&self, query: &[u8], end: usize, bytes: Vec<u8>) -> Option<Vec<u8>> {
        let answer = restore_reply(query, end, bytes)?;
        if matches!(answer[3] & 0x0f, RCODE_SERVFAIL | RCODE_REFUSED) {
            self.failed.store(true, Ordering::Relaxed);
        }
        Some(answer)
    }
}

fn question_end(query: &[u8]) -> Option<usize> {
    if !(17..=MAX).contains(&query.len()) || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
        return None;
    }
    let mut pos = 12;
    loop {
        let len = *query.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len - 12 >= 255 {
            return None;
        }
        pos += len;
    }
    (pos + 4 <= query.len()).then_some(pos + 4)
}

fn restore_reply(query: &[u8], end: usize, mut answer: Vec<u8>) -> Option<Vec<u8>> {
    if answer.len() < end
        || answer[..2] != [0, 0]
        || answer[2] & 0xf8 != 0x80
        || answer[4..6] != [0, 1]
        || !answer[12..end - 4].eq_ignore_ascii_case(&query[12..end - 4])
        || answer[end - 4..end] != query[end - 4..end]
    {
        return None;
    }
    answer[..2].copy_from_slice(&query[..2]);
    Some(answer)
}

fn failed_reply(query: &[u8], end: usize) -> Vec<u8> {
    let mut result = query[..end].to_vec();
    result[2] = 0x80 | (query[2] & 1);
    result[3] = 0x80 | RCODE_SERVFAIL;
    result[6..12].fill(0);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resolver(url: &str, bind: &str) -> Result<Option<Arc<Resolver>>, ()> {
        let mut args = vec![
            "--bind".into(),
            bind.into(),
            "--warped-doh".into(),
            url.into(),
        ];
        let r = Resolver::take_from(&mut args)?;
        assert_eq!(args, ["--bind", bind]);
        Ok(r)
    }

    #[test]
    fn requires_https_through_one_local_listener() {
        for url in [
            "http://example.org/dns-query",
            "https://@example.org/dns-query",
            "https://example.org:/dns-query",
            "https://example.org",
            "https://example.org/with spaces",
            "https://[2001:db8::1]/dns-query",
            "https://example.org/dns-query,1.1.1.1",
            "https://user:abc@example.org/dns-query",
            "https://example.org/dns-query?secret",
            "https://example.org:53/path",
        ] {
            assert!(resolver(url, "127.0.0.1:1080").is_err());
        }
        assert!(resolver("https://example.org/dns-query", "0.0.0.0:1080").is_err());
        let r = resolver("https://example.org/dns-query", "127.0.0.1:1080")
            .unwrap()
            .unwrap();
        assert!(r.is_bootstrap("EXAMPLE.ORG."));
        assert!(!r.is_bootstrap("cdn.example.org"));
        assert!(Resolver::take_from(&mut Vec::new()).unwrap().is_none());
    }

    #[test]
    fn rejects_noncanonical_ipv4_authorities() {
        for host in [
            "010.0.0.1",
            "192.0.002.11",
            "192.0.2.11.",
            "192.523",
            "3221225995",
            "0xC000020B",
            "0xC0.0.2.11",
            "%31%39%32.0.2.11",
            "192.0.2.256",
        ] {
            let raw = format!("https://{host}:8443/dns-query");
            assert!(resolver(&raw, "127.0.0.1:1080").is_err(), "{host}");
        }
        for host in ["192.0.2.11", "DNS10.Example.org", "010.example.org"] {
            let raw = format!("https://{host}:8443/dns-query");
            assert!(resolver(&raw, "127.0.0.1:1080").is_ok(), "{host}");
        }
    }

    #[test]
    fn reports_servfail_and_refused_without_changing_the_reply() {
        let r = resolver("https://example.org/dns-query", "127.0.0.1:1080")
            .unwrap()
            .unwrap();
        let (mut query, _) = crate::dns::build_query("example.org", 1);
        query[..2].copy_from_slice(&[0xab, 0xcd]);
        let end = question_end(&query).unwrap();
        for (rcode, report) in [(0, false), (2, true), (3, false), (5, true)] {
            let mut expected = failed_reply(&query, end);
            expected[3] = 0x80 | rcode;
            let mut wire = expected.clone();
            wire[..2].fill(0);
            assert_eq!(r.accept_reply(&query, end, wire), Some(expected));
            assert_eq!(r.take_failure(), report);
            assert!(!r.take_failure());
        }
    }

    #[test]
    fn validates_type_and_name_and_restores_client_id() {
        let (mut q, _) = crate::dns::build_query("example.org", 28);
        q[..2].copy_from_slice(&[0x34, 0x56]);
        let end = question_end(&q).unwrap();
        let mut answer = failed_reply(&q, end);
        answer[..2].fill(0);
        assert_eq!(restore_reply(&q, end, answer.clone()).unwrap()[..2], q[..2]);
        answer[end - 3] ^= 1;
        assert!(restore_reply(&q, end, answer.clone()).is_none());
        answer[end - 3] ^= 1;
        answer[14] ^= 1;
        assert!(restore_reply(&q, end, answer).is_none());
        for len in 0..end {
            assert!(question_end(&q[..len]).is_none());
        }
        q[12] = 0xc0;
        assert!(question_end(&q).is_none());
    }

    #[tokio::test]
    async fn failed_transport_replies_servfail_and_sets_only_a_status_bit() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let r = resolver("https://example.org/dns-query", &address.to_string())
            .unwrap()
            .unwrap();
        let (q, id) = crate::dns::build_query("example.org", 1);
        let reject = tokio::spawn(async move {
            drop(listener.accept().await.unwrap());
        });
        let a = r.query(&q).await.unwrap();
        reject.await.unwrap();
        assert_eq!(u16::from_be_bytes([a[0], a[1]]), id);
        assert_eq!(a[3] & 15, 2);
        assert!(r.take_failure());
        assert!(!r.take_failure());
    }
}

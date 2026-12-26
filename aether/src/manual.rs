use rand::{Rng, RngExt};
use serde::Deserialize;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

const MAX_COUNT: usize = 128;
const MAX_PACKET: usize = 2048;
const MAX_SIGNATURE: usize = 8192;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Parameters {
    pub(crate) jc: usize,
    pub(crate) jmin: usize,
    pub(crate) jmax: usize,
    pub(crate) signatures: [String; 5],
}

#[derive(Debug)]
pub(crate) struct Manual {
    count: usize,
    sizes: Size,
    signatures: Vec<Vec<Part>>,
    counter: AtomicU32,
}

#[derive(Debug)]
struct Size {
    min: usize,
    max: usize,
}

impl Size {
    fn parse(value: &str) -> Option<Self> {
        let (min, max) = value.split_once('-').unwrap_or((value, value));
        if !min.bytes().chain(max.bytes()).all(|b| b.is_ascii_digit()) {
            return None;
        }
        let min = min.parse().ok()?;
        let max = max.parse().ok()?;
        (min <= max && max <= MAX_PACKET).then_some(Self { min, max })
    }

    fn sample(&self) -> usize {
        rand::rng().random_range(self.min..=self.max)
    }
}

#[derive(Debug)]
enum Part {
    Bytes(Vec<u8>),
    Timestamp,
    Counter,
    Random(Size, &'static [u8]),
}

impl Part {
    fn parse(tag: &str) -> Option<Self> {
        let mut fields = tag.split_ascii_whitespace();
        let name = fields.next()?;
        let value = fields.next();
        if fields.next().is_some() {
            return None;
        }
        match (name, value) {
            ("b", Some(hex)) => {
                let bytes = hex
                    .strip_prefix("0x")
                    .or_else(|| hex.strip_prefix("0X"))
                    .unwrap_or(hex);
                if bytes.is_empty() || bytes.len() > 2 * MAX_PACKET {
                    return None;
                }
                Some(Self::Bytes(hex::decode(bytes).ok()?))
            }
            ("t", None) => Some(Self::Timestamp),
            ("c", None) => Some(Self::Counter),
            ("r", Some(n)) => Some(Self::Random(Size::parse(n)?, b"")),
            ("rd", Some(n)) => Some(Self::Random(Size::parse(n)?, b"0123456789")),
            ("rc", Some(n)) => Some(Self::Random(
                Size::parse(n)?,
                b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            )),
            ("d" | "ds", None) => Some(Self::Bytes(Vec::new())),
            ("dz", Some(n)) if !n.contains('-') => Some(Self::Bytes(vec![0; Size::parse(n)?.max])),
            _ => None,
        }
    }

    fn max_len(&self) -> usize {
        match self {
            Self::Bytes(bytes) => bytes.len(),
            Self::Timestamp | Self::Counter => 4,
            Self::Random(size, _) => size.max,
        }
    }

    fn append(&self, output: &mut Vec<u8>, counter: &AtomicU32) {
        match self {
            Self::Bytes(bytes) => output.extend_from_slice(bytes),
            Self::Timestamp => {
                let time = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32;
                output.extend_from_slice(&time.to_be_bytes());
            }
            Self::Counter => {
                output.extend_from_slice(&counter.fetch_add(1, Ordering::Relaxed).to_be_bytes());
            }
            Self::Random(size, alphabet) => {
                let start = output.len();
                output.resize(start + size.sample(), 0);
                let mut rng = rand::rng();
                if alphabet.is_empty() {
                    rng.fill_bytes(&mut output[start..]);
                } else {
                    for byte in &mut output[start..] {
                        *byte = alphabet[rng.random_range(0..alphabet.len())];
                    }
                }
            }
        }
    }
}

impl Manual {
    pub(crate) fn compile(parameters: Parameters) -> Option<Self> {
        let Parameters {
            jc,
            jmin,
            jmax,
            signatures,
        } = parameters;
        if jc > MAX_COUNT || jmin > jmax || jmax > MAX_PACKET {
            return None;
        }
        let mut packets = Vec::new();
        for spec in signatures {
            if !spec.is_ascii() || spec.len() > MAX_SIGNATURE {
                return None;
            }
            let mut remaining = spec.trim();
            let mut packet = Vec::new();
            let mut size = 0;
            while !remaining.is_empty() {
                let (tag, tail) = remaining.strip_prefix('<')?.split_once('>')?;
                let part = Part::parse(tag)?;
                size += part.max_len();
                if size > MAX_PACKET {
                    return None;
                }
                packet.push(part);
                remaining = tail.trim_start();
            }
            if !packet.is_empty() {
                packets.push(packet);
            }
        }
        Some(Self {
            count: jc,
            sizes: Size {
                min: jmin,
                max: jmax,
            },
            signatures: packets,
            counter: AtomicU32::new(1),
        })
    }

    pub(crate) async fn send(&self, sock: &UdpSocket) -> std::io::Result<()> {
        let mut packet = Vec::new();
        for signature in &self.signatures {
            packet.clear();
            for field in signature {
                field.append(&mut packet, &self.counter);
            }
            sock.send(&packet).await?;
        }
        for _ in 0..self.count {
            packet.resize(self.sizes.sample(), 0);
            rand::rng().fill_bytes(&mut packet);
            sock.send(&packet).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{timeout, Duration};

    fn parameters() -> Parameters {
        Parameters {
            jc: 2,
            jmin: 17,
            jmax: 17,
            signatures: [
                "<b 0x01ab>".into(),
                String::new(),
                "<rd 2><rc 8>".into(),
                "<c><dz 2>".into(),
                "<b ffa0><b 70>".into(),
            ],
        }
    }

    #[test]
    fn rejects_invalid_input_before_network_use() {
        for spec in [
            "non-tag",
            "<b 0x>",
            "<b 0>",
            "<b fa>garbage",
            "<r 3-2>",
            "<r 2048><t>",
            "<unknown>",
            "<b 00",
            "<rd -1>",
            "<dz 1-3>",
            "<r 999999999999999999999999>",
        ] {
            let mut p = parameters();
            p.signatures[1] = spec.into();
            assert!(Manual::compile(p).is_none(), "{spec}");
        }
        assert!(Manual::compile(Parameters {
            jc: 129,
            ..parameters()
        })
        .is_none());
        assert!(Manual::compile(Parameters {
            jmin: 18,
            ..parameters()
        })
        .is_none());
        assert!(Manual::compile(Parameters {
            jmax: 2049,
            ..parameters()
        })
        .is_none());
    }

    #[tokio::test]
    async fn signatures_precede_exact_junk_count_on_each_trial() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tx.connect(rx.local_addr().unwrap()).await.unwrap();
        let profile = Manual::compile(parameters()).unwrap();
        let mut packet = [0; 256];
        for trial in 1..=2 {
            profile.send(&tx).await.unwrap();
            for index in 0..6 {
                let len = timeout(Duration::from_secs(1), rx.recv(&mut packet))
                    .await
                    .unwrap()
                    .unwrap();
                let data = &packet[..len];
                match index {
                    0 => assert_eq!(data, [1, 171]),
                    1 => {
                        assert_eq!(len, 10);
                        assert!(data[..2].iter().all(u8::is_ascii_digit));
                        assert!(data[2..].iter().all(u8::is_ascii_alphabetic));
                    }
                    2 => assert_eq!(data, [0, 0, 0, trial, 0, 0]),
                    3 => assert_eq!(data, [255, 160, 112]),
                    _ => assert_eq!(len, 17),
                }
            }
            assert!(rx.try_recv(&mut packet).is_err());
        }
    }
}

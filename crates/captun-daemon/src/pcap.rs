//! A file for Wireshark (classic pcap) of recorded connections' openings.
//! Captun relays connections rather than capturing packets, so each one is
//! rebuilt as the packets that would have carried it: the device's TCP
//! handshake with the destination, then the bytes it opened with (an HTTPS
//! ClientHello, an HTTP request head), and the refusal when it was refused
//! out loud. Enough for Wireshark to take the opening apart; the device's
//! port is made up, and so is an address the device did not give (it named
//! the website to a proxy instead).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Packets are IP packets with no link layer in front (LINKTYPE_RAW).
const LINKTYPE_RAW: u32 = 101;
/// The most bytes of one packet the file says it may hold.
const SNAPLEN: u32 = 65_535;
/// Payload per packet, as on an Ethernet link.
const MSS_V4: usize = 1460;
const MSS_V6: usize = 1440;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
/// Where a destination given by name is put, from the ranges kept for
/// documentation (RFC 5737, RFC 3849): never a real host.
const NAMED_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const NAMED_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
/// Where a device is put when its address is not of the destination's kind.
const DEVICE_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const DEVICE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

/// One connection's opening, as the file shows it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Opening<'a> {
    /// Tells connections apart: their made-up ports and sequence numbers.
    pub(crate) id: u64,
    /// When it was opened (ms since the epoch), and how long reaching the
    /// destination took.
    pub(crate) at_ms: u64,
    pub(crate) dial_ms: Option<u32>,
    pub(crate) device: IpAddr,
    /// The destination's address; `None` when the device gave a name.
    pub(crate) destination: Option<IpAddr>,
    pub(crate) port: u16,
    pub(crate) bytes: &'a [u8],
    /// It was refused out loud (a reset follows the opening).
    pub(crate) reset: bool,
}

/// The file being written.
pub(crate) struct Pcap {
    data: Vec<u8>,
    /// The next IPv4 packet's identification.
    ident: u16,
}

impl Pcap {
    pub(crate) fn new() -> Self {
        let mut data = Vec::with_capacity(64 * 1024);
        data.extend_from_slice(&0xa1b2_c3d4_u32.to_le_bytes());
        data.extend_from_slice(&2u16.to_le_bytes());
        data.extend_from_slice(&4u16.to_le_bytes());
        data.extend_from_slice(&0i32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&SNAPLEN.to_le_bytes());
        data.extend_from_slice(&LINKTYPE_RAW.to_le_bytes());
        Self { data, ident: 1 }
    }

    /// What the file takes so far.
    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    /// What `opening` adds to the file, about: its packets' headers and its
    /// bytes.
    pub(crate) fn cost(opening: &Opening<'_>) -> usize {
        const PER_PACKET: usize = 16 + 40 + 20;
        PER_PACKET * (5 + opening.bytes.len() / MSS_V6) + opening.bytes.len()
    }

    /// Adds the packets of one connection's opening.
    pub(crate) fn add(&mut self, opening: &Opening<'_>) {
        let (device, server) = addresses(opening.device, opening.destination);
        let ends = Ends { device, server, device_port: made_up_port(opening.id), server_port: opening.port };
        let mss = if server.is_ipv4() { MSS_V4 } else { MSS_V6 };
        // Sequence numbers made up from the id, as a system picks them.
        let client_isn = (opening.id as u32).wrapping_mul(2_654_435_761);
        let server_isn = client_isn.rotate_left(16) ^ 0x5a5a_5a5a;
        let start = opening.at_ms.saturating_mul(1000);
        let answered = start + u64::from(opening.dial_ms.unwrap_or(0)).saturating_mul(1000);
        let mut at = answered;
        let mut next = |gap: u64| {
            at += gap;
            at
        };
        self.packet(start, &ends, true, client_isn, 0, SYN, &[]);
        self.packet(answered.max(start + 1), &ends, false, server_isn, client_isn.wrapping_add(1), SYN | ACK, &[]);
        let mut seq = client_isn.wrapping_add(1);
        let ack = server_isn.wrapping_add(1);
        self.packet(next(2), &ends, true, seq, ack, ACK, &[]);
        for chunk in opening.bytes.chunks(mss) {
            self.packet(next(1), &ends, true, seq, ack, PSH | ACK, chunk);
            seq = seq.wrapping_add(chunk.len() as u32);
        }
        if opening.reset {
            self.packet(next(1), &ends, false, ack, seq, RST | ACK, &[]);
        }
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.data
    }

    /// Writes one TCP packet, `from_device` or to it, at `at_us`
    /// (microseconds since the epoch).
    #[allow(clippy::too_many_arguments)]
    fn packet(&mut self, at_us: u64, ends: &Ends, from_device: bool, seq: u32, ack: u32, flags: u8, payload: &[u8]) {
        let (src, dst, src_port, dst_port) = if from_device {
            (ends.device, ends.server, ends.device_port, ends.server_port)
        } else {
            (ends.server, ends.device, ends.server_port, ends.device_port)
        };
        let mut tcp = Vec::with_capacity(20 + payload.len());
        tcp.extend_from_slice(&src_port.to_be_bytes());
        tcp.extend_from_slice(&dst_port.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&ack.to_be_bytes());
        tcp.push(5 << 4);
        tcp.push(flags);
        tcp.extend_from_slice(&65_535u16.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0]);
        tcp.extend_from_slice(payload);
        let checksum = tcp_checksum(src, dst, &tcp);
        tcp[16..18].copy_from_slice(&checksum.to_be_bytes());

        let mut ip = Vec::with_capacity(40 + tcp.len());
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let total = (20 + tcp.len()) as u16;
                ip.extend_from_slice(&[0x45, 0]);
                ip.extend_from_slice(&total.to_be_bytes());
                ip.extend_from_slice(&self.ident.to_be_bytes());
                self.ident = self.ident.wrapping_add(1);
                // Don't fragment; time to live 64; TCP.
                ip.extend_from_slice(&[0x40, 0, 64, 6, 0, 0]);
                ip.extend_from_slice(&src.octets());
                ip.extend_from_slice(&dst.octets());
                let checksum = fold(sum(&ip, 0));
                ip[10..12].copy_from_slice(&checksum.to_be_bytes());
            }
            (src, dst) => {
                ip.extend_from_slice(&[0x60, 0, 0, 0]);
                ip.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
                // TCP; hop limit 64.
                ip.extend_from_slice(&[6, 64]);
                ip.extend_from_slice(&v6(src).octets());
                ip.extend_from_slice(&v6(dst).octets());
            }
        }
        ip.extend_from_slice(&tcp);

        let len = ip.len() as u32;
        self.data.extend_from_slice(&((at_us / 1_000_000) as u32).to_le_bytes());
        self.data.extend_from_slice(&((at_us % 1_000_000) as u32).to_le_bytes());
        self.data.extend_from_slice(&len.to_le_bytes());
        self.data.extend_from_slice(&len.to_le_bytes());
        self.data.extend_from_slice(&ip);
    }
}

/// The two ends of a connection as the file shows it.
struct Ends {
    device: IpAddr,
    server: IpAddr,
    device_port: u16,
    server_port: u16,
}

/// The device's and the destination's addresses, of one kind: a named
/// destination, or a device address of the other kind, is put at an
/// address kept for documentation.
fn addresses(device: IpAddr, destination: Option<IpAddr>) -> (IpAddr, IpAddr) {
    let device = device.to_canonical();
    let server = destination.map(|ip| ip.to_canonical()).unwrap_or(match device {
        IpAddr::V4(_) => IpAddr::V4(NAMED_V4),
        IpAddr::V6(_) => IpAddr::V6(NAMED_V6),
    });
    match (device, server) {
        (IpAddr::V4(_), IpAddr::V6(_)) => (IpAddr::V6(DEVICE_V6), server),
        (IpAddr::V6(_), IpAddr::V4(_)) => (IpAddr::V4(DEVICE_V4), server),
        _ => (device, server),
    }
}

fn v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V6(ip) => ip,
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
    }
}

/// A port from the range systems pick theirs from.
fn made_up_port(id: u64) -> u16 {
    49_152 + (id % 16_384) as u16
}

/// The TCP checksum of `segment` (its own checksum field zero) between
/// `src` and `dst`.
fn tcp_checksum(src: IpAddr, dst: IpAddr, segment: &[u8]) -> u16 {
    let mut acc = 0;
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            acc = sum(&src.octets(), acc);
            acc = sum(&dst.octets(), acc);
            acc = sum(&[0, 6], acc);
            acc = sum(&(segment.len() as u16).to_be_bytes(), acc);
        }
        (src, dst) => {
            acc = sum(&v6(src).octets(), acc);
            acc = sum(&v6(dst).octets(), acc);
            acc = sum(&(segment.len() as u32).to_be_bytes(), acc);
            acc = sum(&[0, 0, 0, 6], acc);
        }
    }
    fold(sum(segment, acc))
}

/// Adds `data` to a ones' complement sum, as 16-bit words (an odd last byte
/// padded with zero).
fn sum(data: &[u8], acc: u64) -> u64 {
    data.chunks(2).fold(acc, |acc, word| acc + u64::from(u16::from_be_bytes([word[0], word.get(1).copied().unwrap_or(0)])))
}

fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The packets of a file: (seconds, microseconds, packet).
    fn packets(file: &[u8]) -> Vec<(u32, u32, &[u8])> {
        assert_eq!(&file[..4], &0xa1b2_c3d4_u32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(file[20..24].try_into().unwrap()), LINKTYPE_RAW);
        let mut out = Vec::new();
        let mut at = 24;
        while at < file.len() {
            let word = |i: usize| u32::from_le_bytes(file[at + i..at + i + 4].try_into().unwrap());
            let (secs, micros, len) = (word(0), word(4), word(8) as usize);
            assert_eq!(word(12) as usize, len);
            out.push((secs, micros, &file[at + 16..at + 16 + len]));
            at += 16 + len;
        }
        assert_eq!(at, file.len());
        out
    }

    /// The TCP part of an IP packet, checking the IP header and the TCP
    /// checksum on the way.
    fn tcp(packet: &[u8]) -> (IpAddr, IpAddr, &[u8]) {
        let (src, dst, segment) = match packet[0] >> 4 {
            4 => {
                assert_eq!(fold(sum(&packet[..20], 0)), 0, "IPv4 header checksum");
                assert_eq!(usize::from(u16::from_be_bytes([packet[2], packet[3]])), packet.len());
                let src = IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).unwrap());
                let dst = IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).unwrap());
                (src, dst, &packet[20..])
            }
            6 => {
                assert_eq!(usize::from(u16::from_be_bytes([packet[4], packet[5]])), packet.len() - 40);
                let src = IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
                let dst = IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
                (src, dst, &packet[40..])
            }
            v => panic!("IP version {v}"),
        };
        let mut zeroed = segment.to_vec();
        let written = u16::from_be_bytes([zeroed[16], zeroed[17]]);
        zeroed[16..18].fill(0);
        assert_eq!(tcp_checksum(src, dst, &zeroed), written, "TCP checksum");
        (src, dst, segment)
    }

    fn opening(bytes: &[u8]) -> Opening<'_> {
        Opening {
            id: 7,
            at_ms: 1_763_200_000_123,
            dial_ms: Some(40),
            device: "192.168.137.20".parse().unwrap(),
            destination: Some("93.184.215.14".parse().unwrap()),
            port: 443,
            bytes,
            reset: false,
        }
    }

    #[test]
    fn an_opening_is_a_handshake_then_its_bytes() {
        let hello = captun_sniff::test_support::client_hello_record(Some("example.org"), &["h2"]);
        let mut file = Pcap::new();
        file.add(&opening(&hello));
        let file = file.finish();
        let packets = packets(&file);
        assert_eq!(packets.len(), 4, "SYN, SYN-ACK, ACK and one packet of data");
        let flags: Vec<u8> = packets.iter().map(|(_, _, p)| tcp(p).2[13]).collect();
        assert_eq!(flags, [SYN, SYN | ACK, ACK, PSH | ACK]);
        let (src, dst, segment) = tcp(packets[3].2);
        assert_eq!((src.to_string(), dst.to_string()), ("192.168.137.20".to_owned(), "93.184.215.14".to_owned()));
        assert_eq!(u16::from_be_bytes([segment[2], segment[3]]), 443);
        assert_eq!(&segment[20..], &hello[..]);
        // In time order: opened, answered after the 40 ms it took.
        assert_eq!((packets[0].0, packets[0].1), (1_763_200_000, 123_000));
        assert_eq!((packets[1].0, packets[1].1), (1_763_200_000, 163_000));
        // The data's sequence number follows the handshake's.
        let seq = |p: &[u8]| u32::from_be_bytes(tcp(p).2[4..8].try_into().unwrap());
        assert_eq!(seq(packets[3].2), seq(packets[0].2).wrapping_add(1));
    }

    #[test]
    fn a_long_opening_is_split_and_a_refusal_resets() {
        let bytes = vec![b'x'; 3000];
        let mut refused = opening(&bytes);
        refused.reset = true;
        refused.destination = None;
        refused.device = "fe80::1".parse().unwrap();
        let mut file = Pcap::new();
        file.add(&refused);
        assert!(file.len() <= 24 + Pcap::cost(&refused), "{} > {}", file.len(), Pcap::cost(&refused));
        let file = file.finish();
        let packets = packets(&file);
        let segments: Vec<&[u8]> = packets.iter().map(|(_, _, p)| tcp(p).2).collect();
        assert_eq!(segments.len(), 3 + 3 + 1, "handshake, 3000 bytes in three, the reset");
        let data: Vec<u8> = segments[3..6].iter().flat_map(|s| s[20..].iter().copied()).collect();
        assert_eq!(data, bytes);
        assert_eq!(segments[6][13], RST | ACK);
        // A destination given by name is put at an address for documentation.
        let (_, dst, _) = tcp(packets[0].2);
        assert_eq!(dst, IpAddr::V6(NAMED_V6));
    }

    #[test]
    fn addresses_are_of_one_kind() {
        let v4: IpAddr = "10.0.0.2".parse().unwrap();
        let v6: IpAddr = "2001:db8::99".parse().unwrap();
        assert_eq!(addresses(v4, Some(v6)), (IpAddr::V6(DEVICE_V6), v6));
        assert_eq!(addresses(v6, Some(v4)), (IpAddr::V4(DEVICE_V4), v4));
        assert_eq!(addresses(v4, None), (v4, IpAddr::V4(NAMED_V4)));
        let mapped: IpAddr = "::ffff:10.0.0.2".parse().unwrap();
        assert_eq!(addresses(mapped, Some(v4)), (v4, v4));
    }
}

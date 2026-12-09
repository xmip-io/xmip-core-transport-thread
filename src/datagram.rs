//! The IPv6 datagram a Thread node sends: a forty-byte header, a UDP header
//! with its checksum over the pseudo-header, and the payload — and how the
//! datagram is cut into 6LoWPAN fragments and put back together by tag.

use std::net::Ipv6Addr;

use net::ceiling;
use net::ieee802154::MAX_PAYLOAD;
use transport::error::{Result, protocol_error};

use crate::lowpan::{Lowpan, MAX_DATAGRAM};

/// The IPv6 header.
const IPV6_HEADER: usize = 40;
/// The IPv6 header before its addresses: version, traffic class, flow
/// label, payload length, next header and hop limit.
const IPV6_FIELDS: usize = 8;
/// One IPv6 address.
const ADDRESS: usize = 16;
/// The UDP header.
const UDP_HEADER: usize = 8;
/// What a whole datagram carries: the size field is eleven bits and the two
/// headers take forty-eight.
pub const MAX_UDP_PAYLOAD: usize = MAX_DATAGRAM - IPV6_HEADER - UDP_HEADER;
/// What a first fragment carries: the frame less four of FRAG1 header and
/// the dispatch, rounded down to eight-byte units so the offsets that follow
/// are whole.
const FRAG1_BYTES: usize = (MAX_PAYLOAD - 5) / 8 * 8;
/// What a later fragment carries: the frame less five of FRAGN header.
const FRAGN_BYTES: usize = (MAX_PAYLOAD - 5) / 8 * 8;

const NEXT_HEADER_UDP: u8 = 17;

/// One UDP datagram between two addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    pub source: Ipv6Addr,
    pub destination: Ipv6Addr,
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: Vec<u8>,
}

impl Datagram {
    /// The mesh-local address Thread derives from a short address: the
    /// interface identifier `0000:00ff:fe00:<rloc16>` on the mesh prefix.
    #[must_use]
    pub const fn address_of(rloc16: u16) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0x00ff, 0xfe00, rloc16)
    }

    /// The datagram as IPv6 carries it, checksum computed.
    ///
    /// # Errors
    /// More payload than [`MAX_UDP_PAYLOAD`].
    pub fn encode(&self) -> Result<Vec<u8>> {
        encoded(
            &self.source,
            &self.destination,
            [self.source_port, self.destination_port],
            &self.payload,
        )
    }

    /// The datagram `bytes` carry, checksum checked.
    ///
    /// # Errors
    /// Not IPv6 over UDP, a length the bytes do not match, or a checksum
    /// that does not check.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let cut = || protocol_error("a datagram cut off inside its IPv6 header");
        let (&[version, _, _, _, length_high, length_low, next_header, _], after) =
            bytes.split_first_chunk::<IPV6_FIELDS>().ok_or_else(cut)?;
        let (source, after) = after.split_first_chunk::<ADDRESS>().ok_or_else(cut)?;
        let (destination, udp) = after.split_first_chunk::<ADDRESS>().ok_or_else(cut)?;
        if version >> 4 != 6 || next_header != NEXT_HEADER_UDP {
            return Err(protocol_error("not IPv6 carrying UDP"));
        }
        let mismatched = || protocol_error("a length the datagram does not match");
        if udp.len() != usize::from(u16::from_be_bytes([length_high, length_low])) {
            return Err(mismatched());
        }
        let (header, payload) = udp
            .split_first_chunk::<UDP_HEADER>()
            .ok_or_else(mismatched)?;
        let &[
            source_high,
            source_low,
            destination_high,
            destination_low,
            high,
            low,
            _,
            _,
        ] = header;
        if [high, low] != [length_high, length_low] {
            return Err(protocol_error("a UDP length that disagrees with IPv6"));
        }
        let (source, destination) = (Ipv6Addr::from(*source), Ipv6Addr::from(*destination));
        if checksum(&source, &destination, *header, payload) != 0 {
            return Err(protocol_error("a checksum that does not check"));
        }
        Ok(Self {
            source,
            destination,
            source_port: u16::from_be_bytes([source_high, source_low]),
            destination_port: u16::from_be_bytes([destination_high, destination_low]),
            payload: payload.to_vec(),
        })
    }
}

/// A datagram from `source` to `destination` between `ports`, the source's
/// first, carrying `payload`: what [`Datagram::encode`] writes, of a payload
/// borrowed where it is sent rather than held by a [`Datagram`].
///
/// # Errors
/// More payload than [`MAX_UDP_PAYLOAD`].
pub fn encoded(
    source: &Ipv6Addr,
    destination: &Ipv6Addr,
    ports: [u16; 2],
    payload: &[u8],
) -> Result<Vec<u8>> {
    ceiling::within(
        payload.len(),
        MAX_UDP_PAYLOAD,
        "one 6LoWPAN datagram carries",
    )?;
    let [length_high, length_low] = UDP_HEADER
        .checked_add(payload.len())
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| protocol_error("a UDP length over sixteen bits"))?
        .to_be_bytes();
    let [source_port, destination_port] = ports;
    let [source_high, source_low] = source_port.to_be_bytes();
    let [destination_high, destination_low] = destination_port.to_be_bytes();
    let mut udp = [
        source_high,
        source_low,
        destination_high,
        destination_low,
        length_high,
        length_low,
        0,
        0,
    ];
    // A computed zero travels as all ones: zero on the wire means none.
    let check = match checksum(source, destination, udp, payload) {
        0 => 0xffff,
        check => check,
    };
    [udp[6], udp[7]] = check.to_be_bytes();
    let ip = [0x60, 0, 0, 0, length_high, length_low, NEXT_HEADER_UDP, 64];
    Ok([
        &ip[..],
        &source.octets(),
        &destination.octets(),
        &udp,
        payload,
    ]
    .concat())
}

/// The Internet checksum of a UDP `header` and its `payload` under the IPv6
/// pseudo-header: the ones' complement of the ones' complement sum. The
/// pseudo-header's length is the UDP header's own, as RFC 8200 section 8.1
/// has it for a protocol that carries its length. With the checksum field
/// filled in, a correct datagram comes to zero.
#[must_use]
pub fn checksum(
    source: &Ipv6Addr,
    destination: &Ipv6Addr,
    header: [u8; UDP_HEADER],
    payload: &[u8],
) -> u16 {
    let [.., length_high, length_low, _, _] = header;
    let (source, destination) = (source.octets(), destination.octets());
    let pseudo = [0, 0, length_high, length_low, 0, 0, 0, NEXT_HEADER_UDP];
    let parts: [&[u8]; 5] = [&source, &destination, &pseudo, &header, payload];
    // Every part but the last is whole sixteen-bit words; the last is
    // padded with a zero where it is odd.
    let words = parts.iter().flat_map(|part| {
        let (words, odd) = part.as_chunks::<2>();
        let padded = odd.first().map(|&byte| [byte, 0]);
        words.iter().copied().chain(padded).map(u16::from_be_bytes)
    });
    // A carry out of the top comes back in at the bottom: after a carry
    // the sum is at most 0xfffe, so taking it in wraps nothing.
    let sum = words.fold(0u16, |sum, word| {
        let (sum, carried) = sum.overflowing_add(word);
        sum.wrapping_add(u16::from(carried))
    });
    !sum
}

/// `datagram` as the 6LoWPAN payloads that carry it under `tag`, each a view
/// of its bytes: whole where it fits, else a FRAG1 and the FRAGNs after it.
///
/// # Errors
/// A datagram over [`MAX_DATAGRAM`].
pub fn fragments(datagram: &[u8], tag: u16) -> Result<Vec<Lowpan<'_>>> {
    let size = u16::try_from(datagram.len())
        .ok()
        .filter(|&size| usize::from(size) <= MAX_DATAGRAM)
        .ok_or_else(|| protocol_error("a datagram over what eleven bits size"))?;
    let (first, rest) = match datagram.split_at_checked(FRAG1_BYTES) {
        Some(split) if datagram.len() >= MAX_PAYLOAD => split,
        _ => return Ok(vec![Lowpan::Ipv6(datagram)]),
    };
    let mut out = Vec::with_capacity(rest.len().div_ceil(FRAGN_BYTES).saturating_add(1));
    out.push(Lowpan::Frag1 {
        size,
        tag,
        bytes: first,
    });
    let mut at = FRAG1_BYTES;
    for bytes in rest.chunks(FRAGN_BYTES) {
        // In eight-byte units: 2047 bytes are at most 255 of them.
        let offset = u8::try_from(at / 8)
            .map_err(|e| protocol_error(format!("a fragment offset over eight bits: {e}")))?;
        out.push(Lowpan::FragN {
            size,
            tag,
            offset,
            bytes,
        });
        at = at
            .checked_add(FRAGN_BYTES)
            .ok_or_else(|| protocol_error("a fragment offset past what a datagram holds"))?;
    }
    Ok(out)
}

/// One datagram being put back together from its fragments.
#[derive(Debug, Default)]
pub struct Reassembly {
    tag: Option<u16>,
    bytes: Vec<u8>,
    filled: usize,
}

impl Reassembly {
    /// One 6LoWPAN payload; the datagram when this completes it.
    ///
    /// # Errors
    /// A later fragment before a first, a fragment under another tag, a
    /// fragment past the size, or more bytes than the size.
    pub fn take(&mut self, lowpan: Lowpan<'_>) -> Result<Option<Vec<u8>>> {
        match lowpan {
            Lowpan::Ipv6(bytes) => Ok(Some(bytes.to_vec())),
            Lowpan::Frag1 { size, tag, bytes } => {
                *self = Self {
                    tag: Some(tag),
                    bytes: vec![0; usize::from(size)],
                    filled: 0,
                };
                self.place(0, bytes)
            }
            Lowpan::FragN {
                tag, offset, bytes, ..
            } => {
                if self.tag != Some(tag) {
                    return Err(protocol_error(
                        "a fragment of a datagram that did not start",
                    ));
                }
                self.place(usize::from(offset) * 8, bytes)
            }
        }
    }

    fn place(&mut self, at: usize, bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        let past = || protocol_error("a fragment past the datagram's size");
        let end = at.checked_add(bytes.len()).ok_or_else(past)?;
        let slot = self.bytes.get_mut(at..end).ok_or_else(past)?;
        slot.copy_from_slice(bytes);
        self.filled = self
            .filled
            .checked_add(bytes.len())
            .ok_or_else(|| protocol_error("more fragment than datagram"))?;
        if self.filled > self.bytes.len() {
            return Err(protocol_error("more fragment than datagram"));
        }
        if self.filled == self.bytes.len() {
            self.tag = None;
            return Ok(Some(std::mem::take(&mut self.bytes)));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    fn datagram(payload: &[u8]) -> Datagram {
        Datagram {
            source: Datagram::address_of(0x1a2b),
            destination: Datagram::address_of(0x0000),
            source_port: 49152,
            destination_port: 5683,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn a_datagram_carries_its_checksum_and_reads_back() {
        let sent = datagram(b"hello");
        let bytes = sent.encode().expect("encode");
        assert_eq!(bytes.len(), 48 + 5);
        assert_eq!(bytes[0], 0x60);
        assert_eq!(&bytes[4..8], &[0, 13, 17, 64]);
        assert_eq!(&bytes[40..46], &[0xc0, 0x00, 0x16, 0x33, 0, 13]);
        assert_eq!(Datagram::decode(&bytes).expect("decode"), sent);
        let mut bad = bytes.clone();
        bad[50] ^= 1;
        assert_matches!(Datagram::decode(&bad), Err(_), "checksum");
        assert_matches!(Datagram::decode(&bytes[..52]), Err(_), "length");
        let mut tcp = bytes.clone();
        tcp[6] = 6;
        assert_matches!(Datagram::decode(&tcp), Err(_), "not UDP");
        assert_matches!(Datagram::decode(&bytes[..30]), Err(_), "cut off");
        assert_matches!(datagram(&[0; MAX_UDP_PAYLOAD + 1]).encode(), Err(_));
        assert_matches!(datagram(&[0; MAX_UDP_PAYLOAD]).encode(), Ok(_));
        assert_eq!(
            Datagram::address_of(0x1a2b).to_string(),
            "fd00::ff:fe00:1a2b"
        );
    }

    #[test]
    fn a_long_datagram_is_fragments_that_come_back_together() {
        let payload = transport::payload::patterned(600);
        let bytes = datagram(&payload).encode().expect("encode");
        let fragments = fragments(&bytes, 0x0042).expect("fragments");
        assert_eq!(fragments.len(), 7, "648 bytes: 104 and six of up to 104");
        assert_matches!(fragments[0], Lowpan::Frag1 { size: 648, .. });
        assert_matches!(fragments[1], Lowpan::FragN { offset: 13, .. });
        for fragment in &fragments {
            assert!(fragment.encode().len() <= MAX_PAYLOAD);
        }
        let mut reassembly = Reassembly::default();
        let mut whole = None;
        for fragment in fragments {
            assert_matches!(whole, None, "not complete before the last");
            whole = reassembly.take(fragment).expect("fragment");
        }
        assert_eq!(whole, Some(bytes));
        let short = super::fragments(&[6; 100], 1).expect("whole");
        assert_eq!(short, vec![Lowpan::Ipv6(&[6; 100])]);
        assert_matches!(super::fragments(&[0; MAX_DATAGRAM + 1], 1), Err(_));
    }

    #[test]
    fn a_fragment_out_of_place_is_refused() {
        let mut reassembly = Reassembly::default();
        let stray = Lowpan::FragN {
            size: 200,
            tag: 1,
            offset: 13,
            bytes: &[0; 8],
        };
        assert_matches!(reassembly.take(stray), Err(_), "no first");
        let first = Lowpan::Frag1 {
            size: 200,
            tag: 2,
            bytes: &[0; 104],
        };
        assert_matches!(reassembly.take(first), Ok(None), "first");
        assert_matches!(reassembly.take(stray), Err(_), "another tag");
        let beyond = Lowpan::FragN {
            size: 200,
            tag: 2,
            offset: 25,
            bytes: &[0; 8],
        };
        assert_matches!(reassembly.take(beyond), Err(_), "past the size");
        let last = Lowpan::FragN {
            size: 200,
            tag: 2,
            offset: 13,
            bytes: &[1; 96],
        };
        let whole = reassembly.take(last).expect("last").expect("complete");
        assert_eq!(whole.len(), 200);
        assert_eq!(whole[104], 1);
    }
}

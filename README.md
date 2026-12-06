# xmip-core-transport-thread

Thread transport: IPv6 and the User Datagram Protocol (UDP) over an IEEE 802.15.4 radio with 6LoWPAN, IPv6 over Low-Power Wireless Personal Area Networks. One UDP datagram is one Stream, whole in one frame or in `FRAG1` and `FRAGN` fragments put back together by datagram tag. A Receive Location is a node taking the datagrams sent to its port; a Send Location sends each Message as one datagram to a node's mesh-local address and port. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## The radio

The radio is the transport capability's `ieee802154::Radio`, and a frame's
medium access control (MAC) header and check sequence are the radio's: this
crate hands it the
6LoWPAN headers and the datagram (`src/lowpan.rs`), to the next hop's short
address, and takes them back with the short address that sent them
(ADR-0051, amendment 2026-11-27). A Location's address names the radio:

- **an interface of Linux's kernel**, `thread://wpan0`, an `AF_IEEE802154`
  datagram socket bound to the interface's own personal area network (PAN)
  and short address
  (`net::ieee802154::Interface`), which a user opens with no capability.
  The Location's `rloc16` must be the interface's short address, since the
  kernel's MAC sends from it; another is refused, naming both. Elsewhere,
  and on a Linux whose kernel carries no 802.15.4 sockets, it is refused in
  words, so `xmip-service` links Thread on Linux alone;
- **`loopback`**, the receiving node in process, the leader putting each
  datagram back together, which every test and the System Tests drive.

A node listens on port 5683. A Send Location's address may name where it sends after the radio, as a target does, `thread://wpan0/[fd00::ff:fe00:2]:5683`; where it names none, it sends to the leader, short address `0x0000`, on port 5683. Each frame goes to the next hop's short address: the one a mesh-local address names, or the leader for an address off the mesh. An arrival's origin names the radio and the sender, `thread://wpan0/[fd00::ff:fe00:1a2b]:5683`. A datagram carries at most 1,999 bytes, what 6LoWPAN's eleven-bit size leaves after the IPv6 and UDP headers. Thread is proven through a node on Linux's two virtual radios, `mac802154_hwsim`'s `wpan0` and `wpan1`, by the estate's service test (`aired.rs`).

## Acknowledgement

Acceptance is at-most-once here. A UDP datagram over Thread has no reply: the
sender's last fragment leaves with nobody waiting on an answer, so nobody is
left to tell how the receive cycle ended. Each datagram arrives whole, its
6LoWPAN fragments put back together.

## Security

- **The wire.** In the clear, both ways: 802.15.4 frames with no security header, since the crate holds no key and the kernel's MAC sends what it is handed.
- **What it presents.** Nothing: the crate declares no frame (`Configured::FRAMES`), and a Thread Location naming a `secret` is refused as its node starts. An arrival names its sender's mesh-local address and port.
- **Not spoken yet** (open problems 278 and 232): 802.15.4 frame security, which a Thread device requires.

## The declaration

`src/declaration.rs` declares `rloc16` and `timeout` and the scheme `thread`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The wait `timeout` defaults to, `TIMEOUT`, is there too, and the code reads it from there.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `rloc16` | both | required | this node's short address; on an interface, the interface's |
| `timeout` | receive | 5 seconds | the wait for a datagram and for each fragment |

## Not built yet

A device of another maker is not reached (open problem 232):

- 6LoWPAN header compression (RFC 6282), which Thread devices send: a frame with its dispatch is refused, and only the uncompressed IPv6 dispatch of RFC 4944 is carried.
- Mesh Link Establishment and commissioning, by which a device joins a Thread network.
- Two Locations of a node on one interface each hear the other's frames, and a Thread Receive Location takes a datagram for another port as an error; one Location per interface works meanwhile (open problem 234).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

# dumbsniffer

A small Linux layer-2 packet sniffer in C. Dumps frames to the terminal in a
tcpdump-style format.

It does **not** use `libpcap`, `read()`/`recv()` on raw sockets, or any
high-level abstraction. Capture goes through `AF_PACKET` with the
**`TPACKET_V3` mmap ring buffer** -- the kernel writes packets directly into
a memory region shared with userspace, and we walk it without a syscall per
packet. This is the same mechanism modern `libpcap` uses underneath.

## Why this and not raw sockets?

A "normal" raw socket sniffer does this per packet:

    fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    recv(fd, buf, len, 0);   // one syscall per packet, kernel copies into buf

With `TPACKET_V3` we ask the kernel to allocate a ring of blocks, mmap it,
and the kernel deposits packets directly into the shared pages. No
`recv()`, no per-packet copy:

    socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL))
    setsockopt(PACKET_VERSION, TPACKET_V3)
    setsockopt(PACKET_RX_RING, &tpacket_req3{...})   # kernel allocates ring
    mmap(...)                                        # map ring into userspace
    poll(fd)                                         # block until kernel hands us a block
    walk block -> walk frames -> mark block back to kernel

Each block carries N variable-sized frames; the kernel writes a
`tpacket3_hdr` in front of every frame describing where the MAC header
starts, snap length, timestamp, VLAN tag, etc. We just chase the
`tp_next_offset` linked list.

## Build

    make

Requires Linux 3.2+ for `TPACKET_V3`, plus standard kernel headers
(`linux/if_packet.h`, `linux/if_ether.h`).

## Run

Raw packet capture needs `CAP_NET_RAW`, so usually:

    sudo ./dumbsniffer                       # capture from all interfaces
    sudo ./dumbsniffer -i eth0               # bind to one interface
    sudo ./dumbsniffer -i eth0 -p            # + promiscuous mode
    sudo ./dumbsniffer -i eth0 -c 100        # stop after 100 packets
    sudo ./dumbsniffer -i eth0 -x            # also dump packet bytes in hex

Press Ctrl-C to stop; final kernel stats (received / dropped / freeze) are
printed on exit.

### Sample output

    07:28:28.997217 IP 127.0.0.1.51134 > 127.0.0.1.12345: UDP, length 15
    07:28:28.997346 IP 127.0.0.1 > 127.0.0.1: ICMP destination unreachable, length 41
    07:25:39.584877 IP 127.0.0.1.34000 > 127.0.0.1.9999: Flags [S], seq 2563050643, win 65495, length 0
    07:25:39.585049 IP 127.0.0.1.9999 > 127.0.0.1.34000: Flags [R.], seq 0, ack 2563050644, win 0, length 0

## What it decodes

- Ethernet (incl. 802.1Q / 802.1ad VLAN tags, both kernel-stripped and
  in-frame)
- IPv4, IPv6
- ARP (request / reply)
- TCP (flags, seq, ack, window, payload length)
- UDP
- ICMP, ICMPv6 (common types named, others printed as `type N code M`)
- Anything else: prints source / dest MAC + ethertype + length

## Files

| File        | What it does                                                  |
|-------------|---------------------------------------------------------------|
| `sniffer.c` | arg parsing, socket + ring setup, mmap, poll loop, stats     |
| `decode.c`  | protocol decoders + tcpdump-style printing + hex dump        |
| `decode.h`  | `decode_packet()` declaration                                |
| `Makefile`  | build                                                        |

## Limitations

- Assumes Ethernet links. Non-Ethernet (PPP, raw IP, etc.) will get a
  malformed-frame line.
- No BPF filter -- captures every frame the kernel hands us.
- Doesn't write pcap files; output is just stdout.
- Snap length is fixed at 2048 bytes (frame slot size). Jumbo frames get
  truncated; headers are always intact.

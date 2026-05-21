#include "decode.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <linux/if_ether.h>

#define MAC_FMT  "%02x:%02x:%02x:%02x:%02x:%02x"
#define MAC_ARG(m) (m)[0], (m)[1], (m)[2], (m)[3], (m)[4], (m)[5]

static void print_timestamp(uint32_t sec, uint32_t nsec)
{
    time_t t = sec;
    struct tm tm;
    localtime_r(&t, &tm);
    printf("%02d:%02d:%02d.%06u ",
           tm.tm_hour, tm.tm_min, tm.tm_sec, nsec / 1000);
}

static void hexdump(const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i += 16) {
        printf("        0x%04zx:  ", i);
        for (size_t j = 0; j < 16; j++) {
            if (i + j < len)
                printf("%02x", data[i + j]);
            else
                printf("  ");
            if (j % 2) printf(" ");
        }
        printf(" ");
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            uint8_t c = data[i + j];
            putchar(isprint(c) ? c : '.');
        }
        putchar('\n');
    }
}

static const char *tcp_flags_str(const struct tcphdr *tcp)
{
    static char buf[16];
    char *p = buf;
    *p++ = '[';
    if (tcp->fin) *p++ = 'F';
    if (tcp->syn) *p++ = 'S';
    if (tcp->rst) *p++ = 'R';
    if (tcp->psh) *p++ = 'P';
    if (tcp->ack) *p++ = '.';
    if (tcp->urg) *p++ = 'U';
    if (p == buf + 1) *p++ = '.';
    *p++ = ']';
    *p = '\0';
    return buf;
}

static void decode_tcp(const uint8_t *data, size_t len,
                       const char *src, const char *dst)
{
    if (len < sizeof(struct tcphdr)) {
        printf("TCP (truncated, %zu bytes)\n", len);
        return;
    }
    const struct tcphdr *tcp = (const struct tcphdr *)data;
    size_t hlen = (size_t)tcp->doff * 4;
    if (hlen < sizeof(*tcp) || hlen > len) {
        printf("TCP (bad data offset)\n");
        return;
    }
    size_t payload = len - hlen;
    uint32_t seq = ntohl(tcp->seq);
    printf("%s.%u > %s.%u: Flags %s, seq %u",
           src, ntohs(tcp->source), dst, ntohs(tcp->dest),
           tcp_flags_str(tcp), seq);
    if (payload > 0)
        printf(":%u", (uint32_t)(seq + payload));
    if (tcp->ack)
        printf(", ack %u", ntohl(tcp->ack_seq));
    printf(", win %u, length %zu\n", ntohs(tcp->window), payload);
}

static void decode_udp(const uint8_t *data, size_t len,
                       const char *src, const char *dst)
{
    if (len < sizeof(struct udphdr)) {
        printf("UDP (truncated, %zu bytes)\n", len);
        return;
    }
    const struct udphdr *udp = (const struct udphdr *)data;
    uint16_t ulen = ntohs(udp->len);
    uint16_t payload = ulen > 8 ? ulen - 8 : 0;
    printf("%s.%u > %s.%u: UDP, length %u\n",
           src, ntohs(udp->source), dst, ntohs(udp->dest), payload);
}

static void decode_icmp(const uint8_t *data, size_t len,
                        const char *src, const char *dst)
{
    if (len < sizeof(struct icmphdr)) {
        printf("ICMP (truncated)\n");
        return;
    }
    const struct icmphdr *icmp = (const struct icmphdr *)data;
    char tbuf[40];
    const char *type;
    switch (icmp->type) {
    case ICMP_ECHOREPLY:     type = "echo reply"; break;
    case ICMP_ECHO:          type = "echo request"; break;
    case ICMP_DEST_UNREACH:  type = "destination unreachable"; break;
    case ICMP_REDIRECT:      type = "redirect"; break;
    case ICMP_TIME_EXCEEDED: type = "time exceeded"; break;
    case ICMP_PARAMETERPROB: type = "parameter problem"; break;
    case ICMP_TIMESTAMP:     type = "timestamp request"; break;
    case ICMP_TIMESTAMPREPLY:type = "timestamp reply"; break;
    default:
        snprintf(tbuf, sizeof(tbuf), "type %u code %u", icmp->type, icmp->code);
        type = tbuf;
    }
    if (icmp->type == ICMP_ECHO || icmp->type == ICMP_ECHOREPLY) {
        printf("%s > %s: ICMP %s, id %u, seq %u, length %zu\n",
               src, dst, type,
               ntohs(icmp->un.echo.id), ntohs(icmp->un.echo.sequence),
               len);
    } else {
        printf("%s > %s: ICMP %s, length %zu\n", src, dst, type, len);
    }
}

static void decode_icmp6(const uint8_t *data, size_t len,
                         const char *src, const char *dst)
{
    if (len < sizeof(struct icmp6_hdr)) {
        printf("ICMP6 (truncated)\n");
        return;
    }
    const struct icmp6_hdr *icmp6 = (const struct icmp6_hdr *)data;
    const char *type;
    char tbuf[40];
    switch (icmp6->icmp6_type) {
    case ICMP6_DST_UNREACH:    type = "destination unreachable"; break;
    case ICMP6_PACKET_TOO_BIG: type = "packet too big"; break;
    case ICMP6_TIME_EXCEEDED:  type = "time exceeded"; break;
    case ICMP6_PARAM_PROB:     type = "parameter problem"; break;
    case ICMP6_ECHO_REQUEST:   type = "echo request"; break;
    case ICMP6_ECHO_REPLY:     type = "echo reply"; break;
    case ND_ROUTER_SOLICIT:    type = "router solicitation"; break;
    case ND_ROUTER_ADVERT:     type = "router advertisement"; break;
    case ND_NEIGHBOR_SOLICIT:  type = "neighbor solicitation"; break;
    case ND_NEIGHBOR_ADVERT:   type = "neighbor advertisement"; break;
    default:
        snprintf(tbuf, sizeof(tbuf), "type %u code %u",
                 icmp6->icmp6_type, icmp6->icmp6_code);
        type = tbuf;
    }
    printf("%s > %s: ICMP6 %s, length %zu\n", src, dst, type, len);
}

static void decode_l4(uint8_t proto, const uint8_t *data, size_t len,
                      const char *src, const char *dst)
{
    switch (proto) {
    case IPPROTO_TCP:    decode_tcp(data, len, src, dst); break;
    case IPPROTO_UDP:    decode_udp(data, len, src, dst); break;
    case IPPROTO_ICMP:   decode_icmp(data, len, src, dst); break;
    case IPPROTO_ICMPV6: decode_icmp6(data, len, src, dst); break;
    default:
        printf("%s > %s: proto %u, length %zu\n", src, dst, proto, len);
    }
}

static void decode_ipv4(const uint8_t *data, size_t len)
{
    if (len < sizeof(struct iphdr)) {
        printf("IP (truncated)\n");
        return;
    }
    const struct iphdr *ip = (const struct iphdr *)data;
    size_t ihl = (size_t)ip->ihl * 4;
    size_t tot = ntohs(ip->tot_len);
    if (ihl < sizeof(*ip) || ihl > len) {
        printf("IP (bad ihl)\n");
        return;
    }
    if (tot > len) tot = len;
    if (tot < ihl) tot = ihl;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->saddr, src, sizeof(src));
    inet_ntop(AF_INET, &ip->daddr, dst, sizeof(dst));
    printf("IP ");
    decode_l4(ip->protocol, data + ihl, tot - ihl, src, dst);
}

static void decode_ipv6(const uint8_t *data, size_t len)
{
    if (len < sizeof(struct ip6_hdr)) {
        printf("IP6 (truncated)\n");
        return;
    }
    const struct ip6_hdr *ip6 = (const struct ip6_hdr *)data;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &ip6->ip6_src, src, sizeof(src));
    inet_ntop(AF_INET6, &ip6->ip6_dst, dst, sizeof(dst));
    printf("IP6 ");
    decode_l4(ip6->ip6_nxt, data + sizeof(*ip6), len - sizeof(*ip6), src, dst);
}

static void decode_arp(const uint8_t *data, size_t len)
{
    if (len < 28) {
        printf("ARP (truncated)\n");
        return;
    }
    uint16_t op;
    memcpy(&op, data + 6, 2);
    op = ntohs(op);
    const uint8_t *sha = data + 8;
    const uint8_t *spa = data + 14;
    const uint8_t *tpa = data + 24;
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, spa, src, sizeof(src));
    inet_ntop(AF_INET, tpa, dst, sizeof(dst));
    if (op == 1) {
        printf("ARP, Request who-has %s tell %s, length %zu\n",
               dst, src, len);
    } else if (op == 2) {
        printf("ARP, Reply %s is-at " MAC_FMT ", length %zu\n",
               src, MAC_ARG(sha), len);
    } else {
        printf("ARP, op %u, length %zu\n", op, len);
    }
}

static void decode_ethertype(uint16_t etype, const uint8_t *eth_src,
                             const uint8_t *eth_dst,
                             const uint8_t *payload, size_t plen,
                             size_t frame_len)
{
    switch (etype) {
    case ETH_P_IP:   decode_ipv4(payload, plen); break;
    case ETH_P_IPV6: decode_ipv6(payload, plen); break;
    case ETH_P_ARP:  decode_arp(payload, plen); break;
    default:
        printf(MAC_FMT " > " MAC_FMT ", ethertype 0x%04x, length %zu\n",
               MAC_ARG(eth_src), MAC_ARG(eth_dst), etype, frame_len);
    }
}

void decode_packet(const uint8_t *data, size_t len,
                   uint32_t sec, uint32_t nsec,
                   uint16_t vlan_tci, uint16_t vlan_tpid,
                   int hex_dump)
{
    print_timestamp(sec, nsec);

    if (len < sizeof(struct ethhdr)) {
        printf("(truncated frame, %zu bytes)\n", len);
        return;
    }

    const struct ethhdr *eth = (const struct ethhdr *)data;
    uint16_t etype = ntohs(eth->h_proto);
    const uint8_t *payload = data + sizeof(struct ethhdr);
    size_t plen = len - sizeof(struct ethhdr);

    if (vlan_tci) {
        uint16_t tpid = vlan_tpid ? vlan_tpid : 0x8100;
        printf("vlan %u, p %u, ethertype 0x%04x [tpid 0x%04x], ",
               vlan_tci & 0x0fff,
               (vlan_tci >> 13) & 0x7,
               etype, tpid);
    }

    if (etype == ETH_P_8021Q || etype == 0x88a8) {
        if (plen >= 4) {
            uint16_t tci;
            memcpy(&tci, payload, 2);
            tci = ntohs(tci);
            uint16_t inner;
            memcpy(&inner, payload + 2, 2);
            inner = ntohs(inner);
            printf("vlan %u, p %u, ethertype 0x%04x, ",
                   tci & 0x0fff, (tci >> 13) & 0x7, inner);
            etype = inner;
            payload += 4;
            plen -= 4;
        }
    }

    decode_ethertype(etype, eth->h_source, eth->h_dest, payload, plen, len);

    if (hex_dump)
        hexdump(data, len);

    fflush(stdout);
}

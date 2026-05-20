#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <time.h>

#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>

#include "decode.h"

#define BLOCK_SIZE      (1U << 20)      /* 1 MiB per block */
#define FRAME_SIZE      2048U
#define BLOCK_NR        16U
#define BLOCK_TIMEOUT   60U             /* ms before a partial block is retired */

struct ring {
    uint8_t *map;
    size_t map_size;
    struct iovec *blocks;
    unsigned int block_nr;
    unsigned int current_block;
};

static volatile sig_atomic_t stop_flag = 0;
static unsigned long pkt_count = 0;
static unsigned long pkt_limit = 0;
static int hex_dump = 0;

static void on_signal(int sig)
{
    (void)sig;
    stop_flag = 1;
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [-i iface] [-p] [-c count] [-x] [-h]\n"
            "  -i iface   bind to interface (default: capture from all)\n"
            "  -p         enable promiscuous mode (requires -i)\n"
            "  -c count   stop after capturing this many packets\n"
            "  -x         print hex dump of each packet\n"
            "  -h         show this help\n",
            prog);
}

static int setup_ring(int fd, struct ring *r)
{
    int ver = TPACKET_V3;
    if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
        perror("setsockopt(PACKET_VERSION)");
        return -1;
    }

    struct tpacket_req3 req;
    memset(&req, 0, sizeof(req));
    req.tp_block_size      = BLOCK_SIZE;
    req.tp_frame_size      = FRAME_SIZE;
    req.tp_block_nr        = BLOCK_NR;
    req.tp_frame_nr        = (BLOCK_SIZE * BLOCK_NR) / FRAME_SIZE;
    req.tp_retire_blk_tov  = BLOCK_TIMEOUT;
    req.tp_sizeof_priv     = 0;
    req.tp_feature_req_word = 0;

    if (setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &req, sizeof(req)) < 0) {
        perror("setsockopt(PACKET_RX_RING)");
        return -1;
    }

    r->map_size = (size_t)req.tp_block_size * req.tp_block_nr;
    r->map = mmap(NULL, r->map_size, PROT_READ | PROT_WRITE,
                  MAP_SHARED, fd, 0);
    if (r->map == MAP_FAILED) {
        perror("mmap");
        return -1;
    }

    r->block_nr = req.tp_block_nr;
    r->current_block = 0;
    r->blocks = calloc(req.tp_block_nr, sizeof(struct iovec));
    if (!r->blocks) {
        perror("calloc");
        munmap(r->map, r->map_size);
        return -1;
    }
    for (unsigned int i = 0; i < req.tp_block_nr; i++) {
        r->blocks[i].iov_base = r->map + (size_t)i * req.tp_block_size;
        r->blocks[i].iov_len  = req.tp_block_size;
    }
    return 0;
}

static int bind_iface(int fd, const char *ifname, int promisc)
{
    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
        fprintf(stderr, "interface '%s' not found: %s\n",
                ifname, strerror(errno));
        return -1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = (int)ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind");
        return -1;
    }

    if (promisc) {
        struct packet_mreq mr;
        memset(&mr, 0, sizeof(mr));
        mr.mr_ifindex = (int)ifindex;
        mr.mr_type    = PACKET_MR_PROMISC;
        if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP,
                       &mr, sizeof(mr)) < 0) {
            perror("setsockopt(PACKET_ADD_MEMBERSHIP)");
            return -1;
        }
    }
    return 0;
}

static void walk_block(struct tpacket_block_desc *pbd)
{
    unsigned int num_pkts = pbd->hdr.bh1.num_pkts;
    struct tpacket3_hdr *ppd = (struct tpacket3_hdr *)
        ((uint8_t *)pbd + pbd->hdr.bh1.offset_to_first_pkt);

    for (unsigned int i = 0; i < num_pkts; i++) {
        if (pkt_limit && pkt_count >= pkt_limit) {
            stop_flag = 1;
            return;
        }

        const uint8_t *frame = (const uint8_t *)ppd + ppd->tp_mac;
        size_t caplen = ppd->tp_snaplen;
        uint16_t vlan_tci = 0, vlan_tpid = 0;
        if (ppd->tp_status & TP_STATUS_VLAN_VALID) {
            vlan_tci = ppd->hv1.tp_vlan_tci;
            if (ppd->tp_status & TP_STATUS_VLAN_TPID_VALID)
                vlan_tpid = ppd->hv1.tp_vlan_tpid;
        }

        decode_packet(frame, caplen,
                      ppd->tp_sec, ppd->tp_nsec,
                      vlan_tci, vlan_tpid, hex_dump);
        pkt_count++;

        ppd = (struct tpacket3_hdr *)((uint8_t *)ppd + ppd->tp_next_offset);
    }
}

int main(int argc, char **argv)
{
    const char *ifname = NULL;
    int promisc = 0;
    int opt;

    while ((opt = getopt(argc, argv, "i:c:pxh")) != -1) {
        switch (opt) {
        case 'i': ifname = optarg; break;
        case 'p': promisc = 1; break;
        case 'c': pkt_limit = strtoul(optarg, NULL, 10); break;
        case 'x': hex_dump = 1; break;
        case 'h': usage(argv[0]); return 0;
        default:  usage(argv[0]); return 1;
        }
    }

    if (promisc && !ifname) {
        fprintf(stderr, "-p requires -i <iface>\n");
        return 1;
    }
    if (ifname && strcmp(ifname, "any") == 0)
        ifname = NULL;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        perror("socket(AF_PACKET, SOCK_RAW)");
        if (errno == EPERM || errno == EACCES)
            fprintf(stderr,
                    "raw packet capture requires CAP_NET_RAW (try sudo)\n");
        return 1;
    }

    struct ring ring;
    memset(&ring, 0, sizeof(ring));
    if (setup_ring(fd, &ring) < 0) {
        close(fd);
        return 1;
    }

    if (ifname && bind_iface(fd, ifname, promisc) < 0) {
        munmap(ring.map, ring.map_size);
        free(ring.blocks);
        close(fd);
        return 1;
    }

    fprintf(stderr, "listening on %s, snaplen %u bytes\n",
            ifname ? ifname : "any", FRAME_SIZE);

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN | POLLERR;
    pfd.revents = 0;

    while (!stop_flag) {
        struct tpacket_block_desc *pbd =
            (struct tpacket_block_desc *)ring.blocks[ring.current_block].iov_base;

        if ((pbd->hdr.bh1.block_status & TP_STATUS_USER) == 0) {
            int r = poll(&pfd, 1, -1);
            if (r < 0) {
                if (errno == EINTR) continue;
                perror("poll");
                break;
            }
            continue;
        }

        walk_block(pbd);
        pbd->hdr.bh1.block_status = TP_STATUS_KERNEL;
        ring.current_block = (ring.current_block + 1) % ring.block_nr;
    }

    struct tpacket_stats_v3 stats;
    socklen_t slen = sizeof(stats);
    if (getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &stats, &slen) == 0) {
        fprintf(stderr, "\n%u packets received by filter\n", stats.tp_packets);
        fprintf(stderr, "%u packets dropped by kernel\n", stats.tp_drops);
        fprintf(stderr, "%u packets freeze-q'd\n", stats.tp_freeze_q_cnt);
    }

    munmap(ring.map, ring.map_size);
    free(ring.blocks);
    close(fd);
    return 0;
}

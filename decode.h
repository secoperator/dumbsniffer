#ifndef DUMBSNIFFER_DECODE_H
#define DUMBSNIFFER_DECODE_H

#include <stddef.h>
#include <stdint.h>

void decode_packet(const uint8_t *data, size_t len,
                   uint32_t sec, uint32_t nsec,
                   uint16_t vlan_tci, uint16_t vlan_tpid,
                   int hex_dump);

#endif

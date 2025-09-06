#ifndef CHECKSUM_H
#define CHECKSUM_H

#include "common.h"

unsigned short checksum(void *b, int len);
unsigned short tcp_checksum(void *datagram, int segment_len, struct iphdr *iph, struct tcphdr *tcph);

#endif // CHECKSUM_H

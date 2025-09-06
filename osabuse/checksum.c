#include "checksum.h"

unsigned short checksum(void *b, int len) {
    /**
     * @param b: (void *) Pointer to the data to checksum.
     * @param len: (int) Length of the data in bytes.
    */
    unsigned short *buf = b;
    unsigned long sum = 0;

    while (len > 1) {
        sum += *buf++;
        len -= 2;
    }

    if (len) sum += *((unsigned char *)buf);
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);

    return (unsigned short)(~sum);
}

unsigned short tcp_checksum(void *datagram, int segment_len, struct iphdr *iph, struct tcphdr *tcph) {
    /**
     * @param datagram: (void *) Pointer to the start of the IP datagram.
     * @param segment_len: (int) The length of the TCP segment.
     * @param iph: (struct iphdr *) Pointer to the IP header.
     * @param tcph: (struct tcphdr *) Pointer to the TCP header.
    */
    char buf[MAX_PACKET_SIZE];
    struct pseudo_header psh;

    psh.source_address = iph->saddr;
    psh.dest_address = iph->daddr;
    psh.placeholder = 0;
    psh.protocol = IPPROTO_TCP;
    psh.tcp_length = htons(segment_len);

    memset(buf, 0, sizeof(buf));
    memcpy(buf, &psh, sizeof(psh));
    memcpy(buf + sizeof(psh), tcph, segment_len);

    return checksum(buf, sizeof(psh) + segment_len);
}

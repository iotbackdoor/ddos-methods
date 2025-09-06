#ifndef ATTACK_H
#define ATTACK_H

#include "common.h"

void setup_headers(struct iphdr *iph, struct tcphdr *tcph, struct thread_args *args);
void send_flag(int sock, struct thread_args *args, struct iphdr *iph, struct tcphdr *tcph, const char *flags, const char *data, int data_len);
void *send_packets(void *arguments);

#endif // ATTACK_H

#ifndef COMMON_H
#define COMMON_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_PACKET_SIZE 99999
#define DEFAULT_TTL 255
#define MAX_PAYLOAD_SIZE 1460
#define SIZE_ARRAY(x) (sizeof(x) / sizeof(x[0]))

struct thread_args {
    char dest_ip[INET_ADDRSTRLEN];
    int dest_port;
    char flags[100];
    int seconds;
    int limiter;
};

struct pseudo_header {
    uint32_t source_address;
    uint32_t dest_address;
    uint8_t placeholder;
    uint8_t protocol;
    uint16_t tcp_length;
};

#endif // COMMON_H

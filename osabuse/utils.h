#ifndef UTILS_H
#define UTILS_H

#include "common.h"

char getRandomChar();
char *generate_payload(int size);
void sleep_ms(unsigned int milliseconds);
int randint(int min, int max);
uint32_t ip_to_int(const char *ip_str);
char *rand_payload(int size);
char *decrypt_and_reverse(const char *encrypted_ip, int key);
char *getRandomIP();

#endif // UTILS_H

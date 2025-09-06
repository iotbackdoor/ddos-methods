#include "utils.h"

const char *all_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()";

char getRandomChar() {
    /**
     * No parameters.
    */
    return all_chars[rand() % strlen(all_chars)];
}

char *generate_payload(int size) {
    /**
     * @param size: (int) The size of the payload to generate.
    */
    if (size <= 0) return NULL;

    char *payload = malloc(size + 1);
    if (!payload) return NULL;

    for (int i = 0; i < size; i++) {
        payload[i] = getRandomChar();
    }
    
    payload[size] = '\0';
    return payload;
}

void sleep_ms(unsigned int milliseconds) {
    /**
     * @param milliseconds: (unsigned int) The number of milliseconds to sleep.
    */
    struct timespec ts;
    ts.tv_sec = milliseconds / 1000;
    ts.tv_nsec = (milliseconds % 1000) * 1000000;
    nanosleep(&ts, NULL);
}

int randint(int min, int max) {
    /**
     * @param min: (int) The minimum value for the random integer.
     * @param max: (int) The maximum value for the random integer.
    */
    struct timeval t;
    gettimeofday(&t, 0);
    srand(t.tv_usec);
    return rand() % (max - min + 1) + min;
}

uint32_t ip_to_int(const char *ip_str) {
    /**
     * @param ip_str: (const char *) The IP address string to convert.
    */
    unsigned int a, b, c, d;
    sscanf(ip_str, "%u.%u.%u.%u", &a, &b, &c, &d);
    return (a << 24) | (b << 16) | (c << 8) | d;
}

char *rand_payload(int size) {
    /**
     * @param size: (int) The size of the payload to generate.
    */
    static char payload[2000];
    for (int i = 0; i < size; i++) payload[i] = randint(33, 126);
    payload[size] = '\0';
    return payload;
}

char *decrypt_and_reverse(const char *encrypted_ip, int key) {
    /**
     * @param encrypted_ip: (const char *) The encrypted IP string.
     * @param key: (int) The decryption key.
    */
    static char decrypted_ip[16];
    int len = 0;
    while (encrypted_ip[len] != '\0') len++; 

    for (int i = 0; i < len; i++) {
        decrypted_ip[len - i - 1] = encrypted_ip[i] ^ key; 
    }
    decrypted_ip[len] = '\0'; 

    return decrypted_ip;
}

char *getRandomIP() {
    /**
     * No parameters.
    */
    static char ip[16] = {0};
    const char *encrypted_ips[] = {
        "splr{slwpslwzs", "rplr{slwpslwzs", "{plr{slwpslwzs", "szls{l{zsls{", 
        "pzls{l{zsls{", "{qlr{slwpslwzs", "qzls{l{zsls{", "tqlr{slwpslwzs", 
        "pqslttlsrslsws", "pqslrqslsrslsws", "pqslv{slsrslsws", "pqslplsrslsws", 
        "pqslrqlwultvs", "pwslqlspplvq", "rplrtlwvslzq", "splrtlwvslzq", 
        "qulwzlqvlz", "ztlvvsl{splut", "utlwzlqvlz", "z{slvqsl{slpws", 
        "pvslvqsl{slpws", "t{sl{tslssplrvs", "prplqqlsuslsz", "srplqqlsuslsz", 
        "zsslqzltwlpw", "pvlzulwslz{s", "tvplqtslusplw{", "rwlqpplwqslw{s", 
        "tpplqpplwqslw{s", "s{lwtlsrslsws", "s{l{rslwultvs", "s{lslsrslsws", 
        "s{lqsplsrslsws", "s{lq{slsrslsws", "s{l{pslsrslsws", "vzlpuluvlt{", 
        "sulpuluvlt{", "qqslrwplpsslrp", "tvpl{qplsqplrp", "suslsrpltulrp", 
        "rpltvplrulrp", "ptslvvltqplrp", "rslvvslqwplus"
    };
    int key = 0x42; 
    
    int index = rand() % SIZE_ARRAY(encrypted_ips);
    const char *encrypted_ip = encrypted_ips[index];
    
    snprintf(ip, sizeof(ip), "%s", decrypt_and_reverse(encrypted_ip, key));

    return ip;
}

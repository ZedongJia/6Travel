#ifndef UTILS_H
#define UTILS_H
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <arpa/inet.h>
#include <stdio.h>
#include <string>
#include <vector>

#define TO_STR(str) #str

#define warn(...)                                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        fprintf(stderr, "\033[1;33m[Warning] \033[0m");                                                                \
        fprintf(stderr, __VA_ARGS__);                                                                                  \
        fprintf(stderr, "\n");                                                                                         \
    } while (0)
#define fatal(...)                                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        fprintf(stderr, "\033[1;31m[Error] \033[0m");                                                                  \
        fprintf(stderr, __VA_ARGS__);                                                                                  \
        fprintf(stderr, "\n");                                                                                         \
        exit(-1);                                                                                                      \
    } while (0)

#define info(...)                                                                                                      \
    do                                                                                                                 \
    {                                                                                                                  \
        fprintf(stdout, "\033[1;32m[INFO] \033[0m");                                                                   \
        fprintf(stdout, __VA_ARGS__);                                                                                  \
        fprintf(stdout, "\n");                                                                                         \
    } while (0)

#define debug(...)                                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        if (Conf::debug)                                                                                               \
        {                                                                                                              \
            fprintf(stdout, "\033[1;37m[DEBUG] \033[0m");                                                              \
            fprintf(stdout, __VA_ARGS__);                                                                              \
            fprintf(stdout, "\n");                                                                                     \
        }                                                                                                              \
    } while (0)

bool check_root();

unsigned short p_cksum(struct ip6_hdr *ip6, uint8_t nh, uint8_t *data, int len);
unsigned short compute_data(unsigned short start_cksum, unsigned short target_cksum);

double tsdiff_ms(const struct timeval &end, const struct timeval &start);

int ipv6_compress(std::string &origin_ip6);

struct mark_t
{
    uint8_t time : 2;
    uint8_t mod_id : 6;
    uint8_t hop;
};

/*
 * Build the mark as a plain host-order 16-bit integer (bit layout per mark_t:
 * low 2 bits=time, bits 2..7=mod_id, high 8 bits=hop).  Bitfield semantics
 * live only here; NO byte-order conversion.  Each protocol places this value
 * in its own field with the appropriate single swap: icmp htons(seq),
 * udp htons + memcpy into the (already network-order) payload, tcp htonl(seq).
 * memcpy avoids casting a mark_t* onto an unrelated protocol field
 * (strict-aliasing UB that -O1/2 miscompiles, dropping the mod_id byte).
 */
static inline uint16_t make_mark(uint8_t hop, uint8_t mod_id, uint8_t time)
{
    mark_t m;
    m.time = time & 0x3;
    m.mod_id = mod_id & 0x3f;
    m.hop = hop;
    uint16_t host = 0;
    memcpy(&host, &m, sizeof(uint16_t));
    return host;
}
#endif
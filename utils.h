#ifndef UTILS_H
#define UTILS_H
#include <cstdint>
#include <cstdlib>
#include <stdio.h>
#include <string>
#include <vector>

#define TO_STR(str) #str

#define warn(x...)                                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        fprintf(stderr, "\033[33m[Warning] \033[0m");                                                                  \
        fprintf(stderr, x);                                                                                            \
        fprintf(stderr, "\n");                                                                                         \
    } while (0)
#define fatal(x...)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        fprintf(stderr, "\033[31m[Error] \033[0m");                                                                    \
        fprintf(stderr, x);                                                                                            \
        fprintf(stderr, "\n");                                                                                         \
        exit(-1);                                                                                                      \
    } while (0)

#define info(x...)                                                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        fprintf(stdout, "\033[32m[INFO] \033[0m");                                                                     \
        fprintf(stdout, x);                                                                                            \
        fprintf(stdout, "\n");                                                                                         \
    } while (0)

#define debug(x...)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (Conf::debug)                                                                                               \
        {                                                                                                              \
            fprintf(stdout, "\033[37m[DEBUG] \033[0m");                                                                \
            fprintf(stdout, x);                                                                                        \
            fprintf(stdout, "\n");                                                                                     \
        }                                                                                                              \
    } while (0)

bool check_root();

unsigned short p_cksum(struct ip6_hdr *ip6, uint8_t nh, uint8_t *data, int len);
unsigned short compute_data(unsigned short start_cksum, unsigned short target_cksum);

double tsdiff_ms(const struct timeval &end, const struct timeval &start);

std::vector<std::string> random_sample(const std::vector<std::string> &addresses, size_t count);

int ipv6_compress(std::string &origin_ip6);

uint16_t mklabel(uint8_t hop);
bool valabel(uint16_t fl);
uint8_t gethop(uint16_t fl);

#endif
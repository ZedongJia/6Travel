#include "utils.h"
#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <unistd.h>

bool check_root()
{
    // Do not require an euid of 0: the raw AF_PACKET / ICMPv6 sockets work
    // with cap_net_raw on the binary (setcap cap_net_raw+eip).  Socket
    // creation in prober/capture still fails loudly if the cap is missing.
    return true;
}

struct ip6pseudo_hdr
{
    struct in6_addr src;
    struct in6_addr dst;
    uint32_t len;
    uint8_t zeros[3];
    uint8_t nxt;
};

uint32_t _cksum(uint16_t *word, int len)
{
    uint32_t cksum = 0;
    // add pseudo header
    while (len > 1)
    {
        cksum += *word++;
        len -= 2;
    }
    if (len)
    {
        cksum += *(uint8_t *)word;
    }
    return cksum;
}

uint16_t p_cksum(struct ip6_hdr *ip6, uint8_t nh, uint8_t *data, int len)
{
    struct ip6pseudo_hdr pseudo_hdr;
    memset(&pseudo_hdr, 0, sizeof(struct ip6pseudo_hdr));
    pseudo_hdr.dst = ip6->ip6_dst;
    pseudo_hdr.src = ip6->ip6_src;
    pseudo_hdr.len = htonl(len);
    pseudo_hdr.nxt = nh;

    uint32_t cksum = 0;

    cksum += _cksum((uint16_t *)&pseudo_hdr, sizeof(struct ip6pseudo_hdr));
    cksum += _cksum((uint16_t *)data, len);

    cksum = (cksum >> 16) + (cksum & 0xffff); /* add hi 16 to low 16 */
    cksum += (cksum >> 16);                   /* add carry */
    // 取反得到校验和
    cksum = ~cksum;
    return cksum;
}

double tsdiff_ms(const struct timeval &end, const struct timeval &start)
{
    double diff = (end.tv_sec - start.tv_sec) * 1000;
    diff += (end.tv_usec - start.tv_usec) / 1000.0;
    return diff;
}

int ipv6_compress(std::string &origin_ip6)
{
    static in6_addr ip6_addr;
    static char ip6[INET6_ADDRSTRLEN];

    if (inet_pton(AF_INET6, origin_ip6.c_str(), &ip6_addr) != 1)
    {
        warn("invalid IPv6 address: %s\n", origin_ip6.c_str());
        return -1;
    }

    // 将in6_addr结构体转换回标准压缩形式的字符串
    if (inet_ntop(AF_INET6, &ip6_addr, ip6, INET6_ADDRSTRLEN) == NULL)
    {
        warn("inet_ntop error for %s", origin_ip6.c_str());
        return -1;
    }
    origin_ip6 = ip6;
    return 0;
}

unsigned short compute_data(unsigned short start_cksum, unsigned short target_cksum)
{
    unsigned short answer = 0x0000;
    /* per RFC, if computed checksum is 0, the value 0xFFFF is transmitted */
    if (target_cksum == 0xFFFF)
        target_cksum = 0x0000;
    /* if the ones' complement of the target checksum is greater than
     * the ones' complement of the starting checksum, use the overflow
     * in the computation of IP/UDP checksum to keep result positive
     */
    if (~target_cksum > ~start_cksum)
        answer = ~target_cksum - (~start_cksum);
    else
        answer = 0xFFFF - (~start_cksum) + (~target_cksum);
    return answer;
}

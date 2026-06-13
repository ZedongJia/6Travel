#include "../conf.h"
#include "../utils.h"
#include "./module.h"
#include <cstdint>
#include <cstring>
#include <netinet/udp.h>

/* dns query NS com */
unsigned char dns_payload[] = {0x5b, 0xb4, 0x1, 0x20, 0x0, 0x1, 0x0,  0x0,  0x0,  0x0,  0x0,  0x1,  0x3,  0x63, 0x6f,
                               0x6d, 0x0,  0x0, 0x2,  0x0, 0x1, 0x0,  0x0,  0x29, 0x4,  0xd0, 0x0,  0x0,  0x0,  0x0,
                               0x0,  0xc,  0x0, 0xa,  0x0, 0x8, 0xa4, 0x54, 0x9,  0x8b, 0xcd, 0x2a, 0x16, 0x3e};
size_t dns_payload_len = 44;

/* SNMPv3 query */
/* 4a69 +9 */
unsigned char snmpv3_payload[] = {0x30, 0x3a, 0x2, 0x1, 0x3, 0x30, 0xf,  0x2, 0x2,  0x4a, 0x69, 0x2,  0x3, 0x0,  0xff,
                                  0xe3, 0x4,  0x1, 0x4, 0x2, 0x1,  0x3,  0x4, 0x10, 0x30, 0xe,  0x4,  0x0, 0x2,  0x1,
                                  0x0,  0x2,  0x1, 0x0, 0x4, 0x0,  0x4,  0x0, 0x4,  0x0,  0x30, 0x12, 0x4, 0x0,  0x4,
                                  0x0,  0xa0, 0xc, 0x2, 0x2, 0x37, 0xf0, 0x2, 0x1,  0x0,  0x2,  0x1,  0x0, 0x30, 0x0};
size_t snmpv3_payload_len = 60;

unsigned char *udp_payload;
size_t udp_payload_len = 0;
size_t udp_label_off = 0;

void udp6_init(module_t *mod, int dport)
{
    mod->dport = dport;
    switch (dport)
    {
    case 53: {
        udp_payload = dns_payload;
        udp_payload_len = dns_payload_len;
        udp_label_off = 0;
        // 2 bytes
        break;
    }
    case 161: {
        udp_payload = snmpv3_payload;
        udp_payload_len = snmpv3_payload_len;
        udp_label_off = 9;
        // 2 bytes
        break;
    }
    default:
        udp_payload = dns_payload;
        udp_payload_len = dns_payload_len;
    }
    mod->length = sizeof(struct udphdr) + udp_payload_len + ANNOTATION_LEN;
}

void udp6_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    static mark_t *mark;
    static uint16_t *mark_raw;
    /* make udp header*/
    struct udphdr *udp6 = (struct udphdr *)data;
    data += sizeof(struct udphdr);

    memset(udp6, 0, mod->length);
    udp6->uh_sport = htons(Conf::sport); // fixed port
    udp6->uh_dport = htons(mod->dport);
    udp6->uh_ulen = ntohs(mod->length);

    /* make udp payload */
    memcpy(data, udp_payload, udp_payload_len);

    // mark
    mark_raw = (uint16_t *)(data + udp_label_off);
    mark = (struct mark_t *)mark_raw;
    mark->time = time;
    mark->mod_id = mod->id_;
    mark->hop = hop;
    *mark_raw = htons(*mark_raw);
    data += udp_payload_len;

    /* calculate checksum */
    udp6->uh_sum = 0;
    udp6->uh_sum = p_cksum(ip6, IPPROTO_UDP, (uint8_t *)udp6, mod->length);

    /* recalculate checksum to a constant value */
    uint16_t *fake = (uint16_t *)data;
    uint16_t crafted_cksum = htons(0xface);
    *fake = compute_data(udp6->uh_sum, crafted_cksum);
    udp6->uh_sum = crafted_cksum;
}

uint16_t udp6_get_raw_mark(module_t *mod, const uint8_t *data, size_t data_len)
{
    (void)mod;
    if (data_len < sizeof(struct udphdr) + udp_payload_len)
        return 0;
    struct udphdr *udp6 = (struct udphdr *)data;

    /* validate port*/
    if (ntohs(udp6->uh_sport) != Conf::sport && ntohs(udp6->uh_dport) != Conf::sport)
        return 0;

    uint16_t *raw_mark = (uint16_t *)(data + sizeof(struct udphdr) + udp_label_off);
    return ntohs(*raw_mark);
}

module_t module_udp6 = {
    .id_ = 0,
    .name = "udp6",
    .description = "Standard UDP scan (default with DNS payload)",
    .dport = 161,
    .protocol = IPPROTO_UDP,
    .length = 0,
    .init = &udp6_init,
    .get_desc = &module_get_desc,
    .clone = &module_clone,
    .free = &module_free,
    .make = &udp6_make,
    .get_raw_mark = &udp6_get_raw_mark,
    .fields = NULL,
};

extern "C" void load_udp6_module()
{
    add_module(&module_udp6);
}
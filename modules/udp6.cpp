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

struct udp_probe_layout_t
{
    unsigned char *payload;
    size_t payload_len;
    size_t mark_offset;
};

// The encoder and decoder must use the same layout.  Keep the service-port
// mapping here so adding a new UDP probe cannot silently move its mark in
// only one direction.
static udp_probe_layout_t udp_probe_layout(uint16_t service_port)
{
    switch (service_port)
    {
    case 161:
        return {snmpv3_payload, snmpv3_payload_len, 9};
    case 53:
    default:
        return {dns_payload, dns_payload_len, 0};
    }
}

void udp6_init(module_t *mod, int dport)
{
    mod->dport = dport;
    udp_probe_layout_t layout = udp_probe_layout(dport);
    udp_payload = layout.payload;
    udp_payload_len = layout.payload_len;
    udp_label_off = layout.mark_offset;
    mod->length = sizeof(struct udphdr) + udp_payload_len + ANNOTATION_LEN + Conf::optout_url.size();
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

    // mark: payload bytes are already network-order, so htons the host mark
    // and memcpy the 2 bytes into the SNMP/DNS payload slot.
    {
        uint16_t w = htons(make_mark(hop, mod->id_, time));
        memcpy(data + udp_label_off, &w, sizeof(uint16_t));
    }
    data += udp_payload_len;

    /* append opt-out URL after the 2-byte cksum slot (UDP payload trailer) */
    if (!Conf::optout_url.empty())
        memcpy(data + ANNOTATION_LEN, Conf::optout_url.data(), Conf::optout_url.size());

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
    if (data_len < sizeof(struct udphdr))
        return 0;
    struct udphdr *udp6 = (struct udphdr *)data;

    /* validate port*/
    if (ntohs(udp6->uh_sport) != Conf::sport && ntohs(udp6->uh_dport) != Conf::sport)
        return 0;

    // Decode from the wire service port instead of udp6_init()'s mutable
    // globals.  ICMPv6 errors quote the request (dport is the service),
    // whereas direct replies have that service as sport.
    uint16_t service_port = ntohs(udp6->uh_dport) == Conf::sport
                                ? ntohs(udp6->uh_sport)
                                : ntohs(udp6->uh_dport);
    udp_probe_layout_t layout = udp_probe_layout(service_port);
    if (data_len < sizeof(struct udphdr) + layout.payload_len ||
        layout.mark_offset + sizeof(uint16_t) > layout.payload_len)
        return 0;

    uint16_t *raw_mark = (uint16_t *)(data + sizeof(struct udphdr) + layout.mark_offset);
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

#include "../conf.h"
#include "./module.h"
#include <netinet/icmp6.h>

void icmpv6_init(module_t *mod, int dport)
{
    (void)dport;
    mod->length = sizeof(struct icmp6_hdr) + ANNOTATION_LEN + Conf::optout_url.size();
}

void icmpv6_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    static mark_t *mark;
    struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)data;
    data += sizeof(struct icmp6_hdr);

    memset(icmp6, 0, mod->length);
    icmp6->icmp6_type = ICMP6_ECHO_REQUEST; // ICMP6_ECHO_REQUEST
    icmp6->icmp6_code = 0;
    icmp6->icmp6_id = htons(Conf::sport); // fixed ID

    // mark the packet: 16-bit seq field, host mark -> network order (htons)
    icmp6->icmp6_seq = htons(make_mark(hop, mod->id_, time));

    /* append opt-out URL to the echo payload (after the 2-byte cksum slot) */
    if (!Conf::optout_url.empty())
        memcpy(data + ANNOTATION_LEN, Conf::optout_url.data(), Conf::optout_url.size());

    icmp6->icmp6_cksum = 0;
    icmp6->icmp6_cksum = p_cksum(ip6, IPPROTO_ICMPV6, (uint8_t *)icmp6, mod->length);

    /* recalculate checksum to a constant value */
    uint16_t *fake = (uint16_t *)data;
    uint16_t crafted_cksum = htons(0xface);
    *fake = compute_data(icmp6->icmp6_cksum, crafted_cksum);
    icmp6->icmp6_cksum = crafted_cksum;
}

uint16_t icmpv6_get_raw_mark(module_t *mod, const uint8_t *data, size_t data_len)
{
    (void)mod;
    if (data_len < sizeof(struct icmp6_hdr))
        return 0;
    struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)data;

    /* Validate port */
    if (ntohs(icmp6->icmp6_id) != Conf::sport)
        return 0;

    return ntohs(icmp6->icmp6_seq);
}

module_t module_icmpv6 = {
    .id_ = 0,
    .name = "icmpv6",
    .description = "Standard ICMPv6 Echo Request",
    .dport = 0,
    .protocol = IPPROTO_ICMPV6,
    .length = 0,
    .init = &icmpv6_init,
    .get_desc = &module_get_desc,
    .clone = &module_clone,
    .free = &module_free,
    .make = &icmpv6_make,
    .get_raw_mark = &icmpv6_get_raw_mark,
    .fields = nullptr,
};
extern "C" void load_icmpv6_module()
{
    add_module(&module_icmpv6);
}

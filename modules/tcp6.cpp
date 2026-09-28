#include "../conf.h"
#include "./module.h"
#include <cstring>
#include <netinet/tcp.h>
#include <sys/types.h>

uint8_t options[] = {0x2,  0x4,  0x5, 0xa0, 0x4, 0x2, 0x8, 0xa, 0x43, 0x69,
                     0x99, 0xe3, 0x0, 0x0,  0x0, 0x0, 0x1, 0x3, 0x3,  0x2};
size_t option_len = 20;

void tcp6_init(module_t *mod, int dport)
{
    mod->dport = dport;
    mod->length = sizeof(struct tcphdr) + option_len + ANNOTATION_LEN + Conf::optout_url.size();
}

void tcp6_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    static mark_t *mark;
    /* make tcp header  */
    struct tcphdr *tcp6 = (struct tcphdr *)data;
    data += sizeof(struct tcphdr);

    memset(tcp6, 0, mod->length);
    tcp6->syn = 1;
    tcp6->th_sport = htons(Conf::sport); // fixed port
    tcp6->th_dport = htons(mod->dport);
    tcp6->th_off = (sizeof(struct tcphdr) + option_len) / 4;

    // mark: low 16 bits of the 32-bit th_seq carry the host-order mark;
    // htonl swaps the whole 32-bit field to network order (single swap).
    tcp6->th_seq = htonl((uint32_t)make_mark(hop, mod->id_, time));

    tcp6->th_win = htons(8192);

    /* make tcp options */
    memcpy(data, options, option_len);
    data += option_len;

    /* append opt-out URL after the 2-byte cksum slot (TCP payload) */
    if (!Conf::optout_url.empty())
        memcpy(data + ANNOTATION_LEN, Conf::optout_url.data(), Conf::optout_url.size());

    tcp6->th_sum = 0;
    tcp6->th_sum = p_cksum(ip6, IPPROTO_TCP, (uint8_t *)tcp6, mod->length);

    /* recalculate checksum to a constant value */
    uint16_t *fake = (uint16_t *)data;
    uint16_t crafted_cksum = htons(0xface);
    *fake = compute_data(tcp6->th_sum, crafted_cksum);
    tcp6->th_sum = crafted_cksum;
}

uint16_t tcp6_get_raw_mark(module_t *mod, const uint8_t *data, size_t data_len)
{
    (void)mod;
    if (data_len < sizeof(struct tcphdr))
        return 0;
    struct tcphdr *tcp6 = (struct tcphdr *)data;
    if (tcp6->ack)
    {
        /* Process response   */

        /* Validate port */
        if (ntohs(tcp6->th_dport) != Conf::sport)
            return 0;

        if (tcp6->rst)
            // A RST in response to our SYN acknowledges SYN's one sequence
            // number plus the two annotation bytes.  TCP options do not
            // consume sequence space.  Do not use mod->length here: ICMP
            // errors and ESP decoding legitimately call this on templates.
            return ntohl(tcp6->ack_seq) - 1 - ANNOTATION_LEN;

        if (tcp6->syn)
            return ntohl(tcp6->ack_seq) - 1;
    }
    else
    {
        /* Process request   */

        /* Validate port */
        if (ntohs(tcp6->th_sport) != Conf::sport)
            return 0;

        if (tcp6->syn)
            return ntohl(tcp6->seq);
    }
    return 0;
}

module_t module_tcp6 = {
    .id_ = 0,
    .name = "tcp6",
    .description = "Standard TCP synscan",
    .dport = 80,
    .protocol = IPPROTO_TCP,
    .length = 0,
    .init = &tcp6_init,
    .get_desc = &module_get_desc,
    .clone = &module_clone,
    .free = &module_free,
    .make = &tcp6_make,
    .get_raw_mark = &tcp6_get_raw_mark,
    .fields = NULL,
};

extern "C" void load_tcp6_module()
{
    add_module(&module_tcp6);
}

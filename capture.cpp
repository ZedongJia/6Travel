#include "capture.h"
#include "conf.h"
#include "context.h"
#include "modules/module.h"
#include "utils.h"
#include <arpa/inet.h>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <net/ethernet.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <pcap/pcap.h>
#include <pthread.h>
#include <unistd.h>

pcap_t *AsyncSniffer::handle = nullptr;
pthread_t AsyncSniffer::sniffer;
bool AsyncSniffer::capture_started = false;
bool AsyncSniffer::capture_ready = false;
std::mutex AsyncSniffer::capture_mutex;
std::condition_variable AsyncSniffer::capture_ready_cv;

struct module_t *AsyncSniffer::ul_mod;
struct module_t *AsyncSniffer::esp_mod;

void AsyncSniffer::start_capture()
{
    char errbuf[PCAP_ERRBUF_SIZE];

    // pcap_open_live(..., timeout=1000) buffers a local reply for up to one
    // second.  That races exactly with Conf::waiting_time=1 s and turns a
    // received local RST/Echo into a false timeout.  Immediate mode is part
    // of measurement correctness here, not merely a latency optimization.
    handle = pcap_create(Conf::if_name.c_str(), errbuf);
    if (handle == nullptr)
    {
        fatal("Failed to open pcap device: %s", errbuf);
    }
    if (pcap_set_snaplen(handle, BUFSIZ) != 0 ||
        pcap_set_promisc(handle, 1) != 0 ||
        pcap_set_timeout(handle, 100) != 0 ||
        pcap_set_immediate_mode(handle, 1) != 0)
    {
        std::string error = pcap_geterr(handle);
        pcap_close(handle);
        handle = nullptr;
        fatal("Failed to configure pcap device: %s", error.c_str());
    }
    int activate_rc = pcap_activate(handle);
    if (activate_rc < 0)
    {
        std::string error = pcap_geterr(handle);
        pcap_close(handle);
        handle = nullptr;
        fatal("Failed to activate pcap device: %s", error.c_str());
    }

    struct bpf_program fp;
    // char filter_exp[] = "ip6";
    char filter_exp[255];
    memset(filter_exp, 0, 255);
    sprintf(filter_exp, "dst %s", Conf::src_ip6);
    if (pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1)
    {
        pcap_close(handle);
        fatal("Failed to compile filter: %s", pcap_geterr(handle));
    }

    if (pcap_setfilter(handle, &fp) == -1)
    {
        pcap_close(handle);
        fatal("Failed to set filter: %s", pcap_geterr(handle));
    }
    // Bind decoders before the capture thread can receive its first packet.
    ul_mod = module_ul_mod();
    esp_mod = module_esp_mod();

    {
        std::lock_guard<std::mutex> lock(capture_mutex);
        capture_ready = false;
    }
    int rc = pthread_create(&sniffer, NULL, AsyncSniffer::capturing, NULL);
    if (rc)
    {
        fatal("Failed to create thread: %s", strerror(rc));
    }

    capture_started = true;
    // A fast local RST/Echo reply can otherwise arrive before the first pcap
    // dispatch and be recorded as a false timeout.
    std::unique_lock<std::mutex> lock(capture_mutex);
    capture_ready_cv.wait(lock, [] { return capture_ready; });
}

void AsyncSniffer::stop_capture()
{
    if (handle == nullptr)
        return;
    // SIGINT is process-directed and made successful probes exit with 130.
    // Ask libpcap to leave pcap_loop(), wait for the thread, then free handle.
    pcap_breakloop(handle);
    if (capture_started)
    {
        pthread_join(sniffer, nullptr);
        capture_started = false;
    }
    pcap_close(handle);
    handle = nullptr;
}

void *AsyncSniffer::capturing(void *data)
{
    (void)data;
    {
        std::lock_guard<std::mutex> lock(capture_mutex);
        capture_ready = true;
    }
    capture_ready_cv.notify_one();
    pcap_loop(handle, -1, packet_handler, NULL);
    return nullptr;
}

void AsyncSniffer::packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet)
{
    (void)user_data;
    /*
    Only receive specific upper-layer protocol and icmpv6 error message
    */
    static const uint8_t *data;
    static size_t data_len;

    data = packet;
    data_len = pkthdr->len;

    if (data_len < sizeof(struct ether_header) + sizeof(struct ip6_hdr))
        return;

    data += sizeof(struct ether_header);
    data_len -= sizeof(struct ether_header);

    struct ip6_hdr *ip6 = (struct ip6_hdr *)data;
    data += sizeof(struct ip6_hdr);
    data_len -= sizeof(struct ip6_hdr);

    if (ip6->ip6_nxt == IPPROTO_ICMPV6)
    {
        // icmpv6 echo reply or icmpv6 error message
        if (data_len < sizeof(struct icmp6_hdr))
            return;

        // 解析收到的ICMPv6包
        struct icmp6_hdr *peek_icmp6 = (struct icmp6_hdr *)data;

        switch (peek_icmp6->icmp6_type)
        {
        case ICMP6_ECHO_REPLY: {
            if (ul_mod->protocol != IPPROTO_ICMPV6)
                return;
            // A matching echo reply — class is fully described by the
            // class tag alone; icmp_type/code are noise (would always be
            // 129/0), so we store them as sentinels.
            process_reply(ip6, ul_mod->get_raw_mark(ul_mod, data, data_len), RC_ICMP6_REPLY, pkthdr->ts);
            break;
        }
        case ICMP6_DST_UNREACH:
        case ICMP6_PACKET_TOO_BIG:
        case ICMP6_PARAM_PROB: {
            process_icmp6_error_message(ip6, data, data_len, pkthdr->ts);
            break;
        }
        case ICMP6_TIME_EXCEEDED: {
            if (peek_icmp6->icmp6_code != ICMP6_TIME_EXCEED_TRANSIT)
                return;
            process_icmp6_error_message(ip6, data, data_len, pkthdr->ts);
            break;
        }
        default:
            break;
        }
    }
    else if (ip6->ip6_nxt == ul_mod->protocol)
    {
        // Upper-layer reply matching our probe.  Discriminate by
        // protocol so the CSV records what actually happened rather than
        // a generic REPLY_TYPE.
        uint8_t rclass = RC_UNSET;
        switch (ul_mod->protocol)
        {
        case IPPROTO_TCP: {
            if (data_len < sizeof(struct tcphdr))
                return;
            struct tcphdr *tcp = (struct tcphdr *)data;
            // Classify by flag combination.  mark recovery happens inside
            // tcp6_get_raw_mark, which knows how to pull the mark out of
            // seq (for SYN+ACK: seq is server's ISN, ack_seq = client_seq+1)
            // vs ack_seq (for RST+ACK: server does not send an ISN).
            if (tcp->syn && tcp->ack)
                rclass = RC_TCP_SYNACK;
            else if (tcp->rst && tcp->ack)
                rclass = RC_TCP_RSTACK;
            else if (tcp->rst)
                rclass = RC_TCP_RSTACK; // treat bare RST like RST-ACK
            else
                rclass = RC_TCP_OTHER;
            break;
        }
        case IPPROTO_UDP: {
            // Any UDP frame back to our source port means the target's
            // application answered (SNMP reply, DNS answer, etc.).
            rclass = RC_UDP_REPLY;
            break;
        }
        default:
            rclass = RC_UNSET;
            break;
        }
        process_reply(ip6, ul_mod->get_raw_mark(ul_mod, data, data_len), rclass, pkthdr->ts);
    }
}

bool is_eh(uint8_t nh)
{
    return nh == IPPROTO_HOPOPTS || nh == IPPROTO_ROUTING || nh == IPPROTO_FRAGMENT || nh == IPPROTO_AH ||
           nh == IPPROTO_DSTOPTS || nh == IPPROTO_MH || nh == 139 || nh == 140;
}

int skip_len(struct ip6_ext *ext, uint8_t nh)
{
    if (nh == IPPROTO_AH)
    {
        // AH: PayloadLen field counts 4-byte units minus 2 (RFC4302)
        return ext->ip6e_len * 4 + 8;
    }
    if (nh == IPPROTO_FRAGMENT)
    {
        // Fragment header is always 8 bytes.
        return 8;
    }
    // HBH / DstOpts / Routing / MH: HdrExtLen in 8-byte units, plus 8.
    return ext->ip6e_len * 8 + 8;
}

const uint8_t *skip_eh(const uint8_t *data, size_t *data_len, uint8_t *nh)
{
    // debug("Parse protocol header {");
    static size_t len;
    static struct ip6_ext *ext;
    // debug("Protocol=%u,", *nh);
    while (true)
    {
        if (!is_eh(*nh))
        {
            break;
        }
        if (*data_len < sizeof(struct ip6_ext))
            return nullptr;
        ext = (struct ip6_ext *)data;
        len = skip_len(ext, *nh);
        if (len > *data_len)
            return nullptr;
        data += len;
        *data_len -= len;

        /* new ext */
        *nh = ext->ip6e_nxt;
        // debug("Protocol=%u,", *nh);
    }
    // debug("}");
    return data;
}

bool validate_mark(struct mark_t *mark)
{
    /* validate time */
    if (mark->time >= Conf::times)
    {
        return false;
    }
    /* validate module id */
    if (mark->mod_id >= Conf::mods.size())
    {
        return false;
    }
    /* validate hop */
    if (mark->hop > Conf::max_hop || mark->hop < Conf::min_hop)
    {
        return false;
    }
    return true;
}

void AsyncSniffer::process_icmp6_error_message(struct ip6_hdr *ip6, const uint8_t *data, size_t data_len,
                                               struct timeval recv_time)
{
    static struct icmp6_hdr *icmp6;
    static struct ip6_hdr *iperr6;
    static uint8_t nh;
    static uint16_t raw_mark;
    static struct mark_t *mark;
    static char src_ip6[INET6_ADDRSTRLEN], dst_ip6[INET6_ADDRSTRLEN];

    icmp6 = (struct icmp6_hdr *)data;
    data += sizeof(struct icmp6_hdr);
    data_len -= sizeof(struct icmp6_hdr);

    if (data_len < sizeof(struct ip6_hdr))
        return;
    iperr6 = (struct ip6_hdr *)data;
    data += sizeof(struct ip6_hdr);
    data_len -= sizeof(struct ip6_hdr);

    nh = iperr6->ip6_nxt;
    data = skip_eh(data, &data_len, &nh);
    if (data == nullptr)
        return;
    if (nh == ul_mod->protocol)
    {
        raw_mark = ul_mod->get_raw_mark(ul_mod, data, data_len);
    }
    else if (nh == esp_mod->protocol)
    {
        raw_mark = esp_mod->get_raw_mark(esp_mod, data, data_len);
    }
    else
    {
        return;
    }

    if (raw_mark == 0)
    {
        return;
    }
    mark = (struct mark_t *)&raw_mark;
    if (!validate_mark(mark))
    {
        return;
    }

    inet_ntop(AF_INET6, &ip6->ip6_src, src_ip6, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &iperr6->ip6_dst, dst_ip6, INET6_ADDRSTRLEN);

    // ICMPv6 error: rclass is RC_ICMP6_ERR, and (icmp_type, icmp_code) carry
    // the discriminating values (e.g. 1/1 admin-prohibited, 3/0 TE-transit).
    ProbeContext::update_resp(dst_ip6, mark, src_ip6, RC_ICMP6_ERR, icmp6->icmp6_type, icmp6->icmp6_code, recv_time);
}

void AsyncSniffer::process_reply(struct ip6_hdr *ip6, uint16_t raw_mark, uint8_t rclass, struct timeval recv_time)
{
    static char src_ip6[INET6_ADDRSTRLEN];
    static struct mark_t *mark;

    if (raw_mark == 0)
    {
        return;
    }
    mark = (struct mark_t *)&raw_mark;
    if (!validate_mark(mark))
    {
        return;
    }
    // source ip
    inet_ntop(AF_INET6, &ip6->ip6_src, src_ip6, INET6_ADDRSTRLEN);

    // Non-error replies: rclass is fully descriptive on its own, so
    // icmp_type/icmp_code are stored as sentinel 0xff.  The CSV writer
    // renders (uint8_t)-1 as "-1".
    ProbeContext::update_resp(src_ip6, mark, src_ip6, rclass, (uint8_t)-1, (uint8_t)-1, recv_time);
}

#include "capture.h"
#include "conf.h"
#include "context.h"
#include "modules/module.h"
#include "utils.h"
#include <arpa/inet.h>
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
#include <csignal>
#include <unistd.h>

pcap_t *AsyncSniffer::handle = nullptr;
pthread_t AsyncSniffer::sniffer;

void AsyncSniffer::start_capture()
{
    char errbuf[PCAP_ERRBUF_SIZE];

    // 打开指定网络接口进行数据包捕获
    handle = pcap_open_live(Conf::if_name.c_str(), BUFSIZ, 1, 1000, errbuf);
    if (handle == nullptr)
    {
        fatal("Failed to open pcap device: %s", errbuf);
    }

    // 设置过滤器，只捕获IPv6数据包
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
    int rc = pthread_create(&sniffer, NULL, AsyncSniffer::capturing, NULL);
    if (rc)
    {
        fatal("Failed to create thread: %s", strerror(rc));
    }
}

void AsyncSniffer::stop_capture()
{
    pthread_kill(sniffer, SIGINT);
    pcap_close(handle);
}

void *AsyncSniffer::capturing(void *data)
{
    pcap_loop(handle, -1, packet_handler, NULL);
    return nullptr;
}

// pcap数据包处理回调函数
void AsyncSniffer::packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet)
{
    static const uint8_t *data;
    static size_t data_len;

    data = packet;
    data_len = pkthdr->len;

    // 确保数据包足够长
    if (data_len < sizeof(struct ether_header) + sizeof(struct ip6_hdr))
        return;

    // 跳过以太网头部
    data += sizeof(struct ether_header);
    data_len -= sizeof(struct ether_header);

    struct ip6_hdr *ip6 = (struct ip6_hdr *)data;
    data += sizeof(struct ip6_hdr);
    data_len -= sizeof(struct ip6_hdr);

    if (ip6->ip6_nxt == IPPROTO_ICMPV6)
    {
        // 确保数据包足够长
        if (data_len < sizeof(struct icmp6_hdr))
            return;

        // 解析收到的ICMPv6包
        struct icmp6_hdr *peek_icmp6 = (struct icmp6_hdr *)data;

        switch (peek_icmp6->icmp6_type)
        {
        case ICMP6_ECHO_REPLY: {
            if (Conf::mod->get_basic_protocol(Conf::mod) != IPPROTO_ICMPV6)
                return;
            process_reply(ip6, Conf::mod->get_label(Conf::mod, data, data_len), pkthdr->ts);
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
    else if (ip6->ip6_nxt == Conf::mod->get_basic_protocol(Conf::mod))
    {
        process_reply(ip6, Conf::mod->get_label(Conf::mod, data, data_len), pkthdr->ts);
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
        return ext->ip6e_len * 4 + 8;
    }
    return ext->ip6e_len * 8 + 8;
}

const uint8_t *skip_eh(const uint8_t *data, size_t *data_len, uint8_t *nh)
{
    debug("Try to find transport layer");
    static size_t len;
    static struct ip6_ext *ext;
    debug("Current layer type: %u", *nh);
    while (true)
    {
        if (!is_eh(*nh))
        {
            debug("%u is not an extension header, break", *nh);
            break;
        }
        ext = (struct ip6_ext *)data;
        len = skip_len(ext, *nh);
        data += len;
        *data_len -= len;

        /* new ext */
        *nh = ext->ip6e_nxt;
        debug("Current layer type: %u", *nh);
    }
    return data;
}

void AsyncSniffer::process_icmp6_error_message(struct ip6_hdr *ip6, const uint8_t *data, size_t data_len,
                                               struct timeval recv_time)
{
    static struct icmp6_hdr *icmp6;
    static struct ip6_hdr *iperr6;
    static uint8_t nh, hop, real_hop;
    static uint32_t fl;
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
    if (nh != IPPROTO_ESP && nh != Conf::mod->get_basic_protocol(Conf::mod))
        return;
    debug("Get inner packet (protocol: %u)", nh);
    fl = Conf::mod->get_label(Conf::mod, data, data_len);
    if (!valabel(fl))
        return;

    inet_ntop(AF_INET6, &ip6->ip6_src, src_ip6, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &iperr6->ip6_dst, dst_ip6, INET6_ADDRSTRLEN);

    /* minus unused hops  */
    hop = gethop(fl);
    real_hop = hop - iperr6->ip6_hlim + 1;
    if (hop > Conf::max_hop || hop < Conf::min_hop)
        return;

    ProbeContext::update_probe(dst_ip6, hop, real_hop, src_ip6, icmp6->icmp6_type, icmp6->icmp6_code, recv_time);
}

void AsyncSniffer::process_reply(struct ip6_hdr *ip6, uint32_t fl, struct timeval recv_time)
{
    static char src_ip6[INET6_ADDRSTRLEN];
    static uint8_t hop;

    if (!valabel(fl))
        return;

    // source ip
    inet_ntop(AF_INET6, &ip6->ip6_src, src_ip6, INET6_ADDRSTRLEN);

    hop = gethop(fl);
    if (hop > Conf::max_hop || hop < Conf::min_hop)
        return;

    ProbeContext::update_probe(src_ip6, hop, hop, src_ip6, REPLY_TYPE, 0, recv_time);
}

#include "prober.h"
#include "conf.h"
#include "context.h"
#include "utils.h"
#include <arpa/inet.h>
#include <chrono>
#include <cstdint>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

Prober::Prober()
{
    memset(&src_in6_, 0, sizeof(in6_addr));
    if (inet_pton(AF_INET6, Conf::src_ip6, &src_in6_) != 1)
        fatal("Bad source address.");

    /* establish raw socket */
    if ((send_socket_ = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0)
        fatal("Create socket failed: %s", strerror(errno));

    memcpy(frame_, Conf::gateway_mac, 6 * sizeof(uint8_t));
    memcpy(frame_ + 6, Conf::src_mac, 6 * sizeof(uint8_t));
    frame_[12] = 0x86; /* IPv6 Ethertype */
    frame_[13] = 0xdd;

    /* Set static IP6 header fields */
    ip6_ = (struct ip6_hdr *)(frame_ + ETHER_HDR_LEN);
    ip6_->ip6_src = src_in6_;
    // ttl and length will be set automatically by each probe action

    ip6_payload_ = frame_ + ETHER_HDR_LEN + sizeof(struct ip6_hdr);

    // set link layer
    memset(&sll_, 0, sizeof(sll_));
    sll_.sll_family = AF_PACKET;
    sll_.sll_ifindex = if_nametoindex(Conf::if_name.c_str());
    memcpy(sll_.sll_addr, Conf::src_mac, 6 * sizeof(uint8_t));
    sll_.sll_halen = ETH_ALEN;

    /* per-packet rate pacing setup */
    fast_mode_ = (Conf::pps >= SLOW_THRESHOLD);
    interval_ns_ = (long)(1000000000.0 / (double)Conf::pps);
    info("Rate pacing: %s mode, target %zu pps, interval %ld ns",
         fast_mode_ ? "busy-wait (deadline poll)" : "nanosleep", Conf::pps, interval_ns_);
}

void Prober::pace_()
{
    /* Lazy-init the absolute anchor on the first packet so pacing aligns to
       the actual start of transmission (no false delay before packet #1). */
    if (!paced_inited_)
    {
        next_send_ = std::chrono::steady_clock::now();
        paced_inited_ = true;
    }
    next_send_ += std::chrono::nanoseconds(interval_ns_);

    if (fast_mode_)
    {
        /* Fast mode: time-driven busy-wait.
           Poll the wall clock until the deadline is reached.
           - Automatically adapts to CPU speed / frequency scaling / load.
           - Accurate from the very first packet (no calibration phase).
           - PAUSE hint reduces power and pipeline contention on x86. */
#if defined(__x86_64__) || defined(__i386__)
        while (std::chrono::steady_clock::now() < next_send_)
        {
            __builtin_ia32_pause();
        }
#else
        while (std::chrono::steady_clock::now() < next_send_)
        {
            /* pure spin on other architectures */
        }
#endif
    }
    else
    {
        /* Slow mode: relinquish the CPU until the next deadline. */
        std::this_thread::sleep_until(next_send_);
    }
}

int Prober::send_probe(const std::string &dst, struct module_t *mod, int hop)
{
    static struct mark_t mark;
    static struct timeval sent_time;

    /* init mark */
    mark.hop = hop;
    mark.mod_id = mod->id_;

    memset(&dst_in6_, 0, sizeof(in6_addr));
    // transfer destination address to dest_addr
    if (inet_pton(AF_INET6, dst.c_str(), &dst_in6_) != 1)
    {
        warn("Invalid destination address: %s", dst.c_str());
        return -1;
    }

    /* set the rest part of IP6 header */
    ip6_->ip6_flow = htonl(0x6 << 28 | 0 << 20 | Conf::flowid); // fixed flow label
    ip6_->ip6_dst = dst_in6_;
    ip6_->ip6_hlim = hop;
    ip6_->ip6_plen = htons(mod->length);
    ip6_->ip6_nxt = mod->protocol;

    frame_len_ = ETHER_HDR_LEN + sizeof(struct ip6_hdr) + mod->length;

    for (uint8_t i = 0; i < Conf::times; i++)
    {
        /* set mark and make upper-layer */
        mark.time = i;
        mod->make(mod, ip6_, ip6_payload_, hop, i);

        gettimeofday(&sent_time, nullptr);

        /* add request */
        ProbeContext::add_blank_resp(dst, &mark, sent_time);

        if (sendto(send_socket_, frame_, frame_len_, 0, (struct sockaddr *)&sll_, sizeof(sll_)) < 0)
        {
            fatal("%s: error: %s", __func__, strerror(errno));
        }

        /* uniform per-packet pacing */
        pace_();
    }

    return 0;
}

#ifndef PROBER_H
#define PROBER_H

#include "conf.h"
#include <chrono>
#include <cstdint>
#include <netpacket/packet.h>
#include <string>

#define MAX_FRAME_SIZE 2048

class Prober
{
  public:
    Prober();

    int send_probe(const std::string &dst, struct module_t *mod, int hop);

  private:
    /* Socket */
    struct in6_addr src_in6_;
    struct in6_addr dst_in6_;
    struct sockaddr_ll sll_;
    uint8_t frame_[MAX_FRAME_SIZE];
    uint32_t frame_len_;
    struct ip6_hdr *ip6_;
    uint8_t *ip6_payload_;
    int send_socket_;

    /* Per-packet rate pacing */
    static constexpr size_t SLOW_THRESHOLD = 50; // pps boundary: < 50 uses sleep

    bool fast_mode_ = false;   // Conf::pps >= SLOW_THRESHOLD
    long interval_ns_ = 0;     // per-packet interval in ns (1e9 / pps)
    bool paced_inited_ = false; // lazy anchor for the first packet
    std::chrono::steady_clock::time_point next_send_; // absolute deadline for next packet

    void pace_(); // apply per-packet throttle after each sendto
};

#endif // PROBER_H
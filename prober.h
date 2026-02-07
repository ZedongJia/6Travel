#ifndef PROBER_H
#define PROBER_H

#include "conf.h"
#include <chrono>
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
};

#endif // PROBER_H
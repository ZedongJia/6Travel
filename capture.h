#ifndef LISTENER_H
#define LISTENER_H

#include "./modules/module.h"
#include <condition_variable>
#include <mutex>
#include <netinet/icmp6.h>
#include <pcap/pcap.h>
#include <pthread.h>

class AsyncSniffer
{
  private:
    static pcap_t *handle;
    static pthread_t sniffer;
    static bool capture_started;
    static bool capture_ready;
    static std::mutex capture_mutex;
    static std::condition_variable capture_ready_cv;

    static struct module_t *ul_mod;
    static struct module_t *esp_mod;

  public:
    static void start_capture();
    static void stop_capture();

  private:
    static void *capturing(void *);
    static void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet);
    static void process_icmp6_error_message(struct ip6_hdr *ip6, const uint8_t *data, size_t data_len,
                                            struct timeval recv_time);
    // rclass is the protocol-neutral classification the caller already
    // derived from IP6 next-header + (for TCP) flag combination.
    static void process_reply(struct ip6_hdr *ip6, uint16_t raw_mark, uint8_t rclass, struct timeval recv_time);
};

#endif // LISTENER_H

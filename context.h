#ifndef CONTEXT_H
#define CONTEXT_H

#include "bucket.h"
#include "conf.h"
#include "prober.h"
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <vector>

enum probe_action_t
{
    PA_SKIP,  // skip current target
    PA_PROBE, // probe current target
    PA_WRITE, // write current target
};

#define UNSET 0
/*
  We already have ICMPv6 error message types (1~4)
*/
#define TIMEOUT_TYPE 5
#define REPLY_TYPE 6

struct probe_info
{
    std::string sender; // response from
    struct timeval ts;  // sent timestamp
    double rtt;         // round trip time
    uint8_t real_hop;   // real hop of sender
    uint8_t type;       // Type
    uint8_t code;       // Code
};

struct probe_stat
{
    std::map<uint8_t, probe_info> hists; // record the sent, also record the recv
    uint8_t probe;                       // current hop
    uint8_t ret;                         // return hop
    uint8_t low;                         // will be updated
    uint8_t high;                        // will be updated
    bool is_done;
};

class ProbeContext
{
  private:
    // 存储探测结果的容器
    static std::map<std::string, probe_stat> dst_stats_;
    // 用于线程安全的互斥锁
    static std::mutex context_mutex_;
    // 每跳一个令牌桶
    static std::vector<TokenBucket> token_buckets_;

  public:
    static void add_probe(const std::string &dst, uint8_t hop, struct timeval send_ts);

    static void update_probe(const std::string &dst, uint8_t hop, uint8_t real_hop, const std::string source_ip,
                             uint8_t icmp_type, uint8_t icmp_code, struct timeval recv_ts);

    static enum probe_action_t pruning(const std::string &dst);

    /* get the rest hops in descending order */
    static uint8_t searching(const std::string &dst);

    static void add_status(const std::string &dst);

    static void erase_status(const std::string &dst);

    template <typename Func> static void apply(Func apply_func)
    {
        std::lock_guard<std::mutex> lock(context_mutex_);
        apply_func(dst_stats_);
    }

    static void clear();

    /* token buckets */
    static void init_token_buckets();
    static void update_token_bucket(int hop, int capacity);

  private:
    static bool is_avail_(std::map<uint8_t, probe_info> hists, int hop);

    static bool can_consume_token_(int hop);
    static bool consume_token_(int hop);
    static size_t get_bucket_tokens_(int hop);
};

#endif // SIXTRA_H
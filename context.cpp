#include "context.h"
#include "utils.h"
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <netinet/icmp6.h>
#include <sys/time.h>
#include <sys/types.h>
#include <vector>

std::map<std::string, probe_stat> ProbeContext::dst_stats_;
std::mutex ProbeContext::context_mutex_;
std::vector<TokenBucket> ProbeContext::token_buckets_;
#define BKT_HOP(hop) (hop - Conf::min_hop)

void ProbeContext::add_probe(const std::string &dst, uint8_t hop, struct timeval send_ts)
{
    std::lock_guard<std::mutex> lock(context_mutex_);

    /* create new entry */
    dst_stats_[dst].hists[hop] = {.ts = send_ts, .rtt = 0, .real_hop = 0, .type = UNSET, .code = 0};

    /* update current probing hop */
    dst_stats_[dst].probe = hop;
    debug("Sent <dst=%s, hop=%d, time=%.2fms>", dst.c_str(), hop, send_ts.tv_sec + send_ts.tv_usec / 1000.0);
}

void ProbeContext::update_probe(const std::string &pdst, uint8_t hop, uint8_t real_hop, const std::string sender,
                                uint8_t icmp_type, uint8_t icmp_code, struct timeval recv_ts)
{
    std::lock_guard<std::mutex> lock(context_mutex_);

    /* acquire dst stat */
    if (dst_stats_.find(pdst) == dst_stats_.end())
        return;
    auto &stat = dst_stats_[pdst];

    /* acquire info */
    if (stat.hists.find(hop) == stat.hists.end())
        return;
    auto &info = stat.hists[hop];

    /* check duplicate response? */
    if (info.type != UNSET)
        return;

    /* check rtt*/
    auto rtt = tsdiff_ms(recv_ts, info.ts);
    // unvalid response, drop it
    if (rtt / 1000 > Conf::waiting_time)
        return;

    if (icmp_type != ICMP6_TIME_EXCEEDED or real_hop != hop)
    {
        // DU / PP / PTB / TE (loop)
        stat.is_done = true;
        stat.ret = hop;
    }

    info.sender = sender;
    info.type = icmp_type;
    info.code = icmp_code;
    info.real_hop = real_hop;
    info.rtt = rtt;
    debug("Recv <type=%d, from=%s, orgin-dst=%s, hop=%d(%d), rtt=%.2fms}", int(icmp_type), sender.c_str(), pdst.c_str(),
          real_hop, hop, info.rtt);
}

enum probe_action_t ProbeContext::pruning(const std::string &dst)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    auto &stat = dst_stats_[dst];
    auto &hists = dst_stats_[dst].hists;
    auto &pinfo = hists[stat.probe];

    /* check done? */
    if (stat.is_done)
    {
        return PA_WRITE;
    }

    /* not done */

    /* check whether probe reseted or not */
    if (stat.probe == 0)
    {
        return PA_PROBE;
    }

    /* probe != 0 */

    /* check response? */
    if (pinfo.real_hop == UNSET)
    {
        /* update time out */
        struct timeval now;
        gettimeofday(&now, nullptr);
        double duration = tsdiff_ms(now, pinfo.ts) / 1000;
        if (duration >= Conf::waiting_time)
        {
            /* Timeout */
            pinfo.type = TIMEOUT_TYPE;
        }
        else
        {
            /* waiting */
            return PA_SKIP;
        }
    }

    /* we have the response here */

    if (pinfo.type == TIMEOUT_TYPE)
    {
        debug("Timeout at hop %d", stat.probe);
        /* high move */
        while (hists.find(stat.high) != hists.end() && (hists[stat.high].type != UNSET) && stat.high >= stat.low)
        {
            debug("%s MOVE high ptr %d->%d", dst.c_str(), stat.high, stat.high - 1);
            stat.high--;
            stat.probe = 0;
        }

        /* low move */
        while (hists.find(stat.low) != hists.end() && (hists[stat.low].type != UNSET) && stat.high >= stat.low)
        {
            debug("%s MOVE low ptr %d->%d", dst.c_str(), stat.low, stat.low + 1);
            stat.low++;
            stat.probe = 0;
        }
    }
    else if (pinfo.type == ICMP6_TIME_EXCEEDED)
    {
        /* move low pointer */
        debug("%s MOVE low ptr %d->%d", dst.c_str(), stat.low, stat.probe + 1);
        stat.low = stat.probe + 1;
        stat.ret = stat.probe;
        stat.probe = 0;
    }
    else
    {
        fatal("Failed to prune, unexpected probe_info type");
    }

    /* out of scope */
    if (stat.low > stat.high)
    {
        return PA_WRITE;
    }

    return PA_PROBE;
}

static uint8_t getmid(uint8_t left, uint8_t right)
{
    return (left + right) / 2 + (left + right) % 2;
}

uint8_t ProbeContext::searching(const std::string &dst)
{
    /**
    binary search + random search
    */
    std::lock_guard<std::mutex> lock(context_mutex_);
    uint8_t next_hop = 0;
    uint8_t &probe = dst_stats_[dst].probe, &low = dst_stats_[dst].low, &high = dst_stats_[dst].high;
    auto &hists = dst_stats_[dst].hists;

    /* probe will never be low or high here */
    assert(probe != high);
    assert(probe != low);

    /* define vars */
    uint8_t left, right;
    size_t ltoks, rtoks, tok_sum;

    /* init probe */
    if (probe != 0)
    {
        // span
        left = getmid(low, probe - 1);
        right = getmid(probe + 1, high);
        debug("%s Search left:(%d,%d,%d) right:(%d,%d,%d)", dst.c_str(), low, left, probe - 1, probe + 1, right, high);
    }
    else
    {
        // init probe
        left = right = getmid(low, high);
        debug("%s Search left=right:(%d,%d,%d)", dst.c_str(), low, left, high);
    }

    while (true)
    {
        bool lavail = is_avail_(hists, left), ravail = is_avail_(hists, right);
        debug("left lavail: %d, right avail: %d", lavail, ravail);
        if (lavail && ravail)
        {
            // (at least) left == 1 right == 1
            ltoks = get_bucket_tokens_(left);
            rtoks = get_bucket_tokens_(right);
            tok_sum = ltoks + rtoks;
            if (rand() % tok_sum < ltoks)
                next_hop = left;
            else
                next_hop = right;
            consume_token_(next_hop);
            debug("%s CHOOSE: %d (ltoken:%ld, rtoken:%ld)", dst.c_str(), next_hop, ltoks, rtoks);
            break;
        }
        else if (!lavail && !ravail)
        {
            if (left == low || right == high)
            {
                // restart (for load balance)
                probe = 0;
                next_hop = 0;
                debug("%s REACH BOUNDARY", dst.c_str());
                break;
            }
            else
            {
                // force to choose right to trigger pruning
                next_hop = right;
                debug("%s CHOOSE SEARCH: %d (want to hit high)", dst.c_str(), next_hop);
            }
            // choose next left and right
            left = getmid(low, next_hop - 1);
            right = getmid(next_hop + 1, high);
            debug("%s Search left:(%d,%d,%d) right:(%d,%d,%d)", dst.c_str(), low, left, next_hop - 1, next_hop + 1,
                  right, high);
        }
        else
        {
            if (lavail)
            {
                next_hop = left;
                debug("%s CHOOSE: %d (left avail)", dst.c_str(), next_hop);
            }
            else
            {
                next_hop = right;
                debug("%s CHOOSE: %d (right avail)", dst.c_str(), next_hop);
            }
            consume_token_(next_hop);
            break;
        }
    }

    return next_hop;
}

void ProbeContext::add_status(const std::string &dst)
{
    std::lock_guard<std::mutex> lock(context_mutex_);

    /* added for the first time */
    assert(dst_stats_.find(dst) == dst_stats_.end());

    // create new entry
    dst_stats_[dst] = {
        .probe = 0,
        .ret = 0,
        .low = Conf::min_hop,
        .high = Conf::max_hop,
        .is_done = false,
    };
}

void ProbeContext::erase_status(const std::string &dst)
{
    /**
    1. low  > high => write low -1
    2. low <= high => write probe
    write to file
    */
    std::lock_guard<std::mutex> lock(context_mutex_);
    auto &stat = dst_stats_[dst];
    Conf::outfile << dst << ",";

    if (stat.ret == 0)
    {
        /* no trace */
        Conf::outfile << -1 << "," << "*" << "," << -1 << "," << -1 << "," << 0 << std::endl;
    }
    else
    {
        auto &info = stat.hists[stat.ret];
        Conf::outfile << (int)info.real_hop << "," << info.sender << "," << (int)info.type << "," << (int)info.code
                      << "," << info.rtt << std::endl;
    }
    dst_stats_.erase(dst);
}

void ProbeContext::clear()
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    dst_stats_.clear();
}

/* token buckets */
void ProbeContext::init_token_buckets()
{
    // 为每一跳创建令牌桶，默认容量为10
    token_buckets_.clear();
    for (int i = Conf::min_hop; i <= Conf::max_hop; i++)
    {
        token_buckets_.push_back(TokenBucket(Conf::def_tk_cap, std::chrono::milliseconds(Conf::def_refill_intv)));
    }
}

void ProbeContext::update_token_bucket(int hop, int capacity)
{
    TokenBucket &bucket = token_buckets_[BKT_HOP(hop)];
    info("Token bucket(hop %d) resize %zu->%d", hop, bucket.get_capacity(), capacity);
    bucket.reset_capacity(capacity);
}

bool ProbeContext::is_avail_(std::map<uint8_t, probe_info> hists, int hop)
{
    return (hists.find(hop) == hists.end()) && can_consume_token_(hop);
}

bool ProbeContext::can_consume_token_(int hop)
{
    return token_buckets_[BKT_HOP(hop)].can_consume();
}

bool ProbeContext::consume_token_(int hop)
{
    return token_buckets_[BKT_HOP(hop)].consume();
}

size_t ProbeContext::get_bucket_tokens_(int hop)
{
    return token_buckets_[BKT_HOP(hop)].get_tokens();
}
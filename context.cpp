#include "context.h"
#include "modules/module.h"
#include "utils.h"
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <netinet/icmp6.h>
#include <sys/time.h>
#include <sys/types.h>

std::map<std::string, struct tgt_stat_t> ProbeContext::tgt_stats_;
std::mutex ProbeContext::context_mutex_;

// clang-format off
#define SENT    "\033[1;34mSent\033[0m"
#define RECV    "\033[1;36mRecv\033[0m"
#define TIMEOUT "\033[1;30mTimeout\033[0m"
#define MOVE    "\033[1;37mMove\033[0m"
#define CHECK   "\033[1;35mCheck\033[0m"
// clang-format on

const char *resp_class_name(uint8_t rc)
{
    switch (rc)
    {
    case RC_UNSET:       return "unset";
    case RC_TIMEOUT:     return "timeout";
    case RC_ICMP6_REPLY: return "icmp6_reply";
    case RC_ICMP6_ERR:   return "icmp6_err";
    case RC_TCP_SYNACK:  return "tcp_synack";
    case RC_TCP_RSTACK:  return "tcp_rstack";
    case RC_TCP_OTHER:   return "tcp_other";
    case RC_UDP_REPLY:   return "udp_reply";
    default:             return "unknown";
    }
}

void ProbeContext::add_blank_resp(const std::string &tgt, struct mark_t *mark, struct timeval send_ts)
{
    struct tgt_stat_t *tgt_stat;
    struct probe_stat_t *probe_stat;
    struct resp_stat_t *resp_stat;

    std::lock_guard<std::mutex> lock(context_mutex_);

    tgt_stat = &tgt_stats_.at(tgt);

    /* ensure in `add_stat`  */
    probe_stat = &(tgt_stat->probe_stats.at(mark->mod_id));

    /* create new hop-responses entry for once */
    if (probe_stat->hop_resps.find(mark->hop) == probe_stat->hop_resps.end())
    {
        probe_stat->hop_resps[mark->hop] = {.resps = {}, .resp_ptr = nullptr, .has_resp = false};
        /* update current probing hop */
        probe_stat->probe = mark->hop;
    }

    resp_stat = &(probe_stat->hop_resps.at(mark->hop));

    /* make the response for nth */
    resp_stat->resps[mark->time] = {.sender = "",
                                    .ts = send_ts,
                                    .rtt = 0,
                                    .hop = 0,
                                    .rclass = RC_UNSET,
                                    .icmp_type = (uint8_t)-1,
                                    .icmp_code = (uint8_t)-1};

    /* point to this response */
    resp_stat->resp_ptr = &(resp_stat->resps[mark->time]);

    debug("%s {"
          "\n\ttgt=%s,"
          "\n\ttime=%u,"
          "\n\tmod=%s,"
          "\n\thop=%u,"
          "\n\tts=%.6f"
          "\n\t}",
          SENT, tgt.c_str(), mark->time, Use_mods[mark->mod_id]->name, mark->hop,
          send_ts.tv_sec + send_ts.tv_usec / 1000000.0);
}

void ProbeContext::update_resp(const std::string &tgt, struct mark_t *mark, const std::string sender,
                               uint8_t rclass, uint8_t icmp_type, uint8_t icmp_code, struct timeval recv_ts)
{
    struct tgt_stat_t *tgt_stat;
    struct probe_stat_t *probe_stat;
    struct resp_stat_t *resp_stat;
    struct resp_t *resp;
    double rtt;

    std::lock_guard<std::mutex> lock(context_mutex_);

    /* acquire tgt stat */
    if (tgt_stats_.find(tgt) == tgt_stats_.end())
    {
        return;
    }
    tgt_stat = &(tgt_stats_.at(tgt));

    /* acquire tgt mod */
    if (tgt_stat->probe_stats.find(mark->mod_id) == tgt_stat->probe_stats.end())
    {
        return;
    }
    probe_stat = &(tgt_stat->probe_stats.at(mark->mod_id));
    /* acquire info */
    if (probe_stat->hop_resps.find(mark->hop) == probe_stat->hop_resps.end())
    {
        return;
    }
    resp_stat = &(probe_stat->hop_resps.at(mark->hop));

    /* if already have response, drop it */
    if (resp_stat->has_resp)
    {
        return;
    }

    resp = &(resp_stat->resps[mark->time]);

    /* check duplicate response? */
    if (resp->rclass != RC_UNSET)
    {
        return;
    }

    /* check rtt*/
    rtt = tsdiff_ms(recv_ts, resp->ts);

    // unvalid response, drop it
    if (rtt > Conf::waiting_time)
    {
        return;
    }

    // Any class except an ICMPv6 Time-Exceeded (transit) reply is terminal
    // for this probe: either the target answered (echo reply / SYN-ACK /
    // RST-ACK / UDP reply), or a middlebox gave a definitive verdict
    // (admin-prohibited, PTB, parameter-problem).  Only TE means "keep
    // walking further along the path", so it does NOT set is_done.
    bool is_te = (rclass == RC_ICMP6_ERR && icmp_type == ICMP6_TIME_EXCEEDED);
    if (!is_te)
    {
        probe_stat->is_done = true;
    }
    probe_stat->ret = mark->hop;

    // bind response
    resp_stat->has_resp = true;
    resp_stat->resp_ptr = resp;

    resp->sender = sender;
    resp->rclass = rclass;
    resp->icmp_type = icmp_type;
    resp->icmp_code = icmp_code;
    resp->hop = mark->hop;
    resp->rtt = rtt;
    debug("%s {"
          "\n\tclass=%s,"
          "\n\tfrom=%s,"
          "\n\torgin-tgt=%s,"
          "\n\ttime=%u,"
          "\n\tmod=%s,"
          "\n\thop=%u,"
          "\n\trtt=%.2fms"
          "\n\t}",
          RECV, resp_class_name(rclass), sender.c_str(), tgt.c_str(), mark->time, Use_mods[mark->mod_id]->name,
          mark->hop, resp->rtt);
}

enum probe_action_t ProbeContext::pruning(const std::string &tgt, uint8_t mod_id)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct tgt_stat_t *tgt_stat = &(tgt_stats_.at(tgt));
    struct probe_stat_t *probe_stat = &(tgt_stat->probe_stats.at(mod_id));
    std::map<uint8_t, struct resp_stat_t> *hop_resps = &(probe_stat->hop_resps);
    struct resp_stat_t *presp;

    /* check done? */
    if (probe_stat->is_done)
    {
        return PA_WRITE;
    }

    /* check timepoint */
    if (std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tgt_stat->last_sent)
            .count() < Conf::gap_time)
    {
        return PA_PASS;
    }

    /* skip the empty case */
    if (hop_resps->empty())
    {
        return PA_PROBE;
    }

    /* check whether probe reseted or not */
    if (probe_stat->probe == 0)
    {
        return PA_PROBE;
    }

    presp = &(hop_resps->at(probe_stat->probe));

    /* check response? */
    if (!presp->has_resp)
    {
        /* update time out */
        struct timeval now;
        gettimeofday(&now, nullptr);
        double duration = tsdiff_ms(now, presp->resp_ptr->ts);
        if (duration >= Conf::waiting_time)
        {
            /* Timeout */
            presp->has_resp = true;
            presp->resp_ptr->rclass = RC_TIMEOUT;
            debug("%s {"
                  "\n\ttgt=%s,"
                  "\n\tmod=%s,"
                  "\n\thop=%d,"
                  "\n\t}",
                  TIMEOUT, tgt.c_str(), Use_mods[mod_id]->name, probe_stat->probe);
        }
        else
        {
            /* waiting */
            return PA_PASS;
        }
    }

    /* we have the response here */
    // Only ICMPv6 Time-Exceeded (TE) needs the low-pointer bump — that's
    // the "we haven't reached the target yet, try further" signal.  All
    // other rclass values mean "we're done with this hop": either the
    // target answered (echo reply / SYN-ACK / RST-ACK / UDP reply), or a
    // definitive middlebox verdict came back (admin-prohibited etc.), or
    // we timed out.
    if (presp->resp_ptr->rclass == RC_ICMP6_ERR &&
        presp->resp_ptr->icmp_type == ICMP6_TIME_EXCEEDED)
    {
        /* move low pointer */
        debug("%s {"
              "\n\taddr=%s,"
              "\n\tmod=%s,"
              "\n\tlow ptr=%d->%d,"
              "\n\t}",
              MOVE, tgt.c_str(), Use_mods[mod_id]->name, probe_stat->low, probe_stat->probe + 1);
        probe_stat->low = probe_stat->probe + 1;
        // probe_stat.ret = probe_stat.probe;
        probe_stat->probe = 0;
    }

    /* high move */
    while (hop_resps->find(probe_stat->high) != hop_resps->end() && hop_resps->at(probe_stat->high).has_resp &&
           probe_stat->high >= probe_stat->low)
    {
        /* move high pointer */
        debug("%s {"
              "\n\taddr=%s,"
              "\n\tmod=%s,"
              "\n\thigh ptr=%d->%d,"
              "\n\t}",
              MOVE, tgt.c_str(), Use_mods[mod_id]->name, probe_stat->high, probe_stat->high - 1);
        probe_stat->high--;
        probe_stat->probe = 0;
    }

    /* low move */
    while (hop_resps->find(probe_stat->low) != hop_resps->end() && hop_resps->at(probe_stat->low).has_resp &&
           probe_stat->high >= probe_stat->low)
    {
        /* move low pointer */
        debug("%s {"
              "\n\taddr=%s,"
              "\n\tmod=%s,"
              "\n\tlow ptr=%d->%d,"
              "\n\t}",
              MOVE, tgt.c_str(), Use_mods[mod_id]->name, probe_stat->low, probe_stat->low + 1);
        probe_stat->low++;
        probe_stat->probe = 0;
    }

    /* out of scope */
    if (probe_stat->low > probe_stat->high)
    {
        // BUG 1: should set is_done to true
        probe_stat->is_done = true;
        return PA_WRITE;
    }

    return PA_PROBE;
}

static uint8_t getmid(uint8_t left, uint8_t right)
{
    return (left + right) / 2 + (left + right) % 2;
}

uint8_t ProbeContext::searching(const std::string &tgt, uint8_t mod_id)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct tgt_stat_t *tgt_stat = &(tgt_stats_.at(tgt));
    struct probe_stat_t *probe_stat = &(tgt_stat->probe_stats.at(mod_id));
    uint8_t next_hop = 0;
    uint8_t &probe = probe_stat->probe, &low = probe_stat->low, &high = probe_stat->high;
    std::map<uint8_t, struct resp_stat_t> *hop_resps = &(probe_stat->hop_resps);

    /* for the first probe */
    if (hop_resps->empty())
    {
        // end-to-end
        next_hop = probe_stat->high;

        // fix bug: time was not reset
        goto label_return_next_hop;
    }

    /* define vars */
    uint8_t right;

    /* probe will never be low or high here */
    assert(probe != high);
    assert(probe != low);

    /* find the last responsive node */
    if (probe != 0)
    {
        // span
        right = getmid(probe + 1, high);
        debug("%s {"
              "\n\taddr=%s,"
              "\n\tmod=%s,"
              "\n\trange=[%d,%d],"
              "\n\tchoose=%d,"
              "\n\t}",
              CHECK, tgt.c_str(), Use_mods[mod_id]->name, probe + 1, high, right);
    }
    else
    {
        // init probe
        right = getmid(low, high);
        // New: random add a offset to the start position
        right = rand() % (high - right + 1) + right;
        debug("%s {"
              "\n\taddr=%s,"
              "\n\tmod=%s,"
              "\n\trange=[%d,%d],"
              "\n\tchoose=%d(init),"
              "\n\t}",
              CHECK, tgt.c_str(), Use_mods[mod_id]->name, low, high, right);
    }

    while (right <= high)
    {
        if (hop_resps->find(right) == hop_resps->end())
        {
            // probe it
            next_hop = right;
            break;
        }
        else
        {
            // find next
            debug("%s {"
                  "\n\taddr=%s,"
                  "\n\tmod=%s,"
                  "\n\trange=[%d,%d],"
                  "\n\tchoose=%d,"
                  "\n\t}",
                  CHECK, tgt.c_str(), Use_mods[mod_id]->name, right + 1, high, getmid(right + 1, high));
            right = getmid(right + 1, high);
        }
    }

label_return_next_hop:
    if (next_hop != 0)
    {
        /* update last sent */
        tgt_stat->last_sent = std::chrono::steady_clock::now();
    }
    return next_hop;
}

void ProbeContext::add_tgt(const std::string &tgt)
{
    std::lock_guard<std::mutex> lock(context_mutex_);

    /* added for the first time */
    assert(tgt_stats_.find(tgt) == tgt_stats_.end());

    /* create target entry */
    tgt_stats_[tgt] = {.probe_stats = {}, .last_sent = std::chrono::steady_clock::now()};

    for (auto &mod : Conf::mods)
    {
        /* create module probe entry */
        tgt_stats_.at(tgt).probe_stats[mod->id_] = {
            .hop_resps = {},
            .probe = 0,
            .ret = 0,
            .low = Conf::min_hop,
            .high = Conf::max_hop,
            .is_done = false,
        };
    }
}

bool ProbeContext::trace_response(const std::string &tgt, uint8_t mod_id,
                                  uint8_t hop, struct resp_t &response)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    auto target = tgt_stats_.find(tgt);
    if (target == tgt_stats_.end())
        return false;
    auto module = target->second.probe_stats.find(mod_id);
    if (module == target->second.probe_stats.end())
        return false;
    auto entry = module->second.hop_resps.find(hop);
    if (entry == module->second.hop_resps.end())
        return false;
    struct resp_stat_t &stat = entry->second;
    if (!stat.has_resp)
    {
        struct timeval now;
        gettimeofday(&now, nullptr);
        if (tsdiff_ms(now, stat.resps[0].ts) < Conf::waiting_time)
            return false;
        stat.resps[0].rclass = RC_TIMEOUT;
        stat.has_resp = true;
    }
    response = stat.resps[0];
    return true;
}

void ProbeContext::drop_tgt(const std::string &tgt)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    tgt_stats_.erase(tgt);
}

void ProbeContext::erase_tgt(const std::string &tgt)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct tgt_stat_t *stat = &(tgt_stats_.at(tgt));
    Conf::outfile << tgt;
    for (auto &mod : Conf::mods)
    {
        /* print hop,sender,class,icmp_type,icmp_code,rtt */
        struct probe_stat_t *probe_stat = &(stat->probe_stats.at(mod->id_));
        if (probe_stat->ret == 0)
        {
            /* no trace — never sent or never resolved */
            Conf::outfile << "," << -1 << ","
                          << "*"
                          << "," << resp_class_name(RC_TIMEOUT) << "," << -1 << "," << -1 << "," << 0;
        }
        else
        {
            struct resp_t *resp = probe_stat->hop_resps.at(probe_stat->ret).resp_ptr;
            // icmp_type/icmp_code carry (uint8_t)-1 (== 255) as sentinel
            // for non-error classes; render as signed -1 so post-processing
            // can distinguish "no ICMPv6 fields" from real ICMPv6 codes.
            int t = (resp->rclass == RC_ICMP6_ERR) ? (int)resp->icmp_type : -1;
            int c = (resp->rclass == RC_ICMP6_ERR) ? (int)resp->icmp_code : -1;
            Conf::outfile << "," << (int)resp->hop << "," << resp->sender << "," << resp_class_name(resp->rclass) << ","
                          << t << "," << c << "," << resp->rtt;
        }
    }

    Conf::outfile << std::endl;

    tgt_stats_.erase(tgt);
}

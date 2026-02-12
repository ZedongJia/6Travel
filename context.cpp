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

void ProbeContext::add_blank_resp(const std::string &tgt, struct mark_t *mark, struct timeval send_ts)
{
    struct probe_stat_t *probe_stat;
    struct resp_stat_t *hop_resps;

    std::lock_guard<std::mutex> lock(context_mutex_);

    /* ensure in `add_stat`  */
    probe_stat = &(tgt_stats_.at(tgt).probe_stats.at(mark->mod_id));

    /* create new hop-responses entry for once */
    if (probe_stat->hop_resps.find(mark->hop) == probe_stat->hop_resps.end())
    {
        probe_stat->hop_resps[mark->hop] = {.resps = {}, .has_resp = false};
        /* update current probing hop */
        probe_stat->probe = mark->hop;
    }

    hop_resps = &(probe_stat->hop_resps.at(mark->hop));

    /* make the response for nth */
    hop_resps->resps[mark->time] = {.ts = send_ts, .rtt = 0, .real_hop = 0, .type = UNSET, .code = 0};

    /* point to this response */
    hop_resps->resp_ptr = &(hop_resps->resps[mark->time]);

    debug("%s {"
          "\n\ttgt=%s,"
          "\n\ttime=%u,"
          "\n\tmod=%s,"
          "\n\thop=%u,"
          "\n\tts=%.6f"
          "\n\t}",
          SENT, tgt.c_str(), mark->time, Reg_mod_names[mark->mod_id], mark->hop,
          send_ts.tv_sec + send_ts.tv_usec / 1000000.0);
}

void ProbeContext::update_resp(const std::string &tgt, struct mark_t *mark, uint8_t real_hop, const std::string sender,
                               uint8_t resp_type, uint8_t resp_code, struct timeval recv_ts)
{
    std::map<uint8_t, struct probe_stat_t> *probe_stats;
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct probe_stat_t *probe_stat;
    struct resp_stat_t *resp_stat;
    struct resp_t *resp;
    double rtt;

    /* acquire tgt stat */
    if (tgt_stats_.find(tgt) == tgt_stats_.end())
        return;
    probe_stats = &(tgt_stats_.at(tgt).probe_stats);

    /* acquire tgt mod */
    if (probe_stats->find(mark->mod_id) == probe_stats->end())
        return;
    probe_stat = &(probe_stats->at(mark->mod_id));

    /* acquire info */
    if (probe_stat->hop_resps.find(mark->hop) == probe_stat->hop_resps.end())
        return;
    resp_stat = &(probe_stat->hop_resps.at(mark->hop));

    /* if already have response, drop it */
    if (resp_stat->has_resp)
        return;

    resp = &(resp_stat->resps[mark->time]);

    /* check duplicate response? */
    if (resp->type != UNSET)
        return;

    /* check rtt*/
    rtt = tsdiff_ms(recv_ts, resp->ts);

    // unvalid response, drop it
    if (rtt > Conf::waiting_time)
        return;

    if (resp_type != ICMP6_TIME_EXCEEDED or real_hop != mark->hop)
    {
        // DU / PP / PTB / TE (loop)
        probe_stat->is_done = true;
    }
    probe_stat->ret = mark->hop;

    // bind response
    resp_stat->has_resp = true;
    resp_stat->resp_ptr = resp;

    resp->sender = sender;
    resp->type = resp_type;
    resp->code = resp_code;
    resp->real_hop = real_hop;
    resp->rtt = rtt;
    debug("%s {"
          "\n\ttype=%u,"
          "\n\tfrom=%s,"
          "\n\torgin-tgt=%s,"
          "\n\ttime=%u,"
          "\n\tmod=%s,"
          "\n\thop=%u(%u),"
          "\n\trtt=%.2fms"
          "\n\t}",
          RECV, resp_type, sender.c_str(), tgt.c_str(), mark->time, Reg_mod_names[mark->mod_id], mark->hop, real_hop,
          resp->rtt);
}

enum probe_action_t ProbeContext::pruning(const std::string &tgt, uint8_t mod_id)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct tgt_stat_t *tgt_stat = &(tgt_stats_.at(tgt));
    struct probe_stat_t *probe_stat = &(tgt_stat->probe_stats.at(mod_id));
    std::map<uint8_t, struct resp_stat_t> *hop_resps = &(probe_stat->hop_resps);
    struct resp_stat_t *presp;

    /* skip the empty case */
    if (hop_resps->empty())
        goto label_probe;

    /* check done? */
    if (probe_stat->is_done)
        return PA_WRITE;

    /* check timepoint */
    if (std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tgt_stat->last_sent)
            .count() < Conf::gap_time)
        return PA_PASS;

    /* check whether probe reseted or not */
    if (probe_stat->probe == 0)
        goto label_probe;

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
            presp->resp_ptr->type = TIMEOUT_TYPE;
            debug("%s {"
                  "\n\ttgt=%s,"
                  "\n\tmod=%s,"
                  "\n\thop=%d,"
                  "\n\t}",
                  TIMEOUT, tgt.c_str(), Reg_mod_names[mod_id], probe_stat->probe);
        }
        else
            /* waiting */
            return PA_PASS;
    }

    /* we have the response here */
    if (presp->resp_ptr->type == ICMP6_TIME_EXCEEDED)
    {
        /* move low pointer */
        debug("%s {"
              "\n\taddr=%s,"
              "\n\tmod=%s,"
              "\n\tlow ptr=%d->%d,"
              "\n\t}",
              MOVE, tgt.c_str(), Reg_mod_names[mod_id], probe_stat->low, probe_stat->probe + 1);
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
              MOVE, tgt.c_str(), Reg_mod_names[mod_id], probe_stat->high, probe_stat->high - 1);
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
              MOVE, tgt.c_str(), Reg_mod_names[mod_id], probe_stat->low, probe_stat->low + 1);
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

label_probe:
    /* update last sent */
    tgt_stat->last_sent = std::chrono::steady_clock::now();
    return PA_PROBE;
}

static uint8_t getmid(uint8_t left, uint8_t right)
{
    return (left + right) / 2 + (left + right) % 2;
}

uint8_t ProbeContext::searching(const std::string &tgt, uint8_t mod_id)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct probe_stat_t *probe_stat = &(tgt_stats_.at(tgt).probe_stats.at(mod_id));
    uint8_t next_hop = 0;
    uint8_t &probe = probe_stat->probe, &low = probe_stat->low, &high = probe_stat->high;
    std::map<uint8_t, struct resp_stat_t> *hop_resps = &(probe_stat->hop_resps);

    /* for the first probe */
    if (hop_resps->empty())
    {
        // end-to-end
        next_hop = probe_stat->high;
        return next_hop;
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
              CHECK, tgt.c_str(), Reg_mod_names[mod_id], probe + 1, high, right);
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
              CHECK, tgt.c_str(), Reg_mod_names[mod_id], low, high, right);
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
                  CHECK, tgt.c_str(), Reg_mod_names[mod_id], right + 1, high, getmid(right + 1, high));
            right = getmid(right + 1, high);
        }
    }

    return next_hop;
}

void ProbeContext::add_tgt(const std::string &tgt)
{
    std::lock_guard<std::mutex> lock(context_mutex_);

    /* added for the first time */
    assert(tgt_stats_.find(tgt) == tgt_stats_.end());

    /* create target entry */
    tgt_stats_[tgt] = {.last_sent = std::chrono::steady_clock::now()};

    for (auto &mod : Conf::mods)
    {
        /* create module probe entry */
        tgt_stats_.at(tgt).probe_stats[mod->id] = {
            .probe = 0,
            .ret = 0,
            .low = Conf::min_hop,
            .high = Conf::max_hop,
            .is_done = false,
        };
    }
}

void ProbeContext::erase_tgt(const std::string &tgt)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct tgt_stat_t *stat = &(tgt_stats_.at(tgt));

    if (Conf::mods.size() > 2)
    {
        /* validate whether the path changed or not */
        struct probe_stat_t *baseline_stat = &(stat->probe_stats.at((*Conf::mods.begin())->id));
        struct probe_stat_t *comparsion_stat = &(stat->probe_stats.at((*Conf::mods.rbegin())->id));
        if (baseline_stat->ret != comparsion_stat->ret)
            goto label_erase;
        if (baseline_stat->ret != 0)
        {
            struct resp_t *baseline_resp = baseline_stat->hop_resps.at(baseline_stat->ret).resp_ptr;
            struct resp_t *comparsion_resp = baseline_stat->hop_resps.at(baseline_stat->ret).resp_ptr;
            if (baseline_resp->type != comparsion_resp->type or baseline_resp->code != comparsion_resp->code or
                baseline_resp->real_hop != comparsion_resp->real_hop or
                baseline_resp->sender != comparsion_resp->sender)
                goto label_erase;
        }
    }

    Conf::outfile << tgt;

    for (auto &mod : Conf::mods)
    {
        if (Conf::mods.size() > 2 && mod->id == (*Conf::mods.rbegin())->id)
            continue;
        /* print hop,sender,type,code,rtt */
        struct probe_stat_t *probe_stat = &(stat->probe_stats.at(mod->id));
        if (probe_stat->ret == 0)
        {
            /* no trace */
            Conf::outfile << "," << -1 << ","
                          << "*"
                          << "," << -1 << "," << -1 << "," << 0;
        }
        else
        {
            struct resp_t *resp = probe_stat->hop_resps.at(probe_stat->ret).resp_ptr;
            Conf::outfile << "," << (int)resp->real_hop << "," << resp->sender << "," << (int)resp->type << ","
                          << (int)resp->code << "," << resp->rtt;
        }
    }
    Conf::outfile << std::endl;

label_erase:
    tgt_stats_.erase(tgt);
}

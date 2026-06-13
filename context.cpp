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
    struct tgt_stat_t *tgt_stat;
    struct probe_stat_t *probe_stat;
    struct resp_stat_t *resp_stat;

    std::lock_guard<std::mutex> lock(context_mutex_);

    tgt_stat = &tgt_stats_.at(tgt);

    if (tgt_stat->is_validating)
    {
        resp_stat = &tgt_stat->validate_resp;
    }
    else
    {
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
    }

    /* make the response for nth */
    resp_stat->resps[mark->time] = {.sender = "", .ts = send_ts, .rtt = 0, .hop = 0, .type = UNSET, .code = 0};

    /* point to this response */
    resp_stat->resp_ptr = &(resp_stat->resps[mark->time]);

    debug("%s {"
          "\n\tva=%d,"
          "\n\ttgt=%s,"
          "\n\ttime=%u,"
          "\n\tmod=%s,"
          "\n\thop=%u,"
          "\n\tts=%.6f"
          "\n\t}",
          SENT, tgt_stat->is_validating, tgt.c_str(), mark->time, Use_mods[mark->mod_id]->name, mark->hop,
          send_ts.tv_sec + send_ts.tv_usec / 1000000.0);
}

void ProbeContext::update_resp(const std::string &tgt, struct mark_t *mark, const std::string sender, uint8_t resp_type,
                               uint8_t resp_code, struct timeval recv_ts)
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

    if (tgt_stat->is_validating)
    {
        resp_stat = &tgt_stat->validate_resp;
    }
    else
    {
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
    }

    /* if already have response, drop it */
    if (resp_stat->has_resp)
    {
        return;
    }

    resp = &(resp_stat->resps[mark->time]);

    /* check duplicate response? */
    if (resp->type != UNSET)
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

    if (!tgt_stat->is_validating)
    {
        if (resp_type != ICMP6_TIME_EXCEEDED)
        {
            // DU / PP / PTB / TE (loop)
            probe_stat->is_done = true;
        }
        probe_stat->ret = mark->hop;
    }

    // bind response
    resp_stat->has_resp = true;
    resp_stat->resp_ptr = resp;

    resp->sender = sender;
    resp->type = resp_type;
    resp->code = resp_code;
    resp->hop = mark->hop;
    resp->rtt = rtt;
    debug("%s {"
          "\n\tva=%d,"
          "\n\ttype=%u,"
          "\n\tfrom=%s,"
          "\n\torgin-tgt=%s,"
          "\n\ttime=%u,"
          "\n\tmod=%s,"
          "\n\thop=%u,"
          "\n\trtt=%.2fms"
          "\n\t}",
          RECV, tgt_stat->is_validating, resp_type, sender.c_str(), tgt.c_str(), mark->time,
          Use_mods[mark->mod_id]->name, mark->hop, resp->rtt);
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
            presp->resp_ptr->type = TIMEOUT_TYPE;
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
    if (presp->resp_ptr->type == ICMP6_TIME_EXCEEDED)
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

enum probe_action_t ProbeContext::validate(const std::string &tgt)
{
    if (!Conf::enable_validate)
    {
        return PA_WRITE;
    }
    struct tgt_stat_t *tgt_stat = &(tgt_stats_.at(tgt));

    if (tgt_stat->is_validating)
    {
        /* got response */
        if (tgt_stat->validate_resp.has_resp)
        {
            return PA_WRITE;
        }

        /* update time out */
        struct timeval now;
        gettimeofday(&now, nullptr);
        double duration = tsdiff_ms(now, tgt_stat->validate_resp.resp_ptr->ts);
        if (duration >= Conf::waiting_time)
        {
            /* Timeout */
            tgt_stat->validate_resp.resp_ptr->type = TIMEOUT_TYPE;
            debug("%s {"
                  "\n\tva=1,"
                  "\n\ttgt=%s,"
                  "\n\tmod=%s,"
                  "\n\t}",
                  TIMEOUT, tgt.c_str(), Conf::bl_mod->name);
            return PA_WRITE;
        }
        else
        {
            /* waiting */
            return PA_PASS;
        }
    }

    /* check timepoint */
    if (std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tgt_stat->last_sent)
            .count() < Conf::gap_time)
    {
        return PA_PASS;
    }

    tgt_stat->is_validating = true;
    return PA_PROBE;
}

uint8_t ProbeContext::get_validate_hop(const std::string &tgt, uint8_t mod_id)
{
    struct tgt_stat_t *tgt_stat = &(tgt_stats_.at(tgt));
    uint8_t ret = tgt_stat->probe_stats.at(mod_id).ret;

    /* update last sent */
    tgt_stat->last_sent = std::chrono::steady_clock::now();

    // if hop == 0, return max hop
    return ret == 0 ? Conf::max_hop : ret;
}

void ProbeContext::add_tgt(const std::string &tgt)
{
    std::lock_guard<std::mutex> lock(context_mutex_);

    /* added for the first time */
    assert(tgt_stats_.find(tgt) == tgt_stats_.end());

    /* create target entry */
    tgt_stats_[tgt] = {.probe_stats = {},
                       .last_sent = std::chrono::steady_clock::now(),
                       .validate_resp =
                           {
                               .resps = {},
                               .resp_ptr = nullptr,
                               .has_resp = false,
                           },
                       .is_validating = false};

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

void ProbeContext::erase_tgt(const std::string &tgt)
{
    std::lock_guard<std::mutex> lock(context_mutex_);
    struct tgt_stat_t *stat = &(tgt_stats_.at(tgt));

    bool path_changed = false;

    if (Conf::enable_validate)
    {
        /* validate whether the path changed or not */
        struct probe_stat_t *bl_stat = &(stat->probe_stats.at(Conf::bl_mod->id_));
        struct resp_stat_t *va_resp_stat = &(stat->validate_resp);
        if (va_resp_stat->has_resp)
        {
            // va has response
            if (bl_stat->ret == 0)
            {
                // baseline has no response (Drop)
                path_changed = true;
            }
            else
            {
                // baseline has response
                struct resp_t *bl_resp = bl_stat->hop_resps.at(bl_stat->ret).resp_ptr;
                struct resp_t *va_resp = va_resp_stat->resp_ptr;
                if (bl_resp->type != va_resp->type or bl_resp->code != va_resp->code or bl_resp->hop != va_resp->hop or
                    bl_resp->sender != va_resp->sender)
                {
                    path_changed = true;
                }
            }
            // Ok
        }
        else
        {
            // va has no response
            if (bl_stat->ret != 0)
            {
                // baseline has response (Drop)
                path_changed = true;
            }
            // baseline has no response (Ok)
        }
    }

    Conf::outfile << tgt;

    for (auto &mod : Conf::mods)
    {
        /* print hop,sender,type,code,rtt */
        struct probe_stat_t *probe_stat = &(stat->probe_stats.at(mod->id_));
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
            Conf::outfile << "," << (int)resp->hop << "," << resp->sender << "," << (int)resp->type << ","
                          << (int)resp->code << "," << resp->rtt;
        }
    }

    Conf::outfile << "," << path_changed << std::endl;

    tgt_stats_.erase(tgt);
}

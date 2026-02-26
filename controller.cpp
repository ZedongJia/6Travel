#include "controller.h"
#include "conf.h"
#include "context.h"
#include "prober.h"
#include "utils.h"
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

ProbeController::ProbeController() : prober_(), batch_size_(Conf::waiting_time * Conf::pps / 1000)
// ProbeController::ProbeController() : prober_(), batch_size_(Conf::pps)
{
    debug("Set probing batch size: %d", batch_size_);
}

/**
    Probe a given destination, if hop equals 0, do nothing.
*/
void ProbeController::wrap_probe_(const std::string &dst, struct module_t *mod, int hop)
{
    if (hop == 0)
    {
        return;
    }
    prober_.send_probe(dst, mod, hop);
    pps_ += Conf::times;
    total_probe_ += Conf::times;
}

void ProbeController::rate_limit_()
{
    now_ = std::chrono::steady_clock::now();
    elapsed_ms_ = std::chrono::duration_cast<std::chrono::milliseconds>(now_ - time_point_);

    if (pps_ >= Conf::pps && elapsed_ms_.count() < 1000)
    {
        // control the rate
        std::this_thread::sleep_for(std::chrono::milliseconds(1000 - elapsed_ms_.count()));
        now_ = std::chrono::steady_clock::now();
        elapsed_ms_ = std::chrono::duration_cast<std::chrono::milliseconds>(now_ - time_point_);
    }

    if (elapsed_ms_.count() >= 1000)
    {
        // report per 1 second
        info("%ld addresses processed, pps: %ld, avg pps: %ld (time cost: %lf s)", total_done_, pps_,
             long(total_probe_ /
                  (std::chrono::duration_cast<std::chrono::milliseconds>(now_ - start_time_).count() / 1000.0)),
             std::chrono::duration_cast<std::chrono::milliseconds>(now_ - start_time_).count() / 1000.0);

        // a new start
        pps_ = 0;
        time_point_ = now_;
    }
}

void ProbeController::push_tgt_(std::string &buf, std::set<std::string> &dsts)
{
    while (dsts.size() < batch_size_ && std::getline(Conf::infile, buf))
    {
        if (!buf.empty() && ipv6_compress(buf) == 0)
        {
            ProbeContext::add_tgt(buf);
            dsts.insert(buf);
        }
        else
        {
            warn("Skip invalid address: %s", buf.c_str());
        }
    }
}

void ProbeController::perform_probe()
{
    /* Init dynamic address list*/
    std::set<std::string> dsts;
    std::set<std::string> rm_dsts;
    std::string buf;

    push_tgt_(buf, dsts);

    /* init time */
    start_time_ = time_point_ = std::chrono::steady_clock::now();

    /* Start probing */
    while (!dsts.empty())
    {
        for (auto &dst : dsts)
        {
            /* probe all modules */
            uint8_t num_mod_done = 0;
            for (auto &mod : Conf::mods)
            {
                enum probe_action_t action = ProbeContext::pruning(dst, mod->id_);
                switch (action)
                {
                case PA_PROBE: {
                    wrap_probe_(dst, mod, ProbeContext::searching(dst, mod->id_));
                    break;
                }
                case PA_WRITE: {
                    num_mod_done++;
                    break;
                }
                case PA_PASS: {
                    break;
                }
                default: {
                    /* never reach here */
                    fatal("Unknown probe action");
                    break;
                }
                }
                // add rate limit
                rate_limit_();
            }

            /* validate path */
            if (num_mod_done == Conf::mods.size())
            {
                enum probe_action_t action = ProbeContext::validate(dst);
                /* apply validation */
                switch (action)
                {
                case PA_PROBE: {
                    wrap_probe_(dst, Conf::bl_mod, ProbeContext::get_validate_hop(dst, Conf::bl_mod->id_));
                    break;
                }
                case PA_WRITE: {
                    rm_dsts.insert(dst);
                    break;
                }
                case PA_PASS: {
                    break;
                }
                default: {
                    /* never reach here */
                    fatal("Unknown validate action");
                    break;
                }
                }
            }
        }

        /* remove the finished addresses */
        for (auto &rm_dst : rm_dsts)
        {
            ProbeContext::erase_tgt(rm_dst);
            dsts.erase(rm_dst);
            total_done_++;
        }
        rm_dsts.clear();

        /* push new targets */
        push_tgt_(buf, dsts);
    }
    info("%ld addresses processed, total sent probes: %ld", total_done_, total_probe_);
}

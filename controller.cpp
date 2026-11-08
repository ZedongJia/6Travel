#include "controller.h"
#include "conf.h"
#include "context.h"
#include "prober.h"
#include "utils.h"
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

ProbeController::ProbeController() : prober_(), batch_size_(2 * Conf::pps)
// ProbeController::ProbeController() : prober_(), batch_size_(Conf::pps)
{
    debug("Set probing batch size: %ld", batch_size_);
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

void ProbeController::report_progress_()
{
    auto now = std::chrono::steady_clock::now();
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_report_).count();

    if (elapsed_ms >= 1000)
    {
        double total_elapsed_s =
            std::chrono::duration_cast<std::chrono::milliseconds>(now - start_time_).count() / 1000.0;
        double avg_pps = (total_elapsed_s > 0) ? (double)total_probe_ / total_elapsed_s : 0.0;

        info("%ld addresses processed, pps: %ld, avg pps: %.0f (time cost: %.3f s)", total_done_, pps_, avg_pps,
             total_elapsed_s);

        pps_ = 0;
        last_report_ = now;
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
    start_time_ = last_report_ = std::chrono::steady_clock::now();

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
                // report progress (rate pacing is handled inside Prober)
                report_progress_();
            }

            /* validate path */
            if (num_mod_done == Conf::mods.size())
            {
                rm_dsts.insert(dst);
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

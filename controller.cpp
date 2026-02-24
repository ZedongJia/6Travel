#include "controller.h"
#include "conf.h"
#include "context.h"
#include "prober.h"
#include "utils.h"
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <set>
#include <thread>
#include <vector>

ProbeController::ProbeController() : prober_(), batch_size_(Conf::waiting_time * Conf::pps / 1000)
{
}

void ProbeController::wrap_probe_(const std::string &dst, struct module_t *mod, int hop)
{
    prober_.send_probe(dst, mod, hop);
    pps_ += Conf::times;
    total_probe_ += Conf::times;
}

void ProbeController::rate_limit()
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

void ProbeController::perform_probe(const std::vector<std::string> &addresses)
{
    /* Init the control */
    size_t total = addresses.size();
    bool is_done = false, is_finished = true;
    uint8_t hop;

    /* Init dynamic address list*/
    long long index = 0;
    std::set<long long> dst_idxes;
    std::set<long long> rm_idxes;
    auto push_ = [&index, &dst_idxes, &addresses]() {
        ProbeContext::add_tgt(addresses[index]);
        dst_idxes.insert(index);
        index++;
    };

    while (index < batch_size_ && index < total)
        push_();

    /* init time */
    start_time_ = time_point_ = std::chrono::steady_clock::now();

    /* Start probing */
    while (!is_done)
    {
        is_done = true;
        for (auto &dst_index : dst_idxes)
        {
            auto &dst = addresses[dst_index];

            /* probe all modules */
            uint8_t num_mod_done = 0;
            for (auto &mod : Conf::mods)
            {
                enum probe_action_t action = ProbeContext::pruning(dst, mod->id);
                switch (action)
                {
                case PA_PROBE: {
                    /* we still have the probe target */
                    is_done = false;
                    hop = ProbeContext::searching(dst, mod->id);
                    if (hop != 0)
                    {
                        wrap_probe_(dst, mod, hop);
                    }
                    break;
                }
                case PA_WRITE: {
                    num_mod_done++;
                    break;
                }
                case PA_PASS: {
                    /* the address is being waited */
                    is_done = false;
                    break;
                }
                default: {
                    /* never reach here */
                    fatal("Unknown probe action");
                    break;
                }
                }
                // add rate limit
                rate_limit();
            }

            /* validate path */
            if (num_mod_done == Conf::mods.size())
            {
                enum probe_action_t action = ProbeContext::validate(dst);
                /* apply validation */
                switch (action)
                {
                case PA_PROBE: {
                    /* we still have the probe target */
                    is_done = false;
                    hop = ProbeContext::get_validate_hop(dst, Conf::bl_mod->id);
                    wrap_probe_(dst, Conf::bl_mod, hop);
                    break;
                }
                case PA_WRITE: {
                    rm_idxes.insert(dst_index);
                    break;
                }
                case PA_PASS: {
                    /* the address is being waited */
                    is_done = false;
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
        for (auto &rm_idx : rm_idxes)
        {
            ProbeContext::erase_tgt(addresses[rm_idx]);
            total_done_++;
            dst_idxes.erase(rm_idx);
            if (index < total)
            {
                /* we still have the probe target */
                is_done = false;
                push_();
            }
        }
        rm_idxes.clear();
    }
    info("%ld addresses processed, total sent probes: %ld", total_done_, total_probe_);
}

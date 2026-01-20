#include "controller.h"
#include "conf.h"
#include "context.h"
#include "prober.h"
#include "utils.h"
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <thread>
#include <vector>

std::chrono::microseconds ProbeScheduler::sec_dur_ = std::chrono::microseconds(std::chrono::seconds(1));

ProbeScheduler::ProbeScheduler(int total, int intv)
    : total_sent_(0), total_(total), curr_(0), fixed_report_intv_(intv), cpps_(0), psent_(0)
{
    /* clear the context */
    ProbeContext::clear();

    /* initialize timers */
    auto now = std::chrono::steady_clock::now();
    report_tp_ = now;
    fixed_st_tp_ = now;
    rate_tp_ = now;
};

void ProbeScheduler::update_psent(int ncount)
{
    auto now = std::chrono::steady_clock::now();
    auto sent_intv = std::chrono::duration_cast<std::chrono::microseconds>(now - rate_tp_);
    if (sent_intv >= sec_dur_)
    {
        psent_ = 0;
        rate_tp_ = now;
    }

    psent_ += ncount;
    cpps_ = psent_;
    total_sent_ += ncount;

    if (psent_ < Conf::pps)
        return;
    /* time control */
    if (sent_intv < sec_dur_)
        std::this_thread::sleep_for(sec_dur_ - sent_intv);
}

void ProbeScheduler::report()
{
    auto now = std::chrono::steady_clock::now();
    /* report */
    if (curr_ == total_ ||
        std::chrono::duration_cast<std::chrono::milliseconds>(now - report_tp_) >= fixed_report_intv_)
    {
        report_tp_ = now;
        info("%ld/%ld(%.2lf%%) %dpps (%ds)", curr_, total_, double(curr_) / total_ * 100, cpps_,
             int(std::chrono::duration_cast<std::chrono::seconds>(now - fixed_st_tp_).count()));
    }
}

void ProbeScheduler::update(int ncount)
{
    curr_ += ncount;
}

ProbeController::ProbeController() : prober_(), batch_size_(Conf::waiting_time * Conf::pps), scheduler_(nullptr)
{
    ProbeContext::init_token_buckets();
}

void ProbeController::wrap_probe_(const std::string &destination, int hop)
{
    prober_.send_probe(destination, hop);

    /* control the rate */
    scheduler_->update_psent();
}

void ProbeController::perform_pre_probe(const std::vector<std::string> &addresses)
{
    /* init label */
    Conf::flowid = 6;

    std::vector<std::string> sample_addresses = random_sample(addresses, Conf::pps);
    for (const auto &address : sample_addresses)
        ProbeContext::add_status(address);

    info("Performing pre-probe with %zu sample addresses...", sample_addresses.size());

    ProbeScheduler scheduler(sample_addresses.size(), 1000);
    scheduler_ = &scheduler;

    std::chrono::steady_clock::time_point lst_time = std::chrono::steady_clock::now();

    // 每一跳 => 采样地址进行探测 (1s per hop)
    for (int hop = Conf::min_hop; hop <= Conf::max_hop; hop++)
    {
        for (const auto &address : sample_addresses)
        {
            wrap_probe_(address, hop);
            scheduler_->update();
        }
        info(
            "Pre-probe for hop %d is done, %.2lfs", hop,
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - lst_time).count() /
                1000.0);
    }
    info("Waiting for %ds for preprobe down...", Conf::waiting_time * 2);
    std::this_thread::sleep_for(std::chrono::seconds(Conf::waiting_time * 2));

    std::map<uint8_t, double> hop_counts;
    std::map<uint8_t, std::map<std::string, double>> hop_dst_counts;
    ProbeContext::apply([&hop_counts, &hop_dst_counts](const std::map<std::string, probe_stat> &dst_resps) {
        for (const auto &[dst, stat] : dst_resps)
            for (const auto &[hop, info] : stat.hists)
                if (info.real_hop)
                {
                    hop_counts[hop]++;
                    hop_dst_counts[hop][info.sender]++;
                }
    });
    std::map<uint8_t, double> hop_mcounts;
    for (const auto &[hop, dst_counts] : hop_dst_counts)
    {
        int mcount = 0;
        double div = 0;
        for (const auto &[dst, count] : dst_counts)
        {
            mcount += count;
            div++;
        }
        hop_mcounts[hop] = mcount / div;
    }

    double dist = Conf::max_hop - Conf::min_hop + 1;

    for (const auto &[hop, count] : hop_counts)
    {
        ProbeContext::update_token_bucket(hop, hop / dist * count + (1 - hop / dist) * hop_mcounts[hop]);
    }
}

void ProbeController::perform_probe(const std::vector<std::string> &addresses)
{
    /* init label */
    Conf::flowid = 7;

    /* Init the control */
    size_t total = addresses.size();
    bool is_done = false, is_finished = true;
    uint8_t next_hop;

    /* init scheduler */
    ProbeScheduler scheduler(total, 1000);
    scheduler_ = &scheduler;

    /* Init dynamic address list*/
    long long index = 0;
    std::set<long long> dst_idxes;
    std::set<long long> rm_idxes;
    auto push_ = [&index, &dst_idxes, &addresses]() {
        ProbeContext::add_status(addresses[index]);
        dst_idxes.insert(index);
        index++;
    };

    while (index < batch_size_ && index < total)
        push_();

    /* Start probing */
    while (!is_done)
    {
        is_done = true;
        // 遍历所有目标
        for (auto &dst_index : dst_idxes)
        {
            auto &dst = addresses[dst_index];
            auto action = ProbeContext::pruning(dst);
            switch (action)
            {
            case PA_PROBE: {
                /* we still have the probe target */
                is_done = false;
                next_hop = ProbeContext::searching(dst);
                if (next_hop)
                {
                    wrap_probe_(dst, next_hop);
                }
                break;
            }
            case PA_WRITE: {
                rm_idxes.insert(dst_index);
                scheduler_->update();
                break;
            }
            case PA_SKIP: {
                /* the address is being waited */
                is_done = false;
                break;
            }
            default: {
                /* never reach here */
                fatal("Unknown action");
                break;
            }
            }
            scheduler_->report();
        }

        /* remove the finished addresses */
        for (auto &rm_index : rm_idxes)
        {
            ProbeContext::erase_status(addresses[rm_index]);
            dst_idxes.erase(rm_index);
            if (index < total)
            {
                /* we still have the probe target */
                is_done = false;
                push_();
            }
        }
        rm_idxes.clear();
    }

    info("Total sent %ld probes", scheduler.get_total_sent());
}

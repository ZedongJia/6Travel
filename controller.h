#ifndef CONTROLLER_H
#define CONTROLLER_H

#include "conf.h"
#include "prober.h"
#include <chrono>
#include <cstddef>

class ProbeScheduler
{
  private:
    static std::chrono::microseconds sec_dur_;
    /* progress bar */
    size_t total_sent_;
    size_t total_;
    size_t curr_;
    std::chrono::steady_clock::time_point fixed_st_tp_;
    std::chrono::steady_clock::time_point report_tp_;
    std::chrono::milliseconds fixed_report_intv_;

    /* rate limit */
    std::chrono::steady_clock::time_point rate_tp_;
    int cpps_;
    int psent_;

  public:
    /*
     * @param total: total number of probes to send
     * @param intv: fixed report interval (ms)
     */
    ProbeScheduler(int total, int intv);
    void update_psent(int ncount = 1);
    void report();
    void update(int ncount = 1);
    size_t get_total_sent() const
    {
        return total_sent_;
    }
};

class ProbeController
{
  private:
    Prober prober_;
    int batch_size_;
    ProbeScheduler *scheduler_;

  private:
    void wrap_probe_(const std::string &destination, int hop);

  public:
    ProbeController();
    void perform_pre_probe(const std::vector<std::string> &sample_addresses);
    void perform_probe(const std::vector<std::string> &addresses);
};

#endif // TRACER_MANAGER_H
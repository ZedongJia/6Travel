#ifndef CONTROLLER_H
#define CONTROLLER_H

#include "conf.h"
#include "prober.h"
#include <chrono>
#include <cstddef>
#include <set>

class ProbeController
{
  private:
    Prober prober_;
    size_t batch_size_;
    std::chrono::steady_clock::time_point start_time_;
    std::chrono::steady_clock::time_point time_point_;
    std::chrono::steady_clock::time_point now_;
    std::chrono::milliseconds elapsed_ms_;
    size_t pps_ = 0;
    size_t total_done_ = 0;
    size_t total_probe_ = 0;

    void wrap_probe_(const std::string &dst, struct module_t *mod, int hop);
    void rate_limit_();
    void push_tgt_(std::string &buf, std::set<std::string> &dsts);

  public:
    ProbeController();
    void perform_probe();
};

#endif // TRACER_MANAGER_H
#ifndef CONTROLLER_H
#define CONTROLLER_H

#include "conf.h"
#include "prober.h"
#include <chrono>
#include <cstddef>

class ProbeController
{
  private:
    Prober prober_;
    int batch_size_;
    std::chrono::steady_clock::time_point start_time_;
    std::chrono::steady_clock::time_point time_point_;
    std::chrono::steady_clock::time_point now_;
    std::chrono::milliseconds elapsed_ms_;
    size_t pps_ = 0;
    size_t total_done_ = 0;
    size_t total_probe_ = 0;

    void wrap_probe_(const std::string &dst, struct module_t *mod, int hop);
    void rate_limit();

  public:
    ProbeController();
    void perform_probe(const std::vector<std::string> &addresses);
};

#endif // TRACER_MANAGER_H
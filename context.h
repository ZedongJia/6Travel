#ifndef CONTEXT_H
#define CONTEXT_H

#include "conf.h"
#include "prober.h"
#include "utils.h"
#include <bits/types/struct_timeval.h>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <vector>

enum probe_action_t
{
    PA_PASS,  // pass current target
    PA_PROBE, // probe current target
    PA_WRITE, // write current target
};

enum resp_type_t
{
    UNSET = 0,

    // ICMPv6 error message types (1~4)

    // Time out
    TIMEOUT_TYPE = 5,
    // ICMPv6, TCP, and UDP reply
    REPLY_TYPE = 6
};

struct resp_t
{
    std::string sender; // response from
    struct timeval ts;  // sent timestamp
    double rtt;         // round trip time
    uint8_t hop;        // hop of sender
    uint8_t type;       // Type
    uint8_t code;       // Code
};

struct resp_stat_t
{
    struct resp_t resps[3];  // responses
    struct resp_t *resp_ptr; // response current point to (default point to the lasy response)
    bool has_resp;           // received response?
};

struct probe_stat_t
{
    std::map<uint8_t, struct resp_stat_t> hop_resps; // record the recv
    uint8_t probe;                                   // current hop
    uint8_t ret;                                     // return hop
    uint8_t low;                                     // will be updated
    uint8_t high;                                    // will be updated
    bool is_done;
};

struct tgt_stat_t
{
    std::map<uint8_t, struct probe_stat_t> probe_stats; // module -> stat
    std::chrono::steady_clock::time_point last_sent;    // last sent time (low speed control)
    struct resp_stat_t validate_resp;                   // response for validate
    bool is_validating;                                 // validation action
};

class ProbeContext
{
  private:
    static std::map<std::string, struct tgt_stat_t> tgt_stats_;

    static std::mutex context_mutex_;

  public:
    static void add_blank_resp(const std::string &tgt, struct mark_t *mark, struct timeval send_ts);

    static void update_resp(const std::string &tgt, struct mark_t *mark, const std::string sender, uint8_t resp_type,
                            uint8_t resp_code, struct timeval recv_ts);

    static enum probe_action_t pruning(const std::string &tgt, uint8_t mod_id);

    static uint8_t searching(const std::string &tgt, uint8_t mod_id);

    static enum probe_action_t validate(const std::string &tgt);

    static uint8_t get_validate_hop(const std::string &tgt, uint8_t mod_id);

    static void add_tgt(const std::string &tgt);

    static void erase_tgt(const std::string &tgt);
};

#endif // SIXTRA_H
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

// Protocol-neutral response classification.  What the probe actually
// observed at the wire — one of:
//   - no answer                                    (RC_TIMEOUT)
//   - ICMPv6 echo reply matched our probe          (RC_ICMP6_REPLY)
//   - ICMPv6 error message (DU/PTB/PP/TE)          (RC_ICMP6_ERR)
//   - TCP SYN+ACK from target (port open)          (RC_TCP_SYNACK)
//   - TCP RST(+ACK) from anywhere on path          (RC_TCP_RSTACK)
//   - TCP with other flag combinations             (RC_TCP_OTHER)
//   - UDP application reply from target            (RC_UDP_REPLY)
//
// icmp_type / icmp_code carry the ICMPv6 (type, code) tuple ONLY when
// rclass == RC_ICMP6_ERR — the only class where they discriminate.  For
// every other class both fields are stored as (uint8_t)-1 so the CSV
// column reads "-1" unambiguously.
enum resp_class_t
{
    RC_UNSET       = 0,
    RC_TIMEOUT     = 1,
    RC_ICMP6_REPLY = 2,
    RC_ICMP6_ERR   = 3,
    RC_TCP_SYNACK  = 4,
    RC_TCP_RSTACK  = 5,
    RC_TCP_OTHER   = 6,
    RC_UDP_REPLY   = 7,
};

const char *resp_class_name(uint8_t rc);

struct resp_t
{
    std::string sender; // response from
    struct timeval ts;  // sent timestamp
    double rtt;         // round trip time
    uint8_t hop;        // hop of sender
    uint8_t rclass;     // resp_class_t — protocol-neutral classification
    uint8_t icmp_type;  // ICMPv6 type; valid only when rclass == RC_ICMP6_ERR
    uint8_t icmp_code;  // ICMPv6 code; valid only when rclass == RC_ICMP6_ERR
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
};

class ProbeContext
{
  private:
    static std::map<std::string, struct tgt_stat_t> tgt_stats_;
    static std::mutex context_mutex_;

  public:
    static void add_blank_resp(const std::string &tgt, struct mark_t *mark, struct timeval send_ts);
    // The rclass alone tells us whether the probe should stop (any class
    // except ICMPv6 Time-Exceeded is terminal for that hop).  icmp_type
    // and icmp_code are only meaningful when rclass == RC_ICMP6_ERR and
    // are stored as (uint8_t)-1 otherwise.
    static void update_resp(const std::string &tgt, struct mark_t *mark, const std::string sender,
                            uint8_t rclass, uint8_t icmp_type, uint8_t icmp_code, struct timeval recv_ts);
    static enum probe_action_t pruning(const std::string &tgt, uint8_t mod_id);
    static uint8_t searching(const std::string &tgt, uint8_t mod_id);
    static void add_tgt(const std::string &tgt);
    static void erase_tgt(const std::string &tgt);
    static bool trace_response(const std::string &tgt, uint8_t mod_id,
                               uint8_t hop, struct resp_t &response);
    static void drop_tgt(const std::string &tgt);
};

#endif // SIXTRA_H

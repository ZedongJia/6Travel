#include "capture.h"
#include "cmdline.h"
#include "conf.h"
#include "context.h"
#include "modules/module.h"
#include "prober.h"
#include "utils.h"
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <netinet/icmp6.h>
#include <string>
#include <thread>

int main(int argc, char *argv[])
{
    init_modules();
    CommandLineParser::parse(argc, argv, true);
    check_root();
    AsyncSniffer::start_capture();
    Prober prober;

    std::string target;
    while (std::getline(Conf::infile, target))
    {
        if (target.empty() || target[0] == '#')
            continue;
        if (ipv6_compress(target) != 0)
            continue;
        ProbeContext::add_tgt(target);
        for (auto *mod : Conf::mods)
        {
            for (unsigned int hop = Conf::min_hop; hop <= Conf::max_hop; ++hop)
            {
                if (prober.send_probe(target, mod, static_cast<int>(hop)) != 0)
                    fatal("Failed to send probe to %s", target.c_str());
                struct resp_t response{};
                while (!ProbeContext::trace_response(target, mod->id_,
                                                     static_cast<uint8_t>(hop), response))
                    std::this_thread::sleep_for(std::chrono::milliseconds(5));

                Conf::outfile << target << ',' << mod->name << ',' << hop << ','
                              << response.ts.tv_sec << '.' << std::setw(6)
                              << std::setfill('0') << response.ts.tv_usec
                              << std::setfill(' ') << ','
                              << (response.sender.empty() ? "*" : response.sender)
                              << ',' << resp_class_name(response.rclass) << ',';
                if (response.rclass == RC_ICMP6_ERR)
                    Conf::outfile << static_cast<int>(response.icmp_type) << ','
                                  << static_cast<int>(response.icmp_code);
                else
                    Conf::outfile << "-1,-1";
                Conf::outfile << ',' << response.rtt << '\n';
                Conf::outfile.flush();

                const bool time_exceeded =
                    response.rclass == RC_ICMP6_ERR &&
                    response.icmp_type == ICMP6_TIME_EXCEEDED;
                if (response.rclass != RC_TIMEOUT && !time_exceeded)
                    break;
            }
        }
        ProbeContext::drop_tgt(target);
    }

    AsyncSniffer::stop_capture();
    CommandLineParser::release();
    free_modules();
    return 0;
}

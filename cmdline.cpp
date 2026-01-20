#include "cmdline.h"
#include "conf.h"
#include "modules/module.h"
#include "utils.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <getopt.h>
#include <iostream>
#include <random>

void CommandLineParser::showHelp(const char *programName, int code)
{
    std::cout << "Usage: " << programName << " [options] target_file" << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  -i, --interface <name>     Specify interface name" << std::endl;
    std::cout << "  -s, --source-mac <mac>         Source MAC address" << std::endl;
    std::cout << "  -S, --source-addr <addr>       Source IPv6 address" << std::endl;
    std::cout << "  -g, --gateway-mac <name>       Gateway MAC address" << std::endl;
    std::cout << "  -m, --min-hop <num>        Set minimum hop count (default: 1)" << std::endl;
    std::cout << "  -M, --max-hop <num>        Set maximum hop count (default: 15)" << std::endl;
    std::cout << "  -c, --token-cap <num>      Set token capacity (default: 1)" << std::endl;
    std::cout << "  -r, --refill-interval <ms> Set refill interval in milliseconds (default: 1000)" << std::endl;
    std::cout << "  -w, --waiting-time <sec>   Set waiting time in seconds (default: 5)" << std::endl;
    std::cout << "  -p, --packets-per-sec <n>  Set packets per second (default: 10)" << std::endl;
    std::cout << "  -x, --probe-module <name>  Set probe module (default: ICMPv6PMod)" << std::endl;
    std::cout << "  -l, --list-probe-module    List probe modules" << std::endl;
    std::cout << "  -d, --dest-port <num>      Set destination port (default: 80 for tcp6, 53 for udp6)" << std::endl;
    std::cout << "  -o, --output-file <file>   Output file for results (default: result.txt)" << std::endl;
    std::cout << "  -h, --help                 Show this help message" << std::endl;
    std::cout << "  -D, --debug                DEBUG (default: false)" << std::endl;
    std::cout << "  -n, --skip-preprobe        Skip pre-probe stage (default: false)" << std::endl;
    std::cout << "Example: " << programName << " -i eth0 targets.txt" << std::endl;
    exit(code);
}

// 定义长选项
// clang-format off
static struct option long_options[] = {
    {"interface",           required_argument, 0, 'i'},
    {"source-mac",          required_argument, 0, 's'},
    {"source-addr",         required_argument, 0, 'S'},
    {"gateway-mac",         required_argument, 0, 'g'},
    {"min-hop",             required_argument, 0, 'm'},
    {"max-hop",             required_argument, 0, 'M'},
    {"token-cap",           required_argument, 0, 'c'},
    {"refill-interval",     required_argument, 0, 'r'},
    {"waiting-time",        required_argument, 0, 'w'},
    {"packets-per-sec",     required_argument, 0, 'p'},
    {"probe-module",        required_argument, 0, 'x'},
    {"list-probe-module",   no_argument,       0, 'l'},
    {"dest-port",           required_argument, 0, 'd'},
    {"output-file",         required_argument, 0, 'o'},
    {"help",                no_argument,       0, 'h'},
    {"debug",               no_argument,       0, 'D'},
    {"skip-preprobe",       no_argument,       0, 'n'},
    {0, 0, 0, 0}
};
// clang-format on

int CommandLineParser::parse(int argc, char *argv[])
{
    const char *programName = argv[0];

    int opt;
    int option_index = 0;

    int dstport = -1;
    char *mod_name = nullptr;
    char *ifname = nullptr;
    // 解析选项
    while ((opt = getopt_long(argc, argv, "i:s:S:g:m:M:c:r:w:p:x:d:o:lhDn", long_options, &option_index)) != -1)
    {
        switch (opt)
        {
        case 'i': {
            ifname = optarg;
            break;
        }
        case 's': {
            char *tok = strtok(optarg, ":");
            int i = 0;
            for (i = 0; i < 6 && tok; i++)
            {
                Conf::src_mac[i] = static_cast<uint8_t>(strtol(tok, NULL, 16));
                tok = strtok(NULL, ":");
            }
            if (i < 6)
            {
                fatal("Invalid source MAC address: %s", optarg);
            }
            Conf::src_mac_is_set = true;
            break;
        }
        case 'S': {
            memcpy(Conf::src_ip6, optarg, INET6_ADDRSTRLEN);
            Conf::src_ipv6_is_set = true;
            break;
        }
        case 'g': {
            char *tok = strtok(optarg, ":");
            int i = 0;
            for (i = 0; i < 6 && tok; i++)
            {
                Conf::gateway_mac[i] = static_cast<uint8_t>(strtol(tok, NULL, 16));
                tok = strtok(NULL, ":");
            }
            if (i < 6)
            {
                fatal("Invalid gateway MAC address: %s", optarg);
            }
            Conf::gateway_mac_is_set = true;
            break;
        }
        case 'm': {
            Conf::min_hop = atoi(optarg);
            if (Conf::min_hop < 1 || Conf::min_hop > 255)
                fatal("Invalid min hop value (1-255): %s", optarg);
            break;
        }
        case 'M': {
            Conf::max_hop = atoi(optarg);
            if (Conf::max_hop < 1 || Conf::max_hop > 255)
                fatal("Invalid max hop value (1-255): %s", optarg);
            break;
        }
        case 'c': {
            Conf::def_tk_cap = atoi(optarg);
            if (Conf::def_tk_cap < 1)
                fatal("Token capacity must be positive: %s", optarg);
            break;
        }
        case 'r': {
            Conf::def_refill_intv = atoi(optarg);
            if (Conf::def_refill_intv < 1)
                fatal("Refill interval must be positive: %s", optarg);
            break;
        }
        case 'w': {
            Conf::waiting_time = atoi(optarg);
            if (Conf::waiting_time < 1)
                fatal("Waiting time must be positive: %s", optarg);
            break;
        }
        case 'p': {
            Conf::pps = atoi(optarg);
            if (Conf::pps < 1)
                fatal("Packets per second must be positive: %s", optarg);
            break;
        }
        case 'x': {
            mod_name = optarg;
            break;
        }
        case 'd': {
            dstport = atoi(optarg);
            if (dstport < 1 || dstport > 65535)
                fatal("Invalid destination port (1-65535): %s", optarg);
            break;
        }
        case 'o': {
            Conf::outfile.open(optarg);
            if (!Conf::outfile.is_open())
            {
                fatal("Cannot open output file: %s", optarg);
            }
            Conf::outfile << "dst,hop,from,type,code,rtt" << std::endl;
            break;
        }
        case 'l': {
            std::cout << "Available probe modules:" << std::endl;
            for (auto &mod_info : Reg_mods)
            {
                std::cout << "\033[32;1m";
                std::cout << "  Mod (name: " << mod_info.first << ")" << std::endl;
                std::cout << "\033[0m";
                std::cout << "    @desc: " << mod_info.second.get_desc(&mod_info.second) << std::endl;
            }
            exit(-1);
            break;
        }
        case 'h': {
            showHelp(programName, 0);
            break;
        }
        case 'D': {
            Conf::debug = true;
            break;
        }
        case 'n': {
            Conf::skip_preprobe = true;
            break;
        }
        default: {
            showHelp(programName, -1);
            break;
        }
        }
    }

    if (optind >= argc)
    {
        fatal("Require target file");
    }

    std::ifstream file(argv[optind]);
    if (file.is_open())
    {
        std::string ip6;
        while (std::getline(file, ip6))
        {
            if (ip6.empty())
                continue;
            if (ipv6_compress(ip6) == 0)
            {
                Conf::inlist.push_back(ip6);
            }
        }
        file.close();
    }
    else
    {
        fatal("Cannot open input file: %s", argv[optind]);
    }

    if (Conf::inlist.empty())
    {
        fatal("Target file must have at least one address");
    }

    info("Shuffling input addresses...");

    std::random_device rd;
    std::mt19937 g(rd());
    std::shuffle(Conf::inlist.begin(), Conf::inlist.end(), g);

    // 检查必需参数
    if (ifname == nullptr)
    {
        fatal("Interface name is required! Use -i <interface>");
    }

    if (Conf::auto_configure_if(ifname) < 0)
        fatal("Cannot configure network information");

    // 检查参数逻辑关系
    if (Conf::min_hop > Conf::max_hop)
    {
        fatal("Min hop (%d) cannot be greater than max hop (%d)", Conf::min_hop, Conf::max_hop);
    }

    if (Conf::min_hop != 0 && Conf::max_hop == 0)
    {
        fatal("Max hop cannot be zero when min hop is not zero");
    }

    if (mod_name == nullptr || Reg_mods.find(mod_name) == Reg_mods.end())
    {
        fatal("Unsupported probe module: %s", mod_name);
    }
    else
    {
        Conf::mod = &Reg_mods[mod_name];
        Conf::mod->init(Conf::mod, dstport);
    }

    return 0;
}

void CommandLineParser::release()
{
    Conf::outfile.close();
}
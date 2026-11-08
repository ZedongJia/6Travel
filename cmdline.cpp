#include "cmdline.h"
#include "conf.h"
#include "modules/module.h"
#include "utils.h"
#include <bits/getopt_core.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <getopt.h>
#include <iostream>

void CommandLineParser::showHelp(const char *programName, int code)
{
    std::cout << "Usage: " << programName << " [options] target_file" << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  -i, --interface <name>         Specify interface name" << std::endl;
    std::cout << "  -s, --source-mac <mac>         Source MAC address" << std::endl;
    std::cout << "  -S, --source-addr <addr>       Source IPv6 address" << std::endl;
    std::cout << "  -g, --gateway-mac <name>       Gateway MAC address" << std::endl;
    std::cout << "  -m, --min-hop <num>            Set minimum hop count (default: 1)" << std::endl;
    std::cout << "  -M, --max-hop <num>            Set maximum hop count (default: 15)" << std::endl;
    std::cout << "  -u, --upper-layer <name>       Upper layer protocol (icmpv6,tcp6,udp6; default: icmpv6)" << std::endl;
    std::cout << "  -w, --waiting-time <sec>       Set waiting time in seconds (default: 5)" << std::endl;
    std::cout << "  -n, --num-probes <num>         Number of probes (default: 1)" << std::endl;
    std::cout << "  -p, --packets-per-sec <n>      Set packets per second (default: 10)" << std::endl;
    std::cout << "  -x, --modules <std,mod1,...>   Short probe variants; default: std (the -u baseline)" << std::endl;
    std::cout << "  -l, --list-probe-modules       List short variants accepted by -x for -u" << std::endl;
    std::cout << "  -d, --dest-port <num>          Set destination port (default: 80 for tcp6, 53 for udp6)"
              << std::endl;
    std::cout << "  -o, --output-file <file>       Output file for results (default: result.txt)" << std::endl;
    std::cout << "  -U, --optout-url <url>         Opt-out webpage URL appended to each probe payload" << std::endl;
    std::cout << "  -z, --seed <n>                 RNG seed for bisection order" << std::endl;
    std::cout << "  -h, --help                     Show this help message" << std::endl;
    std::cout << "  -D, --debug                    DEBUG (default: false)" << std::endl;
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
    {"upper-layer",         required_argument, 0, 'u'},
    {"waiting-time",        required_argument, 0, 'w'},
    {"num-probes",          required_argument, 0, 'n'},
    {"packets-per-sec",     required_argument, 0, 'p'},
    {"modules",             required_argument, 0, 'x'},
    {"list-probe-modules",  no_argument,       0, 'l'},
    {"dest-port",           required_argument, 0, 'd'},
    {"output-file",         required_argument, 0, 'o'},
    {"optout-url",          required_argument, 0, 'U'},
    {"seed",                required_argument, 0, 'z'},
    {"help",                no_argument,       0, 'h'},
    {"debug",               no_argument,       0, 'D'},
    {0, 0, 0, 0}
};
// clang-format on

int CommandLineParser::parse(int argc, char *argv[], bool trace_mode)
{
    const char *programName = argv[0];

    int opt;
    int option_index = 0;

    int dstport = -1, input_hop;
    char *modlist = nullptr;
    char *ifname = nullptr;
    bool list_modules = false;
    // 解析选项
    while ((opt = getopt_long(argc, argv, "i:s:S:g:m:M:u:w:n:p:x:d:o:U:z:lhD", long_options,
                              &option_index)) != -1)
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
            Conf::gw_mac_is_set = true;
            break;
        }
        case 'm': {
            input_hop = atoi(optarg);
            if (input_hop < 1 || input_hop > 255)
            {
                fatal("Invalid min hop value (1-255): %s", optarg);
            }
            Conf::min_hop = input_hop;
            break;
        }
        case 'M': {
            input_hop = atoi(optarg);
            if (input_hop < 1 || input_hop > 255)
            {
                fatal("Invalid max hop value (1-255): %s", optarg);
            }
            Conf::max_hop = input_hop;
            break;
        }
        case 'u': {
            if (strcmp(optarg, "icmpv6") != 0 && strcmp(optarg, "tcp6") != 0 && strcmp(optarg, "udp6") != 0)
            {
                fatal("Invalid upper layer protocol: %s", optarg);
            }
            Conf::ul_protocol = optarg;
            break;
        }
        case 'w': {
            Conf::waiting_time = atoi(optarg);
            if (Conf::waiting_time < 1)
                fatal("Waiting time must be positive: %s", optarg);
            Conf::waiting_time *= 1000;
            break;
        }
        case 'n': {
            Conf::times = atoi(optarg);
            if (Conf::times < 1)
                fatal("Number of probes must be positive: %s", optarg);
            if (Conf::times > 3)
                fatal("Number of probes must be less than 4: %s", optarg);
            break;
        }
        case 'p': {
            Conf::pps = atoi(optarg);
            if (Conf::pps < 1)
                fatal("Packets per second must be positive: %s", optarg);
            break;
        }
        case 'x': {
            modlist = optarg;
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
            break;
        }
        case 'U': {
            Conf::optout_url = optarg;
            break;
        }
        case 'z': {
            Conf::rng_seed = (unsigned int)strtoul(optarg, nullptr, 10);
            break;
        }
        case 'l': {
            list_modules = true;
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
        default: {
            showHelp(programName, -1);
            break;
        }
        }
    }

    // -u owns the protocol context.  It also selects which short variants
    // -l presents, so defer listing until every option has been parsed.
    if (Conf::ul_protocol.empty())
        Conf::ul_protocol = "icmpv6";
    if (list_modules)
    {
        const std::string suffix = "_" + Conf::ul_protocol;
        std::cout << "Variants for -u " << Conf::ul_protocol << ":" << std::endl;
        std::cout << "  std\t" << Reg_mods.at(Conf::ul_protocol)->get_desc(Reg_mods.at(Conf::ul_protocol)) << std::endl;
        for (const auto &mod_info : Reg_mods)
        {
            const std::string &full_name = mod_info.first;
            if (full_name.size() <= suffix.size() ||
                full_name.compare(full_name.size() - suffix.size(), suffix.size(), suffix) != 0)
                continue;
            const std::string short_name = full_name.substr(0, full_name.size() - suffix.size());
            std::cout << "  " << short_name << "\t" << mod_info.second->get_desc(mod_info.second) << std::endl;
        }
        exit(0);
    }

    if (optind >= argc)
    {
        fatal("Require target file");
    }

    Conf::infile.open(argv[optind]);
    if (!Conf::infile.is_open())
    {
        fatal("Cannot open input file: %s", argv[optind]);
    }
    // {
    //     std::string ip6;
    //     while (std::getline(file, ip6))
    //     {
    //         if (ip6.empty())
    //             continue;
    //         if (ipv6_compress(ip6) == 0)
    //         {
    //             Conf::inlist.push_back(ip6);
    //         }
    //     }
    //     file.close();
    // }
    // else

    if (ifname == nullptr)
    {
        fatal("Interface name is required! Use -i <interface>");
    }

    if (Conf::auto_configure_if(ifname) < 0)
        fatal("Cannot configure network information");

    if (Conf::min_hop > Conf::max_hop)
    {
        fatal("Min hop (%d) cannot be greater than max hop (%d)", Conf::min_hop, Conf::max_hop);
    }

    if (Conf::min_hop != 0 && Conf::max_hop == 0)
    {
        fatal("Max hop cannot be zero when min hop is not zero");
    }

    // -x selects variants within the -u protocol context; an omitted -x is
    // the ordinary baseline measurement.
    char default_modlist[] = "std";
    if (modlist == nullptr)
        modlist = default_modlist;

    char *mod_name = strtok(modlist, ",");
    std::string full_mod_name;
    while (mod_name != NULL)
    {
        std::string requested = mod_name;
        if (requested.find('_') != std::string::npos)
        {
            fatal("Module '%s' must be a short variant name; select its protocol with -u", mod_name);
        }
        if (requested == "std")
            full_mod_name = Conf::ul_protocol;
        else
            full_mod_name = requested + "_" + Conf::ul_protocol;
        if (Reg_mods.find(full_mod_name) == Reg_mods.end())
        {
            fatal("Unsupported module: %s", mod_name);
        }
        else
        {
            module_t *mod = use_module(Reg_mods[full_mod_name]); // use module
            mod->init(mod, dstport);                             // initialize (must be called after use_module)
            Conf::mods.push_back(mod);
        }
        mod_name = strtok(NULL, ",");
    }
    for (module_t *mod : Conf::mods)
    {
        info("Loaded module: <%u, %s>", mod->id_, mod->name);
    }

    if (trace_mode && !Conf::outfile.is_open())
        fatal("6trace requires -o <output-file>");
    if (trace_mode && Conf::times != 1)
        fatal("6trace currently supports exactly one probe per Hop Limit (-n 1)");

    /* The original tool keeps one final outcome per module; 6trace writes
     * one row for every probed Hop Limit. */
    if (trace_mode)
    {
        Conf::outfile << "target,module,hop_limit,sent_epoch,reply_source,class,icmp_type,icmp_code,rtt_ms\n";
    }
    else
    {
        Conf::outfile << "tgt";
        for (auto &mod : Conf::mods)
        {
            Conf::outfile << "," << mod->name << "_hop"
                          << "," << mod->name << "_sender"
                          << "," << mod->name << "_class"
                          << "," << mod->name << "_icmp_type"
                          << "," << mod->name << "_icmp_code"
                          << "," << mod->name << "_rtt";
        }
        Conf::outfile << std::endl;
    }

    if (Conf::rng_seed == 0)
        Conf::rng_seed = (unsigned int)time(nullptr);
    srand(Conf::rng_seed);

    return 0;
}

void CommandLineParser::release()
{
    Conf::infile.close();
    Conf::outfile.close();
}

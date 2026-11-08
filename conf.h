#ifndef CONF_H
#define CONF_H
#include "modules/module.h"
#include <cstdint>
#include <fstream>
#include <netinet/in.h>
#include <string>
#include <vector>

class Conf
{
  public:
    /**
     * 获取指定网络接口的信息
     * @param interfaceName 接口名称
     * @return 接口信息
     */
    static int auto_configure_if(const std::string &interfaceName);

    /**
     * 将MAC地址转换为字符串格式
     * @param mac MAC地址数组
     * @return 字符串格式的MAC地址
     */
    static std::string print_mac_addr(uint8_t *mac);

  private:
    static int get_src_ipv6();

    static int get_gateway_ipv6();

    static int get_src_mac();

    static int get_gateway_mac();

  public:
    /* interface info */
    static std::string if_name;
    static char src_ip6[INET6_ADDRSTRLEN];
    static char gateway_ipv6[INET6_ADDRSTRLEN];
    static uint8_t src_mac[6];
    static uint8_t gateway_mac[6];

    static bool src_ipv6_is_set;
    static bool src_mac_is_set;
    static bool gw_mac_is_set;

    /* probe info */
    static uint8_t min_hop;
    static uint8_t max_hop;

    static int gap_time;     // ms
    static int waiting_time; // ms
    static size_t pps;          // packets per second

    /* input/output files */
    static std::ifstream infile;
    static std::ofstream outfile;

    static std::vector<module_t *> mods;

    /* identify flow*/
    static int flowid;

    /* default source port */
    static int sport;

    /* debug mode */
    static bool debug;

    /* upper-layer protocol used */
    static std::string ul_protocol;

    /* number of probes */
    static uint8_t times;

    /* bisection RNG seed; the three repeat measurements use distinct seeds */
    static unsigned int rng_seed;

    /* opt-out webpage URL, appended (as ASCII) to each probe's upper-layer
     * payload so quoted ICMP errors / replies surface an opt-out pointer */
    static std::string optout_url;
};

#endif // IFCONF_H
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
    static bool gateway_mac_is_set;
  
    /* probe info */
    static uint8_t min_hop;
    static uint8_t max_hop;
    static int def_tk_cap;      // default token capacity
    static int def_refill_intv; // default refill interval milliseconds
    static int waiting_time;    // seconds
    static int pps;             // packets per second

    /* input/output files */
    static std::vector<std::string> inlist;
    static std::ofstream outfile;

    static module_t *mod;

    /* identify flow*/
    static int flowid;

    /* default source port */
    static int sport;

    /* debug mode */
    static bool debug;

    /* skip preprobe */
    static bool skip_preprobe;
};

#endif // IFCONF_H
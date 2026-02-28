#include "conf.h"
#include "modules/module.h"
#include "utils.h"
#include <arpa/inet.h>
#include <cstring>
#include <fstream>
#include <ifaddrs.h>
#include <iomanip>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netpacket/packet.h>
#include <sstream>
#include <string>
#include <sys/ioctl.h>
#include <unistd.h>
#include <vector>

/* interface info */
std::string Conf::if_name;
char Conf::src_ip6[INET6_ADDRSTRLEN];
char Conf::gateway_ipv6[INET6_ADDRSTRLEN];
uint8_t Conf::src_mac[6];
uint8_t Conf::gateway_mac[6];

bool Conf::src_ipv6_is_set = false;
bool Conf::src_mac_is_set = false;
bool Conf::gw_mac_is_set = false;

/* probe info */
uint8_t Conf::min_hop = 1;
uint8_t Conf::max_hop = 15;

int Conf::gap_time = 1000;     // ms
int Conf::waiting_time = 5000; // ms
size_t Conf::pps = 10;            // packets per second

/* input/output files */
std::ifstream Conf::infile;  // input file
std::ofstream Conf::outfile; // output file
bool Conf::debug = false;

/* default pmod */
std::vector<module_t *> Conf::mods;

struct module_t *Conf::bl_mod = nullptr;

/* identify flow*/
// int Conf::flowid = 0x08154C;
int Conf::flowid = 0x02ae17;

int Conf::sport = 54321;

std::string Conf::ul_protocol;

uint8_t Conf::times = 1;

bool Conf::enable_validate = false;

int Conf::auto_configure_if(const std::string &interfaceName)
{
    if_name = interfaceName;
    info("Interface: %s", if_name.c_str());

    if (!src_ipv6_is_set)
    {
        if (get_src_ipv6() < 0)
            return -1;
        info("Auto configure IPv6 address: %s", src_ip6);
    }
    else
    {
        info("Source IPv6 address: %s", src_ip6);
    }

    if (!src_mac_is_set)
    {
        if (get_src_mac() < 0)
            return -1;
        info("Auto configure source MAC address: %s", print_mac_addr(src_mac).c_str());
    }
    else
    {
        info("Source MAC address: %s", print_mac_addr(src_mac).c_str());
    }

    if (!gw_mac_is_set)
    {
        if (get_gateway_ipv6() < 0)
            return -1;
        info("Auto configure gateway IPv6 address: %s", gateway_ipv6);
        if (get_gateway_mac() < 0)
            return -1;
        info("Auto confiure gateway MAC address: %s", print_mac_addr(gateway_mac).c_str());
    }
    else
    {
        info("Gateway MAC address: %s", print_mac_addr(gateway_mac).c_str());
    }
    return 0;
}

std::string Conf::print_mac_addr(uint8_t *mac)
{
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (int i = 0; i < 6; i++)
    {
        ss << std::setw(2) << static_cast<int>(mac[i]);
        if (i < 5)
            ss << ":";
    }
    return ss.str();
}

int Conf::get_src_ipv6()
{
    struct ifaddrs *ifaddrs_ptr, *ifa;
    if (getifaddrs(&ifaddrs_ptr) == -1)
    {
        perror("getifaddrs");
        return -1;
    }

    for (ifa = ifaddrs_ptr; ifa != NULL; ifa = ifa->ifa_next)
    {
        if (ifa->ifa_addr == NULL)
            continue;
        if (ifa->ifa_addr->sa_family == AF_INET6 && if_name == ifa->ifa_name)
        {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            inet_ntop(AF_INET6, &sin6->sin6_addr, src_ip6, INET6_ADDRSTRLEN);
            break;
        }
    }

    freeifaddrs(ifaddrs_ptr);
    return 0;
}

int Conf::get_gateway_ipv6()
{
    // 尝试从 /proc/net/route 获取网关信息
    std::ifstream route_file("/proc/net/ipv6_route");
    if (!route_file.is_open())
    {
        perror("Failed to open /proc/net/ipv6_route");
        return -1;
    }

    std::string line;
    while (std::getline(route_file, line))
    {
        std::istringstream iss(line);
        std::string dest, dest_prefix, src, src_prefix, next_hop, metric, ref, use, flags, interface;

        // 解析路由表行
        if (iss >> dest >> dest_prefix >> src >> src_prefix >> next_hop >> metric >> ref >> use >> flags >> interface)
        {
            // 检查是否是默认路由 (dest = 00000000000000000000000000000000)
            // 并且接口名称匹配
            if (dest == "00000000000000000000000000000000" && interface == if_name)
            {
                // 将 next_hop 从十六进制字符串转换为 IPv6 地址格式
                if (next_hop.length() == 32)
                { // 确保是有效的 IPv6 地址长度
                    std::string formatted_ip;
                    for (int i = 0; i < 32; i += 4)
                    {
                        if (i > 0)
                            formatted_ip += ":";
                        formatted_ip += next_hop.substr(i, 4);
                    }

                    // 验证地址并存储
                    if (inet_pton(AF_INET6, formatted_ip.c_str(), gateway_ipv6) > 0)
                    {
                        strncpy(gateway_ipv6, formatted_ip.c_str(), INET6_ADDRSTRLEN - 1);
                        gateway_ipv6[INET6_ADDRSTRLEN - 1] = '\0';
                        route_file.close();
                        return 0;
                    }
                }
            }
        }
    }

    route_file.close();

    // 如果找不到默认路由，返回错误
    return -1;
}

int Conf::get_src_mac()
{
    struct ifreq ifr;
    int fd = socket(AF_INET, SOCK_DGRAM, 0);

    if (fd < 0)
    {
        perror("socket");
        return -1;
    }

    // 设置接口名称
    strncpy(ifr.ifr_name, if_name.c_str(), IFNAMSIZ - 1);

    // 获取 MAC 地址
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) == -1)
    {
        perror("ioctl");
        close(fd);
        return -1;
    }

    close(fd);

    // 格式化 MAC 地址
    memcpy(src_mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}

int Conf::get_gateway_mac()
{

    // 解析目标 IPv6 地址
    struct in6_addr target_addr;
    if (inet_pton(AF_INET6, gateway_ipv6, &target_addr) <= 0)
        return -1;

    // 创建 ICMPv6 原始套接字
    int sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (sock < 0)
        return -1;

    int hoplimit = 255;
    if (setsockopt(sock, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hoplimit, sizeof(hoplimit)) < 0)
    {
        return -1;
    }

    // 设置接口索引
    unsigned int ifindex = if_nametoindex(if_name.c_str());
    if (ifindex == 0)
    {
        close(sock);
        return -1;
    }

    // 构造邻居请求消息 (NS)
    char buffer[1024];
    memset(buffer, 0, sizeof(buffer));

    struct nd_neighbor_solicit *ns = (struct nd_neighbor_solicit *)buffer;
    ns->nd_ns_hdr.icmp6_type = ND_NEIGHBOR_SOLICIT;
    ns->nd_ns_hdr.icmp6_code = 0;
    ns->nd_ns_hdr.icmp6_cksum = 0;
    ns->nd_ns_target = target_addr;

    // 添加源链路层地址选项
    struct nd_opt_hdr *opt = (struct nd_opt_hdr *)(buffer + sizeof(struct nd_neighbor_solicit));
    opt->nd_opt_type = ND_OPT_SOURCE_LINKADDR;
    opt->nd_opt_len = 1; // 8字节长度

    memcpy(buffer + sizeof(struct nd_neighbor_solicit) + sizeof(struct nd_opt_hdr), src_mac, 6);

    // 构造目标地址（使用solicited-node multicast address）
    struct sockaddr_in6 dest_addr;
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin6_family = AF_INET6;
    dest_addr.sin6_scope_id = ifindex;

    // 构造solicited-node multicast address
    // FF02::1:FF00:0/104 前缀 + 目标地址的最后24位
    dest_addr.sin6_addr.s6_addr[0] = 0xFF;
    dest_addr.sin6_addr.s6_addr[1] = 0x02;
    dest_addr.sin6_addr.s6_addr[11] = 0x01;
    dest_addr.sin6_addr.s6_addr[12] = 0xFF;
    dest_addr.sin6_addr.s6_addr[13] = target_addr.s6_addr[13];
    dest_addr.sin6_addr.s6_addr[14] = target_addr.s6_addr[14];
    dest_addr.sin6_addr.s6_addr[15] = target_addr.s6_addr[15];

    // 绑定套接字到指定接口
    struct sockaddr_in6 bind_addr;
    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin6_family = AF_INET6;
    bind_addr.sin6_scope_id = ifindex;
    bind_addr.sin6_addr = in6addr_any;

    if (bind(sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0)
    {
        perror("bind");
        close(sock);
        return -1;
    }

    // 发送 NS 消息
    ssize_t sent = sendto(sock, buffer, sizeof(struct nd_neighbor_solicit) + sizeof(struct nd_opt_hdr) + 6, 0,
                          (struct sockaddr *)&dest_addr, sizeof(dest_addr));

    if (sent < 0)
    {
        perror("sendto");
        close(sock);
        return -1;
    }

    // 等待接收 NA 消息 (超时设置为2秒)
    fd_set read_fds;
    FD_ZERO(&read_fds);
    FD_SET(sock, &read_fds);

    struct timeval timeout;
    timeout.tv_sec = 2;
    timeout.tv_usec = 0;

    int ready = select(sock + 1, &read_fds, NULL, NULL, &timeout), is_found = -1;

    if (ready > 0 && FD_ISSET(sock, &read_fds))
    {
        char recv_buffer[1024];
        struct sockaddr_in6 src_addr;
        socklen_t src_addr_len = sizeof(src_addr);

        ssize_t received =
            recvfrom(sock, recv_buffer, sizeof(recv_buffer), 0, (struct sockaddr *)&src_addr, &src_addr_len);
        if (received > 0)
        {
            // 解析 NA 消息
            struct nd_neighbor_advert *na = (struct nd_neighbor_advert *)recv_buffer;
            if (na->nd_na_hdr.icmp6_type == ND_NEIGHBOR_ADVERT)
            {
                // 检查目标地址是否匹配
                if (memcmp(&na->nd_na_target, &target_addr, sizeof(struct in6_addr)) == 0)
                {
                    // 查找目标链路层地址选项
                    char *opt_ptr = recv_buffer + sizeof(struct nd_neighbor_advert);
                    while (opt_ptr < recv_buffer + received)
                    {
                        struct nd_opt_hdr *recv_opt = (struct nd_opt_hdr *)opt_ptr;
                        if (recv_opt->nd_opt_type == ND_OPT_TARGET_LINKADDR && recv_opt->nd_opt_len == 1)
                        {
                            // 找到目标链路层地址
                            unsigned char *link_addr = (unsigned char *)(opt_ptr + sizeof(struct nd_opt_hdr));
                            memcpy(gateway_mac, link_addr, 6);
                            is_found = 0;
                            break;
                        }
                        if (recv_opt->nd_opt_len == 0)
                            break; // 防止无限循环
                        opt_ptr += recv_opt->nd_opt_len * 8;
                    }
                }
            }
        }
    }

    close(sock);
    return is_found;
}
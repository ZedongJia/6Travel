#include "./module.h"

std::map<std::string, module_t> Reg_mods;

extern "C"
{
    void load_icmpv6_module();
    void load_tcp6_module();
    void load_udp6_module();
    void load_ipv6ext_module();
}

void init_modules()
{
    load_icmpv6_module();
    load_tcp6_module();
    load_udp6_module();
    load_ipv6ext_module();
}

void module_free(module_t *mod)
{
}

std::string module_get_desc(module_t *mod)
{
    return "[" + std::string(mod->description) + "]";
}

uint8_t module_get_basic_protocol(module_t *mod)
{
    return mod->protocol;
}

void free_modules()
{
    for (auto &pair : Reg_mods)
    {
        pair.second.free(&pair.second);
    }
}
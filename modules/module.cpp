#include "./module.h"
#include "../conf.h"

std::map<std::string, module_t *> Reg_mods;
std::map<uint8_t, const char *> Reg_mod_names;
static uint8_t Module_ID = 0;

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
    (void)mod;
}

std::string module_get_desc(module_t *mod)
{
    return "[" + std::string(mod->description) + "]";
}

uint16_t module_get_raw_mark(module_t *mod, const uint8_t *data, size_t data_len)
{
    (void)mod;
    (void)data;
    (void)data_len;
    fatal("Call unimplemented module_get_label()");
    return 0;
}

void free_modules()
{
    for (auto &pair : Reg_mods)
    {
        pair.second->free(pair.second);
    }
}

module_t *module_ul_mod()
{
    return Reg_mods[Conf::ul_protocol];
}

module_t *module_esp_mod()
{
    if (Conf::ul_protocol == "icmpv6")
        return Reg_mods["esp_icmpv6"];
    else if (Conf::ul_protocol == "tcp6")
        return Reg_mods["esp_tcp6"];
    else if (Conf::ul_protocol == "udp6")
        return Reg_mods["esp_udp6"];
    else
        // never trigger it
        return nullptr;
}

void add_module(module_t *mod)
{
    Reg_mods[mod->name] = mod;
}

void use_module(module_t *mod)
{
    mod->id_ = Module_ID++;
    Reg_mod_names[mod->id_] = mod->name;
}
#include "./module.h"
#include "../conf.h"
#include <cstdlib>

std::map<std::string, module_t *> Reg_mods;
std::map<uint8_t, module_t *> Use_mods;
static uint8_t Module_ID = 0;

extern "C"
{
    void load_icmpv6_module();
    void load_tcp6_module();
    void load_udp6_module();
    void load_ipv6ext_module();
    void load_ctl_module();
}

void init_modules()
{
    load_icmpv6_module();
    load_tcp6_module();
    load_udp6_module();
    load_ipv6ext_module();
    load_ctl_module();
}

module_t *module_clone(module_t *mod)
{
    module_t *new_module = (module_t *)malloc(sizeof(module_t));
    new_module->id_ = 0;
    new_module->name = mod->name;
    new_module->description = mod->description;
    new_module->dport = mod->dport;
    new_module->protocol = mod->protocol;
    new_module->length = mod->length;
    new_module->init = mod->init;
    new_module->get_desc = mod->get_desc;
    new_module->clone = mod->clone;
    new_module->free = mod->free;
    new_module->make = mod->make;
    new_module->get_raw_mark = mod->get_raw_mark;
    new_module->fields = nullptr;
    return new_module;
}

void module_free(module_t *mod)
{
    free(mod);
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
    for (auto &pair : Use_mods)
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

struct module_t *use_module(module_t *mod)
{
    module_t *new_mod = mod->clone(mod);
    new_mod->id_ = Module_ID++;
    Use_mods[new_mod->id_] = new_mod;
    return new_mod;
}
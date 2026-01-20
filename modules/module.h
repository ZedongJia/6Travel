#ifndef MODULE_H
#define MODULE_H
#include "../utils.h"
#include <map>
#include <netinet/ip6.h>
#include <string>

#define ANNOTATION_LEN 2

typedef struct module_t
{
    const char *name;
    const char *description;
    /* destination port */
    uint16_t dport;
    uint8_t protocol;
    size_t length;
    void (*init)(struct module_t *mod, int dport) = 0;
    std::string (*get_desc)(struct module_t *mod) = 0;
    void (*free)(struct module_t *mod) = 0;
    void (*make)(struct module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop) = 0;
    uint16_t (*get_label)(struct module_t *mod, const uint8_t *data, size_t data_len) = 0;
    uint8_t (*get_basic_protocol)(struct module_t *mod);
    void *fields;
} module_t;

extern std::map<std::string, module_t> Reg_mods;

void init_modules();
void free_modules();

void module_free(module_t *mod);
std::string module_get_desc(module_t *mod);
uint8_t module_get_basic_protocol(module_t *mod);

#define add_module(mod)                                                                                                \
    do                                                                                                                 \
    {                                                                                                                  \
        Reg_mods[mod.name] = mod;                                                                                      \
    } while (0)
#endif
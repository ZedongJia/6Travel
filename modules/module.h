#ifndef MODULE_H
#define MODULE_H
#include "../utils.h"
#include <cstdint>
#include <cstdlib>
#include <map>
#include <netinet/ip6.h>
#include <string>

#define ANNOTATION_LEN 2

typedef struct module_t
{
    uint8_t id_;
    const char *name;
    const char *description;
    /* destination port */
    uint16_t dport;
    uint8_t protocol;
    size_t length;
    void (*init)(struct module_t *mod, int dport);
    std::string (*get_desc)(struct module_t *mod);
    struct module_t *(*clone)(struct module_t *mod);
    void (*free)(struct module_t *mod);
    void (*make)(struct module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time);
    /*
     * Recover the two-byte mark embedded by make() from a packet that is
     * either a direct reply or the quoted invoking packet in an ICMPv6
     * error.  Return 0 when the frame cannot be associated with 6travel.
     *
     * This is a decoder, not a sender-state callback: it must work when
     * ``mod`` is a registry template or an inner module owned by an ESP
     * decoder, both of which may not have run init().  Derive offsets only
     * from wire-format fields / protocol constants (and Conf's fixed probe
     * configuration), never from mutable module length or dport state.
     */
    uint16_t (*get_raw_mark)(struct module_t *mod, const uint8_t *data, size_t data_len);
    void *fields;
} module_t;

extern std::map<std::string, module_t *> Reg_mods;
extern std::map<uint8_t, module_t *> Use_mods;

void init_modules();
void free_modules();

module_t *module_clone(struct module_t *mod);
void module_free(module_t *mod);

std::string module_get_desc(module_t *mod);
uint16_t module_get_raw_mark(module_t *mod, const uint8_t *data, size_t data_len);

module_t *module_ul_mod();
module_t *module_esp_mod();

void add_module(module_t *mod);
module_t *use_module(module_t *mod);
#endif

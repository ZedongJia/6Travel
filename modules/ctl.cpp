// Equal-size no-EH control probes. A control carries NO extension header:
// it emits the upper-layer module directly with N zero bytes appended to the
// upper-layer payload, e.g. -x ctl128 pads 128 bytes.  Inner make() memsets
// and checksums the whole padded length.  Controls are ordinary -x variants
// and may be mixed with EH probes in one run/list.
#include "./module.h"
#include <cstdlib>
#include <cstring>

extern module_t module_icmpv6;
extern module_t module_tcp6;
extern module_t module_udp6;

typedef struct ctl_fields_t
{
    module_t mod;   // wrapped upper-layer module (per-instance copy)
    size_t pad;     // zero bytes appended to the upper-layer payload
} ctl_fields_t;

void ctl_init(module_t *mod, int dport)
{
    ctl_fields_t *f = (ctl_fields_t *)mod->fields;
    f->mod.init(&f->mod, dport);
    f->mod.id_ = mod->id_;
    f->mod.length += f->pad;
    mod->length = f->mod.length;
}

std::string ctl_get_desc(module_t *mod)
{
    ctl_fields_t *f = (ctl_fields_t *)mod->fields;
    return "[No-EH equal-size control, pad " + std::to_string(f->pad) + "]/" + f->mod.get_desc(&f->mod);
}

module_t *ctl_clone(module_t *mod)
{
    ctl_fields_t *origin = (ctl_fields_t *)mod->fields;
    ctl_fields_t *f = (ctl_fields_t *)malloc(sizeof(ctl_fields_t));
    f->mod = origin->mod;
    f->pad = origin->pad;

    module_t *nm = module_clone(mod);
    nm->fields = f;
    return nm;
}

void ctl_free(module_t *mod)
{
    free(mod->fields);
    mod->fields = nullptr;
    module_free(mod);
}

void ctl_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ctl_fields_t *f = (ctl_fields_t *)mod->fields;
    f->mod.make(&f->mod, ip6, data, hop, time);
}

uint16_t ctl_get_raw_mark(module_t *mod, const uint8_t *data, size_t data_len)
{
    ctl_fields_t *f = (ctl_fields_t *)mod->fields;
    return f->mod.get_raw_mark(&f->mod, data, data_len);
}

// Pad sizes needed to match the constant-length EH variants (HBH/DST/AH/RH/
// MH/HIP/Shim6/frag atomic+last). No controls for ESP (wrapper length depends
// on inner due to clamping) and frag first (1280B forced inner): their
// equal-size comparison is structurally not meaningful and is reported as a
// limitation.
#define CTL_SIZES(X)                                                                                                     \
    X(8) X(16) X(24) X(32) X(48) X(64) X(72) X(128) X(136) X(256) X(264) X(512) X(520) X(1024) X(1032)

#define DefCtlN(n, suffix, next_mod)                                                                                     \
    ctl_fields_t ctl##n##_##suffix##_fields = {.mod = next_mod, .pad = n};                                              \
    module_t ctl##n##_##suffix = {.id_ = 0,                                                                             \
                                  .name = "ctl" #n "_" #suffix,                                                         \
                                  .description = "No-EH equal-size control pad " #n,                                   \
                                  .dport = 0,                                                                           \
                                  .protocol = next_mod.protocol,                                                        \
                                  .length = 0,                                                                          \
                                  .init = &ctl_init,                                                                     \
                                  .get_desc = &ctl_get_desc,                                                            \
                                  .clone = &ctl_clone,                                                                   \
                                  .free = &ctl_free,                                                                     \
                                  .make = &ctl_make,                                                                     \
                                  .get_raw_mark = &ctl_get_raw_mark,                                                    \
                                  .fields = &ctl##n##_##suffix##_fields};

#define DefCtlAll(n)                                                                                                     \
    DefCtlN(n, icmpv6, module_icmpv6) DefCtlN(n, tcp6, module_tcp6) DefCtlN(n, udp6, module_udp6)

CTL_SIZES(DefCtlAll)

extern "C" void load_ctl_module()
{
#define add_ctl(n)                                                                                                       \
    add_module(&ctl##n##_icmpv6);                                                                                        \
    add_module(&ctl##n##_tcp6);                                                                                          \
    add_module(&ctl##n##_udp6);
    CTL_SIZES(add_ctl)
#undef add_ctl
}

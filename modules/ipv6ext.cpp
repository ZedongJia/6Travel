#include "./module.h"
#include <cstdint>
#include <cstring>
#include <netinet/in.h>

extern module_t module_icmpv6;
extern module_t module_tcp6;
extern module_t module_udp6;

typedef struct ipv6ext_fields_t
{
    module_t mod;
    uint8_t *ext;
    size_t ext_len;
    size_t nh_off;
} ipv6ext_fields_t;

void ipv6ext_init(module_t *mod, int dport)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    /* init the transport layer module */
    fields->mod.init(&fields->mod, dport);
    /* set upper-layer module id */
    fields->mod.id_ = mod->id_;
    /* set the next header field */
    fields->ext[fields->nh_off] = fields->mod.protocol;
    /* set length */
    mod->length = fields->ext_len + fields->mod.length;
}

void ipv6frag_init(module_t *mod, int dport)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    /* init the transport layer module */
    fields->mod.init(&fields->mod, dport);
    /* set upper-layer module id */
    fields->mod.id_ = mod->id_;
    /* set the next header field */
    fields->ext[fields->nh_off] = fields->mod.protocol;
    // set length to 1280 (fragment)
    fields->mod.length = 1280;
    /* set length */
    mod->length = fields->ext_len + fields->mod.length;
}

void ipv6esp_init(module_t *mod, int dport)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    /* init the transport layer module */
    fields->mod.init(&fields->mod, dport);
    /* set upper-layer module id */
    fields->mod.id_ = mod->id_;

    size_t pad_len = (14 - fields->mod.length % 8) % 8;
    fields->ext_len = 8 + pad_len + 2;

    fields->ext[8 + pad_len] = pad_len;
    fields->ext[8 + pad_len + 1] = fields->mod.protocol;

    mod->length = fields->ext_len + fields->mod.length;
}

std::string ipv6ext_get_desc(module_t *mod)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    return module_get_desc(mod) + "/" + fields->mod.get_desc(&fields->mod);
}

struct module_t *ipv6ext_clone(struct module_t *mod)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)malloc(sizeof(ipv6ext_fields_t));
    ipv6ext_fields_t *origin = (ipv6ext_fields_t *)mod->fields;
    fields->mod = origin->mod;
    fields->ext = origin->ext;
    fields->ext_len = origin->ext_len;
    fields->nh_off = origin->nh_off;

    struct module_t *new_module = module_clone(mod);
    new_module->fields = fields;
    return new_module;
}

void ipv6ext_free(module_t *mod)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    free(fields);
    mod->fields = nullptr;
    module_free(mod);
}

void ipv6ext_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    /* make eh */
    memcpy(data, fields->ext, fields->ext_len);
    data += fields->ext_len;

    fields->mod.make(&fields->mod, ip6, data, hop, time);
}

void ipv6ro_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;

    /* make eh */
    memcpy(data, fields->ext, fields->ext_len);
    memcpy(data + 8, ip6->ip6_dst.s6_addr, 16);
    data += fields->ext_len;

    fields->mod.make(&fields->mod, ip6, data, hop, time);
}

void ipv6mh_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;

    /* calculate checksum */
    uint16_t chksum = p_cksum(ip6, mod->protocol, fields->ext, fields->ext_len);
    memcpy(fields->ext + 4, &chksum, 2);

    /* make eh */
    memcpy(data, fields->ext, fields->ext_len);
    data += fields->ext_len;

    fields->mod.make(&fields->mod, ip6, data, hop, time);
}

void ipv6esp_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;

    /* make p1 eh */
    memcpy(data, fields->ext, 8);
    data += 8;

    fields->mod.make(&fields->mod, ip6, data, hop, time);
    data += fields->mod.length;

    /* make p2 eh */
    memcpy(data, fields->ext + 8, fields->ext_len - 8);
}

uint16_t ipv6esp_get_raw_mark(struct module_t *mod, const uint8_t *data, size_t data_len)
{
    /**
        Skip ESP header (8 bytes)
    */
    if (data_len < 8 || mod == nullptr || mod->fields == nullptr)
        return 0;
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    return fields->mod.get_raw_mark(&fields->mod, data + 8, data_len - 8);
}

// clang-format off
#define DefIPv6ExtChain(\
    def_name,\
    def_description,\
    def_protocol,\
    next_mod,\
    def_ext,\
    def_ext_len,\
    def_nh_off,\
    def_init,\
    def_clone,\
    def_free,\
    def_make,\
    def_get_mark\
)\
    uint8_t def_name##_ipv6ext_bytes[] = def_ext;\
    ipv6ext_fields_t def_name##_ipv6ext_fields = {\
        .mod = next_mod,\
        .ext = def_name##_ipv6ext_bytes,\
        .ext_len = def_ext_len,\
        .nh_off = def_nh_off,\
    };\
    module_t def_name = {\
        .id_ = 0,\
        .name = #def_name,\
        .description = def_description,\
        .dport = 0,\
        .protocol = def_protocol,\
        .length = 0,\
        .init = &def_init,\
        .get_desc = &ipv6ext_get_desc,\
        .clone = &def_clone,\
        .free = &def_free,\
        .make = &def_make,\
        .get_raw_mark = &def_get_mark,\
        .fields = &def_name##_ipv6ext_fields,\
    };

#define DefIPv6ExtChainAll(\
    def_name,\
    def_description,\
    def_protocol,\
    def_mod,\
    def_ext,\
    def_ext_len,\
    def_nh_off,\
    def_init,\
    def_clone,\
    def_free,\
    def_make,\
    def_get_mark\
)\
    DefIPv6ExtChain(\
        def_name##_icmpv6,\
        def_description,\
        def_protocol,\
        def_mod##_icmpv6,\
        def_ext,\
        def_ext_len,\
        def_nh_off,\
        def_init,\
        def_clone,\
        def_free,\
        def_make,\
        def_get_mark\
    )\
    DefIPv6ExtChain(\
        def_name##_tcp6,\
        def_description,\
        def_protocol,\
        def_mod##_tcp6,\
        def_ext,\
        def_ext_len,\
        def_nh_off,\
        def_init,\
        def_clone,\
        def_free,\
        def_make,\
        def_get_mark)\
    DefIPv6ExtChain(\
        def_name##_udp6,\
        def_description,\
        def_protocol,\
        def_mod##_udp6,\
        def_ext,\
        def_ext_len,\
        def_nh_off,\
        def_init,\
        def_clone,\
        def_free,\
        def_make,\
        def_get_mark)\

/**
    Fragment header
*/
DefIPv6ExtChainAll(
    afrag,
    "Atomic Fragment header",
    IPPROTO_FRAGMENT,
    module,
    "\x00\x00\x00\x00\x01\x02\x03\x04",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)
DefIPv6ExtChainAll(
    frag,
    "Fragment header (payload size = 1280bytes)",
    IPPROTO_FRAGMENT,
    module,
    "\x00\x00\x00\x01\x02\x03\x04\x05",
    8,
    0,
    ipv6frag_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

/**
   HopByHop Options header
*/
DefIPv6ExtChainAll(
    hop,
    "HopByHop Options header",
    IPPROTO_HOPOPTS,
    module,
    "\x00\x00\x01\x04\x00\x00\x00\x00",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

/**
   Destination Options header
*/
DefIPv6ExtChainAll(
    dst,
    "Destination Options header",
    IPPROTO_DSTOPTS,
    module,
    "\x00\x00\x01\x04\x00\x00\x00\x00",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

/**
   Routing header
*/
DefIPv6ExtChainAll(
    ro0,
    "Routing header type 0 (segleft=0)",
    IPPROTO_ROUTING,
    module,
    "\x00\x00\x00\x00\x00\x00\x00\x00",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)
DefIPv6ExtChainAll(
    ro2,
    "Routing header type 2 (segleft=1)",
    IPPROTO_ROUTING,
    module,
    "\x00\x02\x02\x01\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00",
    24,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ro_make,
    module_get_raw_mark
)
DefIPv6ExtChainAll(
    ro127,
    "Routing header type 127 (segleft=0)",
    IPPROTO_ROUTING,
    module,
    "\x00\x00\x7f\x00\x00\x00\x00\x00",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

/**
    Routing header type 3 (RPL Source Route Header, RFC 6554).
    Byte layout: NH(1) HdrExtLen(1) Type=3(1) SegLeft=0(1)
                 CmprI/CmprE(1) Pad/Reserved(3)
    HdrExtLen=0 -> total 8 bytes with no addresses.  A well-behaved
    router should treat this as a valid transit RH and forward.
*/
DefIPv6ExtChainAll(
    ro3,
    "Routing header type 3 (RPL SRH, segleft=0, no addresses)",
    IPPROTO_ROUTING,
    module,
    "\x00\x00\x03\x00\x00\x00\x00\x00",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

/**
    Routing header type 4 (Segment Routing Header, RFC 8754).
    Byte layout: NH(1) HdrExtLen(1) Type=4(1) SegLeft=0(1)
                 LastEntry=0(1) Flags(1) Tag(2)
                 Segment[0] (16 bytes) — filled with ip6_dst at make time
    HdrExtLen = 2 -> total (2+1)*8 = 24 bytes.  Following the RH2 pattern:
    segleft=0 means no routing action; the SRH is inert transit metadata.
*/
DefIPv6ExtChainAll(
    ro4,
    "Routing header type 4 (SRH, segleft=0, 1 segment=dst)",
    IPPROTO_ROUTING,
    module,
    "\x00\x02\x04\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00",
    24,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ro_make,
    module_get_raw_mark
)

/**
    Mobility header
*/
DefIPv6ExtChainAll(
    mh,
    "Mobility header",
    IPPROTO_MH,
    module,
   "\x00\x00\x00\x00"
   "\x00\x00\x00\x00",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6mh_make,
    module_get_raw_mark
)

/**
    Host Identity Protocol header
*/
DefIPv6ExtChainAll(
    hip,
    "Host Identity Protocol header",
    139,
    module,
    "\x00\x05\x01\x21"
    "\x00\x00\x00\x00"
    // 16
    "\x00\x00\x00\x00"
    "\x00\x00\x00\x00"
    "\x00\x00\x00\x00"
    "\x00\x00\x00\x00"
    // 16
    "\x00\x00\x00\x00"
    "\x00\x00\x00\x00"
    "\x00\x00\x00\x00"
    "\x00\x00\x00\x00"
    // dh_group_list
    "\x01\xff\x00\x03"
    "\x03\x04\x08\x00",
    48,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    // hip has the same checksum calculation as mh
    ipv6mh_make,
    module_get_raw_mark
)

/**
    Shim6 Protocol header
*/
DefIPv6ExtChainAll(
    shim6,
    "Shim6 Protocol header",
    140,
    module,
   "\x00\x00\x80\x00"
   "\x00\x00\x00\x00",
    8,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

/**
    Authentication Header
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Next Header   |  Payload Len  |          RESERVED             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                 Security Parameters Index (SPI)               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Sequence Number Field                      |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
+                Integrity Check Value-ICV                      |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
DefIPv6ExtChainAll(
    ah,
    "Authentication header",
    IPPROTO_AH,
    module,
   "\x00\x04\x00\x00"
   "\x00\x00\x00\x00"
   "\x00\x00\x00\x00"
   // 16
   "\x00\x00\x00\x00"
   "\x00\x00\x00\x00"
   // padding
   "\x00\x00\x00\x00",
    24,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)


/**
    Encapsulating Security Payload header
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ----
|               Security Parameters Index (SPI)                 | ^Int.
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ |Cov-
|                      Sequence Number                          | |ered
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ | ----
|                    Payload Data* (variable)                   | |   ^
~                                                               ~ |   |
|                                                               | |Conf.
+               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ |Cov-
|               |     Padding (0-255 bytes)                     | |ered*
+-+-+-+-+-+-+-+-+               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ |   |
|                               |  Pad Length   | Next Header   | v   v
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+ ------
|         Integrity Check Value-ICV   (variable)                |
~                                                               ~
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
*/
DefIPv6ExtChainAll(
    esp,
    "Encapsulating Security Payload",
    IPPROTO_ESP,
    module,
   "\x01\x02\x03\x04"
   "\x01\x02\x03\x04"
    // data part...
   "\x00\x00\x00\x00"
   "\x00\x00\x00\x00"
   "\x00\x00\x00\x00"
   "\x00\x00\x00\x00",
   // dynamic length, set later
    0,
    0,
    ipv6esp_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6esp_make,
    ipv6esp_get_raw_mark
)


/* Size */
// One Dst header of total size N.
// Byte layout: NH(1) HdrExtLen(1) OptType=PadN(1) OptLen(1) OptData(N-4)
// where (HdrExtLen+1)*8 == N.

// 16 bytes total.
DefIPv6ExtChainAll(
    dst16s,
    "Destination Options header (size 16)",
    IPPROTO_DSTOPTS,
    module,
    "\x00\x01\x01\x0c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    16,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

// 16 per row
DefIPv6ExtChainAll(
    dst32s,
    "Destination Options header (size 32)",
    IPPROTO_DSTOPTS,
    module,
    "\x00\x03\x01\x1c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    32,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

// 16 per row
DefIPv6ExtChainAll(
    dst64s,
    "Destination Options header (size 64)",
    IPPROTO_DSTOPTS,
    module,
    "\x00\x07\x01\x3c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    64,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

// 16 per row
DefIPv6ExtChainAll(
    dst96s,
    "Destination Options header (size 96)",
    IPPROTO_DSTOPTS,
    module,
    "\x00\x0b\x01\x5c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    96,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

// 32 per row
DefIPv6ExtChainAll(
    dst128s,
    "Destination Options header (size 128)",
    IPPROTO_DSTOPTS,
    module,
    "\x00\x0f\x01\x7c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    128,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

// 32 per row
DefIPv6ExtChainAll(
    dst256s,
    "Destination Options header (size 256)",
    IPPROTO_DSTOPTS,
    module,
    "\x00\x1f\x01\xfc\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    256,
    0,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)



/* Number */
DefIPv6ExtChainAll(
    dst2n,
    "Destination Options header (x2)",
    IPPROTO_DSTOPTS,
    module,
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00",
    16,
    8,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

DefIPv6ExtChainAll(
    dst4n,
    "Destination Options header (x4)",
    IPPROTO_DSTOPTS,
    module,
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00",
    32,
    24,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

DefIPv6ExtChainAll(
    dst8n,
    "Destination Options header (x8)",
    IPPROTO_DSTOPTS,
    module,
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00",
    64,
    56,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

DefIPv6ExtChainAll(
    dst12n,
    "Destination Options header (x12)",
    IPPROTO_DSTOPTS,
    module,
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00",
    96,
    88,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

DefIPv6ExtChainAll(
    dst16n,
    "Destination Options header (x16)",
    IPPROTO_DSTOPTS,
    module,
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00",
    128,
    120,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)

DefIPv6ExtChainAll(
    dst32n,
    "Destination Options header (x32)",
    IPPROTO_DSTOPTS,
    module,
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00"
    "\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00\x3c\x00\x01\x04\x00\x00\x00\x00",
    256,
    248,
    ipv6ext_init,
    ipv6ext_clone,
    ipv6ext_free,
    ipv6ext_make,
    module_get_raw_mark
)


#define List_of_eh\
    Use_eh(hop)\
    Use_eh(dst)\
    Use_eh(afrag)\
    Use_eh(frag)\
    Use_eh(ro0)\
    Use_eh(ro2)\
    Use_eh(ro3)\
    Use_eh(ro4)\
    Use_eh(ro127)\
    Use_eh(mh)\
    Use_eh(hip)\
    Use_eh(shim6)\
    Use_eh(ah)\
    Use_eh(esp)\
    Use_eh(dst16s)\
    Use_eh(dst32s)\
    Use_eh(dst64s)\
    Use_eh(dst96s)\
    Use_eh(dst128s)\
    Use_eh(dst256s)\
    Use_eh(dst2n)\
    Use_eh(dst4n)\
    Use_eh(dst8n)\
    Use_eh(dst12n)\
    Use_eh(dst16n)\
    Use_eh(dst32n)

extern "C" void load_ipv6ext_module()
{
#define add_ipv6ext_module_all(def_name)\
    add_module(&def_name##_icmpv6);\
    add_module(&def_name##_tcp6);\
    add_module(&def_name##_udp6);\

#define Use_eh(eh)\
    add_ipv6ext_module_all(eh)
List_of_eh
#undef Use_eh

}
// clang-format on

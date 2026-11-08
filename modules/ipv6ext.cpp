#include "./module.h"
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <netinet/in.h>

extern module_t module_icmpv6;
extern module_t module_tcp6;
extern module_t module_udp6;

/*
 * EH variant kinds.  Every variant is described by (kind, rh_type,
 * target_size); the actual extension-header bytes are built on the heap in
 * init() from these descriptors, so the size series do not require
 * hand-written static byte arrays.  clone() copies only the descriptors and
 * leaves ext NULL; init() rebuilds the per-instance buffer (deep copy).
 */
enum eh_kind_t
{
    EHK_PADOPT = 0, // HBH / DST: fixed 2B head + PadN options to target_size
    EHK_RH,         // Routing header: 8B head (type=rh_type) + N*16B addrs
    EHK_AH,         // Authentication header: ICV zero-filled to target_size
    EHK_FRAGA,      // Fragment: atomic (off=0, M=0, complete packet)
    EHK_FRAGF,      // Fragment: first piece (off=0, M=1, payload 1280)
    EHK_FRAGLAST,   // Fragment: last piece (off=128, M=0, distinct ident)
    EHK_ESP,        // ESP: 8B head + inner + pad/padlen/NH tail
    EHK_MH,         // Mobility header (8B zero; make writes checksum)
    EHK_HIP,        // Host Identity Protocol (48B I1)
    EHK_SHIM6,      // Shim6 protocol (8B)
};

typedef struct ipv6ext_fields_t
{
    module_t mod;   // wrapped upper-layer module
    uint8_t *ext;   // heap EH bytes, built in init() (NULL on template)
    size_t ext_len;
    size_t nh_off;  // offset within ext of the Next-Header byte
    int kind;
    uint8_t rh_type;   // EHK_RH only
    size_t target_size;// desired total EH size (0 for ESP legacy / intrinsic)
} ipv6ext_fields_t;

/* ---- raw bytes for the fixed (non-size-series) variants ---- */
// Fragment atomic: NH(1) Res(1) off=0/M=0(2) ident=0x01020304(4)
static const uint8_t FRAGA_BYTES[8] = {0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04};
// Fragment first: off=0, M=1 (more fragments) -> receiver reassembles and
// waits for the never-sent rest, elicits TE code=1 on ~60s timeout.
static const uint8_t FRAGF_BYTES[8] = {0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04};
// Fragment last: off=128B (16 units << 3 = 0x0080), M=0, ident=0x05060708
static const uint8_t FRAGLAST_BYTES[8] = {0x00, 0x00, 0x00, 0x80, 0x05, 0x06, 0x07, 0x08};
// HIP I1 (48B)
static const uint8_t HIP_BYTES[48] = {
    0x00, 0x05, 0x01, 0x21, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0xff, 0x00, 0x03};
// Shim6 (8B): type=0x80 ...
static const uint8_t SHIM6_BYTES[8] = {0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00};

/* Build the EH byte buffer for a variant descriptor.  Sets ext/ext_len. */
static void ext_build(ipv6ext_fields_t *f)
{
    if (f->ext != NULL)
        return;
    size_t S = f->target_size;
    switch (f->kind)
    {
    case EHK_PADOPT: {
        // NH(1) HdrExtLen(1) + PadN options filling bytes [2, S).
        // PadN = OptType=1(1) OptLen(1) OptData(OptLen).  OptLen <= 255,
        // so large sizes chain several PadN options.
        f->ext = (uint8_t *)calloc(S, 1);
        f->ext_len = S;
        f->nh_off = 0;
        f->ext[1] = (uint8_t)(S / 8 - 1); // HdrExtLen (8B units, -1)
        size_t pos = 2;
        while (S - pos >= 2)
        {
            size_t room = S - pos;
            size_t dl = room - 2;
            if (dl > 255)
                dl = 255;
            f->ext[pos] = 1;     // PadN option type
            f->ext[pos + 1] = (uint8_t)dl;
            pos += 2 + dl;
        }
        break;
    }
    case EHK_RH: {
        // NH(1) HdrExtLen(1) RoutingType=rh_type(1) SegLeft=0(1) + addrs.
        f->ext = (uint8_t *)calloc(S, 1);
        f->ext_len = S;
        f->nh_off = 0;
        f->ext[1] = (uint8_t)(S / 8 - 1);
        f->ext[2] = f->rh_type;
        // RH type 2 (MIPv6, RFC 6275) carries exactly one address and has
        // SegLeft=1; make() fills that address with dst.  SRH (type 4) and
        // type 127 are sent inert (SegLeft=0) so they are pure transit
        // metadata that does not alter the routing decision.
        f->ext[3] = (f->rh_type == 2) ? 1 : 0;
        break;
    }
    case EHK_AH: {
        // NH(1) PayloadLen(1) RES(2) SPI(4) Seq(4) ICV(zero-filled).
        f->ext = (uint8_t *)calloc(S, 1);
        f->ext_len = S;
        f->nh_off = 0;
        f->ext[1] = (uint8_t)(S / 4 - 2); // PayloadLen (4B units, -2)
        break;
    }
    case EHK_FRAGA: {
        f->ext = (uint8_t *)malloc(8);
        memcpy(f->ext, FRAGA_BYTES, 8);
        f->ext_len = 8;
        f->nh_off = 0;
        break;
    }
    case EHK_FRAGF: {
        f->ext = (uint8_t *)malloc(8);
        memcpy(f->ext, FRAGF_BYTES, 8);
        f->ext_len = 8;
        f->nh_off = 0;
        break;
    }
    case EHK_FRAGLAST: {
        f->ext = (uint8_t *)malloc(8);
        memcpy(f->ext, FRAGLAST_BYTES, 8);
        f->ext_len = 8;
        f->nh_off = 0;
        break;
    }
    case EHK_MH: {
        f->ext = (uint8_t *)calloc(8, 1); // make() fills checksum at +4
        f->ext_len = 8;
        f->nh_off = 0;
        break;
    }
    case EHK_HIP: {
        f->ext = (uint8_t *)malloc(48);
        memcpy(f->ext, HIP_BYTES, 48);
        f->ext_len = 48;
        f->nh_off = 0;
        break;
    }
    case EHK_SHIM6: {
        f->ext = (uint8_t *)malloc(8);
        memcpy(f->ext, SHIM6_BYTES, 8);
        f->ext_len = 8;
        f->nh_off = 0;
        break;
    }
    case EHK_ESP:
        // ESP buffer is built in ipv6esp_init() because it needs the inner
        // module length.
        break;
    }
}

/* ---- inits ---- */

// Generic: build EH (fixed size), init inner, link NH, set total length.
void ipv6ext_init(module_t *mod, int dport)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    ext_build(fields);
    fields->mod.init(&fields->mod, dport);
    fields->mod.id_ = mod->id_;
    fields->ext[fields->nh_off] = fields->mod.protocol; // Next-Header
    mod->length = fields->ext_len + fields->mod.length;
}

// Fragment first: build 8B Frag header, but force payload to 1280 bytes.
void ipv6frag_init(module_t *mod, int dport)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    ext_build(fields);
    fields->mod.init(&fields->mod, dport);
    fields->mod.id_ = mod->id_;
    fields->ext[fields->nh_off] = fields->mod.protocol;
    fields->mod.length = 1280;
    mod->length = fields->ext_len + fields->mod.length;
}

// ESP layout:  head(8: SPI+Seq) | inner probe | filler(opaque payload)
//              | RFC pad(<=255) | padLen(1) | nextHdr(1).
// A middlebox treats everything after the 8B head as opaque ciphertext, so
// extra bytes carried as *payload data* (filler) are a legitimate way to
// reach large sizes; the RFC Padding field is 1 byte (max 255) and is used
// only for small alignment.  target_size = desired wrapper length
// (head + filler + pad + tail); 0 = legacy minimal-alignment padding.
void ipv6esp_init(module_t *mod, int dport)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    fields->mod.init(&fields->mod, dport);
    fields->mod.id_ = mod->id_;

    size_t inner = fields->mod.length;
    size_t pad, filler;
    if (fields->target_size == 0)
    {
        // Legacy: minimal 4-byte-aligned padding, no filler.
        filler = 0;
        pad = (4 - (inner % 4)) % 4;
    }
    else
    {
        size_t wrap = fields->target_size;        // head + filler + pad + tail
        if (wrap < 8 + 2)
            wrap = 8 + 2;                         // at least head + tail
        size_t region = wrap - 8 - 2;             // room for inner/filler/pad
        if (region < inner)
            region = inner;                       // clamp to fit the probe
        pad = (4 - ((8 + inner) % 4)) % 4;        // RFC alignment pad (<=3)
        if (pad > region - inner)
            pad = region - inner;
        filler = region - inner - pad;            // opaque ciphertext fill
    }

    fields->ext_len = 8 + filler + pad + 2;
    fields->ext = (uint8_t *)calloc(fields->ext_len, 1);
    // SPI + Seq (fixed, nonzero so it looks like a live SA)
    fields->ext[0] = 0x01; fields->ext[1] = 0x02; fields->ext[2] = 0x03; fields->ext[3] = 0x04;
    fields->ext[4] = 0x01; fields->ext[5] = 0x02; fields->ext[6] = 0x03; fields->ext[7] = 0x04;
    // tail follows [filler zeros][pad zeros]: padLen then Next Header
    fields->ext[8 + filler + pad] = (uint8_t)pad;              // Pad Length (0..3)
    fields->ext[8 + filler + pad + 1] = fields->mod.protocol;  // Next Header

    mod->length = 8 + inner + filler + pad + 2;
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
    fields->mod = origin->mod;        // upper-layer template struct (copy)
    fields->ext = NULL;               // rebuilt in init()
    fields->ext_len = 0;
    fields->nh_off = origin->nh_off;
    fields->kind = origin->kind;
    fields->rh_type = origin->rh_type;
    fields->target_size = origin->target_size;

    struct module_t *new_module = module_clone(mod);
    new_module->fields = fields;
    return new_module;
}

void ipv6ext_free(module_t *mod)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    if (fields->ext)
        free(fields->ext);
    free(fields);
    mod->fields = nullptr;
    module_free(mod);
}

/* ---- makes ---- */

void ipv6ext_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    memcpy(data, fields->ext, fields->ext_len);
    data += fields->ext_len;
    fields->mod.make(&fields->mod, ip6, data, hop, time);
}

// Routing header: copy dst into the first 16-byte address slot (offset 8).
void ipv6ro_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    memcpy(data, fields->ext, fields->ext_len);
    memcpy(data + 8, ip6->ip6_dst.s6_addr, 16);
    data += fields->ext_len;
    fields->mod.make(&fields->mod, ip6, data, hop, time);
}

// MH / HIP: checksum pseudo-header covers the header bytes.
void ipv6mh_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    uint16_t chksum = p_cksum(ip6, mod->protocol, fields->ext, fields->ext_len);
    memcpy(fields->ext + 4, &chksum, 2);
    memcpy(data, fields->ext, fields->ext_len);
    data += fields->ext_len;
    fields->mod.make(&fields->mod, ip6, data, hop, time);
}

// ESP: head(8) then inner then tail(pad/padlen/NH).
void ipv6esp_make(module_t *mod, struct ip6_hdr *ip6, uint8_t *data, uint8_t hop, uint8_t time)
{
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    memcpy(data, fields->ext, 8);
    data += 8;
    fields->mod.make(&fields->mod, ip6, data, hop, time);
    data += fields->mod.length;
    memcpy(data, fields->ext + 8, fields->ext_len - 8);
}

uint16_t ipv6esp_get_raw_mark(struct module_t *mod, const uint8_t *data, size_t data_len)
{
    if (data_len < 8 || mod == nullptr || mod->fields == nullptr)
        return 0;
    ipv6ext_fields_t *fields = (ipv6ext_fields_t *)mod->fields;
    return fields->mod.get_raw_mark(&fields->mod, data + 8, data_len - 8);
}

// clang-format off
/*
 * Registration macro.  Each EH variant is instantiated for all three upper
 * layers (icmpv6/tcp6/udp6).  Descriptor fields:
 *   def_protocol : IPPROTO_* of the EH
 *   def_kind     : eh_kind_t
 *   def_rhtype   : routing type (EHK_RH only, else 0)
 *   def_size     : target_size (0 for intrinsic / ESP legacy)
 *   def_init/def_make/def_mark : function pointers
 */
#define DefEHChain(def_name, def_desc, def_protocol, next_mod, def_kind, def_rhtype, def_size,\
                   def_init, def_clone, def_free, def_make, def_mark)\
    ipv6ext_fields_t def_name##_fields = {\
        .mod = next_mod,\
        .ext = NULL,\
        .ext_len = 0,\
        .nh_off = 0,\
        .kind = def_kind,\
        .rh_type = def_rhtype,\
        .target_size = def_size,\
    };\
    module_t def_name = {\
        .id_ = 0,\
        .name = #def_name,\
        .description = def_desc,\
        .dport = 0,\
        .protocol = def_protocol,\
        .length = 0,\
        .init = &def_init,\
        .get_desc = &ipv6ext_get_desc,\
        .clone = &def_clone,\
        .free = &def_free,\
        .make = &def_make,\
        .get_raw_mark = &def_mark,\
        .fields = &def_name##_fields,\
    };

#define DefEHAll(def_name, def_desc, def_protocol, def_kind, def_rhtype, def_size,\
                 def_init, def_make, def_mark)\
    DefEHChain(def_name##_icmpv6, def_desc, def_protocol, module_icmpv6, def_kind, def_rhtype, def_size,\
               def_init, ipv6ext_clone, ipv6ext_free, def_make, def_mark)\
    DefEHChain(def_name##_tcp6, def_desc, def_protocol, module_tcp6, def_kind, def_rhtype, def_size,\
               def_init, ipv6ext_clone, ipv6ext_free, def_make, def_mark)\
    DefEHChain(def_name##_udp6, def_desc, def_protocol, module_udp6, def_kind, def_rhtype, def_size,\
               def_init, ipv6ext_clone, ipv6ext_free, def_make, def_mark)

/* Sizes are capped so the full IPv6 datagram (40B IPv6 hdr + EH + upper
 * layer) stays within a 1500-byte egress MTU; larger frames cannot be
 * injected on a 1500 link (L2 drop, no PTB) and carry no measurement. */

/* HBH size series (8B variant keeps the legacy name "hop") */
DefEHAll(hop,     "HopByHop Options header (8)",      IPPROTO_HOPOPTS, EHK_PADOPT, 0, 8,    ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(hop16,   "HopByHop Options header (16)",     IPPROTO_HOPOPTS, EHK_PADOPT, 0, 16,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(hop32,   "HopByHop Options header (32)",     IPPROTO_HOPOPTS, EHK_PADOPT, 0, 32,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(hop64,   "HopByHop Options header (64)",     IPPROTO_HOPOPTS, EHK_PADOPT, 0, 64,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(hop128,  "HopByHop Options header (128)",    IPPROTO_HOPOPTS, EHK_PADOPT, 0, 128,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(hop256,  "HopByHop Options header (256)",    IPPROTO_HOPOPTS, EHK_PADOPT, 0, 256,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(hop512,  "HopByHop Options header (512)",    IPPROTO_HOPOPTS, EHK_PADOPT, 0, 512,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(hop1024, "HopByHop Options header (1024)",   IPPROTO_HOPOPTS, EHK_PADOPT, 0, 1024, ipv6ext_init, ipv6ext_make, module_get_raw_mark)

/* DST size series (8B variant keeps the legacy name "dst") */
DefEHAll(dst,     "Destination Options header (8)",   IPPROTO_DSTOPTS, EHK_PADOPT, 0, 8,    ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(dst16,   "Destination Options header (16)",  IPPROTO_DSTOPTS, EHK_PADOPT, 0, 16,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(dst32,   "Destination Options header (32)",  IPPROTO_DSTOPTS, EHK_PADOPT, 0, 32,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(dst64,   "Destination Options header (64)",  IPPROTO_DSTOPTS, EHK_PADOPT, 0, 64,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(dst128,  "Destination Options header (128)", IPPROTO_DSTOPTS, EHK_PADOPT, 0, 128,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(dst256,  "Destination Options header (256)", IPPROTO_DSTOPTS, EHK_PADOPT, 0, 256,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(dst512,  "Destination Options header (512)", IPPROTO_DSTOPTS, EHK_PADOPT, 0, 512,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(dst1024, "Destination Options header (1024)",IPPROTO_DSTOPTS, EHK_PADOPT, 0, 1024, ipv6ext_init, ipv6ext_make, module_get_raw_mark)

/* Fragment: atomic, first(1280), last */
DefEHAll(afrag,     "Atomic Fragment header",          IPPROTO_FRAGMENT, EHK_FRAGA,    0, 0, ipv6ext_init,  ipv6ext_make, module_get_raw_mark)
DefEHAll(frag,      "Fragment header first (off=0, M=1, payload 1280B)", IPPROTO_FRAGMENT, EHK_FRAGF, 0, 0, ipv6frag_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(fraglast,  "Fragment header last piece (off=128, M=0)", IPPROTO_FRAGMENT, EHK_FRAGLAST, 0, 0, ipv6ext_init, ipv6ext_make, module_get_raw_mark)

/* Routing headers */
DefEHAll(ro0,   "Routing header type 0 (segleft=0)",   IPPROTO_ROUTING, EHK_RH, 0,   8,    ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro2,   "Routing header type 2 (segleft=1)",  IPPROTO_ROUTING, EHK_RH, 2,   24,   ipv6ext_init, ipv6ro_make,  module_get_raw_mark)
DefEHAll(ro3,   "Routing header type 3 (RPL SRH)",    IPPROTO_ROUTING, EHK_RH, 3,   8,    ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro4,      "Routing header type 4 SRH (24)",   IPPROTO_ROUTING, EHK_RH, 4, 24,   ipv6ext_init, ipv6ro_make, module_get_raw_mark)
DefEHAll(ro4b72,   "Routing header type 4 SRH (72)",   IPPROTO_ROUTING, EHK_RH, 4, 72,   ipv6ext_init, ipv6ro_make, module_get_raw_mark)
DefEHAll(ro4b136,  "Routing header type 4 SRH (136)",  IPPROTO_ROUTING, EHK_RH, 4, 136,  ipv6ext_init, ipv6ro_make, module_get_raw_mark)
DefEHAll(ro4b264,  "Routing header type 4 SRH (264)",  IPPROTO_ROUTING, EHK_RH, 4, 264,  ipv6ext_init, ipv6ro_make, module_get_raw_mark)
DefEHAll(ro4b520,  "Routing header type 4 SRH (520)",  IPPROTO_ROUTING, EHK_RH, 4, 520,  ipv6ext_init, ipv6ro_make, module_get_raw_mark)
DefEHAll(ro4b1032, "Routing header type 4 SRH (1032)", IPPROTO_ROUTING, EHK_RH, 4, 1032, ipv6ext_init, ipv6ro_make, module_get_raw_mark)
DefEHAll(ro127,     "Routing header type 127 (8)",     IPPROTO_ROUTING, EHK_RH, 127, 8,    ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro127b24,  "Routing header type 127 (24)",    IPPROTO_ROUTING, EHK_RH, 127, 24,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro127b72,  "Routing header type 127 (72)",    IPPROTO_ROUTING, EHK_RH, 127, 72,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro127b136, "Routing header type 127 (136)",   IPPROTO_ROUTING, EHK_RH, 127, 136,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro127b264, "Routing header type 127 (264)",   IPPROTO_ROUTING, EHK_RH, 127, 264,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro127b520, "Routing header type 127 (520)",   IPPROTO_ROUTING, EHK_RH, 127, 520,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ro127b1032,"Routing header type 127 (1032)",  IPPROTO_ROUTING, EHK_RH, 127, 1032, ipv6ext_init, ipv6ext_make, module_get_raw_mark)

/* AH size series (24B legacy + plan series) */
DefEHAll(ah,    "Authentication header (24)",   IPPROTO_AH, EHK_AH, 0, 24,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ah16,  "Authentication header (16)",  IPPROTO_AH, EHK_AH, 0, 16,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ah32,  "Authentication header (32)",  IPPROTO_AH, EHK_AH, 0, 32,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ah64,  "Authentication header (64)",  IPPROTO_AH, EHK_AH, 0, 64,   ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ah128, "Authentication header (128)", IPPROTO_AH, EHK_AH, 0, 128,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ah256, "Authentication header (256)", IPPROTO_AH, EHK_AH, 0, 256,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ah512, "Authentication header (512)", IPPROTO_AH, EHK_AH, 0, 512,  ipv6ext_init, ipv6ext_make, module_get_raw_mark)
DefEHAll(ah1024,"Authentication header (1024)",IPPROTO_AH, EHK_AH, 0, 1024, ipv6ext_init, ipv6ext_make, module_get_raw_mark)

/* ESP: legacy minimal + size series (capped to 1500-MTU datagram) */
DefEHAll(esp,     "Encapsulating Security Payload (legacy)", IPPROTO_ESP, EHK_ESP, 0, 0,    ipv6esp_init, ipv6esp_make, ipv6esp_get_raw_mark)
DefEHAll(esp32,   "Encapsulating Security Payload (32)",   IPPROTO_ESP, EHK_ESP, 0, 32,   ipv6esp_init, ipv6esp_make, ipv6esp_get_raw_mark)
DefEHAll(esp64,   "Encapsulating Security Payload (64)",   IPPROTO_ESP, EHK_ESP, 0, 64,   ipv6esp_init, ipv6esp_make, ipv6esp_get_raw_mark)
DefEHAll(esp128,  "Encapsulating Security Payload (128)",  IPPROTO_ESP, EHK_ESP, 0, 128,  ipv6esp_init, ipv6esp_make, ipv6esp_get_raw_mark)
DefEHAll(esp256,  "Encapsulating Security Payload (256)",  IPPROTO_ESP, EHK_ESP, 0, 256,  ipv6esp_init, ipv6esp_make, ipv6esp_get_raw_mark)
DefEHAll(esp512,  "Encapsulating Security Payload (512)",  IPPROTO_ESP, EHK_ESP, 0, 512,  ipv6esp_init, ipv6esp_make, ipv6esp_get_raw_mark)
DefEHAll(esp1024, "Encapsulating Security Payload (1024)", IPPROTO_ESP, EHK_ESP, 0, 1024, ipv6esp_init, ipv6esp_make, ipv6esp_get_raw_mark)

/* MH / HIP / Shim6: minimal existence probes */
DefEHAll(mh,    "Mobility header",        IPPROTO_MH, EHK_MH,    0, 0, ipv6ext_init, ipv6mh_make, module_get_raw_mark)
DefEHAll(hip,   "Host Identity Protocol", 139,        EHK_HIP,   0, 0, ipv6ext_init, ipv6mh_make, module_get_raw_mark)
DefEHAll(shim6, "Shim6 Protocol",         140,        EHK_SHIM6, 0, 0, ipv6ext_init, ipv6ext_make, module_get_raw_mark)

#define EH_LIST(X)\
    X(hop) X(hop16) X(hop32) X(hop64) X(hop128) X(hop256) X(hop512) X(hop1024)\
    X(dst) X(dst16) X(dst32) X(dst64) X(dst128) X(dst256) X(dst512) X(dst1024)\
    X(afrag) X(frag) X(fraglast)\
    X(ro0) X(ro2) X(ro3)\
    X(ro4) X(ro4b72) X(ro4b136) X(ro4b264) X(ro4b520) X(ro4b1032)\
    X(ro127) X(ro127b24) X(ro127b72) X(ro127b136) X(ro127b264) X(ro127b520) X(ro127b1032)\
    X(ah) X(ah16) X(ah32) X(ah64) X(ah128) X(ah256) X(ah512) X(ah1024)\
    X(esp) X(esp32) X(esp64) X(esp128) X(esp256) X(esp512) X(esp1024)\
    X(mh) X(hip) X(shim6)

extern "C" void load_ipv6ext_module()
{
#define add_eh_all(name)\
    add_module(&name##_icmpv6);\
    add_module(&name##_tcp6);\
    add_module(&name##_udp6);
    EH_LIST(add_eh_all)
#undef add_eh_all
}
// clang-format on

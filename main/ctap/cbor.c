#include "cbor.h"

#include <string.h>

typedef struct {
    cbor_doc_t *doc;
    const uint8_t *buf;
    size_t len;
    size_t pos;
} parser_t;

static int new_node(parser_t *p, cbor_type_t type)
{
    if (p->doc->count >= CBOR_MAX_NODES) return -1;
    int idx = p->doc->count++;
    cbor_node_t *n = &p->doc->nodes[idx];
    memset(n, 0, sizeof(*n));
    n->type = type;
    n->first_child = -1;
    n->next_sibling = -1;
    return idx;
}

// Read the "argument" of an initial byte. Rejects indefinite (31),
// reserved (28-30) and non-canonical encodings.
static bool read_arg(parser_t *p, uint8_t ai, uint64_t *out)
{
    if (ai < 24) {
        *out = ai;
        return true;
    }
    size_t nbytes;
    uint64_t min_val;
    switch (ai) {
    case 24: nbytes = 1; min_val = 24; break;
    case 25: nbytes = 2; min_val = 256; break;
    case 26: nbytes = 4; min_val = 65536; break;
    case 27: nbytes = 8; min_val = 0x100000000ull; break;
    default: return false;  // 28,29,30 reserved; 31 indefinite
    }
    if (p->pos + nbytes > p->len) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < nbytes; i++) v = (v << 8) | p->buf[p->pos++];
    if (v < min_val) return false;  // non-canonical
    *out = v;
    return true;
}

static bool valid_utf8(const uint8_t *s, size_t len)
{
    size_t i = 0;
    while (i < len) {
        uint8_t c = s[i];
        if (c < 0x80) { i++; continue; }
        uint32_t cp; size_t extra;
        if ((c & 0xe0) == 0xc0) { cp = c & 0x1f; extra = 1; if (cp < 2) return false; }
        else if ((c & 0xf0) == 0xe0) { cp = c & 0x0f; extra = 2; }
        else if ((c & 0xf8) == 0xf0) { cp = c & 0x07; extra = 3; }
        else return false;
        if (i + extra >= len) return false;
        for (size_t j = 1; j <= extra; j++) {
            uint8_t cc = s[i + j];
            if ((cc & 0xc0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3f);
        }
        if (extra == 2 && cp < 0x800) return false;
        if (extra == 3 && (cp < 0x10000 || cp > 0x10ffff)) return false;
        if (cp >= 0xd800 && cp <= 0xdfff) return false;  // surrogates
        i += extra + 1;
    }
    return true;
}

// Two map keys are duplicates if same type and same value/bytes.
static bool keys_equal(const cbor_doc_t *doc, int a, int b)
{
    const cbor_node_t *na = &doc->nodes[a];
    const cbor_node_t *nb = &doc->nodes[b];
    if (na->type != nb->type) return false;
    switch (na->type) {
    case CBOR_INT:
    case CBOR_BOOL:
        return na->ival == nb->ival;
    case CBOR_BYTES:
    case CBOR_TEXT:
        return na->len == nb->len &&
               (na->len == 0 || memcmp(na->data, nb->data, na->len) == 0);
    default:
        return false;  // container keys rejected by caller for our maps
    }
}

static int parse_item(parser_t *p, int depth);

static int parse_container(parser_t *p, int depth, bool is_map, uint64_t count)
{
    if (count > CBOR_MAX_NODES) return -1;
    int idx = new_node(p, is_map ? CBOR_MAP : CBOR_ARRAY);
    if (idx < 0) return -1;
    p->doc->nodes[idx].len = (size_t)count;
    int prev = -1;
    uint64_t items = is_map ? count * 2 : count;
    for (uint64_t i = 0; i < items; i++) {
        int child = parse_item(p, depth + 1);
        if (child < 0) return -1;
        if (is_map && (i % 2) == 0) {
            // Key: only int/text/bytes keys are acceptable in CTAP maps,
            // and duplicates are rejected.
            cbor_type_t kt = p->doc->nodes[child].type;
            if (kt != CBOR_INT && kt != CBOR_TEXT && kt != CBOR_BYTES) return -1;
            for (int k = p->doc->nodes[idx].first_child; k >= 0;) {
                if (keys_equal(p->doc, k, child)) return -1;
                int v = p->doc->nodes[k].next_sibling;
                k = (v >= 0) ? p->doc->nodes[v].next_sibling : -1;
            }
        }
        if (prev < 0) p->doc->nodes[idx].first_child = child;
        else p->doc->nodes[prev].next_sibling = child;
        prev = child;
    }
    return idx;
}

static int parse_item_inner(parser_t *p, int depth);

static int parse_item(parser_t *p, int depth)
{
    size_t start = p->pos;
    int idx = parse_item_inner(p, depth);
    if (idx >= 0) {
        p->doc->nodes[idx].raw_off = start;
        p->doc->nodes[idx].raw_len = p->pos - start;
    }
    return idx;
}

static int parse_item_inner(parser_t *p, int depth)
{
    if (depth > CBOR_MAX_DEPTH) return -1;
    if (p->pos >= p->len) return -1;
    uint8_t ib = p->buf[p->pos++];
    uint8_t major = ib >> 5;
    uint8_t ai = ib & 0x1f;

    if (major == 7) {  // simple / float: only false/true/null
        int idx;
        switch (ai) {
        case 20: idx = new_node(p, CBOR_BOOL); if (idx >= 0) p->doc->nodes[idx].ival = 0; return idx;
        case 21: idx = new_node(p, CBOR_BOOL); if (idx >= 0) p->doc->nodes[idx].ival = 1; return idx;
        case 22: return new_node(p, CBOR_NULL);
        default: return -1;
        }
    }
    if (major == 6) return -1;  // tags not used in CTAP

    uint64_t arg;
    if (!read_arg(p, ai, &arg)) return -1;

    switch (major) {
    case 0: {  // unsigned
        if (arg > (uint64_t)INT64_MAX) return -1;
        int idx = new_node(p, CBOR_INT);
        if (idx >= 0) p->doc->nodes[idx].ival = (int64_t)arg;
        return idx;
    }
    case 1: {  // negative: value = -1 - arg
        if (arg > (uint64_t)INT64_MAX) return -1;
        int idx = new_node(p, CBOR_INT);
        if (idx >= 0) p->doc->nodes[idx].ival = -1 - (int64_t)arg;
        return idx;
    }
    case 2:
    case 3: {  // byte / text string
        if (arg > CBOR_MAX_STRING) return -1;
        if (p->pos + arg > p->len) return -1;
        if (major == 3 && !valid_utf8(p->buf + p->pos, (size_t)arg)) return -1;
        int idx = new_node(p, major == 2 ? CBOR_BYTES : CBOR_TEXT);
        if (idx < 0) return -1;
        p->doc->nodes[idx].data = p->buf + p->pos;
        p->doc->nodes[idx].len = (size_t)arg;
        p->pos += (size_t)arg;
        return idx;
    }
    case 4:
        return parse_container(p, depth, false, arg);
    case 5:
        return parse_container(p, depth, true, arg);
    default:
        return -1;
    }
}

int cbor_parse(cbor_doc_t *doc, const uint8_t *buf, size_t len)
{
    if (len == 0 || len > CBOR_MAX_INPUT) return -1;
    doc->count = 0;
    parser_t p = { .doc = doc, .buf = buf, .len = len, .pos = 0 };
    int root = parse_item(&p, 0);
    if (root < 0) return -1;
    if (p.pos != p.len) return -1;  // trailing bytes
    return root;
}

static int map_get(const cbor_doc_t *doc, int map_node, cbor_type_t kt,
                   int64_t ikey, const char *tkey)
{
    if (map_node < 0 || doc->nodes[map_node].type != CBOR_MAP) return -1;
    for (int k = doc->nodes[map_node].first_child; k >= 0;) {
        int v = doc->nodes[k].next_sibling;
        if (v < 0) return -1;
        const cbor_node_t *kn = &doc->nodes[k];
        bool match = false;
        if (kn->type == kt) {
            if (kt == CBOR_INT) match = (kn->ival == ikey);
            else match = kn->len == strlen(tkey) &&
                         memcmp(kn->data, tkey, kn->len) == 0;
        }
        if (match) return v;
        k = doc->nodes[v].next_sibling;
    }
    return -1;
}

int cbor_map_get_int(const cbor_doc_t *doc, int map_node, int64_t key)
{
    return map_get(doc, map_node, CBOR_INT, key, NULL);
}

int cbor_map_get_text(const cbor_doc_t *doc, int map_node, const char *key)
{
    return map_get(doc, map_node, CBOR_TEXT, 0, key);
}

bool cbor_as_int(const cbor_doc_t *doc, int node, int64_t *out)
{
    if (node < 0 || doc->nodes[node].type != CBOR_INT) return false;
    *out = doc->nodes[node].ival;
    return true;
}

bool cbor_as_bool(const cbor_doc_t *doc, int node, bool *out)
{
    if (node < 0 || doc->nodes[node].type != CBOR_BOOL) return false;
    *out = doc->nodes[node].ival != 0;
    return true;
}

bool cbor_as_bytes(const cbor_doc_t *doc, int node, const uint8_t **out, size_t *len)
{
    if (node < 0 || doc->nodes[node].type != CBOR_BYTES) return false;
    *out = doc->nodes[node].data;
    *len = doc->nodes[node].len;
    return true;
}

bool cbor_as_text(const cbor_doc_t *doc, int node, const char **out, size_t *len)
{
    if (node < 0 || doc->nodes[node].type != CBOR_TEXT) return false;
    *out = (const char *)doc->nodes[node].data;
    *len = doc->nodes[node].len;
    return true;
}

bool cbor_text_copy(const cbor_doc_t *doc, int node, char *dst, size_t dst_size)
{
    const char *s; size_t len;
    if (!cbor_as_text(doc, node, &s, &len)) return false;
    if (len >= dst_size) return false;
    memcpy(dst, s, len);
    dst[len] = '\0';
    return true;
}

// --- Encoder ---------------------------------------------------------------

void cbor_w_init(cbor_writer_t *w, uint8_t *buf, size_t cap)
{
    w->buf = buf; w->cap = cap; w->len = 0; w->error = false;
}

static void w_byte(cbor_writer_t *w, uint8_t b)
{
    if (w->len >= w->cap) { w->error = true; return; }
    w->buf[w->len++] = b;
}

void cbor_w_raw(cbor_writer_t *w, const uint8_t *data, size_t len)
{
    if (w->error) return;
    if (len > w->cap - w->len) { w->error = true; return; }
    memcpy(w->buf + w->len, data, len);
    w->len += len;
}

static void w_head(cbor_writer_t *w, uint8_t major, uint64_t arg)
{
    uint8_t mt = (uint8_t)(major << 5);
    if (arg < 24) {
        w_byte(w, mt | (uint8_t)arg);
    } else if (arg <= 0xff) {
        w_byte(w, mt | 24); w_byte(w, (uint8_t)arg);
    } else if (arg <= 0xffff) {
        w_byte(w, mt | 25);
        w_byte(w, (uint8_t)(arg >> 8)); w_byte(w, (uint8_t)arg);
    } else if (arg <= 0xffffffffull) {
        w_byte(w, mt | 26);
        for (int i = 3; i >= 0; i--) w_byte(w, (uint8_t)(arg >> (8 * i)));
    } else {
        w_byte(w, mt | 27);
        for (int i = 7; i >= 0; i--) w_byte(w, (uint8_t)(arg >> (8 * i)));
    }
}

void cbor_w_uint(cbor_writer_t *w, uint64_t v) { w_head(w, 0, v); }

void cbor_w_int(cbor_writer_t *w, int64_t v)
{
    if (v >= 0) w_head(w, 0, (uint64_t)v);
    else w_head(w, 1, (uint64_t)(-1 - v));
}

void cbor_w_bytes(cbor_writer_t *w, const uint8_t *data, size_t len)
{
    w_head(w, 2, len);
    cbor_w_raw(w, data, len);
}

void cbor_w_textn(cbor_writer_t *w, const char *s, size_t len)
{
    w_head(w, 3, len);
    cbor_w_raw(w, (const uint8_t *)s, len);
}

void cbor_w_text(cbor_writer_t *w, const char *s) { cbor_w_textn(w, s, strlen(s)); }
void cbor_w_array(cbor_writer_t *w, size_t count) { w_head(w, 4, count); }
void cbor_w_map(cbor_writer_t *w, size_t count) { w_head(w, 5, count); }
void cbor_w_bool(cbor_writer_t *w, bool v) { w_byte(w, v ? 0xf5 : 0xf4); }

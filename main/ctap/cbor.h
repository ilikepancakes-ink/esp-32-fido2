#pragma once
// Bounded, strict CBOR codec for CTAP2.
//
// Decoder design (hardening-first):
//  - Fixed-size node pool, no heap, input referenced in place (byte/text
//    strings point into the caller's buffer; caller keeps it alive).
//  - Hard caps: input size, node count, nesting depth, string length.
//  - Rejects: indefinite lengths, duplicate map keys, non-canonical
//    (non-shortest) integer/length encodings, reserved additional-info
//    values, floats/simple values other than false/true/null, tags,
//    trailing bytes after the top-level item, invalid UTF-8 in text.
// CTAP2 only needs ints, byte/text strings, arrays, maps and booleans;
// anything else is rejected rather than handled.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CBOR_MAX_NODES 160
#define CBOR_MAX_DEPTH 8
#define CBOR_MAX_INPUT 4096
#define CBOR_MAX_STRING 2048

typedef enum {
    CBOR_INT,
    CBOR_BYTES,
    CBOR_TEXT,
    CBOR_ARRAY,
    CBOR_MAP,
    CBOR_BOOL,
    CBOR_NULL,
} cbor_type_t;

typedef struct cbor_node {
    cbor_type_t type;
    int64_t ival;                 // CBOR_INT / CBOR_BOOL
    const uint8_t *data;          // CBOR_BYTES / CBOR_TEXT (not NUL-term)
    size_t len;                   // string length / array+map child count
    int first_child;              // node index or -1 (array/map)
    int next_sibling;             // node index or -1
    size_t raw_off;               // offset of this item in input buffer
    size_t raw_len;               // encoded length (for pinUvAuthParam
                                  // HMACs over subCommandParams as sent)
} cbor_node_t;

typedef struct {
    cbor_node_t nodes[CBOR_MAX_NODES];
    int count;
} cbor_doc_t;

// Parse exactly one CBOR item consuming all of buf[0..len).
// Returns root node index (>=0) or -1 on any violation.
int cbor_parse(cbor_doc_t *doc, const uint8_t *buf, size_t len);

// Map lookup helpers. Return node index or -1.
int cbor_map_get_int(const cbor_doc_t *doc, int map_node, int64_t key);
int cbor_map_get_text(const cbor_doc_t *doc, int map_node, const char *key);

// Typed accessors: return false if node missing / wrong type / out of range.
bool cbor_as_int(const cbor_doc_t *doc, int node, int64_t *out);
bool cbor_as_bool(const cbor_doc_t *doc, int node, bool *out);
bool cbor_as_bytes(const cbor_doc_t *doc, int node, const uint8_t **out, size_t *len);
bool cbor_as_text(const cbor_doc_t *doc, int node, const char **out, size_t *len);
// Copy text into a NUL-terminated buffer; false if too long / not text.
bool cbor_text_copy(const cbor_doc_t *doc, int node, char *dst, size_t dst_size);

// --- Encoder: append-only writer over a caller buffer, sticky error flag.
typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
    bool error;
} cbor_writer_t;

void cbor_w_init(cbor_writer_t *w, uint8_t *buf, size_t cap);
void cbor_w_int(cbor_writer_t *w, int64_t v);
void cbor_w_uint(cbor_writer_t *w, uint64_t v);
void cbor_w_bytes(cbor_writer_t *w, const uint8_t *data, size_t len);
void cbor_w_text(cbor_writer_t *w, const char *s);
void cbor_w_textn(cbor_writer_t *w, const char *s, size_t len);
void cbor_w_array(cbor_writer_t *w, size_t count);
void cbor_w_map(cbor_writer_t *w, size_t count);
void cbor_w_bool(cbor_writer_t *w, bool v);
void cbor_w_raw(cbor_writer_t *w, const uint8_t *data, size_t len);

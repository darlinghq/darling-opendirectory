// Test-only implementation of the xpc shim; see xpc-shim/xpc/xpc.h.
#include <xpc/xpc.h>

#include <stdlib.h>
#include <string.h>

const struct _xpc_type_s _xpc_type_array = { "array" }, _xpc_type_bool = { "bool" }, _xpc_type_data = { "data" },
	_xpc_type_dictionary = { "dictionary" }, _xpc_type_int64 = { "int64" }, _xpc_type_uint64 = { "uint64" },
	_xpc_type_string = { "string" }, _xpc_type_uuid = { "uuid" };

struct xpc_obj {
	xpc_type_t type;
	size_t refs;
	int64_t num;   /* int64, uint64, bool */
	char* str;     /* string; data bytes */
	size_t len;    /* data length */
	uint8_t uuid[16];
	struct xpc_obj** vals; /* array and dictionary values */
	char** keys;           /* dictionary keys */
	size_t n;
};

static size_t live;
size_t xpc_live_objects(void) { return live; }

static xpc_object_t make(xpc_type_t t) {
	xpc_object_t o = calloc(1, sizeof(*o));
	if (!o) abort();
	o->type = t;
	o->refs = 1;
	++live;
	return o;
}

xpc_type_t xpc_get_type(xpc_object_t o) { return o->type; }
xpc_object_t xpc_retain(xpc_object_t o) { ++o->refs; return o; }

void xpc_release(xpc_object_t o) {
	if (--o->refs) return;
	for (size_t i = 0; i < o->n; ++i) {
		xpc_release(o->vals[i]);
		if (o->keys) free(o->keys[i]);
	}
	free(o->vals);
	free(o->keys);
	free(o->str);
	free(o);
	--live;
}

xpc_object_t xpc_array_create(xpc_object_t const* objects, size_t count) {
	xpc_object_t a = make(XPC_TYPE_ARRAY);
	for (size_t i = 0; i < count; ++i) xpc_array_append_value(a, objects[i]);
	return a;
}

xpc_object_t xpc_dictionary_create(const char* const* keys, xpc_object_t const* values, size_t count) {
	xpc_object_t d = make(XPC_TYPE_DICTIONARY);
	for (size_t i = 0; i < count; ++i) xpc_dictionary_set_value(d, keys[i], values[i]);
	return d;
}

xpc_object_t xpc_int64_create(int64_t v) { xpc_object_t o = make(XPC_TYPE_INT64); o->num = v; return o; }
xpc_object_t xpc_uint64_create(uint64_t v) { xpc_object_t o = make(XPC_TYPE_UINT64); o->num = (int64_t)v; return o; }
xpc_object_t xpc_bool_create(bool v) { xpc_object_t o = make(XPC_TYPE_BOOL); o->num = v; return o; }
xpc_object_t xpc_string_create(const char* s) { xpc_object_t o = make(XPC_TYPE_STRING); o->str = strdup(s); if (!o->str) abort(); return o; }
xpc_object_t xpc_uuid_create(const unsigned char* u) { xpc_object_t o = make(XPC_TYPE_UUID); memcpy(o->uuid, u, 16); return o; }

xpc_object_t xpc_data_create(const void* bytes, size_t length) {
	xpc_object_t o = make(XPC_TYPE_DATA);
	o->str = malloc(length ? length : 1);
	if (!o->str) abort();
	if (length) memcpy(o->str, bytes, length);
	o->len = length;
	return o;
}

bool xpc_bool_get_value(xpc_object_t o) { return o->type == XPC_TYPE_BOOL && o->num; }
int64_t xpc_int64_get_value(xpc_object_t o) { return o->type == XPC_TYPE_INT64 ? o->num : 0; }
const char* xpc_string_get_string_ptr(xpc_object_t o) { return o->type == XPC_TYPE_STRING ? o->str : NULL; }
const uint8_t* xpc_uuid_get_bytes(xpc_object_t o) { return o->type == XPC_TYPE_UUID ? o->uuid : NULL; }

static void push(xpc_object_t c, const char* key, xpc_object_t v) {
	c->vals = realloc(c->vals, (c->n + 1) * sizeof(*c->vals));
	if (key) c->keys = realloc(c->keys, (c->n + 1) * sizeof(*c->keys));
	if (!c->vals || (key && !c->keys)) abort();
	c->vals[c->n] = xpc_retain(v);
	if (key) { c->keys[c->n] = strdup(key); if (!c->keys[c->n]) abort(); }
	++c->n;
}

void xpc_array_append_value(xpc_object_t a, xpc_object_t v) { push(a, NULL, v); }
size_t xpc_array_get_count(xpc_object_t a) { return a->type == XPC_TYPE_ARRAY ? a->n : 0; }
xpc_object_t xpc_array_get_value(xpc_object_t a, size_t i) { return a->type == XPC_TYPE_ARRAY && i < a->n ? a->vals[i] : NULL; }

xpc_object_t xpc_dictionary_get_value(xpc_object_t d, const char* key) {
	if (d->type != XPC_TYPE_DICTIONARY) return NULL;
	for (size_t i = 0; i < d->n; ++i) if (!strcmp(d->keys[i], key)) return d->vals[i];
	return NULL;
}

void xpc_dictionary_set_value(xpc_object_t d, const char* key, xpc_object_t v) {
	for (size_t i = 0; i < d->n; ++i) {
		if (strcmp(d->keys[i], key)) continue;
		xpc_release(d->vals[i]);
		if (v) { d->vals[i] = xpc_retain(v); return; }
		free(d->keys[i]);
		memmove(d->vals + i, d->vals + i + 1, (d->n - i - 1) * sizeof(*d->vals));
		memmove(d->keys + i, d->keys + i + 1, (d->n - i - 1) * sizeof(*d->keys));
		--d->n;
		return;
	}
	if (v) push(d, key, v);
}

#define SETTER(call) do { xpc_object_t o_ = call; xpc_dictionary_set_value(d, key, o_); xpc_release(o_); } while (0)
void xpc_dictionary_set_int64(xpc_object_t d, const char* key, int64_t v) { SETTER(xpc_int64_create(v)); }
void xpc_dictionary_set_string(xpc_object_t d, const char* key, const char* s) { SETTER(xpc_string_create(s)); }
void xpc_dictionary_set_uuid(xpc_object_t d, const char* key, const unsigned char* u) { SETTER(xpc_uuid_create(u)); }
void xpc_dictionary_set_data(xpc_object_t d, const char* key, const void* b, size_t n) { SETTER(xpc_data_create(b, n)); }

int64_t xpc_dictionary_get_int64(xpc_object_t d, const char* key) {
	xpc_object_t v = xpc_dictionary_get_value(d, key);
	return v ? xpc_int64_get_value(v) : 0;
}

const char* xpc_dictionary_get_string(xpc_object_t d, const char* key) {
	xpc_object_t v = xpc_dictionary_get_value(d, key);
	return v ? xpc_string_get_string_ptr(v) : NULL;
}

const uint8_t* xpc_dictionary_get_uuid(xpc_object_t d, const char* key) {
	xpc_object_t v = xpc_dictionary_get_value(d, key);
	return v ? xpc_uuid_get_bytes(v) : NULL;
}

const void* xpc_dictionary_get_data(xpc_object_t d, const char* key, size_t* length) {
	xpc_object_t v = xpc_dictionary_get_value(d, key);
	if (!v || v->type != XPC_TYPE_DATA) return NULL;
	*length = v->len;
	return v->str;
}

bool xpc_dictionary_apply_f(xpc_object_t d, bool (*fn)(void*, const char*, xpc_object_t), void* ctx) {
	for (size_t i = 0; i < d->n; ++i) if (!fn(ctx, d->keys[i], d->vals[i])) return false;
	return true;
}

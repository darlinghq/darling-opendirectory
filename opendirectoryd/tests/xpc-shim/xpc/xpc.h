// Test-only stand-in for <xpc/xpc.h>: plain refcounted C objects, only the calls libinfo.c and
// the extracted Libinfo decoders use. Prototypes match Darling's libxpc header, except
// xpc_dictionary_apply_f, which takes a function where libxpc takes a block (no Blocks runtime on the host).
#ifndef TEST_XPC_SHIM_H
#define TEST_XPC_SHIM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct xpc_obj* xpc_object_t;
struct _xpc_type_s { const char* name; };
typedef const struct _xpc_type_s* xpc_type_t;

extern const struct _xpc_type_s _xpc_type_array, _xpc_type_bool, _xpc_type_data, _xpc_type_dictionary,
	_xpc_type_int64, _xpc_type_uint64, _xpc_type_string, _xpc_type_uuid;
#define XPC_TYPE_ARRAY (&_xpc_type_array)
#define XPC_TYPE_BOOL (&_xpc_type_bool)
#define XPC_TYPE_DATA (&_xpc_type_data)
#define XPC_TYPE_DICTIONARY (&_xpc_type_dictionary)
#define XPC_TYPE_INT64 (&_xpc_type_int64)
#define XPC_TYPE_UINT64 (&_xpc_type_uint64)
#define XPC_TYPE_STRING (&_xpc_type_string)
#define XPC_TYPE_UUID (&_xpc_type_uuid)

xpc_type_t xpc_get_type(xpc_object_t);
void xpc_release(xpc_object_t);
xpc_object_t xpc_retain(xpc_object_t);
size_t xpc_live_objects(void); /* shim only: leak check */

xpc_object_t xpc_array_create(xpc_object_t const* objects, size_t count);
xpc_object_t xpc_dictionary_create(const char* const* keys, xpc_object_t const* values, size_t count);
xpc_object_t xpc_int64_create(int64_t);
xpc_object_t xpc_uint64_create(uint64_t);
xpc_object_t xpc_bool_create(bool);
xpc_object_t xpc_string_create(const char*);
xpc_object_t xpc_uuid_create(const unsigned char* uuid);
xpc_object_t xpc_data_create(const void* bytes, size_t length);

bool xpc_bool_get_value(xpc_object_t);
int64_t xpc_int64_get_value(xpc_object_t);
const char* xpc_string_get_string_ptr(xpc_object_t);
const uint8_t* xpc_uuid_get_bytes(xpc_object_t);

void xpc_array_append_value(xpc_object_t, xpc_object_t); /* retains */
size_t xpc_array_get_count(xpc_object_t);
xpc_object_t xpc_array_get_value(xpc_object_t, size_t);

const void* xpc_dictionary_get_data(xpc_object_t, const char* key, size_t* length);
int64_t xpc_dictionary_get_int64(xpc_object_t, const char* key);
const char* xpc_dictionary_get_string(xpc_object_t, const char* key);
const uint8_t* xpc_dictionary_get_uuid(xpc_object_t, const char* key);
xpc_object_t xpc_dictionary_get_value(xpc_object_t, const char* key);
void xpc_dictionary_set_data(xpc_object_t, const char* key, const void* bytes, size_t length);
void xpc_dictionary_set_int64(xpc_object_t, const char* key, int64_t);
void xpc_dictionary_set_string(xpc_object_t, const char* key, const char*);
void xpc_dictionary_set_uuid(xpc_object_t, const char* key, const unsigned char* uuid);
void xpc_dictionary_set_value(xpc_object_t, const char* key, xpc_object_t); /* retains; NULL removes */
bool xpc_dictionary_apply_f(xpc_object_t, bool (*fn)(void* ctx, const char* key, xpc_object_t value), void* ctx);

#endif

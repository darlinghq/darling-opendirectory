// Declarations shared by the extracted Libinfo decoders (ds_decode.c) and the host tests.
#ifndef TEST_DS_DECODE_H
#define TEST_DS_DECODE_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>
#include <xpc/xpc.h>

/* The macOS layouts the decoders fill (glibc's lack the BSD fields); never passed to libc. */
struct passwd {
	char* pw_name; char* pw_passwd; uid_t pw_uid; gid_t pw_gid; time_t pw_change;
	char* pw_class; char* pw_gecos; char* pw_dir; char* pw_shell; time_t pw_expire;
};
struct group { char* gr_name; char* gr_passwd; gid_t gr_gid; char** gr_mem; };

#define __unused __attribute__((unused))
#define CATEGORY_USER 1
#define CATEGORY_GROUP 2
#define CATEGORY_GROUPLIST 3

typedef struct si_mod_s si_mod_t;

/* What LI_ils_create would have built, copied into plain memory. Only the member for `cat` is set. */
typedef struct si_item_s {
	int cat;
	struct passwd pw;
	struct group gr;
	uint32_t gl_count;
	uint32_t gl_datalen;
	uint32_t* gl_gid;
} si_item_t;

#define LI_ils_create test_ils_create
si_item_t* test_ils_create(const char* fmt, ...);
void test_item_free(si_item_t*);

typedef si_item_t* (*od_extract_t)(si_mod_t* si, xpc_object_t reply, const void* extra, uint64_t valid_global, uint64_t valid_cat);
si_item_t* _extract_user(si_mod_t* si, xpc_object_t reply, const void* ignored, uint64_t valid_global, uint64_t valid_cat);
si_item_t* _extract_group(si_mod_t* si, xpc_object_t reply, const void* ignored, uint64_t valid_global, uint64_t valid_cat);

/* The reply handling of _ds_item, _ds_list and ds_grouplist, as Libinfo runs it after the RPC. */
si_item_t* ds_decode_item(xpc_object_t reply, od_extract_t extract);
size_t ds_decode_list(xpc_object_t reply, od_extract_t extract, si_item_t*** items); /* caller frees items and each item */
si_item_t* ds_decode_grouplist(xpc_object_t reply, const char* name);
/* libinfo.c getgrouplist_internal after si_grouplist: returns -1 when groups[] is too small. */
int libinfo_merge_grouplist(const si_item_t* item, int basegid, int32_t* groups, uint32_t* ngroups);

#endif

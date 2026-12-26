// Host test for src/libinfo.c: every reply is decoded by Libinfo's own decoders (ds_decode.c) over the
// test-only XPC shim. Run from the repository root (ODIPC = Darling's src/opendirectory_internal/include):
//   cc -std=gnu11 -Wall -Wextra -Werror -Wno-cpp -fsanitize=address,undefined -I opendirectoryd/tests/xpc-shim -I opendirectoryd/tests -I opendirectoryd/src -I $ODIPC opendirectoryd/tests/libinfo-test.c opendirectoryd/tests/ds_decode.c opendirectoryd/tests/ds_decode_glue.c opendirectoryd/tests/xpc_shim.c opendirectoryd/src/libinfo.c opendirectoryd/src/store.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o libinfo-test && ./libinfo-test
#include <errno.h>
#include <opendirectory/odipc.h>

#include "check.h"
#include "ds_decode.h"
#include "libinfo.h"
#include "store.h"

static const char* const UUID_STR[] = {
	"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222",
	"33333333-3333-3333-3333-333333333333", "44444444-4444-4444-4444-444444444444",
	"55555555-5555-5555-5555-555555555555", "66666666-6666-6666-6666-666666666666",
	"77777777-7777-7777-7777-777777777777", "ABCDEF01-2345-6789-ABCD-EF0123456789",
};
static const unsigned char UUID_BYTES_A[16] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
static const unsigned char UUID_BYTES_CAROL[16] = { 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89 };
static const unsigned char UUID_BYTES_LONE[16] = { 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };
static const unsigned char UUID_BYTES_MISSING[16] = { 0xAB, 0xCD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };

typedef struct {
	ods_store_t store;
	ods_flat_t flat;
	char (*members)[ODS_NAME_SIZE];
} fixture_t;

static void add_user(ods_store_t* s, const char* name, int32_t uid, int32_t gid, const char* uuid, const char* real) {
	ods_user_t u;
	memset(&u, 0, sizeof(u));
	snprintf(u.name, sizeof(u.name), "%s", name);
	u.uid = uid;
	u.gid = gid;
	snprintf(u.uuid, sizeof(u.uuid), "%s", uuid);
	snprintf(u.realname, sizeof(u.realname), "%s", real);
	snprintf(u.home, sizeof(u.home), "/Users/%s", name);
	snprintf(u.shell, sizeof(u.shell), "/bin/zsh");
	CHECK_ERR(ODS_OK, ods_store_add_user(s, &u));
}

static void add_group(ods_store_t* s, const char* name, int32_t gid, const char* uuid, const char* const* members, size_t n) {
	char (*m)[ODS_NAME_SIZE] = n ? calloc(n, sizeof(*m)) : NULL;
	for (size_t i = 0; i < n; ++i) snprintf(m[i], sizeof(m[i]), "%s", members[i]);
	ods_group_t g;
	memset(&g, 0, sizeof(g));
	snprintf(g.name, sizeof(g.name), "%s", name);
	g.gid = gid;
	snprintf(g.uuid, sizeof(g.uuid), "%s", uuid);
	g.members = m;
	g.nmembers = n;
	CHECK_ERR(ODS_OK, ods_store_add_group(s, &g));
	free(m); /* the store copies the members */
}

/* Directory: alice 501, bob 502, carol 503, shadow 600 (hidden). Groups: eng 700 {alice,bob},
 * ops 701 {alice}, lone 703 {} and hidden-by-name "wheel" 702 {alice}. Flat: passwd flatuser 100 and shadow 600;
 * group flatgrp 300 {alice,flatuser} and wheel 80. */
static void fixture_init(fixture_t* f) {
	memset(f, 0, sizeof(*f));
	ods_store_init(&f->store);
	ods_flat_init(&f->flat);
	ods_store_set_flat(&f->store, &f->flat);
	add_user(&f->store, "alice", 501, 20, UUID_STR[0], "Alice A");
	add_user(&f->store, "bob", 502, 20, UUID_STR[1], "Bob B");
	add_user(&f->store, "carol", 503, 21, UUID_STR[7], "Carol C");
	add_user(&f->store, "shadow", 600, 20, UUID_STR[3], "Shadowed");
	const char* eng[] = { "alice", "bob" }, *ops[] = { "alice" };
	add_group(&f->store, "eng", 700, UUID_STR[4], eng, 2);
	add_group(&f->store, "ops", 701, UUID_STR[5], ops, 1);
	add_group(&f->store, "wheel", 702, UUID_STR[6], ops, 1);
	add_group(&f->store, "lone", 703, "fedcba98-7654-3210-fedc-ba9876543210", NULL, 0);
	const char pw[] = "flatuser:*:100:100:Flat:/var/flatuser:/bin/sh\nshadow:*:600:20:S:/:/bin/sh\n";
	const char gr[] = "flatgrp:*:300:alice,flatuser\nwheel:*:80:root\nbig:*:4294967295:bob\nneg:*:-1:bob\nstaff:*:20:bob\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f->flat, pw, sizeof(pw) - 1));
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f->flat, gr, sizeof(gr) - 1));
}

static void fixture_free(fixture_t* f) {
	ods_store_free(&f->store);
	ods_flat_free(&f->flat);
}

static xpc_object_t request(const char* proc) {
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	if (proc) xpc_dictionary_set_string(r, OD_RPC_NAME, proc);
	xpc_dictionary_set_int64(r, OD_RPC_VERSION, 2);
	return r;
}

static xpc_object_t ask(const ods_store_t* s, xpc_object_t req) {
	xpc_object_t reply = odd_libinfo_reply(s, req);
	CHECK(reply != NULL);
	xpc_release(req);
	return reply;
}

/* Decodes a single-item reply exactly as _ds_item does; NULL is a miss. */
static si_item_t* lookup_user(const ods_store_t* s, xpc_object_t req) {
	xpc_object_t reply = ask(s, req);
	si_item_t* it = ds_decode_item(reply, _extract_user);
	if (!it) CHECK(xpc_dictionary_get_int64(reply, OD_RPC_ERROR) != 0 || xpc_dictionary_get_value(reply, "pw_name") == NULL);
	xpc_release(reply);
	return it;
}

static si_item_t* lookup_group(const ods_store_t* s, xpc_object_t req) {
	xpc_object_t reply = ask(s, req);
	si_item_t* it = ds_decode_item(reply, _extract_group);
	xpc_release(reply);
	return it;
}

static xpc_object_t by_name(const char* proc, const char* name) {
	xpc_object_t r = request(proc);
	xpc_dictionary_set_string(r, "name", name);
	return r;
}

static xpc_object_t by_id(const char* proc, const char* key, int64_t id) {
	xpc_object_t r = request(proc);
	xpc_dictionary_set_int64(r, key, id);
	return r;
}

static xpc_object_t by_uuid(const char* proc, const unsigned char* uuid) {
	xpc_object_t r = request(proc);
	xpc_dictionary_set_uuid(r, "uuid", uuid);
	return r;
}

static void expect_user(si_item_t* it, const char* name, uint32_t uid, uint32_t gid, const char* real) {
	CHECK(it != NULL);
	if (!it) return;
	CHECK(it->cat == CATEGORY_USER);
	CHECK(strcmp(it->pw.pw_name, name) == 0);
	CHECK(strcmp(it->pw.pw_passwd, "*") == 0);
	CHECK(it->pw.pw_uid == uid && it->pw.pw_gid == gid);
	CHECK(strcmp(it->pw.pw_gecos, real) == 0);
	char home[300];
	snprintf(home, sizeof(home), "/Users/%s", name);
	CHECK(strcmp(it->pw.pw_dir, home) == 0 && strcmp(it->pw.pw_shell, "/bin/zsh") == 0);
	test_item_free(it);
}

static void expect_group(si_item_t* it, const char* name, uint32_t gid, const char* const* members, size_t n) {
	CHECK(it != NULL);
	if (!it) return;
	CHECK(it->cat == CATEGORY_GROUP);
	CHECK(strcmp(it->gr.gr_name, name) == 0 && strcmp(it->gr.gr_passwd, "*") == 0 && it->gr.gr_gid == gid);
	size_t got = 0;
	while (it->gr.gr_mem && it->gr.gr_mem[got]) ++got;
	CHECK(got == n);
	for (size_t i = 0; i < n && i < got; ++i) CHECK(strcmp(it->gr.gr_mem[i], members[i]) == 0);
	test_item_free(it);
}

static void user_lookups(void) {
	fixture_t f;
	fixture_init(&f);
	expect_user(lookup_user(&f.store, by_name("getpwnam", "alice")), "alice", 501, 20, "Alice A");
	CHECK(lookup_user(&f.store, by_name("getpwnam", "nobody-here")) == NULL);
	CHECK(lookup_user(&f.store, by_name("getpwnam", "flatuser")) == NULL); /* flat accounts stay with the file module */
	CHECK(lookup_user(&f.store, by_name("getpwnam", "shadow")) == NULL); /* hidden by a flat record */
	expect_user(lookup_user(&f.store, by_id("getpwuid", "uid", 502)), "bob", 502, 20, "Bob B");
	expect_user(lookup_user(&f.store, by_id("getpwuid", "uid", 503)), "carol", 503, 21, "Carol C");
	CHECK(lookup_user(&f.store, by_id("getpwuid", "uid", 4294967294LL)) == NULL);
	CHECK(lookup_user(&f.store, by_id("getpwuid", "uid", 2147483648LL)) == NULL);
	CHECK(lookup_user(&f.store, by_id("getpwuid", "uid", 9999)) == NULL);
	CHECK(lookup_user(&f.store, by_id("getpwuid", "uid", 600)) == NULL);
	CHECK(lookup_user(&f.store, by_id("getpwuid", "uid", 100)) == NULL);
	expect_user(lookup_user(&f.store, by_uuid("getpwuuid", UUID_BYTES_A)), "alice", 501, 20, "Alice A");
	CHECK(lookup_user(&f.store, by_uuid("getpwuuid", UUID_BYTES_MISSING)) == NULL);
	expect_user(lookup_user(&f.store, by_uuid("getpwuuid", UUID_BYTES_CAROL)), "carol", 503, 21, "Carol C");
	unsigned char hidden_uuid[16];
	memset(hidden_uuid, 0x44, sizeof(hidden_uuid));
	CHECK(lookup_user(&f.store, by_uuid("getpwuuid", hidden_uuid)) == NULL);
	fixture_free(&f);
}

static void group_lookups(void) {
	fixture_t f;
	fixture_init(&f);
	const char* eng[] = { "alice", "bob" };
	expect_group(lookup_group(&f.store, by_name("getgrnam", "eng")), "eng", 700, eng, 2);
	expect_group(lookup_group(&f.store, by_name("getgrnam", "lone")), "lone", 703, NULL, 0);
	CHECK(lookup_group(&f.store, by_name("getgrnam", "nope")) == NULL);
	CHECK(lookup_group(&f.store, by_name("getgrnam", "flatgrp")) == NULL);
	CHECK(lookup_group(&f.store, by_name("getgrnam", "wheel")) == NULL); /* hidden by name */
	expect_group(lookup_group(&f.store, by_id("getgrgid", "gid", 700)), "eng", 700, eng, 2);
	CHECK(lookup_group(&f.store, by_id("getgrgid", "gid", 702)) == NULL);
	CHECK(lookup_group(&f.store, by_id("getgrgid", "gid", 4242)) == NULL);
	unsigned char u5[16];
	memset(u5, 0x55, sizeof(u5));
	expect_group(lookup_group(&f.store, by_uuid("getgruuid", u5)), "eng", 700, eng, 2);
	CHECK(lookup_group(&f.store, by_uuid("getgruuid", UUID_BYTES_MISSING)) == NULL);
	expect_group(lookup_group(&f.store, by_uuid("getgruuid", UUID_BYTES_LONE)), "lone", 703, NULL, 0);
	unsigned char u7[16];
	memset(u7, 0x77, sizeof(u7));
	CHECK(lookup_group(&f.store, by_uuid("getgruuid", u7)) == NULL);
	fixture_free(&f);
}

static size_t enumerate(const ods_store_t* s, const char* proc, od_extract_t ex, si_item_t*** items) {
	xpc_object_t reply = ask(s, request(proc));
	size_t n = ds_decode_list(reply, ex, items);
	xpc_release(reply);
	return n;
}

static void enumeration(void) {
	fixture_t f;
	fixture_init(&f);
	si_item_t** items;
	size_t n = enumerate(&f.store, "getpwent", _extract_user, &items);
	CHECK(n == 3);
	const char* want[] = { "alice", "bob", "carol" };
	for (size_t i = 0; i < n && i < 3; ++i) CHECK(strcmp(items[i]->pw.pw_name, want[i]) == 0);
	for (size_t i = 0; i < n; ++i) test_item_free(items[i]);
	free(items);
	n = enumerate(&f.store, "getgrent", _extract_group, &items);
	CHECK(n == 3);
	const char* gwant[] = { "eng", "ops", "lone" };
	for (size_t i = 0; i < n && i < 3; ++i) CHECK(strcmp(items[i]->gr.gr_name, gwant[i]) == 0);
	for (size_t i = 0; i < n; ++i) test_item_free(items[i]);
	free(items);
	fixture_free(&f);

	ods_store_t empty;
	ods_store_init(&empty);
	CHECK(enumerate(&empty, "getpwent", _extract_user, &items) == 0 && items == NULL);
	CHECK(enumerate(&empty, "getgrent", _extract_group, &items) == 0 && items == NULL);
	ods_store_free(&empty);
}

typedef struct { si_item_t* item; int32_t groups[8]; uint32_t n; int rc; } gl_t;

static gl_t grouplist(const ods_store_t* s, const char* name, int64_t ngroups, int basegid, uint32_t capacity) {
	gl_t r;
	memset(&r, 0, sizeof(r));
	xpc_object_t req = request("getgrouplist");
	xpc_dictionary_set_string(req, "name", name);
	xpc_dictionary_set_int64(req, "ngroups", ngroups);
	xpc_object_t reply = ask(s, req);
	r.item = ds_decode_grouplist(reply, name);
	if (r.item) {
		CHECK(r.item->gl_datalen == 4 * (size_t)r.item->gl_count); /* the decoder reads count entries from len bytes */
		r.n = capacity;
		r.rc = libinfo_merge_grouplist(r.item, basegid, r.groups, &r.n);
	}
	xpc_release(reply);
	return r;
}

static void grouplists(void) {
	fixture_t f;
	fixture_init(&f);
	/* alice: eng 700, ops 701 (directory), flatgrp 300 (flat); wheel 702 is hidden. */
	gl_t g = grouplist(&f.store, "alice", 20, 20, 8);
	CHECK(g.item && g.item->gl_count == 3);
	CHECK(g.rc == 0 && g.n == 4 && g.groups[0] == 20 && g.groups[1] == 300 && g.groups[2] == 700 && g.groups[3] == 701);
	test_item_free(g.item);
	/* Libinfo's base gid equal to a listed gid is deduplicated by Libinfo. */
	g = grouplist(&f.store, "alice", 20, 700, 8);
	CHECK(g.rc == 0 && g.n == 3 && g.groups[0] == 700 && g.groups[1] == 300 && g.groups[2] == 701);
	test_item_free(g.item);
	/* A request capacity below the true count: the reply is still complete and Libinfo reports -1. */
	g = grouplist(&f.store, "alice", 1, 20, 2);
	CHECK(g.item && g.item->gl_count == 3 && g.rc == -1 && g.n == 2);
	test_item_free(g.item);
	g = grouplist(&f.store, "alice", 0, 20, 8);
	CHECK(g.item && g.item->gl_count == 3);
	test_item_free(g.item);
	g = grouplist(&f.store, "alice", 0x7fffffffffffffffLL, 20, 8); /* never sized by ngroups */
	CHECK(g.item && g.item->gl_count == 3);
	test_item_free(g.item);
	/* A flat gid of 4294967295 ("-1" in the file too) and Libinfo's own base 20 are all kept. */
	g = grouplist(&f.store, "bob", 20, 20, 8);
	CHECK(g.item && g.item->gl_count == 3 && g.rc == 0 && g.n == 3);
	CHECK(g.n == 3 && g.groups[0] == 20 && g.groups[1] == 700 && (uint32_t)g.groups[2] == 4294967295u);
	test_item_free(g.item);
	/* A flat-only user gets the directory-independent flat groups too (the merge). */
	g = grouplist(&f.store, "flatuser", 20, 100, 8);
	CHECK(g.item && g.item->gl_count == 1 && g.item->gl_gid[0] == 300);
	test_item_free(g.item);
	/* No group anywhere: not found, so the file module answers. */
	g = grouplist(&f.store, "carol", 20, 21, 8);
	CHECK(g.item == NULL);
	g = grouplist(&f.store, "nobody-here", 20, 99, 8);
	CHECK(g.item == NULL);
	fixture_free(&f);
}

static void expect_not_found(const ods_store_t* s, xpc_object_t req) {
	xpc_object_t reply = ask(s, req);
	CHECK(xpc_dictionary_get_int64(reply, OD_RPC_ERROR) != 0);
	CHECK(ds_decode_item(reply, _extract_user) == NULL);
	CHECK(ds_decode_item(reply, _extract_group) == NULL);
	CHECK(ds_decode_grouplist(reply, "x") == NULL);
	si_item_t** items;
	CHECK(ds_decode_list(reply, _extract_user, &items) == 0);
	xpc_release(reply);
}

static void other_procedures(void) {
	fixture_t f;
	fixture_init(&f);
	const char* others[] = { "getservbyname", "getnetgrnam", "getaliasbyname", "getfsent", "initgroups", "GETPWNAM", "", "getpwnam " };
	for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); ++i) expect_not_found(&f.store, by_name(others[i], "alice"));
	fixture_free(&f);
}

static void malformed(void) {
	fixture_t f;
	fixture_init(&f);
	const ods_store_t* s = &f.store;
	expect_not_found(s, request(NULL)); /* no procedure name */
	expect_not_found(s, request("getpwnam")); /* no name */
	expect_not_found(s, request("getpwuid"));
	expect_not_found(s, request("getgrouplist"));
	expect_not_found(s, request("getpwuuid"));
	xpc_object_t r = request(OD_RPC_NAME);
	xpc_dictionary_set_int64(r, OD_RPC_NAME, 5); /* procedure name of the wrong type */
	expect_not_found(s, r);
	r = request("getpwnam");
	xpc_dictionary_set_int64(r, "name", 501);
	expect_not_found(s, r);
	r = request("getgrnam");
	xpc_object_t arr = xpc_array_create(NULL, 0);
	xpc_dictionary_set_value(r, "name", arr);
	xpc_release(arr);
	expect_not_found(s, r);
	r = request("getpwuid");
	xpc_dictionary_set_string(r, "uid", "501");
	expect_not_found(s, r);
	expect_not_found(s, by_id("getpwuid", "uid", -1));
	expect_not_found(s, by_id("getpwuid", "uid", 4294967296LL));
	expect_not_found(s, by_id("getgrgid", "gid", -700));
	r = request("getgrgid");
	xpc_dictionary_set_uuid(r, "gid", UUID_BYTES_A);
	expect_not_found(s, r);
	r = request("getpwuuid");
	xpc_dictionary_set_string(r, "uuid", UUID_STR[0]);
	expect_not_found(s, r);
	r = request("getgruuid");
	xpc_dictionary_set_int64(r, "uuid", 1);
	expect_not_found(s, r);
	r = request("getgrouplist");
	xpc_dictionary_set_string(r, "name", "alice"); /* no ngroups */
	expect_not_found(s, r);
	r = request("getgrouplist");
	xpc_dictionary_set_string(r, "name", "alice");
	xpc_dictionary_set_string(r, "ngroups", "20");
	expect_not_found(s, r);
	r = request("getgrouplist");
	xpc_dictionary_set_int64(r, "name", 7);
	xpc_dictionary_set_int64(r, "ngroups", 20);
	expect_not_found(s, r);
	char longname[3000];
	memset(longname, 'a', sizeof(longname) - 1);
	longname[sizeof(longname) - 1] = 0;
	expect_not_found(s, by_name("getpwnam", longname));
	r = request("getgrouplist");
	xpc_dictionary_set_string(r, "name", longname);
	xpc_dictionary_set_int64(r, "ngroups", 20);
	expect_not_found(s, r);
	xpc_object_t notdict = xpc_string_create("getpwnam");
	xpc_object_t reply = odd_libinfo_reply(s, notdict);
	CHECK(reply && xpc_dictionary_get_int64(reply, OD_RPC_ERROR) != 0);
	xpc_release(reply);
	xpc_release(notdict);
	reply = odd_libinfo_reply(s, NULL);
	CHECK(reply && xpc_dictionary_get_int64(reply, OD_RPC_ERROR) != 0);
	xpc_release(reply);
	fixture_free(&f);
}

static void* always_fails(void* p, size_t n) {
	(void)p;
	(void)n;
	return NULL;
}

static void flat_failure(void) {
	fixture_t f;
	fixture_init(&f);
	ods_flat_clear(&f.flat);
	f.flat.realloc_fn = always_fails;
	const char pw[] = "x:*:1:1:x:/:/bin/sh\n";
	CHECK_ERR(ODS_E_NOMEM, ods_flat_parse_passwd(&f.flat, pw, sizeof(pw) - 1));
	CHECK(f.flat.failed);
	const ods_store_t* s = &f.store;
	expect_not_found(s, by_name("getpwnam", "alice"));
	expect_not_found(s, by_id("getpwuid", "uid", 501));
	expect_not_found(s, by_uuid("getpwuuid", UUID_BYTES_A));
	expect_not_found(s, by_name("getgrnam", "eng"));
	expect_not_found(s, by_id("getgrgid", "gid", 700));
	unsigned char u5[16];
	memset(u5, 0x55, sizeof(u5));
	expect_not_found(s, by_uuid("getgruuid", u5));
	expect_not_found(s, request("getpwent"));
	expect_not_found(s, request("getgrent"));
	xpc_object_t r = request("getgrouplist");
	xpc_dictionary_set_string(r, "name", "alice");
	xpc_dictionary_set_int64(r, "ngroups", 20);
	expect_not_found(s, r);
	/* After a reload the same requests are answered again. */
	ods_flat_clear(&f.flat);
	f.flat.realloc_fn = NULL;
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f.flat, pw, sizeof(pw) - 1));
	expect_user(lookup_user(s, by_name("getpwnam", "alice")), "alice", 501, 20, "Alice A");
	fixture_free(&f);
}

int main(void) {
	user_lookups();
	group_lookups();
	enumeration();
	grouplists();
	other_procedures();
	malformed();
	flat_failure();
	CHECK(xpc_live_objects() == 0); /* every request and reply was released */
	return finish("libinfo-test");
}

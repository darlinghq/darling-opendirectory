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

int main(void) {
	user_lookups();
	group_lookups();
	enumeration();
	CHECK(xpc_live_objects() == 0); /* every request and reply was released */
	return finish("libinfo-test");
}

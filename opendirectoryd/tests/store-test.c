// Host test for src/store.c. Run from the repository root:
//   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/store-test.c opendirectoryd/src/store.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o store-test && ./store-test
#include "check.h"
#include "store.h"

#define UUID_A "11111111-1111-1111-1111-111111111111"
#define UUID_B "22222222-2222-2222-2222-222222222222"
#define UUID_C "33333333-3333-3333-3333-333333333333"
#define UUID_D "44444444-4444-4444-4444-444444444444"

static ods_user_t user(const char* name, int32_t uid, const char* uuid) {
	ods_user_t u;
	memset(&u, 0, sizeof(u));
	snprintf(u.name, sizeof(u.name), "%s", name);
	u.uid = uid;
	u.gid = 20;
	snprintf(u.uuid, sizeof(u.uuid), "%s", uuid);
	snprintf(u.home, sizeof(u.home), "/Users/%s", name);
	return u;
}

static ods_group_t group(const char* name, int32_t gid, const char* uuid, char (*members)[ODS_NAME_SIZE], size_t n) {
	ods_group_t g;
	memset(&g, 0, sizeof(g));
	snprintf(g.name, sizeof(g.name), "%s", name);
	g.gid = gid;
	snprintf(g.uuid, sizeof(g.uuid), "%s", uuid);
	g.members = members;
	g.nmembers = n;
	return g;
}

static const uint32_t B20 = 20, B5 = 5;

/* With no base there is no base slot and no base dedupe: a flat gid of 4294967295 (and 20) survive. */
static void grouplist_no_base(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);
	const char gr[] = "big:*:-1:bob\nstaff:*:20:bob\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, gr, sizeof(gr) - 1));
	int32_t out[4];
	size_t n = 0;
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "bob", NULL, out, 4, &n));
	CHECK(n == 2 && out[0] == 20 && (uint32_t)out[1] == 4294967295u);
	const uint32_t big = 4294967295u;
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "bob", &big, out, 4, &n));
	CHECK(n == 2 && (uint32_t)out[0] == big && out[1] == 20);
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "nobody", NULL, out, 4, &n));
	CHECK(n == 0);
	ods_store_free(&s);
	ods_flat_free(&f);
}

static void validation_users(void) {
	ods_store_t s;
	ods_store_init(&s);
	ods_user_t u = user("alice", 501, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	CHECK_ERR(ODS_OK, ods_store_remove_user(&s, "alice"));

	const char* bad[] = {"", "a/b", "a:b", "a\nb", "-x", ".", "..", "a b", "a,b", "a\tb", "a\x01" "b", "a\x7f" "b", " a", ".hidden", "..a", ".a.plist"};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
		u = user("x", 501, UUID_A);
		snprintf(u.name, sizeof(u.name), "%s", bad[i]);
		CHECK_ERR(ODS_E_INVALID_NAME, ods_store_add_user(&s, &u));
	}
	u = user("a-b.c", 501, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_remove_user(&s, "a-b.c");
	u = user("a.", 501, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_remove_user(&s, "a.");

	u = user("x", 501, UUID_A);
	memset(u.name, 'n', sizeof(u.name)); /* no NUL: 256 bytes */
	CHECK_ERR(ODS_E_TOO_LONG, ods_store_add_user(&s, &u));
	/* The longest name whose ".<name>.plist.tmp" still fits a 255-byte file name is 244 bytes. */
	CHECK(ODS_RECORD_NAME_MAX == 244);
	memset(u.name, 'n', 245);
	u.name[245] = '\0';
	CHECK_ERR(ODS_E_TOO_LONG, ods_store_add_user(&s, &u));
	u.name[244] = '\0';
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	CHECK(ods_store_user_by_uid(&s, 501) != NULL);
	ods_store_remove_user(&s, u.name);

	u = user("x", -1, UUID_A);
	CHECK_ERR(ODS_E_INVALID_ID, ods_store_add_user(&s, &u));
	u = user("x", 0, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_remove_user(&s, "x");
	u = user("x", INT32_MAX, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_remove_user(&s, "x");
	u = user("x", 5, UUID_A);
	u.gid = -3;
	CHECK_ERR(ODS_E_INVALID_ID, ods_store_add_user(&s, &u));

	u = user("x", 5, UUID_A);
	memset(u.home, 'h', sizeof(u.home));
	CHECK_ERR(ODS_E_TOO_LONG, ods_store_add_user(&s, &u));
	u = user("x", 5, UUID_A);
	strcpy(u.shell, "/bin/sh\nevil");
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_store_add_user(&s, &u));
	/* Every control character is refused in text fields, not only newline. */
	const char ctl[] = {'\t', '\r', 0x01, 0x1f, 0x7f};
	for (size_t i = 0; i < sizeof(ctl); ++i) {
		u = user("x", 5, UUID_A);
		snprintf(u.realname, sizeof(u.realname), "A%cB", ctl[i]);
		CHECK_ERR(ODS_E_INVALID_FIELD, ods_store_add_user(&s, &u));
	}
	u = user("x", 5, UUID_A);
	strcpy(u.realname, "caf\xc3\xa9 <&>");
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u)); /* UTF-8 and XML metacharacters are text, not control */
	ods_store_remove_user(&s, "x");
	u = user("x", 5, "not-a-uuid");
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_store_add_user(&s, &u));
	u = user("x", 5, "1111111111111111111111111111111111-1");
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_store_add_user(&s, &u));
	u = user("x", 5, "1111111g-1111-1111-1111-111111111111");
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_store_add_user(&s, &u));
	CHECK_ERR(ODS_E_NOT_FOUND, ods_store_remove_user(&s, "nobody"));
	u = user("ghost", 9, UUID_C);
	CHECK_ERR(ODS_E_NOT_FOUND, ods_store_replace_user(&s, &u));
	CHECK(s.nusers == 0);
	ods_store_free(&s);
}

static void validation_groups(void) {
	ods_store_t s;
	ods_store_init(&s);
	char m[ODS_MEMBERS_MAX + 1][ODS_NAME_SIZE];
	for (size_t i = 0; i < ODS_MEMBERS_MAX + 1; ++i) snprintf(m[i], sizeof(m[i]), "u%zu", i);
	ods_group_t g = group("g", 100, UUID_B, m, ODS_MEMBERS_MAX);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	ods_store_remove_group(&s, "g");
	g = group("g", 100, UUID_B, m, ODS_MEMBERS_MAX + 1);
	CHECK_ERR(ODS_E_TOO_MANY_MEMBERS, ods_store_add_group(&s, &g));
	strcpy(m[1], "a/b");
	g = group("g", 100, UUID_B, m, 2);
	CHECK_ERR(ODS_E_INVALID_NAME, ods_store_add_group(&s, &g));
	strcpy(m[1], "u0");
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_group(&s, &g));
	g = group("g", -1, UUID_B, m, 0);
	CHECK_ERR(ODS_E_INVALID_ID, ods_store_add_group(&s, &g));
	g = group("a:b", 1, UUID_B, NULL, 0);
	CHECK_ERR(ODS_E_INVALID_NAME, ods_store_add_group(&s, &g));
	g = group("g", 1, UUID_B, NULL, 1);
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_store_add_group(&s, &g));

	CHECK_ERR(ODS_E_NOT_FOUND, ods_store_remove_group(&s, "nobody"));
	g = group("ghost", 9, UUID_C, NULL, 0);
	CHECK_ERR(ODS_E_NOT_FOUND, ods_store_replace_group(&s, &g));
	CHECK(s.ngroups == 0);
	ods_store_free(&s);
}

static void store_limit_users(void) {
	ods_store_t s;
	ods_store_init(&s);
	for (int i = 0; i < ODS_RECORDS_MAX; ++i) {
		char n[32], uuid[ODS_UUID_SIZE];
		snprintf(n, sizeof(n), "u%d", i);
		snprintf(uuid, sizeof(uuid), "00000000-0000-0000-0000-%012d", i);
		ods_user_t u = user(n, 1000 + i, uuid);
		CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	}
	ods_user_t u = user("extra", 99999, UUID_A);
	CHECK_ERR(ODS_E_FULL, ods_store_add_user(&s, &u));
	ods_store_free(&s);
}

static void store_limit_groups(void) {
	ods_store_t s;
	ods_store_init(&s);
	for (int i = 0; i < ODS_RECORDS_MAX; ++i) {
		char n[32], uuid[ODS_UUID_SIZE];
		snprintf(n, sizeof(n), "g%d", i);
		snprintf(uuid, sizeof(uuid), "10000000-0000-0000-0000-%012d", i);
		ods_group_t g = group(n, 1000 + i, uuid, NULL, 0);
		CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	}
	ods_group_t g = group("extra", 99999, UUID_B, NULL, 0);
	CHECK_ERR(ODS_E_FULL, ods_store_add_group(&s, &g));
	ods_store_free(&s);
}

static void duplicates_and_replace(void) {
	ods_store_t s;
	ods_store_init(&s);
	ods_user_t a = user("alice", 501, UUID_A), b = user("bob", 502, UUID_B);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &a));
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &b));
	ods_user_t d = user("alice", 600, UUID_C);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_user(&s, &d));
	d = user("carol", 501, UUID_C);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_user(&s, &d));
	d = user("carol", 600, "11111111-1111-1111-1111-11111111111A");
	d.uuid[35] = '1';
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_user(&s, &d));
	strcpy(d.uuid, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &d));

	ods_user_t up = user("upper", 700, "ABCDEFAB-ABCD-ABCD-ABCD-ABCDEFABCDEF");
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &up));
	CHECK(ods_store_user_by_uuid(&s, "abcdefab-abcd-abcd-abcd-abcdefabcdef") != NULL);
	up = user("lower", 701, "abcdefab-abcd-abcd-abcd-abcdefabcdef");
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_user(&s, &up));
	ods_store_remove_user(&s, "upper");

	/* replace keeps position, may keep own id/uuid, may not take another record's */
	ods_user_t r = user("alice", 501, UUID_A);
	strcpy(r.realname, "Alice A");
	CHECK_ERR(ODS_OK, ods_store_replace_user(&s, &r));
	CHECK(strcmp(ods_store_user_by_name(&s, "alice")->realname, "Alice A") == 0);
	size_t c = 0;
	CHECK(strcmp(ods_store_next_user(&s, &c)->name, "alice") == 0);
	r.uid = 502;
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_replace_user(&s, &r));
	r.uid = 501;
	strcpy(r.uuid, UUID_B);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_replace_user(&s, &r));
	CHECK(strcmp(ods_store_user_by_name(&s, "alice")->uuid, UUID_A) == 0);

	CHECK_ERR(ODS_OK, ods_store_remove_user(&s, "alice"));
	CHECK(ods_store_user_by_name(&s, "alice") == NULL);
	c = 0;
	CHECK(strcmp(ods_store_next_user(&s, &c)->name, "bob") == 0);
	ods_store_free(&s);
}

static void groups_and_replace(void) {
	ods_store_t s;
	ods_store_init(&s);
	ods_user_t a = user("alice", 501, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &a));
	char m[2][ODS_NAME_SIZE] = {"alice", "bob"};
	ods_group_t g = group("staff", 20, UUID_D, m, 2);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	ods_group_t h = group("staff", 21, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", m, 0);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_group(&s, &h));
	h = group("other", 20, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", m, 0);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_group(&s, &h));
	h = group("other", 21, UUID_A, m, 0); /* uuid of a user */
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_group(&s, &h));
	h = group("other", 21, UUID_D, m, 0);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_group(&s, &h));

	char m2[1][ODS_NAME_SIZE] = {"carol"};
	g = group("staff", 20, UUID_D, m2, 1);
	CHECK_ERR(ODS_OK, ods_store_replace_group(&s, &g));
	CHECK(ods_store_group_by_name(&s, "staff")->nmembers == 1);
	CHECK(strcmp(ods_store_group_by_gid(&s, 20)->members[0], "carol") == 0);
	CHECK(ods_store_group_by_uuid(&s, "dddddddd-dddd-dddd-dddd-dddddddddddd") == NULL);
	CHECK(ods_store_group_by_uuid(&s, "44444444-4444-4444-4444-444444444444") != NULL);

	/* the store copied the members */
	strcpy(m2[0], "zzz");
	CHECK(strcmp(ods_store_group_by_name(&s, "staff")->members[0], "carol") == 0);
	ods_store_free(&s);
}


static void collisions(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);

	ods_user_t a = user("alice", 501, UUID_A), b = user("bob", 502, UUID_B), c = user("carol", 503, UUID_C);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &a));
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &b));
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &c));
	char m[1][ODS_NAME_SIZE] = {"alice"};
	ods_group_t g1 = group("team", 700, UUID_D, m, 1);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g1));

	/* by name, by id; flat files win */
	const char pw[] = "alice:*:900:20:A:/h:/bin/sh\nzed:*:502:20:Z:/h:/bin/sh\n";
	ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1);
	CHECK(ods_store_user_by_name(&s, "alice") == NULL);
	CHECK(ods_store_user_by_uid(&s, 501) == NULL);
	CHECK(ods_store_user_by_uuid(&s, UUID_A) == NULL);
	CHECK(ods_store_user_by_name(&s, "bob") == NULL);
	CHECK(ods_store_user_by_uid(&s, 502) == NULL);
	CHECK(ods_store_user_by_name(&s, "carol") != NULL);
	size_t cur = 0, seen = 0;
	const ods_user_t* u;
	while ((u = ods_store_next_user(&s, &cur))) { CHECK(strcmp(u->name, "carol") == 0); ++seen; }
	CHECK(seen == 1);

	/* creation refuses a collision with an explicit error */
	ods_user_t n = user("zed", 800, "55555555-5555-5555-5555-555555555555");
	CHECK_ERR(ODS_E_COLLISION, ods_store_add_user(&s, &n));
	n = user("newbie", 901, "55555555-5555-5555-5555-555555555555");
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &n));
	ods_user_t r = user("carol", 502, UUID_C);
	CHECK_ERR(ODS_E_COLLISION, ods_store_replace_user(&s, &r));

	/* flat uid vs directory gid is not a collision */
	const char gr[] = "team:*:555:\nwheel:*:0:root,alice\n";
	ods_flat_parse_group(&f, gr, sizeof(gr) - 1);
	CHECK(ods_store_group_by_name(&s, "team") == NULL);
	CHECK(ods_store_group_by_gid(&s, 700) == NULL);
	cur = 0;
	CHECK(ods_store_next_group(&s, &cur) == NULL);
	ods_group_t g2 = group("wheel", 800, "66666666-6666-6666-6666-666666666666", m, 0);
	CHECK_ERR(ODS_E_COLLISION, ods_store_add_group(&s, &g2));
	g2 = group("fresh", 555, "66666666-6666-6666-6666-666666666666", m, 0);
	CHECK_ERR(ODS_E_COLLISION, ods_store_add_group(&s, &g2));
	g2 = group("fresh", 556, "66666666-6666-6666-6666-666666666666", m, 0);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g2));

	/* hidden records still occupy their ids */
	ods_user_t dup = user("dave", 501, "77777777-7777-7777-7777-777777777777");
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_user(&s, &dup));

	/* the collision goes away: records reappear */
	ods_flat_clear(&f);
	CHECK(ods_store_user_by_name(&s, "alice") != NULL);
	CHECK(ods_store_user_by_uid(&s, 502) != NULL);
	CHECK(ods_store_group_by_name(&s, "team") != NULL);
	cur = 0;
	seen = 0;
	while (ods_store_next_user(&s, &cur)) ++seen;
	CHECK(seen == 4);

	/* and only the one that stopped colliding comes back */
	const char pw2[] = "alice:*:900:20:A:/h:/bin/sh\n";
	ods_flat_parse_passwd(&f, pw2, sizeof(pw2) - 1);
	CHECK(ods_store_user_by_name(&s, "alice") == NULL && ods_store_user_by_name(&s, "bob") != NULL);

	ods_store_set_flat(&s, NULL);
	CHECK(ods_store_user_by_name(&s, "alice") != NULL);
	ods_store_free(&s);
	ods_flat_free(&f);
}

static void atoi_collisions(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);
	const char pw[] = "plus:*:+601:1:x:/:/bin/sh\nsp :*: 602 :1:x:/:/bin/sh\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1));
	ods_user_t u = user("a", 601, UUID_A);
	CHECK_ERR(ODS_E_COLLISION, ods_store_add_user(&s, &u));
	u = user("sp", 700, UUID_A);
	CHECK_ERR(ODS_E_COLLISION, ods_store_add_user(&s, &u));
	u = user("b", 602, UUID_A);
	CHECK_ERR(ODS_E_COLLISION, ods_store_add_user(&s, &u));
	u = user("c", 603, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_free(&s);
	ods_flat_free(&f);
}

static void* always_fails(void* p, size_t n) {
	(void)p;
	(void)n;
	return NULL;
}

/* A failed flat-file load must hide directory records and refuse writes until it is reloaded. */
static void store_flat_failure(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);
	ods_user_t u = user("dir", 500, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_group_t dg = group("dirgrp", 7, UUID_D, NULL, 0);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &dg));
	f.realloc_fn = always_fails;
	const char pw[] = "a:*:1:1:x:/:/bin/sh\n";
	CHECK_ERR(ODS_E_NOMEM, ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1));
	CHECK(ods_store_user_by_name(&s, "dir") == NULL);
	size_t c = 0;
	CHECK(ods_store_next_user(&s, &c) == NULL);
	ods_user_t v = user("new", 501, UUID_B);
	CHECK_ERR(ODS_E_UNAVAILABLE, ods_store_add_user(&s, &v));
	CHECK_ERR(ODS_E_UNAVAILABLE, ods_store_replace_user(&s, &u));
	CHECK_ERR(ODS_E_UNAVAILABLE, ods_store_remove_user(&s, "dir"));
	ods_group_t g = group("grp", 5, UUID_C, NULL, 0);
	CHECK_ERR(ODS_E_UNAVAILABLE, ods_store_add_group(&s, &g));
	CHECK(ods_store_group_by_name(&s, "dirgrp") == NULL);
	c = 0;
	CHECK(ods_store_next_group(&s, &c) == NULL);
	ods_flat_clear(&f);
	f.realloc_fn = NULL;
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1));
	CHECK(ods_store_user_by_name(&s, "dir") != NULL && ods_store_group_by_name(&s, "dirgrp") != NULL);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &v));
	ods_store_free(&s);
	ods_flat_free(&f);
}


static int has(const int32_t* l, size_t n, int32_t v) {
	for (size_t i = 0; i < n; ++i) if (l[i] == v) return 1;
	return 0;
}

static void grouplist(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);

	const char gr[] =
		"wheel:*:0:root,alice\n"
		"staff:*:20:root, alice ,bob\n"
		"admin:*:80:alice\n"
		"alicex:*:81:alice2,xalice\n"
		"hidden:*:90:alice\n"
		"admin2:*:80:alice\n";
	ods_flat_parse_group(&f, gr, sizeof(gr) - 1);

	char am[1][ODS_NAME_SIZE] = {"alice"};
	ods_group_t g1 = group("dirgrp", 700, UUID_A, am, 1);
	ods_group_t g2 = group("dup", 20 + 1000, UUID_B, am, 1);
	ods_group_t g3 = group("other", 702, UUID_C, NULL, 0);
	ods_group_t g4 = group("hidden", 703, UUID_D, am, 1); /* collides by name with flat "hidden" */
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g1));
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g2));
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g3));
	ods_flat_clear(&f);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g4));
	ods_flat_parse_group(&f, gr, sizeof(gr) - 1);

	int32_t out[16];
	size_t n = 0;
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B20, out, 16, &n));
	/* base 20 first; dir 700, 1020; flat wheel 0, admin 80, hidden 90; flat staff 20 deduped */
	CHECK(n == 6);
	CHECK(out[0] == 20);
	CHECK(has(out, n, 700) && has(out, n, 1020) && has(out, n, 0) && has(out, n, 80) && has(out, n, 90));
	CHECK(!has(out, n, 703) && !has(out, n, 702) && !has(out, n, 81));
	for (size_t i = 0; i < n; ++i)
		for (size_t j = i + 1; j < n; ++j) CHECK(out[i] != out[j]);

	/* capacity smaller than the result: true count, no overrun */
	int32_t small[6] = {-7, -7, -7, -7, -7, -7};
	int32_t guard[2] = {-9, -9};
	size_t c2 = 0;
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B20, small, 3, &c2));
	CHECK(c2 == 6 && small[0] == 20 && small[1] == out[1] && small[2] == out[2]);
	CHECK(small[3] == -7);
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B20, small, 6, &c2));
	CHECK(c2 == 6 && memcmp(small, out, 3 * sizeof(int32_t)) == 0);
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B20, NULL, 0, &c2));
	CHECK(c2 == 6);
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B20, guard, 1, &c2));
	CHECK(guard[0] == 20 && guard[1] == -9 && c2 == 6);
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B20, out, 5, &n));
	CHECK(n == 6);

	/* "staff:*:20:root, alice ,bob" lists alice after trimming */
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B5, out, 16, &n));
	CHECK(n == 7 && out[0] == 5 && has(out, n, 20));

	/* user in nothing: just the base gid; names match whole tokens only */
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "ali", &B20, out, 16, &n));
	CHECK(n == 1 && out[0] == 20);
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "bob", &B5, out, 16, &n));
	CHECK(n == 2 && out[0] == 5 && out[1] == 20);

	/* base gid equal to a listed group is not repeated */
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "bob", &B20, out, 16, &n));
	CHECK(n == 1);

	/* flat only, then directory only */
	ods_store_set_flat(&s, NULL);
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, "alice", &B20, out, 16, &n));
	CHECK(n == 4 && has(out, n, 703));
	CHECK_ERR(ODS_E_INVALID_NAME, ods_store_grouplist(&s, "a/b", &B20, out, 16, &n));
	ods_store_free(&s);
	ods_flat_free(&f);
}

/* getgrouplist must not answer from a half-loaded flat set. */
static void grouplist_failed(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);
	f.realloc_fn = always_fails;
	const char gr[] = "wheel:*:0:alice\n";
	CHECK_ERR(ODS_E_NOMEM, ods_flat_parse_group(&f, gr, sizeof(gr) - 1));
	int32_t out[2];
	size_t n = 0;
	CHECK_ERR(ODS_E_UNAVAILABLE, ods_store_grouplist(&s, "alice", &B20, out, 2, &n));
	ods_store_free(&s);
	ods_flat_free(&f);
}

static void next_free_id(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);
	int32_t id = -1;
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_UID, 501, &id));
	CHECK(id == 501);
	CHECK_ERR(ODS_E_INVALID_ID, ods_store_next_free_id(&s, ODS_ID_UID, -1, &id));

	const char pw[] = "flat:*:501:20:F:/h:/bin/sh\n";
	const char gr[] = "flatg:*:700:\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1));
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, gr, sizeof(gr) - 1));
	ods_user_t u = user("a", 502, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	u = user("c", 504, UUID_C);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_group_t g = group("g", 701, UUID_B, NULL, 0);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	/* flat 501 and directory 502 are taken, 503 is free; uid and gid sets are separate */
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_UID, 501, &id));
	CHECK(id == 503);
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_UID, 505, &id));
	CHECK(id == 505);
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_GID, 700, &id));
	CHECK(id == 702);
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_GID, 501, &id));
	CHECK(id == 501);

	/* A directory record hidden by a flat name still owns its id. */
	u = user("late", 503, UUID_D);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	const char pw2[] = "flat:*:501:20:F:/h:/bin/sh\nlate:*:9000:20:L:/h:/bin/sh\n";
	ods_flat_clear(&f);
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, pw2, sizeof(pw2) - 1));
	CHECK(ods_store_user_by_name(&s, "late") == NULL);
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_UID, 503, &id));
	CHECK(id == 505);

	/* Exhaustion and a failed flat set fail loudly. */
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_UID, INT32_MAX, &id));
	CHECK(id == INT32_MAX);
	u = user("top", INT32_MAX, UUID_B);
	ods_store_remove_group(&s, "g");
	/* groups only: more groups than users must all be seen */
	char (*none)[ODS_NAME_SIZE] = NULL;
	g = group("g0", 800, "66666666-6666-6666-6666-666666666666", none, 0);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	g = group("g1", 801, "77777777-7777-7777-7777-777777777777", none, 0);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	g = group("g2", 802, "88888888-8888-8888-8888-888888888888", none, 0);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	g = group("g3", 803, "55555555-5555-5555-5555-555555555555", none, 0);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_GID, 800, &id));
	CHECK(id == 804);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	CHECK_ERR(ODS_E_FULL, ods_store_next_free_id(&s, ODS_ID_UID, INT32_MAX, &id));
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_UID, 0, &id));
	CHECK(id == 0);
	f.realloc_fn = always_fails;
	ods_flat_clear(&f);
	CHECK_ERR(ODS_E_NOMEM, ods_flat_parse_group(&f, gr, sizeof(gr) - 1));
	CHECK_ERR(ODS_E_UNAVAILABLE, ods_store_next_free_id(&s, ODS_ID_GID, 501, &id));
	ods_store_free(&s);
	ods_flat_free(&f);
}

/* The create-time name rule must not change lookups: a flat-file user named ".x" keeps its flat groups, and a
 * group may list it as a member. */
static void flat_dot_name_lookups(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);
	const char pw[] = ".x:*:900:20:X:/h:/bin/sh\n";
	const char gr[] = "staff:*:20:.x\nteam:*:21:\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1));
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, gr, sizeof(gr) - 1));
	char m[1][ODS_NAME_SIZE] = {".x"};
	ods_group_t g = group("dirteam", 700, UUID_A, m, 1);
	CHECK_ERR(ODS_OK, ods_store_add_group(&s, &g));
	int32_t out[4];
	size_t n = 0;
	CHECK_ERR(ODS_OK, ods_store_grouplist(&s, ".x", &B20, out, 4, &n));
	CHECK(n == 2 && out[0] == 20 && out[1] == 700);
	CHECK_ERR(ODS_E_INVALID_NAME, ods_store_grouplist(&s, "..", &B20, out, 4, &n));
	ods_store_free(&s);
	ods_flat_free(&f);
}

/* A record shadowed by a flat-file account is held hidden: never returned, its id and uuid stay taken, and it is
 * visible again when the flat entry goes away. */
static void shadowed_records(void) {
	ods_store_t s;
	ods_flat_t f;
	ods_store_init(&s);
	ods_flat_init(&f);
	ods_store_set_flat(&s, &f);
	const char pw[] = "late:*:900:20:L:/h:/bin/sh\nother:*:777:20:O:/h:/bin/sh\n";
	const char gr[] = "late:*:910:\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1));
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, gr, sizeof(gr) - 1));
	ods_user_t u = user("late", 501, UUID_A);
	CHECK_ERR(ODS_E_COLLISION, ods_store_add_user(&s, &u));
	CHECK_ERR(ODS_OK, ods_store_add_shadowed_user(&s, &u));
	CHECK(ods_store_has_user(&s, "late") && ods_store_user_by_name(&s, "late") == NULL && ods_store_user_by_uid(&s, 501) == NULL);
	size_t cur = 0;
	CHECK(ods_store_next_user(&s, &cur) == NULL);
	int32_t id = 0;
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_UID, 501, &id));
	CHECK(id == 502); /* the hidden record's uid is taken */
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_shadowed_user(&s, &u)); /* the other checks still apply */
	u = user("late2", 501, UUID_B);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_user(&s, &u));
	u = user("fine", 501, UUID_B);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_shadowed_user(&s, &u));
	u = user("fine", 502, UUID_A);
	CHECK_ERR(ODS_E_DUPLICATE, ods_store_add_shadowed_user(&s, &u)); /* uuid of the hidden record */
	u = user("-bad", 502, UUID_B);
	CHECK_ERR(ODS_E_INVALID_NAME, ods_store_add_shadowed_user(&s, &u));
	/* A record that collides with nothing is added as usual. */
	u = user("plain", 503, UUID_C);
	CHECK_ERR(ODS_OK, ods_store_add_shadowed_user(&s, &u));
	CHECK(ods_store_user_by_name(&s, "plain") != NULL);

	ods_group_t g = group("late", 600, UUID_D, NULL, 0);
	CHECK_ERR(ODS_OK, ods_store_add_shadowed_group(&s, &g));
	CHECK(ods_store_has_group(&s, "late") && ods_store_group_by_name(&s, "late") == NULL);
	CHECK_ERR(ODS_OK, ods_store_next_free_id(&s, ODS_ID_GID, 600, &id));
	CHECK(id == 601);

	/* The flat entry goes away: the hidden records are visible again. */
	ods_flat_clear(&f);
	CHECK(ods_store_user_by_name(&s, "late") != NULL && ods_store_group_by_name(&s, "late") != NULL);
	ods_store_free(&s);
	ods_flat_free(&f);
}

int main(void) {
	validation_users();
	validation_groups();
	store_limit_users();
	store_limit_groups();
	duplicates_and_replace();
	groups_and_replace();
	collisions();
	atoi_collisions();
	store_flat_failure();
	grouplist();
	grouplist_no_base();
	grouplist_failed();
	next_free_id();
	flat_dot_name_lookups();
	shadowed_records();
	return finish("store-test");
}

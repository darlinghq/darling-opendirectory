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

static void validation_users(void) {
	ods_store_t s;
	ods_store_init(&s);
	ods_user_t u = user("alice", 501, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	CHECK_ERR(ODS_OK, ods_store_remove_user(&s, "alice"));

	const char* bad[] = {"", "a/b", "a:b", "a\nb", "-x", ".", "..", "a b", "a,b", "a\tb", "a\x01" "b", "a\x7f" "b", " a"};
	for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
		u = user("x", 501, UUID_A);
		snprintf(u.name, sizeof(u.name), "%s", bad[i]);
		CHECK_ERR(ODS_E_INVALID_NAME, ods_store_add_user(&s, &u));
	}
	u = user("a-b.c", 501, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_remove_user(&s, "a-b.c");
	u = user("..a", 501, UUID_A);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_remove_user(&s, "..a");

	u = user("x", 501, UUID_A);
	memset(u.name, 'n', sizeof(u.name)); /* no NUL: 256 bytes */
	CHECK_ERR(ODS_E_TOO_LONG, ods_store_add_user(&s, &u));
	memset(u.name, 'n', 255);
	u.name[255] = '\0';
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

int main(void) {
	validation_users();
	store_limit_users();
	duplicates_and_replace();
	return finish("store-test");
}

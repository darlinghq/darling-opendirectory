// Host test for src/api.c. Run from the repository root:
//   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/api-test.c opendirectoryd/src/api.c opendirectoryd/src/store.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o api-test && ./api-test
#include <errno.h>

#include "api.h"
#include "check.h"

static void authorization(void) {
	CHECK(ods_api_authorized(0));
	CHECK(!ods_api_authorized(1));
	CHECK(!ods_api_authorized(501));
	CHECK(!ods_api_authorized((uid_t)-1)); /* unknown peer: fail closed */
	CHECK(!ods_api_authorized((uid_t)0x80000000u));
}

static void status_mapping(void) {
	static const struct { ods_err_t e; ods_api_status_t s; } table[] = {
		{ODS_OK, ODS_API_OK},
		{ODS_E_INVALID_NAME, ODS_API_VALUE_SCHEMA}, {ODS_E_INVALID_ID, ODS_API_VALUE_SCHEMA},
		{ODS_E_INVALID_FIELD, ODS_API_VALUE_SCHEMA}, {ODS_E_TOO_LONG, ODS_API_VALUE_SCHEMA},
		{ODS_E_TOO_MANY_MEMBERS, ODS_API_VALUE_SCHEMA}, {ODS_E_FULL, ODS_API_PLUGIN},
		{ODS_E_DUPLICATE, ODS_API_ALREADY_EXISTS}, {ODS_E_COLLISION, ODS_API_ALREADY_EXISTS},
		{ODS_E_NOT_FOUND, ODS_API_NO_LONGER_EXISTS}, {ODS_E_NOMEM, ODS_API_PLUGIN},
		{ODS_E_UNAVAILABLE, ODS_API_DAEMON}, {ODS_E_IO, ODS_API_PLUGIN},
	};
	for (size_t i = 0; i < sizeof(table) / sizeof(*table); ++i) CHECK(ods_api_status_of(table[i].e) == table[i].s);
	CHECK(ods_api_status_of((ods_err_t)999) == ODS_API_PLUGIN);
	CHECK(ods_api_status_of(ODS_E_IO) == ODS_API_PLUGIN && (size_t)ODS_E_IO + 1 == sizeof(table) / sizeof(*table)); /* a new error needs a row */
}

/* A source that gives one byte per read after an interruption, then (for the short cases) ends early. */
static int rd_calls, rd_limit;
static ssize_t slow_read(int fd, void* buf, size_t n) {
	(void)fd;
	if (rd_calls++ == 0) { errno = EINTR; return -1; }
	if (rd_calls > rd_limit) return 0; /* the source ended: a short read */
	memset(buf, 0xa5, 1);
	(void)n;
	return 1;
}
static ssize_t failing_read(int fd, void* buf, size_t n) { (void)fd; (void)buf; (void)n; errno = EIO; return -1; }

static void uuid_short_reads(void) {
	char out[ODS_UUID_SIZE] = "untouched";
	rd_calls = 0;
	rd_limit = 100; /* an interruption and byte-sized reads still fill all 16 bytes */
	CHECK_ERR(ODS_OK, ods_api_uuid_v4_from(out, slow_read));
	CHECK(!strcmp(out, "a5a5a5a5-a5a5-45a5-a5a5-a5a5a5a5a5a5"));
	rd_calls = 0;
	rd_limit = 15; /* 14 bytes only */
	snprintf(out, sizeof(out), "untouched");
	CHECK_ERR(ODS_E_IO, ods_api_uuid_v4_from(out, slow_read));
	CHECK(!strcmp(out, "untouched")); /* no partial uuid is handed out */
	CHECK_ERR(ODS_E_IO, ods_api_uuid_v4_from(out, failing_read));
}

static void uuid(void) {
	char a[ODS_UUID_SIZE], b[ODS_UUID_SIZE];
	CHECK_ERR(ODS_OK, ods_api_uuid_v4(a));
	CHECK_ERR(ODS_OK, ods_api_uuid_v4(b));
	CHECK(strlen(a) == 36 && strcmp(a, b) != 0);
	CHECK(a[14] == '4' && strchr("89ab", a[19]));
	for (int i = 0; i < 36; ++i) {
		bool dash = i == 8 || i == 13 || i == 18 || i == 23;
		CHECK(dash ? a[i] == '-' : (a[i] >= '0' && a[i] <= '9') || (a[i] >= 'a' && a[i] <= 'f'));
	}
	/* Every free digit varies (a copied or stuck byte shows up); the fixed ones (version, variant, dashes) do not. */
	char first[ODS_UUID_SIZE];
	bool varies[36] = {false};
	CHECK_ERR(ODS_OK, ods_api_uuid_v4(first));
	for (int n = 0; n < 64; ++n) {
		char x[ODS_UUID_SIZE];
		CHECK_ERR(ODS_OK, ods_api_uuid_v4(x));
		for (int i = 0; i < 36; ++i) varies[i] |= x[i] != first[i];
	}
	for (int i = 0; i < 36; ++i) {
		bool fixed = i == 8 || i == 13 || i == 18 || i == 23 || i == 14;
		CHECK(fixed ? !varies[i] : varies[i]);
	}
	/* The store accepts it. */
	ods_store_t s;
	ods_store_init(&s);
	ods_user_t u;
	memset(&u, 0, sizeof(u));
	strcpy(u.name, "x");
	u.uid = 501;
	strcpy(u.uuid, a);
	CHECK_ERR(ODS_OK, ods_store_add_user(&s, &u));
	ods_store_free(&s);
}

int main(void) {
	authorization();
	status_mapping();
	uuid();
	uuid_short_reads();
	return finish("api-test");
}

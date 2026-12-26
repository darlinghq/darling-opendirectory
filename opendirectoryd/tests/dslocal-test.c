// Host test for src/dslocal.c. Run from the repository root:
//   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/dslocal-test.c opendirectoryd/src/dslocal.c opendirectoryd/src/store.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o dslocal-test && ./dslocal-test
#include "check.h"
#include "dslocal.h"

#define UU "11111111-1111-1111-1111-111111111111"

/* A dictionary as a flat table: key, then up to 4 values; nval -1 means "not an array of strings". */
typedef struct { const char* key; int nval; const char* val[4]; } row_t;
typedef struct { const row_t* rows; size_t n; } table_t;

static size_t t_nkeys(void* c) { return ((table_t*)c)->n; }
static const char* t_key(void* c, size_t i) { return ((table_t*)c)->rows[i].key; }
static int t_nvalues(void* c, const char* k) {
	table_t* t = c;
	for (size_t i = 0; i < t->n; ++i) if (!strcmp(t->rows[i].key, k)) return t->rows[i].nval;
	return -1;
}
static const char* t_value(void* c, const char* k, size_t i) {
	table_t* t = c;
	for (size_t r = 0; r < t->n; ++r) if (!strcmp(t->rows[r].key, k)) return t->rows[r].val[i];
	return NULL;
}

#define N(x) "dsAttrTypeStandard:" x
#define VER "dsAttrTypeDarling:DSLocalFormatVersion"
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))

static const row_t good_user[] = {
	{VER, 1, {"1"}}, {N("RecordName"), 1, {"alice"}}, {N("UniqueID"), 1, {"501"}}, {N("PrimaryGroupID"), 1, {"20"}},
	{N("RealName"), 1, {"Alice A"}}, {N("NFSHomeDirectory"), 1, {"/h/alice"}}, {N("UserShell"), 1, {"/bin/zsh"}}, {N("GeneratedUID"), 1, {UU}},
};
static const row_t good_group[] = {
	{VER, 1, {"1"}}, {N("RecordName"), 1, {"devs"}}, {N("PrimaryGroupID"), 1, {"600"}}, {N("GeneratedUID"), 1, {UU}}, {N("GroupMembership"), 2, {"alice", "bob"}},
};

/* Runs the user converter on good_user with row `at` replaced by `repl` (at < 0: unchanged; repl NULL: row removed; extra appended after). */
static ods_err_t try_user(const char* file, int at, const row_t* repl, const row_t* extra, const char** reason) {
	row_t rows[16];
	size_t n = 0;
	for (size_t i = 0; i < COUNT(good_user); ++i) {
		if ((int)i == at) { if (repl) rows[n++] = *repl; }
		else rows[n++] = good_user[i];
	}
	if (extra) rows[n++] = *extra;
	table_t t = {rows, n};
	ods_dsdict_t d = {&t, t_nkeys, t_key, t_nvalues, t_value};
	ods_user_t u;
	*reason = "";
	return ods_dslocal_user(&d, file, &u, reason);
}

int main(void) {
	const char* why;
	table_t gt = {good_user, COUNT(good_user)};
	ods_dsdict_t d = {&gt, t_nkeys, t_key, t_nvalues, t_value};
	ods_user_t u;
	CHECK_ERR(ODS_OK, ods_dslocal_user(&d, "alice.plist", &u, &why));
	CHECK(!strcmp(u.name, "alice") && u.uid == 501 && u.gid == 20 && !strcmp(u.realname, "Alice A") && !strcmp(u.home, "/h/alice") && !strcmp(u.shell, "/bin/zsh") && !strcmp(u.uuid, UU));

	table_t gg = {good_group, COUNT(good_group)};
	ods_dsdict_t dg = {&gg, t_nkeys, t_key, t_nvalues, t_value};
	ods_group_t g;
	CHECK_ERR(ODS_OK, ods_dslocal_group(&dg, "devs.plist", &g, &why));
	CHECK(!strcmp(g.name, "devs") && g.gid == 600 && g.nmembers == 2 && !strcmp(g.members[1], "bob"));
	free(g.members);

	/* An empty member array is a group with no members. */
	row_t empty_members[COUNT(good_group)];
	memcpy(empty_members, good_group, sizeof(good_group));
	empty_members[4].nval = 0;
	table_t ge = {empty_members, COUNT(good_group)};
	ods_dsdict_t de = {&ge, t_nkeys, t_key, t_nvalues, t_value};
	CHECK_ERR(ODS_OK, ods_dslocal_group(&de, "devs.plist", &g, &why));
	CHECK(g.nmembers == 0 && g.members == NULL);

	/* Group: wrong version, missing members key, file mismatch. */
	row_t bad[COUNT(good_group)];
	memcpy(bad, good_group, sizeof(good_group));
	bad[0].val[0] = "2";
	table_t gb = {bad, COUNT(good_group)};
	ods_dsdict_t db = {&gb, t_nkeys, t_key, t_nvalues, t_value};
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_dslocal_group(&db, "devs.plist", &g, &why));
	CHECK(strstr(why, "version"));
	gb.n = COUNT(good_group) - 1;
	bad[0].val[0] = "1";
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_dslocal_group(&db, "devs.plist", &g, &why));
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_dslocal_group(&dg, "other.plist", &g, &why));

	/* User refusals, each with a reason. */
	row_t r;
	r = (row_t){VER, 1, {"2"}};
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", 0, &r, NULL, &why)); CHECK(strstr(why, "version"));
	r = (row_t){N("UniqueID"), 2, {"501", "502"}};
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", 2, &r, NULL, &why)); CHECK(strstr(why, "exactly one"));
	r = (row_t){N("UniqueID"), 0, {0}};
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", 2, &r, NULL, &why));
	r = (row_t){N("UniqueID"), -1, {0}}; /* a string, not an array */
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", 2, &r, NULL, &why));
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", 2, NULL, NULL, &why)); CHECK(strstr(why, "missing"));
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("bob.plist", -1, NULL, NULL, &why)); CHECK(strstr(why, "file name"));
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice", -1, NULL, NULL, &why)); /* no .plist suffix */
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist.plist", -1, NULL, NULL, &why));
	row_t extra = {"dsAttrTypeStandard:Password", 1, {"x"}};
	CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", -1, NULL, &extra, &why)); CHECK(strstr(why, "unknown"));
	const char* badids[] = {"", "-1", "+1", " 5", "5 ", "0x10", "1e3", "2147483648", "99999999999999999999", "5a"};
	for (size_t i = 0; i < COUNT(badids); ++i) {
		r = (row_t){N("UniqueID"), 1, {badids[i]}};
		CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", 2, &r, NULL, &why));
		r = (row_t){N("PrimaryGroupID"), 1, {badids[i]}};
		CHECK_ERR(ODS_E_INVALID_FIELD, try_user("alice.plist", 3, &r, NULL, &why));
	}
	r = (row_t){N("UniqueID"), 1, {"2147483647"}};
	CHECK_ERR(ODS_OK, try_user("alice.plist", 2, &r, NULL, &why));
	char longv[ODS_STR_SIZE + 8];
	memset(longv, 'a', sizeof(longv) - 1);
	longv[sizeof(longv) - 1] = '\0';
	r = (row_t){N("RealName"), 1, {longv}};
	CHECK_ERR(ODS_E_TOO_LONG, try_user("alice.plist", 4, &r, NULL, &why));

	return finish("dslocal-test");
}

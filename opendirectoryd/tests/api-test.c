// Host test for src/api.c. Run from the repository root:
//   cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src -I opendirectoryd/tests opendirectoryd/tests/api-test.c opendirectoryd/tests/plist_loader.c opendirectoryd/src/api.c opendirectoryd/src/record_write.c opendirectoryd/src/dslocal.c opendirectoryd/src/world.c opendirectoryd/src/store.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o api-test && ./api-test DIR
// DIR is an existing empty scratch directory; the test makes and removes its own subdirectory in it.
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>

#include "api.h"
#include "check.h"
#include "plist_loader.h"
#include "record_write.h"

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

/* A world over files in dir/w: passwd, master.passwd, group and the two record directories. */
typedef struct {
	char dir[512], passwd[600], master[600], group[600], users[600], groups[600];
	ods_world_t world;
	ods_api_env_t env;
} fixture_t;

static void put_file(const char* path, const char* text) {
	FILE* f = fopen(path, "w");
	fputs(text, f);
	fclose(f);
}

static void fx_init(fixture_t* fx, const char* base, const char* passwd, const char* group) {
	snprintf(fx->dir, sizeof(fx->dir), "%s/w", base);
	snprintf(fx->passwd, sizeof(fx->passwd), "%s/passwd", fx->dir);
	snprintf(fx->master, sizeof(fx->master), "%s/master.passwd", fx->dir);
	snprintf(fx->group, sizeof(fx->group), "%s/group", fx->dir);
	snprintf(fx->users, sizeof(fx->users), "%s/users", fx->dir);
	snprintf(fx->groups, sizeof(fx->groups), "%s/groups", fx->dir);
	CHECK(mkdir(fx->dir, 0755) == 0 && mkdir(fx->users, 0755) == 0 && mkdir(fx->groups, 0755) == 0);
	put_file(fx->passwd, passwd);
	put_file(fx->group, group);
	ods_world_init(&fx->world, fx->passwd, fx->master, fx->group, fx->users, fx->groups, test_plist_load);
	ods_api_env_init(&fx->env, fx->users, fx->groups);
}

static void unlink_all(const char* dir) {
	DIR* d = opendir(dir);
	for (struct dirent* e; d && (e = readdir(d));) {
		char p[1200];
		snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
		unlink(p);
	}
	if (d) closedir(d);
}

static void fx_free(fixture_t* fx) {
	ods_world_free(&fx->world);
	unlink_all(fx->users);
	unlink_all(fx->groups);
	unlink(fx->passwd);
	unlink(fx->master);
	unlink(fx->group);
	rmdir(fx->users);
	rmdir(fx->groups);
	rmdir(fx->dir);
}

static size_t nfiles(const char* dir) {
	size_t n = 0;
	DIR* d = opendir(dir);
	for (struct dirent* e; d && (e = readdir(d));)
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) ++n;
	if (d) closedir(d);
	return n;
}

static ods_api_status_t create(fixture_t* fx, uid_t euid, ods_rec_kind_t kind, const char* name, ods_api_result_t* r) {
	ods_api_create_record(&fx->env, &fx->world, euid, kind, name, r);
	return r->status;
}

static void create_user(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "root:*:0:0:r:/var/root:/bin/sh\nflat:*:501:20:f:/h:/bin/sh\nflat2:*:502:20:f:/h:/bin/sh\n", "staff:*:20:\n");
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_OK && r.info == NULL && r.changed);
	/* 501 and 502 belong to flat-file users */
	CHECK(r.user.uid == 503 && r.user.gid == 20 && !strcmp(r.user.name, "ann") && !strcmp(r.user.home, "/var/empty") &&
	      !strcmp(r.user.shell, "/usr/bin/false") && r.user.realname[0] == '\0' && strlen(r.user.uuid) == 36);
	const ods_user_t* u = ods_store_user_by_name(&fx.world.store, "ann");
	CHECK(u && u->uid == 503 && !strcmp(u->uuid, r.user.uuid)); /* the world was reloaded from the file */
	CHECK(nfiles(fx.users) == 1 && nfiles(fx.groups) == 0);
	char uuid1[ODS_UUID_SIZE];
	strcpy(uuid1, r.user.uuid);

	CHECK(create(&fx, 0, ODS_REC_USER, "bob", &r) == ODS_API_OK && r.user.uid == 504 && strcmp(r.user.uuid, uuid1) != 0);
	CHECK(nfiles(fx.users) == 2);

	/* Refused: the name of a directory record, of a flat-file account, an invalid name; nothing is written. */
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_ALREADY_EXISTS && r.info && !r.changed);
	CHECK(create(&fx, 0, ODS_REC_USER, "flat", &r) == ODS_API_ALREADY_EXISTS);
	CHECK(create(&fx, 0, ODS_REC_USER, "root", &r) == ODS_API_ALREADY_EXISTS);
	const char* bad[] = {"", ".x", "a/b", "a b", "-x"};
	for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i) CHECK(create(&fx, 0, ODS_REC_USER, bad[i], &r) == ODS_API_VALUE_SCHEMA);
	char longname[300];
	memset(longname, 'n', sizeof(longname) - 1);
	longname[sizeof(longname) - 1] = '\0';
	CHECK(create(&fx, 0, ODS_REC_USER, longname, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(nfiles(fx.users) == 2);
	/* A user and a group may share a name. */
	CHECK(create(&fx, 0, ODS_REC_GROUP, "ann", &r) == ODS_API_OK);
	ods_api_result_free(&r);
	fx_free(&fx);
}

static void create_group(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "flat:*:501:20:f:/h:/bin/sh\n", "staff:*:20:\nflatg:*:501:\n");
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_GROUP, "team", &r) == ODS_API_OK && r.info == NULL && r.changed);
	CHECK(r.group.gid == 502 && !strcmp(r.group.name, "team") && r.group.nmembers == 0 && r.group.members == NULL && strlen(r.group.uuid) == 36);
	ods_api_result_free(&r);
	CHECK(nfiles(fx.groups) == 1 && nfiles(fx.users) == 0);
	CHECK(ods_store_group_by_gid(&fx.world.store, 502) != NULL);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "team2", &r) == ODS_API_OK && r.group.gid == 503);
	ods_api_result_free(&r);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "team", &r) == ODS_API_ALREADY_EXISTS);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "staff", &r) == ODS_API_ALREADY_EXISTS);
	/* gids and uids are separate: the first user still gets 502 (501 is a flat uid). */
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_OK && r.user.uid == 502);
	fx_free(&fx);
}

/* A record file shadowed by a flat-file account keeps its id: a new record never gets it, so the shadowed one can
 * return when the flat entry goes away without a clash. */
static void create_skips_shadowed_ids(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "", "");
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_USER, "late", &r) == ODS_API_OK && r.user.uid == 501);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "latg", &r) == ODS_API_OK && r.group.gid == 501);
	put_file(fx.passwd, "late:*:900:20:L:/h:/bin/sh\n");
	put_file(fx.group, "latg:*:901:\n");
	CHECK(create(&fx, 0, ODS_REC_USER, "new", &r) == ODS_API_OK && r.user.uid == 502);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "newg", &r) == ODS_API_OK && r.group.gid == 502);
	ods_api_result_free(&r);
	put_file(fx.passwd, "");
	put_file(fx.group, "");
	CHECK(create(&fx, 0, ODS_REC_USER, "next", &r) == ODS_API_OK && r.user.uid == 503);
	const ods_user_t* late = ods_store_user_by_name(&fx.world.store, "late");
	CHECK(late && late->uid == 501 && ods_store_user_by_uid(&fx.world.store, 502) != NULL);
	CHECK(ods_store_group_by_name(&fx.world.store, "latg") != NULL);
	fx_free(&fx);
}

static void refusals_before_work(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "", "");
	ods_api_result_t r;
	CHECK(create(&fx, 501, ODS_REC_USER, "ann", &r) == ODS_API_PERMISSION && !r.changed);
	CHECK(create(&fx, (uid_t)-1, ODS_REC_USER, "ann", &r) == ODS_API_PERMISSION);
	CHECK(create(&fx, 0, (ods_rec_kind_t)7, "ann", &r) == ODS_API_INVALID_TYPE);
	CHECK(nfiles(fx.users) == 0 && nfiles(fx.groups) == 0);
	fx_free(&fx);
}

static ods_err_t failing_user(const char* dir, const ods_user_t* u) { (void)dir; (void)u; return ODS_E_IO; }
static ods_err_t failing_group(const char* dir, const ods_group_t* g) { (void)dir; (void)g; return ODS_E_IO; }
static ods_err_t junk_user(const char* dir, const ods_user_t* u) {
	char p[700];
	snprintf(p, sizeof(p), "%s/%s.plist", dir, u->name);
	put_file(p, "not a property list");
	return ODS_OK;
}

static const char* flat_path;
static ods_err_t shadowing_user(const char* dir, const ods_user_t* u) {
	ods_err_t e = ods_record_write_user(dir, u);
	char line[300];
	snprintf(line, sizeof(line), "%s:*:900:20:F:/h:/bin/sh\n", u->name);
	put_file(flat_path, line);
	return e;
}
static ods_err_t failing_remove(const char* dir, const char* name) { (void)dir; (void)name; return ODS_E_IO; }

static ods_err_t junk_group(const char* dir, const ods_group_t* g) {
	char p[700];
	snprintf(p, sizeof(p), "%s/%s.plist", dir, g->name);
	put_file(p, "not a property list");
	return ODS_OK;
}

/* A failed write leaves the store and the files as before, and does not leak the id. */
static void write_failure_rolls_back(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "", "");
	fx.env.write_user = failing_user;
	fx.env.write_group = failing_group;
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_PLUGIN && r.info);
	CHECK(ods_store_user_by_name(&fx.world.store, "ann") == NULL && fx.world.store.nusers == 0 && nfiles(fx.users) == 0);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "team", &r) == ODS_API_PLUGIN);
	CHECK(fx.world.store.ngroups == 0 && nfiles(fx.groups) == 0);
	ods_api_env_init(&fx.env, fx.users, fx.groups);
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_OK && r.user.uid == ODS_API_FIRST_ID);
	/* A file the loader refuses after a "successful" write is reported and taken out again. */
	fx.env.write_user = junk_user;
	CHECK(create(&fx, 0, ODS_REC_USER, "bob", &r) == ODS_API_PLUGIN && r.changed && r.info && strstr(r.info, "file was removed"));
	CHECK(ods_store_user_by_name(&fx.world.store, "bob") == NULL && nfiles(fx.users) == 1);
	fx.env.write_group = junk_group;
	CHECK(create(&fx, 0, ODS_REC_GROUP, "team", &r) == ODS_API_PLUGIN && r.info && strstr(r.info, "file was removed"));
	CHECK(nfiles(fx.groups) == 0 && !ods_store_has_group(&fx.world.store, "team"));
	/* A flat account takes the name before the reload: the same rollback. */
	flat_path = fx.passwd;
	fx.env.write_user = shadowing_user;
	CHECK(create(&fx, 0, ODS_REC_USER, "cy", &r) == ODS_API_PLUGIN && r.info && strstr(r.info, "file was removed"));
	CHECK(nfiles(fx.users) == 1 && !ods_store_has_user(&fx.world.store, "cy"));
	fx.env.write_user = junk_user;
	fx.env.remove_record = failing_remove;
	CHECK(create(&fx, 0, ODS_REC_USER, "dee", &r) == ODS_API_PLUGIN && r.info && strstr(r.info, "could not be removed"));
	CHECK(nfiles(fx.users) == 2);
	fx_free(&fx);
}

static ods_err_t no_uuid(char out[ODS_UUID_SIZE]) { (void)out; return ODS_E_IO; }

static void uuid_failure(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "", "");
	fx.env.new_uuid = no_uuid;
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_PLUGIN && r.info && strstr(r.info, "random"));
	CHECK(create(&fx, 0, ODS_REC_GROUP, "team", &r) == ODS_API_PLUGIN);
	CHECK(nfiles(fx.users) == 0 && nfiles(fx.groups) == 0 && fx.world.store.nusers == 0);
	fx_free(&fx);
}

static ods_world_t* reload_world;
static void* no_realloc(void* p, size_t n) { (void)p; (void)n; return NULL; }
/* Writes the record, then makes the next reload run out of memory. */
static ods_err_t write_then_oom(const char* dir, const ods_user_t* u) {
	ods_err_t e = ods_record_write_user(dir, u);
	reload_world->flat.realloc_fn = no_realloc;
	return e;
}

/* The reload after the write fails: the outcome is unknown, so the file stays and the text says to read it back. */
static void reload_failure_keeps_file(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "root:*:0:0:r:/var/root:/bin/sh\n", "");
	ods_api_result_t r;
	reload_world = &fx.world;
	fx.env.write_user = write_then_oom;
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_PLUGIN && r.info && strstr(r.info, "read it back"));
	CHECK(nfiles(fx.users) == 1);
	fx.world.flat.realloc_fn = NULL;
	bool changed;
	CHECK(ods_world_refresh(&fx.world, &changed) == ODS_OK && ods_store_user_by_name(&fx.world.store, "ann") != NULL);
	fx_free(&fx);
}

static int writes;
static ods_err_t counting_user(const char* dir, const ods_user_t* u) { ++writes; return ods_record_write_user(dir, u); }

static ods_api_status_t change(fixture_t* fx, uid_t euid, ods_rec_kind_t kind, const char* name, ods_attr_op_t op, const char* attr,
                               const char* v1, const char* v2, ods_api_result_t* r) {
	const char* vals[2] = {v1, v2};
	ods_api_change_attribute(&fx->env, &fx->world, euid, kind, name, op, attr, vals, v1 ? (v2 ? 2 : 1) : 0, r);
	return r->status;
}

#define SET ODS_ATTR_SET
#define ADD ODS_ATTR_ADD
#define REMOVE ODS_ATTR_REMOVE
#define USER ODS_REC_USER

static void change_user_text(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "root:*:0:0:r:/var/root:/bin/sh\n", "");
	ods_api_result_t r;
	CHECK(create(&fx, 0, USER, "ann", &r) == ODS_API_OK);
	fx.env.write_user = counting_user;
	writes = 0;
	const ods_user_t* u;

	CHECK(change(&fx, 0, USER, "ann", SET, K_REALNAME, "Ann X", NULL, &r) == ODS_API_OK && r.changed && !strcmp(r.user.realname, "Ann X"));
	u = ods_store_user_by_name(&fx.world.store, "ann");
	CHECK(u && !strcmp(u->realname, "Ann X") && writes == 1);
	CHECK(change(&fx, 0, USER, "ann", SET, K_HOME, "/h/ann", NULL, &r) == ODS_API_OK && !strcmp(r.user.home, "/h/ann"));
	CHECK(change(&fx, 0, USER, "ann", SET, K_SHELL, "/bin/zsh", NULL, &r) == ODS_API_OK && !strcmp(r.user.shell, "/bin/zsh"));
	CHECK(writes == 3);
	/* Nothing changes: nothing is written. */
	CHECK(change(&fx, 0, USER, "ann", SET, K_SHELL, "/bin/zsh", NULL, &r) == ODS_API_OK && !r.changed && writes == 3);
	CHECK(change(&fx, 0, USER, "ann", SET, K_REALNAME, "Ann X", NULL, &r) == ODS_API_OK && writes == 3);

	/* Single-valued rules. */
	CHECK(change(&fx, 0, USER, "ann", SET, K_REALNAME, "a", "b", &r) == ODS_API_VALUE_SCHEMA && r.info);
	CHECK(change(&fx, 0, USER, "ann", ADD, K_REALNAME, "Other", NULL, &r) == ODS_API_VALUE_SCHEMA); /* has a value */
	CHECK(change(&fx, 0, USER, "ann", ADD, K_REALNAME, NULL, NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_REALNAME, "Wrong", NULL, &r) == ODS_API_VALUE_NOT_FOUND);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_REALNAME, "Ann X", NULL, &r) == ODS_API_OK && r.user.realname[0] == '\0');
	int w0 = writes;
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_REALNAME, "x", NULL, &r) == ODS_API_OK && writes == w0); /* not set: nothing to do */
	CHECK(change(&fx, 0, USER, "ann", ADD, K_REALNAME, "Back", NULL, &r) == ODS_API_OK && !strcmp(r.user.realname, "Back"));
	CHECK(change(&fx, 0, USER, "ann", SET, K_REALNAME, NULL, NULL, &r) == ODS_API_OK && r.user.realname[0] == '\0'); /* optional: deleted */
	CHECK(change(&fx, 0, USER, "ann", SET, K_HOME, NULL, NULL, &r) == ODS_API_VALUE_SCHEMA); /* required */
	CHECK(change(&fx, 0, USER, "ann", SET, K_HOME, "", NULL, &r) == ODS_API_VALUE_SCHEMA); /* also with an empty value */
	CHECK(change(&fx, 0, USER, "ann", SET, K_SHELL, "", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", SET, K_NAME, "", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_HOME, "/h/ann", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_HOME, "/elsewhere", NULL, &r) == ODS_API_VALUE_NOT_FOUND);
	CHECK(change(&fx, 0, USER, "ann", ADD, K_HOME, "/x", NULL, &r) == ODS_API_VALUE_SCHEMA);
	u = ods_store_user_by_name(&fx.world.store, "ann");
	CHECK(u && !strcmp(u->home, "/h/ann") && u->realname[0] == '\0');

	/* Values the store would refuse leave everything as it was. */
	int before = writes;
	char longv[ODS_STR_SIZE + 1];
	memset(longv, 'x', ODS_STR_SIZE);
	longv[ODS_STR_SIZE] = '\0';
	CHECK(change(&fx, 0, USER, "ann", SET, K_REALNAME, longv, NULL, &r) == ODS_API_VALUE_SCHEMA && strstr(r.info, "too long"));
	CHECK(change(&fx, 0, USER, "ann", SET, K_REALNAME, "a\nb", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(writes == before && ods_store_user_by_name(&fx.world.store, "ann")->realname[0] == '\0');

	/* Password: only "*", stored nowhere. RecordName: only itself. */
	before = writes;
	CHECK(change(&fx, 0, USER, "ann", SET, K_PASSWORD, "*", NULL, &r) == ODS_API_OK);
	CHECK(change(&fx, 0, USER, "ann", ADD, K_PASSWORD, "*", NULL, &r) == ODS_API_OK);
	CHECK(change(&fx, 0, USER, "ann", SET, K_PASSWORD, "secret", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", SET, K_PASSWORD, "*", "*", &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_PASSWORD, "x", NULL, &r) == ODS_API_OK);
	CHECK(change(&fx, 0, USER, "ann", SET, K_PASSWORD, NULL, NULL, &r) == ODS_API_OK);
	CHECK(change(&fx, 0, USER, "ann", SET, K_NAME, "ann", NULL, &r) == ODS_API_OK);
	CHECK(change(&fx, 0, USER, "ann", SET, K_NAME, "bob", NULL, &r) == ODS_API_PERMISSION && r.info);
	CHECK(change(&fx, 0, USER, "ann", ADD, K_NAME, "bob", NULL, &r) == ODS_API_PERMISSION);
	CHECK(change(&fx, 0, USER, "ann", SET, K_NAME, NULL, NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_NAME, "ann", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_NAME, "bob", NULL, &r) == ODS_API_VALUE_NOT_FOUND);
	CHECK(writes == before && nfiles(fx.users) == 1);

	/* Names outside the table. */
	CHECK(change(&fx, 0, USER, "ann", SET, "dsAttrTypeStandard:Foo", "x", NULL, &r) == ODS_API_UNKNOWN_ATTRIBUTE && r.info);
	CHECK(change(&fx, 0, USER, "ann", ADD, "dsAttrTypeStandard:Foo", "x", NULL, &r) == ODS_API_UNKNOWN_ATTRIBUTE);
	CHECK(change(&fx, 0, USER, "ann", SET, "dsAttrTypeStandard:Foo", NULL, NULL, &r) == ODS_API_OK); /* delete: nothing to do */
	CHECK(change(&fx, 0, USER, "ann", REMOVE, "dsAttrTypeStandard:Foo", "x", NULL, &r) == ODS_API_OK);
	CHECK(writes == before);

	/* Who and what. */
	CHECK(change(&fx, 501, USER, "ann", SET, K_REALNAME, "x", NULL, &r) == ODS_API_PERMISSION);
	CHECK(change(&fx, 0, USER, "root", SET, K_REALNAME, "x", NULL, &r) == ODS_API_NO_LONGER_EXISTS); /* a flat account */
	CHECK(change(&fx, 0, USER, "nobody", SET, K_REALNAME, "x", NULL, &r) == ODS_API_NO_LONGER_EXISTS);
	CHECK(change(&fx, 0, (ods_rec_kind_t)5, "ann", SET, K_REALNAME, "x", NULL, &r) == ODS_API_INVALID_TYPE);
	CHECK(writes == before);

	/* A failed write leaves the old record in the store and in the file. */
	fx.env.write_user = failing_user;
	CHECK(change(&fx, 0, USER, "ann", SET, K_REALNAME, "lost", NULL, &r) == ODS_API_PLUGIN && r.info);
	CHECK(ods_store_user_by_name(&fx.world.store, "ann")->realname[0] == '\0');
	bool changed;
	CHECK(ods_world_refresh(&fx.world, &changed) == ODS_OK && ods_store_user_by_name(&fx.world.store, "ann")->realname[0] == '\0');
	fx_free(&fx);
}

static void change_user_ids(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "root:*:0:0:r:/var/root:/bin/sh\nflat:*:700:20:f:/h:/bin/sh\n", "");
	ods_api_result_t r;
	CHECK(create(&fx, 0, USER, "ann", &r) == ODS_API_OK && r.user.uid == 501);
	CHECK(create(&fx, 0, USER, "bob", &r) == ODS_API_OK && r.user.uid == 502);
	char bob_uuid[ODS_UUID_SIZE];
	strcpy(bob_uuid, r.user.uuid);
	fx.env.write_user = counting_user;
	writes = 0;

	CHECK(change(&fx, 0, USER, "ann", SET, K_UID, "600", NULL, &r) == ODS_API_OK && r.user.uid == 600);
	CHECK(ods_store_user_by_uid(&fx.world.store, 600) != NULL && ods_store_user_by_uid(&fx.world.store, 501) == NULL && writes == 1);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UID, "600", NULL, &r) == ODS_API_OK && writes == 1);
	CHECK(change(&fx, 0, USER, "ann", SET, K_GID, "80", NULL, &r) == ODS_API_OK && r.user.gid == 80 && r.user.uid == 600);
	CHECK(change(&fx, 0, USER, "ann", SET, K_GID, "99999", NULL, &r) == ODS_API_OK && r.user.gid == 99999); /* the group need not exist */
	CHECK(writes == 3);

	/* Collisions and bad ids change nothing. */
	const char* bad[] = {"502" /* bob */, "0" /* flat root */, "700" /* flat */, "abc", "-1", "", "2147483648", "12345678901234567", " 5", "5 "};
	for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); ++i)
		CHECK(change(&fx, 0, USER, "ann", SET, K_UID, bad[i], NULL, &r) == ODS_API_VALUE_SCHEMA && r.info);
	CHECK(change(&fx, 0, USER, "ann", SET, K_GID, "x", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(writes == 3 && ods_store_user_by_name(&fx.world.store, "ann")->uid == 600);
	/* Single-valued rules apply to ids too. */
	CHECK(change(&fx, 0, USER, "ann", ADD, K_UID, "1", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UID, NULL, NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_UID, "600", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", REMOVE, K_UID, "7", NULL, &r) == ODS_API_VALUE_NOT_FOUND);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UID, "1", "2", &r) == ODS_API_VALUE_SCHEMA);
	CHECK(writes == 3);
	/* The freed uid is handed out again. */
	CHECK(create(&fx, 0, USER, "cy", &r) == ODS_API_OK && r.user.uid == 501);

	/* GeneratedUID: a valid new one is stored, a used or malformed one is refused. */
	const char* fresh = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
	CHECK(change(&fx, 0, USER, "ann", SET, K_UUID, fresh, NULL, &r) == ODS_API_OK && !strcmp(r.user.uuid, fresh));
	CHECK(ods_store_user_by_uuid(&fx.world.store, fresh) != NULL);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UUID, bob_uuid, NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UUID, "not-a-uuid", NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UUID, NULL, NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(!strcmp(ods_store_user_by_name(&fx.world.store, "ann")->uuid, fresh));

	/* The id of a record that a flat account shadows is still taken. */
	CHECK(create(&fx, 0, USER, "late", &r) == ODS_API_OK);
	int32_t late_uid = r.user.uid;
	char late_uuid[ODS_UUID_SIZE];
	strcpy(late_uuid, r.user.uuid);
	put_file(fx.passwd, "root:*:0:0:r:/var/root:/bin/sh\nflat:*:700:20:f:/h:/bin/sh\nlate:*:900:20:L:/h:/bin/sh\n");
	char id[16];
	snprintf(id, sizeof(id), "%d", late_uid);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UID, id, NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(change(&fx, 0, USER, "ann", SET, K_UUID, late_uuid, NULL, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(ods_store_has_user(&fx.world.store, "late") && ods_store_user_by_name(&fx.world.store, "late") == NULL);
	fx_free(&fx);
}

static ods_err_t counting_group(const char* dir, const ods_group_t* g) { ++writes; return ods_record_write_group(dir, g); }

static ods_api_status_t change_many(fixture_t* fx, const char* name, ods_attr_op_t op, const char* attr, const char* const* vals, size_t n, ods_api_result_t* r) {
	ods_api_change_attribute(&fx->env, &fx->world, 0, ODS_REC_GROUP, name, op, attr, vals, n, r);
	return r->status;
}

static void change_group_attrs(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "flat:*:700:20:f:/h:/bin/sh\n", "staff:*:20:flat\n");
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_GROUP, "team", &r) == ODS_API_OK && r.group.gid == 501);
	ods_api_result_free(&r);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "other", &r) == ODS_API_OK);
	ods_api_result_free(&r);
	CHECK(create(&fx, 0, USER, "ann", &r) == ODS_API_OK);
	char ann_uuid[ODS_UUID_SIZE];
	strcpy(ann_uuid, r.user.uuid);
	fx.env.write_group = counting_group;
	writes = 0;
#define G(name, op, attr, v1, v2) (ods_api_result_free(&r), change(&fx, 0, ODS_REC_GROUP, name, op, attr, v1, v2, &r))
	const ods_group_t* g;

	/* Membership: Set replaces, Add appends, Remove takes one. */
	CHECK(G("team", SET, K_MEMBERS, "ann", "flat") == ODS_API_OK && r.group.nmembers == 2);
	ods_api_result_free(&r);
	g = ods_store_group_by_name(&fx.world.store, "team");
	CHECK(g && g->nmembers == 2 && !strcmp(g->members[0], "ann") && !strcmp(g->members[1], "flat") && writes == 1);
	int32_t out[8];
	size_t cnt = 0;
	CHECK_ERR(ODS_OK, ods_store_grouplist(&fx.world.store, "ann", NULL, out, 8, &cnt));
	CHECK(cnt == 1 && out[0] == 501);
	CHECK(G("team", SET, K_MEMBERS, "ann", "flat") == ODS_API_OK && writes == 1); /* same list: nothing written */
	ods_api_result_free(&r);
	CHECK(G("team", ADD, K_MEMBERS, "bob", NULL) == ODS_API_OK && r.group.nmembers == 3 && !strcmp(r.group.members[2], "bob"));
	ods_api_result_free(&r);
	CHECK(G("team", ADD, K_MEMBERS, "bob", NULL) == ODS_API_VALUE_SCHEMA && r.info && strstr(r.info, "already a member"));
	CHECK(G("team", ADD, K_MEMBERS, "a/b", NULL) == ODS_API_VALUE_SCHEMA);
	char longname[ODS_NAME_SIZE + 40];
	memset(longname, 'n', sizeof(longname) - 1);
	longname[sizeof(longname) - 1] = '\0';
	CHECK(G("team", ADD, K_MEMBERS, longname, NULL) == ODS_API_VALUE_SCHEMA && strstr(r.info, "too long"));
	CHECK(G("team", SET, K_MEMBERS, longname, NULL) == ODS_API_VALUE_SCHEMA && strstr(r.info, "too long"));
	CHECK(G("team", ADD, K_MEMBERS, NULL, NULL) == ODS_API_VALUE_SCHEMA);
	CHECK(G("team", ADD, K_MEMBERS, "x", "y") == ODS_API_VALUE_SCHEMA);
	CHECK(G("team", SET, K_MEMBERS, "x", "x") == ODS_API_VALUE_SCHEMA && strstr(r.info, "same user twice")); /* duplicates in a Set */
	CHECK(G("team", REMOVE, K_MEMBERS, "zzz", NULL) == ODS_API_VALUE_NOT_FOUND);
	CHECK(G("team", REMOVE, K_MEMBERS, "ann", NULL) == ODS_API_OK && r.group.nmembers == 2 && !strcmp(r.group.members[0], "flat"));
	ods_api_result_free(&r);
	CHECK(writes == 3);
	CHECK(G("team", SET, K_MEMBERS, NULL, NULL) == ODS_API_OK && r.group.nmembers == 0 && r.group.members == NULL);
	int w1 = writes;
	CHECK(G("team", REMOVE, K_MEMBERS, "ann", NULL) == ODS_API_OK && writes == w1); /* empty list: nothing to remove */
	CHECK(G("team", SET, K_MEMBERS, "solo", NULL) == ODS_API_OK);
	CHECK(G("team", REMOVE, K_MEMBERS, "ann", NULL) == ODS_API_VALUE_NOT_FOUND); /* a list without that name */
	CHECK(G("team", SET, K_MEMBERS, NULL, NULL) == ODS_API_OK);
	/* The size limit. */
	static char names[ODS_MEMBERS_MAX + 1][8];
	const char* list[ODS_MEMBERS_MAX + 1];
	for (size_t i = 0; i <= ODS_MEMBERS_MAX; ++i) { snprintf(names[i], sizeof(names[i]), "m%zu", i); list[i] = names[i]; }
	CHECK(change_many(&fx, "team", SET, K_MEMBERS, list, ODS_MEMBERS_MAX, &r) == ODS_API_OK && r.group.nmembers == ODS_MEMBERS_MAX);
	ods_api_result_free(&r);
	CHECK(G("team", ADD, K_MEMBERS, "one-more", NULL) == ODS_API_VALUE_SCHEMA);
	CHECK(change_many(&fx, "team", SET, K_MEMBERS, list, ODS_MEMBERS_MAX + 1, &r) == ODS_API_VALUE_SCHEMA);
	CHECK(G("team", SET, K_MEMBERS, NULL, NULL) == ODS_API_OK);

	/* Ids and uuids, shared rules with users. */
	CHECK(G("team", SET, K_GID, "600", NULL) == ODS_API_OK && r.group.gid == 600);
	CHECK(G("team", SET, K_GID, "20", NULL) == ODS_API_VALUE_SCHEMA); /* flat staff */
	CHECK(G("team", SET, K_GID, "x", NULL) == ODS_API_VALUE_SCHEMA);
	CHECK(G("team", SET, K_GID, "502", NULL) == ODS_API_VALUE_SCHEMA); /* other */
	CHECK(G("team", ADD, K_GID, "7", NULL) == ODS_API_VALUE_SCHEMA);
	CHECK(G("team", SET, K_UUID, ann_uuid, NULL) == ODS_API_VALUE_SCHEMA); /* a user's uuid */
	CHECK(G("team", SET, K_UUID, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", NULL) == ODS_API_OK && !strcmp(r.group.uuid, "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"));
	/* Password, RecordName, unknown names, other kinds' attributes. */
	CHECK(G("team", SET, K_PASSWORD, "*", NULL) == ODS_API_OK && G("team", SET, K_PASSWORD, "pw", NULL) == ODS_API_VALUE_SCHEMA);
	CHECK(G("team", SET, K_NAME, "team", NULL) == ODS_API_OK && G("team", SET, K_NAME, "crew", NULL) == ODS_API_PERMISSION);
	CHECK(G("team", SET, "dsAttrTypeStandard:Foo", "x", NULL) == ODS_API_UNKNOWN_ATTRIBUTE);
	CHECK(G("team", SET, K_REALNAME, "x", NULL) == ODS_API_UNKNOWN_ATTRIBUTE); /* a user attribute */
	CHECK(G("team", SET, K_REALNAME, NULL, NULL) == ODS_API_OK); /* deleting it is a no-op */
	CHECK(change(&fx, 0, USER, "ann", SET, K_MEMBERS, "x", NULL, &r) == ODS_API_UNKNOWN_ATTRIBUTE); /* a group attribute */
	CHECK(G("staff", SET, K_MEMBERS, "x", NULL) == ODS_API_NO_LONGER_EXISTS); /* a flat group */
	CHECK(G("nobody", SET, K_MEMBERS, "x", NULL) == ODS_API_NO_LONGER_EXISTS);
	CHECK(G("nobody", SET, "dsAttrTypeStandard:Foo", "x", NULL) == ODS_API_NO_LONGER_EXISTS);
	CHECK(ods_store_group_by_name(&fx.world.store, "team")->gid == 600);

	/* The gid of a group that a flat account shadows is still taken. */
	CHECK(create(&fx, 0, ODS_REC_GROUP, "late", &r) == ODS_API_OK);
	char gid[16];
	snprintf(gid, sizeof(gid), "%d", r.group.gid);
	ods_api_result_free(&r);
	put_file(fx.group, "staff:*:20:flat\nlate:*:900:\n");
	CHECK(G("team", SET, K_GID, gid, NULL) == ODS_API_VALUE_SCHEMA);
	CHECK(ods_store_has_group(&fx.world.store, "late") && ods_store_group_by_name(&fx.world.store, "late") == NULL);

	/* A failed write leaves the old members. */
	CHECK(G("team", SET, K_MEMBERS, "keep", NULL) == ODS_API_OK);
	ods_api_result_free(&r);
	fx.env.write_group = failing_group;
	CHECK(G("team", ADD, K_MEMBERS, "lost", NULL) == ODS_API_PLUGIN && r.info);
	g = ods_store_group_by_name(&fx.world.store, "team");
	CHECK(g && g->nmembers == 1 && !strcmp(g->members[0], "keep"));
	bool changed;
	CHECK(ods_world_refresh(&fx.world, &changed) == ODS_OK);
	g = ods_store_group_by_name(&fx.world.store, "team");
	CHECK(g && g->nmembers == 1 && !strcmp(g->members[0], "keep"));
#undef G
	ods_api_result_free(&r);
	fx_free(&fx);
}

/* A flat set that failed to load refuses writes. */
static void unavailable(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "", "");
	unlink(fx.passwd);
	CHECK(mkdir(fx.passwd, 0755) == 0); /* exists but cannot be read as a file */
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_DAEMON);
	CHECK(nfiles(fx.users) == 0);
	rmdir(fx.passwd);
	put_file(fx.passwd, "");
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_OK); /* recovers once the file reads again */
	fx_free(&fx);
}

static ods_err_t already_gone(const char* dir, const char* name) {
	char p[1200];
	snprintf(p, sizeof(p), "%s/%s.plist", dir, name);
	unlink(p);
	return ODS_E_NOT_FOUND;
}
static ods_err_t keeps_file(const char* dir, const char* name) { (void)dir; (void)name; return ODS_OK; }

static ods_api_status_t del(fixture_t* fx, uid_t euid, ods_rec_kind_t kind, const char* name, ods_api_result_t* r) {
	ods_api_delete_record(&fx->env, &fx->world, euid, kind, name, r);
	return r->status;
}

static void delete_records(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "root:*:0:0:r:/var/root:/bin/sh\n", "staff:*:20:\n");
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_OK);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "ann", &r) == ODS_API_OK);
	ods_api_result_free(&r);
	CHECK(create(&fx, 0, ODS_REC_USER, "bob", &r) == ODS_API_OK);

	/* Not a directory record: a flat-file account, an unknown name, the other kind. Nothing is touched. */
	CHECK(del(&fx, 0, ODS_REC_USER, "root", &r) == ODS_API_NO_LONGER_EXISTS && r.info);
	CHECK(del(&fx, 0, ODS_REC_GROUP, "staff", &r) == ODS_API_NO_LONGER_EXISTS);
	CHECK(del(&fx, 0, ODS_REC_USER, "nobody", &r) == ODS_API_NO_LONGER_EXISTS);
	CHECK(del(&fx, 0, ODS_REC_GROUP, "bob", &r) == ODS_API_NO_LONGER_EXISTS);
	CHECK(nfiles(fx.users) == 2 && nfiles(fx.groups) == 1);
	/* Refusals before any work. */
	CHECK(del(&fx, 501, ODS_REC_USER, "ann", &r) == ODS_API_PERMISSION);
	CHECK(del(&fx, 0, (ods_rec_kind_t)9, "ann", &r) == ODS_API_INVALID_TYPE);
	CHECK(nfiles(fx.users) == 2);

	/* The user goes, the group of the same name stays; the id is free again. */
	CHECK(del(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_OK && r.changed && r.info == NULL);
	CHECK(nfiles(fx.users) == 1 && nfiles(fx.groups) == 1);
	CHECK(ods_store_user_by_name(&fx.world.store, "ann") == NULL && ods_store_group_by_name(&fx.world.store, "ann") != NULL);
	CHECK(del(&fx, 0, ODS_REC_USER, "ann", &r) == ODS_API_NO_LONGER_EXISTS);
	CHECK(create(&fx, 0, ODS_REC_USER, "cy", &r) == ODS_API_OK && r.user.uid == 501);
	CHECK(del(&fx, 0, ODS_REC_GROUP, "ann", &r) == ODS_API_OK && nfiles(fx.groups) == 0 && fx.world.store.ngroups == 0);

	/* A removal failure leaves the record; a file that is already gone counts as deleted. */
	fx.env.remove_record = failing_remove;
	CHECK(del(&fx, 0, ODS_REC_USER, "bob", &r) == ODS_API_PLUGIN && r.info && strstr(r.info, "could not be removed"));
	CHECK(ods_store_user_by_name(&fx.world.store, "bob") != NULL && nfiles(fx.users) == 2);
	fx.env.remove_record = keeps_file;
	CHECK(del(&fx, 0, ODS_REC_USER, "bob", &r) == ODS_API_PLUGIN); /* the file is still there: not reported as deleted */
	CHECK(ods_store_user_by_name(&fx.world.store, "bob") != NULL);
	fx.env.remove_record = already_gone;
	CHECK(del(&fx, 0, ODS_REC_USER, "bob", &r) == ODS_API_OK && nfiles(fx.users) == 1);
	fx_free(&fx);
}

/* A record shadowed by a flat-file account is still deleted: its file goes, so it cannot return when the flat entry
 * does, and the flat account stays. */
static void delete_shadowed(const char* base) {
	fixture_t fx;
	fx_init(&fx, base, "", "");
	ods_api_result_t r;
	CHECK(create(&fx, 0, ODS_REC_USER, "late", &r) == ODS_API_OK);
	CHECK(create(&fx, 0, ODS_REC_GROUP, "latg", &r) == ODS_API_OK);
	ods_api_result_free(&r);
	put_file(fx.passwd, "late:*:900:20:L:/h:/bin/sh\n");
	put_file(fx.group, "latg:*:901:\n");
	CHECK(del(&fx, 0, ODS_REC_USER, "late", &r) == ODS_API_OK && r.changed && r.info == NULL);
	CHECK(del(&fx, 0, ODS_REC_GROUP, "latg", &r) == ODS_API_OK && r.changed);
	CHECK(nfiles(fx.users) == 0 && nfiles(fx.groups) == 0);
	CHECK(!ods_store_has_user(&fx.world.store, "late") && !ods_store_has_group(&fx.world.store, "latg"));
	CHECK(ods_flat_has_user(&fx.world.flat, "late", -1) && ods_flat_has_group(&fx.world.flat, "latg", -1));
	/* Now only the flat accounts are left, and the records stay gone when those go. */
	CHECK(del(&fx, 0, ODS_REC_USER, "late", &r) == ODS_API_NO_LONGER_EXISTS);
	put_file(fx.passwd, "");
	put_file(fx.group, "");
	CHECK(del(&fx, 0, ODS_REC_USER, "late", &r) == ODS_API_NO_LONGER_EXISTS);
	CHECK(ods_store_user_by_name(&fx.world.store, "late") == NULL && ods_store_group_by_name(&fx.world.store, "latg") == NULL);
	fx_free(&fx);
}

int main(int argc, char** argv) {
	if (argc != 2) { fprintf(stderr, "usage: api-test DIR\n"); return 2; }
	authorization();
	status_mapping();
	uuid();
	uuid_short_reads();
	create_user(argv[1]);
	create_group(argv[1]);
	create_skips_shadowed_ids(argv[1]);
	refusals_before_work(argv[1]);
	write_failure_rolls_back(argv[1]);
	uuid_failure(argv[1]);
	reload_failure_keeps_file(argv[1]);
	unavailable(argv[1]);
	change_user_text(argv[1]);
	change_user_ids(argv[1]);
	change_group_attrs(argv[1]);
	delete_records(argv[1]);
	delete_shadowed(argv[1]);
	return finish("api-test");
}

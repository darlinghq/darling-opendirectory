// Host test for src/world.c (flat reload and change detection). Run from the repository root:
//   cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/world-test.c opendirectoryd/src/world.c opendirectoryd/src/store.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o world-test && ./world-test DIR
// DIR is an existing empty scratch directory the test writes its fixture files into.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "check.h"
#include "world.h"

static int fifo_or_link_loaded; /* the loader must never be called for a FIFO or a symlink */

/* A fake record loader: the file holds one decimal id; the record is named after the file. */
static ods_err_t fake_loader(const char* path, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason) {
	char text[32] = "";
	if (!strncmp(file_name, "fifo", 4) || !strncmp(file_name, "link", 4)) ++fifo_or_link_loaded;
	if (!strncmp(file_name, "nomem", 5)) return ODS_E_NOMEM;
	FILE* f = fopen(path, "r");
	if (!f || !fgets(text, sizeof(text), f)) { if (f) fclose(f); *reason = "unreadable"; return ODS_E_INVALID_FIELD; }
	fclose(f);
	int id = atoi(text);
	if (id < 0) { *reason = "negative id"; return ODS_E_INVALID_FIELD; }
	char uuid[ODS_UUID_SIZE];
	snprintf(uuid, sizeof(uuid), "%08x-0000-0000-0000-%012x", (unsigned)id, is_group ? 1u : 2u);
	size_t n = strlen(file_name) - 6;
	if (is_group) {
		memset(g, 0, sizeof(*g));
		memcpy(g->name, file_name, n);
		g->gid = id;
		memcpy(g->uuid, uuid, sizeof(uuid));
	} else {
		memset(u, 0, sizeof(*u));
		memcpy(u->name, file_name, n);
		u->uid = id;
		u->gid = 20;
		snprintf(u->home, sizeof(u->home), "/Users/%s", u->name);
		snprintf(u->shell, sizeof(u->shell), "/bin/sh");
		memcpy(u->uuid, uuid, sizeof(uuid));
	}
	return ODS_OK;
}


static char dir[512];
static char p_passwd[600], p_master[600], p_group[600], p_users[600], p_groups[600];

static void put(const char* path, const char* text) {
	char tmp[640];
	snprintf(tmp, sizeof(tmp), "%s.tmp", path);
	FILE* f = fopen(tmp, "w");
	fputs(text, f);
	fclose(f);
	CHECK(rename(tmp, path) == 0);
}

/* In-place rewrite that keeps the inode; mtime is forced to a new value so the test does not depend on clock ticks. */
static void put_inplace(const char* path, const char* text, long sec) {
	FILE* f = fopen(path, "r+");
	fputs(text, f);
	fclose(f);
	struct timespec ts[2] = {{sec, 0}, {sec, 0}};
	CHECK(utimensat(AT_FDCWD, path, ts, 0) == 0);
}

static bool refresh(ods_world_t* w) {
	bool changed = false;
	CHECK_ERR(ODS_OK, ods_world_refresh(w, &changed));
	return changed;
}

static void rec(const char* kind, const char* name, const char* text) {
	char p[700];
	snprintf(p, sizeof(p), "%s/%s.plist", kind[0] == 'u' ? p_users : p_groups, name);
	put(p, text);
}

int main(int argc, char** argv) {
	if (argc != 2) { fprintf(stderr, "usage: world-test SCRATCH_DIR\n"); return 2; }
	snprintf(dir, sizeof(dir), "%s", argv[1]);
	snprintf(p_passwd, sizeof(p_passwd), "%s/passwd", dir);
	snprintf(p_master, sizeof(p_master), "%s/master.passwd", dir);
	snprintf(p_group, sizeof(p_group), "%s/group", dir);
	snprintf(p_users, sizeof(p_users), "%s/users", dir);
	snprintf(p_groups, sizeof(p_groups), "%s/groups", dir);

	ods_world_t w;
	ods_world_init(&w, p_passwd, p_master, p_group, p_users, p_groups, fake_loader);

	/* Nothing exists: first refresh loads an empty world, the second sees no change. */
	CHECK(refresh(&w));
	CHECK(!w.flat.failed && w.store.nusers == 0);
	CHECK(!refresh(&w));

	put(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\n");
	put(p_master, "root:$hash:0:0::0:0:System:/var/root:/bin/sh\n");
	put(p_group, "wheel:*:0:root\n");
	CHECK(refresh(&w));
	CHECK(ods_flat_has_user(&w.flat, "root", -1) && ods_flat_has_group(&w.flat, "wheel", -1));
	CHECK(!refresh(&w));

	/* The record directories appear with a user and a group; bad files are refused and counted. */
	CHECK(mkdir(p_users, 0755) == 0 && mkdir(p_groups, 0755) == 0);
	rec("u", "alice", "501\n");
	rec("u", "bad", "-1\n");
	rec("g", "devs", "600\n");
	{ char p[700]; snprintf(p, sizeof(p), "%s/.hidden.plist", p_users); put(p, "9\n"); snprintf(p, sizeof(p), "%s/notes.txt", p_users); put(p, "9\n"); snprintf(p, sizeof(p), "%s/.hidden.plist.tmp", p_users); put(p, "9\n"); }
	CHECK(refresh(&w) && w.rejected == 1 && w.nrejects_kept == 1 && strstr(w.rejects[0].path, "bad.plist") && !strcmp(w.rejects[0].reason, "negative id"));
	CHECK(ods_store_user_by_name(&w.store, "alice") && ods_store_group_by_name(&w.store, "devs"));
	CHECK(w.store.nusers == 1);
	CHECK(!refresh(&w));

	/* A record after a refused one still loads (names sort: alice, bad, zed). */
	rec("u", "zed", "900\n");
	CHECK(refresh(&w) && ods_store_user_by_name(&w.store, "zed") && w.rejected == 1);

	/* A FIFO and a symlink named like records are refused without being opened by the loader. */
	{
		char p[700], q[700];
		snprintf(p, sizeof(p), "%s/fifo.plist", p_users);
		CHECK(mkfifo(p, 0600) == 0);
		snprintf(p, sizeof(p), "%s/link.plist", p_users);
		snprintf(q, sizeof(q), "%s/alice.plist", p_users);
		CHECK(symlink(q, p) == 0);
		CHECK(refresh(&w) && w.rejected == 3 && fifo_or_link_loaded == 0);
		CHECK(ods_store_user_by_name(&w.store, "fifo") == NULL && ods_store_user_by_name(&w.store, "link") == NULL);
		CHECK(unlink(p) == 0);
		snprintf(p, sizeof(p), "%s/fifo.plist", p_users);
		CHECK(unlink(p) == 0);
		CHECK(refresh(&w) && w.rejected == 1);
	}

	/* A real allocation failure in the loader fails the world closed and the next refresh reloads, with no file change. */
	rec("u", "nomem", "5\n");
	{
		bool ch = false;
		CHECK_ERR(ODS_E_NOMEM, ods_world_refresh(&w, &ch));
		CHECK(w.flat.failed && ods_store_user_by_name(&w.store, "alice") == NULL);
		char p[700];
		snprintf(p, sizeof(p), "%s/nomem.plist", p_users);
		CHECK_ERR(ODS_E_NOMEM, ods_world_refresh(&w, &ch)); /* still failing: it retries instead of serving the partial store */
		CHECK(unlink(p) == 0);
		CHECK(refresh(&w) && !w.flat.failed && ods_store_user_by_name(&w.store, "alice") && ods_store_user_by_name(&w.store, "zed"));
	}

	/* In-place edit of one record file (inode and size unchanged, mtime forced): reloaded. */
	{ char p[700]; snprintf(p, sizeof(p), "%s/alice.plist", p_users); put_inplace(p, "777\n", 1000); }
	CHECK(refresh(&w));
	CHECK(ods_store_user_by_uid(&w.store, 777) && !ods_store_user_by_uid(&w.store, 501));

	/* Record file removed: the directory mtime changes and the record goes. */
	{ char p[700]; snprintf(p, sizeof(p), "%s/devs.plist", p_groups); CHECK(unlink(p) == 0); }
	CHECK(refresh(&w) && ods_store_group_by_name(&w.store, "devs") == NULL);

	/* A flat account takes alice's name by rename-over (new inode): the directory record is hidden. */
	put(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\nalice:*:700:20:Flat:/h/alice:/bin/sh\n");
	CHECK(refresh(&w));
	CHECK(ods_store_user_by_name(&w.store, "alice") == NULL && w.rejected == 2);
	CHECK(ods_store_has_user(&w.store, "alice")); /* held hidden: its id stays taken */
	{ int32_t id = 0; CHECK(ods_store_next_free_id(&w.store, ODS_ID_UID, 777, &id) == ODS_OK && id == 778); }

	/* In-place edit that removes it, same inode: the record comes back. */
	put_inplace(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\n#lice:*:700:20:Flat:/h/alice:/bin/sh\n", 1000);
	CHECK(refresh(&w));
	CHECK(ods_store_user_by_name(&w.store, "alice") != NULL && w.rejected == 1);

	/* master.passwd and group count too. */
	put(p_master, "root:$hash:0:0::0:0:System:/var/root:/bin/sh\nalice:*:777:20::0:0:M:/:/bin/sh\n");
	CHECK(refresh(&w) && ods_store_user_by_name(&w.store, "alice") == NULL);
	put(p_master, "root:$hash:0:0::0:0:System:/var/root:/bin/sh\n");
	CHECK(refresh(&w) && ods_store_user_by_name(&w.store, "alice"));
	rec("g", "wheel", "0\n");
	CHECK(refresh(&w) && w.rejected == 2 && ods_store_group_by_name(&w.store, "wheel") == NULL);

	/* A flat path that exists but cannot be read as a file fails the set closed; fixing it recovers. */
	CHECK(unlink(p_group) == 0);
	CHECK(mkdir(p_group, 0755) == 0);
	CHECK(refresh(&w) && w.flat.failed && ods_store_user_by_name(&w.store, "alice") == NULL);
	CHECK(rmdir(p_group) == 0);
	put(p_group, "wheel:*:0:root\n");
	CHECK(refresh(&w) && !w.flat.failed && ods_store_user_by_name(&w.store, "alice"));

	/* A FIFO in place of a flat file must fail the set closed, not block the refresh (run under timeout). */
	CHECK(unlink(p_passwd) == 0);
	CHECK(mkfifo(p_passwd, 0600) == 0);
	CHECK(refresh(&w) && w.flat.failed && ods_store_user_by_name(&w.store, "alice") == NULL);
	CHECK(unlink(p_passwd) == 0);
	put(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\n");
	CHECK(refresh(&w) && !w.flat.failed && ods_store_user_by_name(&w.store, "alice"));

	ods_world_free(&w);
	return finish("world-test");
}

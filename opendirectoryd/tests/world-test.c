// Host test for src/world.c (flat reload and change detection). Run from the repository root:
//   cc -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/world-test.c opendirectoryd/src/world.c opendirectoryd/src/store.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o world-test && ./world-test DIR
// DIR is an existing empty scratch directory the test writes its fixture files into.
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "check.h"
#include "world.h"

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

int main(int argc, char** argv) {
	if (argc != 2) { fprintf(stderr, "usage: world-test SCRATCH_DIR\n"); return 2; }
	snprintf(dir, sizeof(dir), "%s", argv[1]);
	snprintf(p_passwd, sizeof(p_passwd), "%s/passwd", dir);
	snprintf(p_master, sizeof(p_master), "%s/master.passwd", dir);
	snprintf(p_group, sizeof(p_group), "%s/group", dir);
	snprintf(p_users, sizeof(p_users), "%s/users", dir);
	snprintf(p_groups, sizeof(p_groups), "%s/groups", dir);
	ods_world_t w;
	ods_world_init(&w, p_passwd, p_master, p_group, p_users, p_groups, NULL); /* no record directories in this test: no loader */
	CHECK(refresh(&w));
	CHECK(!refresh(&w));
	put(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\n");
	put(p_master, "root:$hash:0:0::0:0:System:/var/root:/bin/sh\n");
	put(p_group, "wheel:*:0:root\n");
	CHECK(refresh(&w));
	CHECK(ods_flat_has_user(&w.flat, "root", -1) && ods_flat_has_group(&w.flat, "wheel", -1));
	CHECK(!refresh(&w));
	put(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\nalice:*:700:20:Flat:/h/alice:/bin/sh\n");
	CHECK(refresh(&w) && ods_flat_has_user(&w.flat, "alice", -1));
	put_inplace(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\n#lice:*:700:20:Flat:/h/alice:/bin/sh\n", 1000);
	CHECK(refresh(&w) && !ods_flat_has_user(&w.flat, "alice", -1));
	put(p_master, "root:$hash:0:0::0:0:System:/var/root:/bin/sh\nbob:*:777:20::0:0:M:/:/bin/sh\n");
	CHECK(refresh(&w) && ods_flat_has_user(&w.flat, "bob", -1));
	put(p_group, "wheel:*:0:root\nstaff:*:20:\n");
	CHECK(refresh(&w) && ods_flat_has_group(&w.flat, "staff", -1));

	/* A FIFO in place of a flat file fails the set closed and must not block (run under timeout). */
	CHECK(unlink(p_passwd) == 0 && mkfifo(p_passwd, 0600) == 0);
	CHECK(refresh(&w) && w.flat.failed);
	CHECK(unlink(p_passwd) == 0);
	put(p_passwd, "root:*:0:0:System:/var/root:/bin/sh\n");
	CHECK(refresh(&w) && !w.flat.failed);

	ods_world_free(&w);
	return finish("world-test");
}

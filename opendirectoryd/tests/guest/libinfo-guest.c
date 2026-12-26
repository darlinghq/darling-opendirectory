// Guest test for the opendirectoryd libinfo service; driven by libinfo-guest.sh (read it for the steps).
//   libinfo-guest present NAME UID GROUP GID FLATUSER   a directory user/group in the dslocal record files resolve through libc,
//                                                       and flat-file accounts still resolve with unchanged fields
//   libinfo-guest absent NAME GROUP UID GID             neither the names nor the ids resolve (before seeding and after removal)
// Run as root (the hash check needs master.passwd). Prints one PASS/FAIL line per check; exit 1 on any FAIL.
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __APPLE__
typedef int gl_t; // macOS getgrouplist takes int*
#else
typedef gid_t gl_t;
#endif

static int failures;

static void check(int ok, const char* what) {
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) ++failures;
}

/* Splits a copy of line in place; returns the field count (at most max). */
static int split(char* line, char** f, int max) {
	int n = 0;
	for (char* p = line; n < max; ++n) {
		f[n] = p;
		char* c = strchr(p, ':');
		if (!c) return n + 1;
		*c = '\0';
		p = c + 1;
	}
	return n;
}

/* The flat file Libinfo's file module reads for this euid, as fields: root reads master.passwd (10 fields), others passwd (7). */
static int flat_user(const char* name, char* buf, size_t size, char** f) {
	const char* path = geteuid() == 0 ? "/etc/master.passwd" : "/etc/passwd";
	int want = geteuid() == 0 ? 10 : 7;
	FILE* fp = fopen(path, "r");
	if (!fp) return 0;
	char line[1024];
	int found = 0;
	while (fgets(line, sizeof(line), fp)) {
		line[strcspn(line, "\n")] = '\0';
		if (line[0] == '#') continue;
		snprintf(buf, size, "%s", line);
		if (split(buf, f, 10) == want && strcmp(f[0], name) == 0) { found = 1; break; }
	}
	fclose(fp);
	return found;
}

static int count_pwent(const char* name) {
	int n = 0;
	setpwent();
	for (struct passwd* p; (p = getpwent());)
		if (strcmp(p->pw_name, name) == 0) ++n;
	endpwent();
	return n;
}

static int has_gid(const gl_t* g, int n, gid_t gid) {
	for (int i = 0; i < n; ++i)
		if ((gid_t)g[i] == gid) return 1;
	return 0;
}

static int present(const char* name, uid_t uid, const char* group, gid_t gid, const char* flat) {
	struct passwd* p = getpwnam(name);
	check(p && p->pw_uid == uid, "getpwnam(directory user)");
	if (p) check(!strcmp(p->pw_passwd, "*") && p->pw_gid == gid, "directory user: hash not served, gid as seeded");
	p = getpwuid(uid);
	check(p && !strcmp(p->pw_name, name), "getpwuid(directory user)");
	check(count_pwent(name) == 1, "getpwent lists the directory user exactly once");

	struct group* g = getgrnam(group);
	check(g && g->gr_gid == gid && g->gr_mem && g->gr_mem[0] && !strcmp(g->gr_mem[0], name), "getgrnam(directory group) with its member");
	g = getgrgid(gid);
	check(g && !strcmp(g->gr_name, group), "getgrgid(directory group)");

	gl_t gl[64];
	int n = 64;
	check(getgrouplist(name, (int)gid, gl, &n) >= 0 && has_gid(gl, n, gid), "getgrouplist(directory user) has its group");

	/* Flat-file accounts: root and the prefix user keep every field, and are listed once. */
	const char* flats[] = {"root", flat};
	for (int i = 0; i < 2; ++i) {
		char buf[1024], what[160];
		char* f[10];
		snprintf(what, sizeof(what), "flat account %s present in the flat file", flats[i]);
		if (!flat_user(flats[i], buf, sizeof(buf), f)) { check(0, what); continue; }
		int ff = geteuid() == 0 ? 10 : 7;
		p = getpwnam(flats[i]);
		snprintf(what, sizeof(what), "flat account %s: name, ids, gecos, dir, shell and passwd field unchanged", flats[i]);
		check(p && p->pw_uid == (uid_t)atoi(f[2]) && p->pw_gid == (gid_t)atoi(f[3]) && !strcmp(p->pw_gecos, f[ff - 3]) &&
			!strcmp(p->pw_dir, f[ff - 2]) && !strcmp(p->pw_shell, f[ff - 1]) && !strcmp(p->pw_passwd, f[1]), what);
		snprintf(what, sizeof(what), "flat account %s listed once by getpwent", flats[i]);
		check(count_pwent(flats[i]) == 1, what);
	}
	if (geteuid() == 0) {
		char buf[1024];
		char* f[10];
		p = getpwnam(flat);
		check(p && flat_user(flat, buf, sizeof(buf), f) && !strcmp(p->pw_passwd, f[1]), "root sees the master.passwd password field of the flat account");
		p = getpwnam("root");
		check(flat_user("root", buf, sizeof(buf), f) && p && !strcmp(p->pw_passwd, f[1]), "root still sees root's master.passwd field");
	} else {
		check(0, "must run as root for the hash checks");
	}

	/* The prefix user is also a member of the directory group: both its flat-file groups and the directory group show. */
	p = getpwnam(flat);
	n = 64;
	if (p && getgrouplist(flat, (int)p->pw_gid, gl, &n) >= 0) {
		check(has_gid(gl, n, p->pw_gid) && has_gid(gl, n, gid), "getgrouplist(flat user) has its base gid and the directory group");
		int flat_groups = 0;
		FILE* fp = fopen("/etc/group", "r");
		char line[1024];
		while (fp && fgets(line, sizeof(line), fp)) {
			char* gf[4];
			line[strcspn(line, "\n")] = '\0';
			if (line[0] == '#' || split(line, gf, 4) != 4) continue;
			char* m = gf[3];
			for (char* tok = strtok(m, ","); tok; tok = strtok(NULL, ","))
				if (!strcmp(tok, flat)) { ++flat_groups; check(has_gid(gl, n, (gid_t)atoi(gf[2])), "getgrouplist(flat user) keeps a flat-file group"); }
		}
		if (fp) fclose(fp);
		printf("INFO %d flat-file group(s) of %s checked\n", flat_groups, flat);
	} else {
		check(0, "getgrouplist(flat user)");
	}
	return failures != 0;
}

static int absent(const char* name, const char* group, uid_t uid, gid_t gid) {
	check(getpwnam(name) == NULL, "getpwnam(directory user) gone");
	check(getpwuid(uid) == NULL, "getpwuid(test uid) gone");
	check(getgrgid(gid) == NULL, "getgrgid(test gid) gone");
	check(count_pwent(name) == 0, "getpwent no longer lists the directory user");
	check(getgrnam(group) == NULL, "getgrnam(directory group) gone");
	return failures != 0;
}

int main(int argc, char** argv) {
	if (argc == 7 && !strcmp(argv[1], "present")) return present(argv[2], (uid_t)atoi(argv[3]), argv[4], (gid_t)atoi(argv[5]), argv[6]);
	if (argc == 6 && !strcmp(argv[1], "absent")) return absent(argv[2], argv[3], (uid_t)atoi(argv[4]), (gid_t)atoi(argv[5]));
	fprintf(stderr, "usage: %s present NAME UID GROUP GID FLATUSER | absent NAME GROUP UID GID\n", argv[0]);
	return 2;
}

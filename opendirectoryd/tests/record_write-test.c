// Host test for src/record_write.c. Run from the repository root:
//   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/record_write-test.c opendirectoryd/src/record_write.c opendirectoryd/src/dslocal.c -o record_write-test && ./record_write-test DIR
// DIR is an existing empty scratch directory the test writes into and cleans up after itself.
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "check.h"
#include "dslocal.h"
#include "record_write.h"

#define UUID_A "11111111-1111-1111-1111-111111111111"

static const char HEAD[] =
	"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
	"<plist version=\"1.0\">\n<dict>\n"
	"\t<key>dsAttrTypeDarling:DSLocalFormatVersion</key>\n\t<array>\n\t\t<string>1</string>\n\t</array>\n";

static ods_user_t user(const char* name) {
	ods_user_t u;
	memset(&u, 0, sizeof(u));
	snprintf(u.name, sizeof(u.name), "%s", name);
	u.uid = 501;
	u.gid = 20;
	snprintf(u.realname, sizeof(u.realname), "Ann <A&B>");
	snprintf(u.home, sizeof(u.home), "/h/%s", name);
	snprintf(u.shell, sizeof(u.shell), "/bin/sh");
	snprintf(u.uuid, sizeof(u.uuid), "%s", UUID_A);
	return u;
}

static char* slurp(const char* path) {
	FILE* f = fopen(path, "r");
	if (!f) return NULL;
	char* s = calloc(1, 1 << 16);
	size_t n = fread(s, 1, (1 << 16) - 1, f);
	s[n] = '\0';
	fclose(f);
	return s;
}

static size_t count_entries(const char* dir) {
	size_t n = 0;
	DIR* d = opendir(dir);
	for (struct dirent* e; d && (e = readdir(d));)
		if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) ++n;
	if (d) closedir(d);
	return n;
}

static void render_user(void) {
	ods_user_t u = user("ann");
	char* out = NULL;
	size_t len = 0;
	CHECK_ERR(ODS_OK, ods_record_render_user(&u, &out, &len));
	char want[2048];
	snprintf(want, sizeof(want), "%s%s", HEAD,
		"\t<key>dsAttrTypeStandard:RecordName</key>\n\t<array>\n\t\t<string>ann</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:UniqueID</key>\n\t<array>\n\t\t<string>501</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:PrimaryGroupID</key>\n\t<array>\n\t\t<string>20</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:RealName</key>\n\t<array>\n\t\t<string>Ann &lt;A&amp;B&gt;</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:NFSHomeDirectory</key>\n\t<array>\n\t\t<string>/h/ann</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:UserShell</key>\n\t<array>\n\t\t<string>/bin/sh</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:GeneratedUID</key>\n\t<array>\n\t\t<string>" UUID_A "</string>\n\t</array>\n"
		"</dict>\n</plist>\n");
	CHECK(out && len == strlen(want) && strcmp(out, want) == 0);
	free(out);

	/* Valid UTF-8 passes through; an empty real name is an empty string element. */
	strcpy(u.realname, "caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80");
	CHECK_ERR(ODS_OK, ods_record_render_user(&u, &out, &len));
	CHECK(strstr(out, "<string>caf\xc3\xa9 \xe2\x82\xac \xf0\x9f\x98\x80</string>"));
	free(out);
	u.realname[0] = '\0';
	CHECK_ERR(ODS_OK, ods_record_render_user(&u, &out, &len));
	CHECK(strstr(out, "<key>dsAttrTypeStandard:RealName</key>\n\t<array>\n\t\t<string></string>"));
	free(out);
}

static void render_group(void) {
	char m[2][ODS_NAME_SIZE] = {"ann", "b&b"};
	ods_group_t g;
	memset(&g, 0, sizeof(g));
	strcpy(g.name, "team");
	g.gid = 600;
	strcpy(g.uuid, UUID_A);
	g.members = m;
	g.nmembers = 2;
	char* out = NULL;
	size_t len = 0;
	CHECK_ERR(ODS_OK, ods_record_render_group(&g, &out, &len));
	char want[2048];
	snprintf(want, sizeof(want), "%s%s", HEAD,
		"\t<key>dsAttrTypeStandard:RecordName</key>\n\t<array>\n\t\t<string>team</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:PrimaryGroupID</key>\n\t<array>\n\t\t<string>600</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:GeneratedUID</key>\n\t<array>\n\t\t<string>" UUID_A "</string>\n\t</array>\n"
		"\t<key>dsAttrTypeStandard:GroupMembership</key>\n\t<array>\n\t\t<string>ann</string>\n\t\t<string>b&amp;b</string>\n\t</array>\n"
		"</dict>\n</plist>\n");
	CHECK(out && strcmp(out, want) == 0);
	free(out);
	g.nmembers = 0;
	g.members = NULL;
	CHECK_ERR(ODS_OK, ods_record_render_group(&g, &out, &len));
	CHECK(strstr(out, "<key>dsAttrTypeStandard:GroupMembership</key>\n\t<array/>\n</dict>"));
	free(out);
	g.nmembers = 1; /* members NULL */
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_record_render_group(&g, &out, &len));
}

static void refusals(void) {
	char* out = NULL;
	size_t len = 0;
	const char* bad_names[] = {"", ".a", "a/b", "a\nb", "a\x7f" "b", "/"};
	for (size_t i = 0; i < sizeof(bad_names) / sizeof(*bad_names); ++i) {
		ods_user_t u = user("x");
		snprintf(u.name, sizeof(u.name), "%s", bad_names[i]);
		CHECK_ERR(ODS_E_INVALID_NAME, ods_record_render_user(&u, &out, &len));
	}
	ods_user_t u = user("x");
	memset(u.name, 'n', ODS_RECORD_NAME_MAX + 1); /* '.' + name + ".plist.tmp" would not fit a file name */
	u.name[ODS_RECORD_NAME_MAX + 1] = '\0';
	CHECK_ERR(ODS_E_TOO_LONG, ods_record_render_user(&u, &out, &len));
	u.name[ODS_RECORD_NAME_MAX] = '\0';
	CHECK_ERR(ODS_OK, ods_record_render_user(&u, &out, &len));
	free(out);

	/* Strings that are not XML 1.0 text are refused, never written. */
	const char* bad_text[] = {"a\x01" "b", "a\tb", "a\xff" "b", "a\xc0\x80" "b", "a\xe0\x80\x80" "b", "a\xf0\x80\x80\x80" "b", "a\xed\xa0\x80" "b", "a\xef\xbf\xbe" "b",
		"a\xf4\x90\x80\x80" "b", "a\xe2\x82", "a\x7f" "b", "a\xc2"};
	for (size_t i = 0; i < sizeof(bad_text) / sizeof(*bad_text); ++i) {
		u = user("x");
		snprintf(u.realname, sizeof(u.realname), "%s", bad_text[i]);
		CHECK_ERR(ODS_E_INVALID_FIELD, ods_record_render_user(&u, &out, &len));
	}
	/* A member that is not XML text refuses the group. */
	char m[1][ODS_NAME_SIZE] = {"a\x01"};
	ods_group_t g;
	memset(&g, 0, sizeof(g));
	strcpy(g.name, "g");
	strcpy(g.uuid, UUID_A);
	g.members = m;
	g.nmembers = 1;
	CHECK_ERR(ODS_E_INVALID_FIELD, ods_record_render_group(&g, &out, &len));
	/* Output over the loader's limit is refused, and exactly at the limit is not. Members of 255 'x' take 275
	 * bytes each; two members of adjustable length pad the file to the exact size. */
	static char big[4200][ODS_NAME_SIZE];
	for (size_t i = 0; i < 4200; ++i) memset(big[i], 'x', 255);
	g.members = big;
	g.nmembers = 4200;
	CHECK_ERR(ODS_E_TOO_LONG, ods_record_render_group(&g, &out, &len));
	size_t empty_len[2];
	for (size_t k = 1; k <= 2; ++k) {
		big[0][0] = '\0';
		big[1][0] = '\0';
		g.nmembers = k;
		CHECK_ERR(ODS_OK, ods_record_render_group(&g, &out, &len));
		free(out);
		empty_len[k - 1] = len;
	}
	memset(big[0], 'x', 255);
	memset(big[1], 'x', 255);
	size_t e = empty_len[1] - empty_len[0]; /* the markup of one member */
	size_t fixed = empty_len[0] - e; /* everything else */
	size_t full = e + 255;
	size_t j = (ODS_DSLOCAL_FILE_MAX - fixed) / full - 1; /* full members; two padded ones follow */
	size_t rest = ODS_DSLOCAL_FILE_MAX - fixed - j * full - 2 * e; /* the text of the padded two */
	CHECK(rest >= 255 && rest <= 510);
	size_t a = rest > 255 ? 255 : rest, b2 = rest - a;
	memset(big[j], 'x', a);
	big[j][a] = '\0';
	memset(big[j + 1], 'x', b2);
	big[j + 1][b2] = '\0';
	g.nmembers = j + 2;
	CHECK_ERR(ODS_OK, ods_record_render_group(&g, &out, &len));
	CHECK(len == ODS_DSLOCAL_FILE_MAX);
	free(out);
	big[j + 1][b2] = 'x';
	big[j + 1][b2 + 1] = '\0';
	CHECK_ERR(ODS_E_TOO_LONG, ods_record_render_group(&g, &out, &len));
}

static void files(const char* dir) {
	char path[600], tmp[600];
	snprintf(path, sizeof(path), "%s/ann.plist", dir);
	snprintf(tmp, sizeof(tmp), "%s/.ann.plist.tmp", dir);
	ods_user_t u = user("ann");
	CHECK_ERR(ODS_OK, ods_record_write_user(dir, &u));
	char* want = NULL;
	size_t len;
	CHECK_ERR(ODS_OK, ods_record_render_user(&u, &want, &len));
	char* got = slurp(path);
	CHECK(got && strcmp(got, want) == 0);
	free(got);
	struct stat st;
	CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644);
	CHECK(count_entries(dir) == 1); /* the temp file is gone */
	free(want);

	/* A stale temp file from a crashed write is replaced; a replacing write swaps the contents. */
	FILE* f = fopen(tmp, "w");
	fputs("stale", f);
	fclose(f);
	u.uid = 777;
	CHECK_ERR(ODS_OK, ods_record_write_user(dir, &u));
	got = slurp(path);
	CHECK(got && strstr(got, "<string>777</string>") && !strstr(got, "<string>501</string>"));
	free(got);
	CHECK(count_entries(dir) == 1);

	/* A symlink left at the temp name is replaced, not followed: the file it points to keeps its contents.
	 * (O_EXCL|O_NOFOLLOW on the open only matter against a race after the unlink, which a host test cannot make.) */
	char victim[600];
	snprintf(victim, sizeof(victim), "%s/victim", dir);
	f = fopen(victim, "w");
	fputs("keep", f);
	fclose(f);
	CHECK(symlink(victim, tmp) == 0);
	CHECK_ERR(ODS_OK, ods_record_write_user(dir, &u));
	got = slurp(victim);
	CHECK(got && strcmp(got, "keep") == 0);
	free(got);
	CHECK(lstat(tmp, &st) != 0 && count_entries(dir) == 2); /* ann.plist and victim */
	unlink(victim);

	/* A failed rename (the target is a non-empty directory) keeps the old state and leaves no temp file. */
	char blocked[600], inner[700];
	snprintf(blocked, sizeof(blocked), "%s/blk.plist", dir);
	snprintf(inner, sizeof(inner), "%s/inner", blocked);
	CHECK(mkdir(blocked, 0755) == 0);
	f = fopen(inner, "w");
	if (f) fclose(f);
	ods_user_t b = user("blk");
	CHECK_ERR(ODS_E_IO, ods_record_write_user(dir, &b));
	CHECK(count_entries(dir) == 2); /* ann.plist and blk.plist */
	unlink(inner);
	rmdir(blocked);

	/* A directory that does not exist is an I/O error. */
	char missing[600];
	snprintf(missing, sizeof(missing), "%s/nodir", dir);
	CHECK_ERR(ODS_E_IO, ods_record_write_user(missing, &u));

	/* Groups use the same path. */
	ods_group_t g;
	memset(&g, 0, sizeof(g));
	strcpy(g.name, "team");
	strcpy(g.uuid, UUID_A);
	g.gid = 600;
	CHECK_ERR(ODS_OK, ods_record_write_group(dir, &g));
	CHECK(count_entries(dir) == 2);

	/* Remove. */
	CHECK_ERR(ODS_OK, ods_record_remove(dir, "team"));
	CHECK_ERR(ODS_E_NOT_FOUND, ods_record_remove(dir, "team"));
	CHECK_ERR(ODS_E_INVALID_NAME, ods_record_remove(dir, "../x"));
	CHECK_ERR(ODS_E_INVALID_NAME, ods_record_remove(dir, ".ann"));
	CHECK_ERR(ODS_OK, ods_record_remove(dir, "ann"));
	CHECK(count_entries(dir) == 0);
}

static int fsync_logs;
static void count_log(const char* dir, int err) { (void)dir; (void)err; ++fsync_logs; }

/* A directory that can be written and searched but not opened for reading: the record is written, the failed
 * directory fsync is logged once and does not fail the call. (root ignores the mode, so skip then.) */
static void fsync_failure(const char* dir) {
	if (geteuid() == 0) return;
	char sub[600], path[700];
	snprintf(sub, sizeof(sub), "%s/wx", dir);
	snprintf(path, sizeof(path), "%s/ann.plist", sub);
	CHECK(mkdir(sub, 0300) == 0);
	ods_record_set_log(count_log);
	ods_user_t u = user("ann");
	CHECK_ERR(ODS_OK, ods_record_write_user(sub, &u));
	CHECK(fsync_logs == 1 && access(path, F_OK) == 0);
	CHECK_ERR(ODS_OK, ods_record_remove(sub, "ann"));
	CHECK(fsync_logs == 2);
	ods_record_set_log(NULL);
	chmod(sub, 0700);
	rmdir(sub);
}

/* The writer's output read back through the loader's converter (dslocal.c). The XML is read by a small reader
 * for exactly this layout, because the real loader needs CoreFoundation; that reader unescapes and builds the
 * key -> strings table the converter takes. */
typedef struct {
	size_t n;
	char* key[16];
	size_t nv[16];
	char** val[16];
} parsed_t;

static char* until(const char** p, const char* end) {
	const char* e = strstr(*p, end);
	if (!e) return NULL;
	char* out = calloc(1, (size_t)(e - *p) + 1);
	size_t w = 0;
	for (const char* q = *p; q < e;) {
		if (!strncmp(q, "&amp;", 5)) { out[w++] = '&'; q += 5; }
		else if (!strncmp(q, "&lt;", 4)) { out[w++] = '<'; q += 4; }
		else if (!strncmp(q, "&gt;", 4)) { out[w++] = '>'; q += 4; }
		else out[w++] = *q++;
	}
	*p = e + strlen(end);
	return out;
}

static void parse(const char* xml, parsed_t* d) {
	memset(d, 0, sizeof(*d));
	const char* p = xml;
	while ((p = strstr(p, "<key>"))) {
		p += 5;
		size_t k = d->n++;
		d->key[k] = until(&p, "</key>");
		p = strstr(p, "<array");
		if (!strncmp(p, "<array/>", 8)) { p += 8; continue; }
		p += 7;
		for (;;) {
			while (*p == '\n' || *p == '\t') ++p;
			if (!strncmp(p, "</array>", 8)) { p += 8; break; }
			p += 8; /* <string> */
			d->val[k] = realloc(d->val[k], (d->nv[k] + 1) * sizeof(char*));
			d->val[k][d->nv[k]++] = until(&p, "</string>");
		}
	}
}

static void parsed_free(parsed_t* d) {
	for (size_t k = 0; k < d->n; ++k) {
		for (size_t i = 0; i < d->nv[k]; ++i) free(d->val[k][i]);
		free(d->val[k]);
		free(d->key[k]);
	}
}

static size_t rt_nkeys(void* c) { return ((parsed_t*)c)->n; }
static const char* rt_key(void* c, size_t i) { return ((parsed_t*)c)->key[i]; }
static int rt_nvalues(void* c, const char* key) {
	parsed_t* d = c;
	for (size_t k = 0; k < d->n; ++k)
		if (!strcmp(d->key[k], key)) return (int)d->nv[k];
	return -1;
}
static const char* rt_value(void* c, const char* key, size_t i) {
	parsed_t* d = c;
	for (size_t k = 0; k < d->n; ++k)
		if (!strcmp(d->key[k], key)) return d->val[k][i];
	return NULL;
}

static void round_trip(void) {
	char* xml;
	size_t len;
	parsed_t d;
	const char* reason = "";
	ods_user_t u = user("ann"), back;
	strcpy(u.realname, "Ann <A&B> caf\xc3\xa9");
	CHECK_ERR(ODS_OK, ods_record_render_user(&u, &xml, &len));
	parse(xml, &d);
	ods_dsdict_t dict = {&d, rt_nkeys, rt_key, rt_nvalues, rt_value};
	CHECK_ERR(ODS_OK, ods_dslocal_user(&dict, "ann.plist", &back, &reason));
	CHECK(!strcmp(back.name, u.name) && back.uid == u.uid && back.gid == u.gid && !strcmp(back.realname, u.realname) &&
	      !strcmp(back.home, u.home) && !strcmp(back.shell, u.shell) && !strcmp(back.uuid, u.uuid));
	parsed_free(&d);
	free(xml);

	char m[3][ODS_NAME_SIZE] = {"ann", "b&b", "<c>"};
	ods_group_t g, gb;
	memset(&g, 0, sizeof(g));
	strcpy(g.name, "team");
	g.gid = 600;
	strcpy(g.uuid, UUID_A);
	g.members = m;
	g.nmembers = 3;
	CHECK_ERR(ODS_OK, ods_record_render_group(&g, &xml, &len));
	parse(xml, &d);
	CHECK_ERR(ODS_OK, ods_dslocal_group(&dict, "team.plist", &gb, &reason));
	CHECK(!strcmp(gb.name, "team") && gb.gid == 600 && !strcmp(gb.uuid, UUID_A) && gb.nmembers == 3);
	for (size_t i = 0; i < 3 && i < gb.nmembers; ++i) CHECK(!strcmp(gb.members[i], m[i]));
	free(gb.members);
	parsed_free(&d);
	free(xml);

	g.members = NULL;
	g.nmembers = 0;
	CHECK_ERR(ODS_OK, ods_record_render_group(&g, &xml, &len));
	parse(xml, &d);
	CHECK_ERR(ODS_OK, ods_dslocal_group(&dict, "team.plist", &gb, &reason));
	CHECK(gb.nmembers == 0 && gb.members == NULL);
	parsed_free(&d);
	free(xml);
}

int main(int argc, char** argv) {
	if (argc != 2) { fprintf(stderr, "usage: record_write-test DIR\n"); return 2; }
	render_user();
	render_group();
	refusals();
	round_trip();
	files(argv[1]);
	fsync_failure(argv[1]);
	return finish("record_write-test");
}

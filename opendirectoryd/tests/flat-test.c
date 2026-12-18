// Host test for src/flat.c. Run from the repository root:
//   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/flat-test.c opendirectoryd/src/flat.c opendirectoryd/src/fsi_tokenize.c -o flat-test && ./flat-test
#include "check.h"
#include "flat.h"

static int flat_user(const ods_flat_t* f, const char* name, uint32_t uid) {
	for (size_t i = 0; i < f->nusers; ++i)
		if (strcmp(f->users[i].name, name) == 0 && f->users[i].uid == uid) return 1;
	return 0;
}

static void flat_parsing(void) {
	ods_flat_t f;
	ods_flat_init(&f);
	const char pw[] =
		"# comment\n"
		"\n"
		"   \n"
		"\r\n"
		"root:*:0:0:System Administrator:/var/root:/bin/sh\n"
		"daemon:*:1:1:System Services:/var/root:/usr/bin/false\n"
		"bad:line\n"
		"nobody:*:-2:-2:Unprivileged:/var/empty:/usr/bin/false\n"
		"plus:*:+601:1:x:/:/bin/sh\n"
		"sp :*: 602 :1:x:/:/bin/sh\n"
		"oops:*:abc:1:x:/:/bin/sh\n"
		":*:5:5:x:/:/bin/sh\n"
		"  #notcomment:*:9:9:x:/:/bin/sh\n"
		"nul:*:6:6:x:/:/bin/sh\0y\n" /* valid up to the NUL */
		"eight:*:7:7:a:b:c:d\n"
		"last:*:8:8:x:/:/bin/sh"; /* no trailing newline */
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, pw, sizeof(pw) - 1));
	CHECK(f.nusers == 9);
	CHECK(f.malformed == 3);
	CHECK(flat_user(&f, "nobody", 4294967294u));
	CHECK(flat_user(&f, "plus", 601));
	CHECK(flat_user(&f, "sp", 602));
	CHECK(flat_user(&f, "oops", 0));
	CHECK(flat_user(&f, "#notcomment", 9));
	CHECK(flat_user(&f, "last", 8));

	const char mpw[] =
		"root:$1$x:0:0::0:0:System Administrator:/var/root:/bin/sh\n"
		"too:*:1:1:0:0:a:b:c:d:e\n"
		"short:*:1:1:a:b\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, mpw, sizeof(mpw) - 1));
	CHECK(f.nusers == 10);
	CHECK(f.malformed == 5);

	ods_flat_clear(&f);
	const char gr[] =
		"# groups\n"
		"wheel:*:0:root\n"
		"staff:*:20:root, alice ,,bob\n"
		"nomem:*:30:\n"
		"three:*:40\n"
		"five:*:50:a:b\n"
		"badgid:*:x:\n";
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, gr, sizeof(gr) - 1));
	CHECK(f.ngroups == 4 && f.nusers == 0);
	CHECK(f.malformed == 2);
	CHECK(f.groups[1].nmembers == 3 && strcmp(f.groups[1].members, "root") == 0);

	/* like fgets(4096): a longer line is read as ODS_LINE_MAX-byte pieces, each its own line */
	static char longline[ODS_LINE_MAX + 2];
	memset(longline, 'a', sizeof(longline));
	memcpy(longline, "g:*:5:", 6);
	longline[ODS_LINE_MAX] = '\n';
	ods_flat_clear(&f);
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, longline, ODS_LINE_MAX + 1));
	CHECK(f.malformed == 0 && f.ngroups == 1);
	longline[ODS_LINE_MAX] = 'a';
	longline[ODS_LINE_MAX + 1] = '\n';
	ods_flat_clear(&f);
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, longline, ODS_LINE_MAX + 2));
	CHECK(f.malformed == 1 && f.ngroups == 1 && f.groups[0].gid == 5);
	static char big[6001];
	memset(big, 'a', 6000);
	memcpy(big, "big:*:77:", 9);
	big[6000] = '\n';
	ods_flat_clear(&f);
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, big, 6001));
	CHECK(f.ngroups == 1 && strcmp(f.groups[0].name, "big") == 0 && f.groups[0].gid == 77 && f.malformed == 1);

	/* a name no directory record can have keeps its id */
	char longname[400];
	memset(longname, 'n', 300);
	strcpy(longname + 300, ":*:1:\n");
	ods_flat_clear(&f);
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, longname, strlen(longname)));
	CHECK(f.malformed == 0 && f.ngroups == 1 && f.groups[0].name[0] == '\0' && f.groups[0].gid == 1);
	ods_flat_free(&f);
}

static char* many_lines(const char* fmt, size_t n) {
	char* buf = malloc(n * 48 + 1);
	char* p = buf;
	for (size_t i = 0; i < n; ++i) p += sprintf(p, fmt, i, i);
	return buf;
}

static void flat_caps(void) {
	ods_flat_t f;
	ods_flat_init(&f);
	char* t = many_lines("u%zu:*:%zu:1:x:/:/bin/sh\n", ODS_FLAT_MAX + 1);
	CHECK_ERR(ODS_OK, ods_flat_parse_passwd(&f, t, strlen(t)));
	CHECK(f.nusers == ODS_FLAT_MAX && f.malformed == 1);
	free(t);
	t = many_lines("g%zu:*:%zu:a\n", ODS_FLAT_MAX + 1);
	CHECK_ERR(ODS_OK, ods_flat_parse_group(&f, t, strlen(t)));
	CHECK(f.ngroups == ODS_FLAT_MAX && f.malformed == 2);
	free(t);
	ods_flat_free(&f);
}

int main(void) {
	flat_parsing();
	flat_caps();
	return finish("flat-test");
}

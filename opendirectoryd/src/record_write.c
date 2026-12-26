/**
 * This file is part of Darling.
 *
 * Copyright (C) 2026 Darling developers
 *
 * Darling is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * Darling is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with Darling.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L // O_CLOEXEC, O_DIRECTORY under -std=c11
#endif
#include "record_write.h"

#include "dslocal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>


typedef struct {
	char* p;
	size_t n, cap;
	ods_err_t err;
} buf_t;

static void put(buf_t* b, const char* s, size_t n) {
	if (b->err) return;
	if (b->n + n + 1 > ODS_DSLOCAL_FILE_MAX + 1) { b->err = ODS_E_TOO_LONG; return; }
	if (b->n + n + 1 > b->cap) {
		size_t cap = b->cap ? b->cap : 1024;
		while (cap < b->n + n + 1) cap *= 2;
		char* q = realloc(b->p, cap);
		if (!q) { b->err = ODS_E_NOMEM; return; }
		b->p = q;
		b->cap = cap;
	}
	memcpy(b->p + b->n, s, n);
	b->n += n;
	b->p[b->n] = '\0';
}

static void puts_(buf_t* b, const char* s) { put(b, s, strlen(s)); }

/* Length of the valid UTF-8 sequence at s that XML 1.0 allows as a character (no controls, surrogates,
 * overlongs, U+FFFE/U+FFFF or values above U+10FFFF), or 0. */
static size_t xml_char(const unsigned char* s) {
	unsigned char c = s[0];
	if (c >= 0x20 && c < 0x7f) return 1;
	if (c < 0x80) return 0;
	size_t len = c >= 0xf0 ? 4 : c >= 0xe0 ? 3 : c >= 0xc2 ? 2 : 0;
	if (!len || c > 0xf4) return 0;
	uint32_t cp = c & (0xffu >> (len + 1));
	for (size_t i = 1; i < len; ++i) {
		if ((s[i] & 0xc0) != 0x80) return 0;
		cp = (cp << 6) | (s[i] & 0x3f);
	}
	if ((len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10ffff))) return 0;
	if ((cp >= 0xd800 && cp <= 0xdfff) || cp == 0xfffe || cp == 0xffff) return 0;
	return len;
}

static void text(buf_t* b, const char* s) {
	for (const unsigned char* p = (const unsigned char*)s; *p;) {
		if (*p == '&') { puts_(b, "&amp;"); ++p; continue; }
		if (*p == '<') { puts_(b, "&lt;"); ++p; continue; }
		if (*p == '>') { puts_(b, "&gt;"); ++p; continue; }
		size_t n = xml_char(p);
		if (!n) { if (!b->err) b->err = ODS_E_INVALID_FIELD; return; }
		put(b, (const char*)p, n);
		p += n;
	}
}

static void entry(buf_t* b, const char* key, const char* value) {
	puts_(b, "\t<key>");
	puts_(b, key);
	puts_(b, "</key>\n\t<array>\n\t\t<string>");
	text(b, value);
	puts_(b, "</string>\n\t</array>\n");
}

static void begin(buf_t* b) {
	puts_(b, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
	         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
	         "<plist version=\"1.0\">\n<dict>\n");
	entry(b, ODS_DSLOCAL_VERSION_KEY, ODS_DSLOCAL_VERSION);
}

static ods_err_t finish_render(buf_t* b, char** out, size_t* len) {
	puts_(b, "</dict>\n</plist>\n");
	if (b->err) { free(b->p); return b->err; }
	*out = b->p;
	*len = b->n;
	return ODS_OK;
}

static ods_err_t check_file_name(const char* name) {
	size_t n = strlen(name);
	if (n == 0 || name[0] == '.') return ODS_E_INVALID_NAME;
	if (n > ODS_RECORD_NAME_MAX) return ODS_E_TOO_LONG; /* the temp name must be a legal file name */
	for (const char* p = name; *p; ++p)
		if (*p == '/' || (unsigned char)*p < ' ' || *p == 0x7f) return ODS_E_INVALID_NAME;
	return ODS_OK;
}

static void number(buf_t* b, const char* key, int32_t v) {
	char s[16];
	snprintf(s, sizeof(s), "%d", (int)v);
	entry(b, key, s);
}

ods_err_t ods_record_render_user(const ods_user_t* u, char** out, size_t* len) {
	ods_err_t e = check_file_name(u->name);
	if (e) return e;
	buf_t b = {0};
	begin(&b);
	entry(&b, K_NAME, u->name);
	number(&b, K_UID, u->uid);
	number(&b, K_GID, u->gid);
	entry(&b, K_REALNAME, u->realname);
	entry(&b, K_HOME, u->home);
	entry(&b, K_SHELL, u->shell);
	entry(&b, K_UUID, u->uuid);
	return finish_render(&b, out, len);
}

ods_err_t ods_record_render_group(const ods_group_t* g, char** out, size_t* len) {
	ods_err_t e = check_file_name(g->name);
	if (e) return e;
	if (g->nmembers && !g->members) return ODS_E_INVALID_FIELD;
	buf_t b = {0};
	begin(&b);
	entry(&b, K_NAME, g->name);
	number(&b, K_GID, g->gid);
	entry(&b, K_UUID, g->uuid);
	puts_(&b, "\t<key>" K_MEMBERS "</key>\n");
	if (g->nmembers) {
		puts_(&b, "\t<array>\n");
		for (size_t i = 0; i < g->nmembers; ++i) {
			puts_(&b, "\t\t<string>");
			text(&b, g->members[i]);
			puts_(&b, "</string>\n");
		}
		puts_(&b, "\t</array>\n");
	} else {
		puts_(&b, "\t<array/>\n");
	}
	return finish_render(&b, out, len);
}

static bool join(char* out, size_t size, const char* dir, const char* prefix, const char* name, const char* suffix) {
	int n = snprintf(out, size, "%s/%s%s%s", dir, prefix, name, suffix);
	return n > 0 && (size_t)n < size;
}

static void default_log(const char* dir, int err) { fprintf(stderr, "opendirectoryd: cannot fsync %s: %s\n", dir, strerror(err)); }
static ods_record_log_t log_fn = default_log;

void ods_record_set_log(ods_record_log_t fn) { log_fn = fn ? fn : default_log; }

/* The rename or unlink already happened, so a failed directory fsync does not undo the change: report it to the
 * log (once per call) and let the caller go on, since failing here would tell it the record is not there. */
static void sync_dir(const char* dir) {
	int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0 || fsync(fd) != 0) log_fn(dir, errno);
	if (fd >= 0) close(fd);
}

static ods_err_t write_file(const char* dir, const char* name, const char* data, size_t len) {
	char tmp[PATH_MAX], final[PATH_MAX];
	if (!join(tmp, sizeof(tmp), dir, ODS_TMP_PREFIX, name, ODS_TMP_SUFFIX) || !join(final, sizeof(final), dir, "", name, ".plist")) return ODS_E_TOO_LONG;
	unlink(tmp); /* a leftover of a crashed write */
	int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0) return ODS_E_IO;
	bool ok = true;
	for (size_t off = 0; ok && off < len;) {
		ssize_t w = write(fd, data + off, len - off);
		if (w < 0 && errno == EINTR) continue;
		if (w <= 0) ok = false; else off += (size_t)w;
	}
	ok = ok && fsync(fd) == 0;
	ok = close(fd) == 0 && ok;
	if (ok) ok = rename(tmp, final) == 0;
	if (!ok) { unlink(tmp); return ODS_E_IO; }
	sync_dir(dir);
	return ODS_OK;
}

ods_err_t ods_record_write_user(const char* dir, const ods_user_t* u) {
	char* data;
	size_t len;
	ods_err_t e = ods_record_render_user(u, &data, &len);
	if (e) return e;
	e = write_file(dir, u->name, data, len);
	free(data);
	return e;
}

ods_err_t ods_record_write_group(const char* dir, const ods_group_t* g) {
	char* data;
	size_t len;
	ods_err_t e = ods_record_render_group(g, &data, &len);
	if (e) return e;
	e = write_file(dir, g->name, data, len);
	free(data);
	return e;
}

ods_err_t ods_record_remove(const char* dir, const char* name) {
	ods_err_t e = check_file_name(name);
	if (e) return e;
	char path[PATH_MAX];
	if (!join(path, sizeof(path), dir, "", name, ".plist")) return ODS_E_TOO_LONG;
	if (unlink(path) != 0) return errno == ENOENT ? ODS_E_NOT_FOUND : ODS_E_IO;
	sync_dir(dir);
	return ODS_OK;
}

static ods_err_t ensure_one_dir(const char* path) {
	if (mkdir(path, 0755) == 0) return ODS_OK;
	if (errno != EEXIST) return ODS_E_IO;
	struct stat st;
	if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return ODS_E_IO;
	return ODS_OK;
}

ods_err_t ods_record_ensure_dir(const char* dir) {
	if (dir == NULL || dir[0] == '\0') return ODS_E_INVALID_NAME;
	size_t len = strlen(dir);
	if (len >= PATH_MAX) return ODS_E_TOO_LONG;
	char buf[PATH_MAX];
	memcpy(buf, dir, len + 1);
	while (len > 1 && buf[len - 1] == '/') buf[--len] = '\0';
	for (char* p = buf + 1; *p; ++p) {
		if (*p != '/') continue;
		*p = '\0';
		ods_err_t e = ensure_one_dir(buf);
		*p = '/';
		if (e) return e;
	}
	return ensure_one_dir(buf);
}

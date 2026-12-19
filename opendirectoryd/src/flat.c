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

#include "flat.h"

#include "fsi_tokenize.h"

#include <stdlib.h>
#include <string.h>

void ods_flat_init(ods_flat_t* f) { memset(f, 0, sizeof(*f)); }

static void flat_free_indexes(ods_flat_t* f) {
	free(f->user_names);
	free(f->group_names);
	free(f->user_ids);
	free(f->group_ids);
	f->user_names = f->group_names = NULL;
	f->user_ids = f->group_ids = NULL;
	f->nuser_idx = f->ngroup_idx = 0;
}

static void flat_reset(ods_flat_t* f) {
	for (size_t i = 0; i < f->ngroups; ++i) free(f->groups[i].members);
	f->nusers = f->ngroups = f->malformed = 0;
	flat_free_indexes(f);
}

void ods_flat_clear(ods_flat_t* f) {
	flat_reset(f);
	f->failed = 0;
}

static ods_err_t flat_fail(ods_flat_t* f, ods_err_t e) {
	flat_reset(f);
	f->failed = 1;
	return e;
}

static void* flat_realloc(const ods_flat_t* f, void* p, size_t n) { return f->realloc_fn ? f->realloc_fn(p, n) : realloc(p, n); }

void ods_flat_free(ods_flat_t* f) {
	ods_flat_clear(f);
	free(f->users);
	free(f->groups);
	ods_flat_init(f);
}

static int cmp_name(const void* a, const void* b) { return strcmp(*(const char* const*)a, *(const char* const*)b); }
int ods_cmp_u32(const void* a, const void* b) {
	uint32_t x = *(const uint32_t*)a, y = *(const uint32_t*)b;
	return x < y ? -1 : x > y;
}

/* Sorted copies make every collision check a binary search. */
static ods_err_t flat_index(ods_flat_t* f) {
	flat_free_indexes(f);
	if (f->nusers) {
		f->user_names = flat_realloc(f, NULL, f->nusers * sizeof(*f->user_names));
		f->user_ids = flat_realloc(f, NULL, f->nusers * sizeof(*f->user_ids));
		if (!f->user_names || !f->user_ids) return ODS_E_NOMEM;
		f->nuser_idx = f->nusers;
		for (size_t i = 0; i < f->nusers; ++i) {
			f->user_names[i] = f->users[i].name;
			f->user_ids[i] = f->users[i].uid;
		}
		qsort(f->user_names, f->nusers, sizeof(*f->user_names), cmp_name);
		qsort(f->user_ids, f->nusers, sizeof(*f->user_ids), ods_cmp_u32);
	}
	if (f->ngroups) {
		f->group_names = flat_realloc(f, NULL, f->ngroups * sizeof(*f->group_names));
		f->group_ids = flat_realloc(f, NULL, f->ngroups * sizeof(*f->group_ids));
		if (!f->group_names || !f->group_ids) return ODS_E_NOMEM;
		f->ngroup_idx = f->ngroups;
		for (size_t i = 0; i < f->ngroups; ++i) {
			f->group_names[i] = f->groups[i].name;
			f->group_ids[i] = f->groups[i].gid;
		}
		qsort(f->group_names, f->ngroups, sizeof(*f->group_names), cmp_name);
		qsort(f->group_ids, f->ngroups, sizeof(*f->group_ids), ods_cmp_u32);
	}
	return ODS_OK;
}

bool ods_grow(void* (*re)(void*, size_t), void** arr, size_t* cap, size_t n, size_t elem, size_t max) {
	if (n >= max) return false;
	if (n < *cap) return true;
	size_t nc = *cap ? *cap * 2 : 16;
	void* p = re ? re(*arr, nc * elem) : realloc(*arr, nc * elem);
	if (!p) return false;
	*arr = p;
	*cap = nc;
	return true;
}

/* A name too long for any directory record is stored empty: its id still counts. */
static void flat_name(char* dst, const char* s) {
	size_t n = strlen(s);
	if (n >= ODS_NAME_SIZE) n = 0;
	memcpy(dst, s, n);
	dst[n] = '\0';
}

enum { LINE_OK = 1, LINE_BAD = 0, LINE_NOMEM = -1 };

/* Field handling follows Libinfo's file module: _fsi_tokenize, then atoi for ids,
 * so "-2", "+601" and " 602" are ids and "sp " is the name "sp". */
static int passwd_line(ods_flat_t* f, char* l) {
	int nt = 0;
	char** t = _fsi_tokenize(l, ":", 1, &nt);
	int r = LINE_BAD;
	/* _fsi_tokenize counts every token it meets but stores only those it could allocate for: a stored count
	 * below the counted one (or NULL with tokens counted) is an allocation failure, never a malformed line. */
	if (fsi_tokens_count(t) != (size_t)nt) {
		r = LINE_NOMEM;
	} else if (t && (nt == 7 || nt == 10)) {
		if (!ods_grow(f->realloc_fn, (void**)&f->users, &f->cap_users, f->nusers, sizeof(f->users[0]), ODS_FLAT_MAX)) {
			r = f->nusers >= ODS_FLAT_MAX ? LINE_BAD : LINE_NOMEM;
		} else {
			flat_name(f->users[f->nusers].name, t[0]);
			f->users[f->nusers++].uid = (uint32_t)atoi(t[2]);
			r = LINE_OK;
		}
	}
	fsi_tokens_free(t);
	return r;
}

static int group_line(ods_flat_t* f, char* l) {
	int nt = 0, nm = 0;
	char** t = _fsi_tokenize(l, ":", 1, &nt);
	char** m = NULL;
	int r = LINE_BAD;
	if (fsi_tokens_count(t) != (size_t)nt) { r = LINE_NOMEM; goto out; }
	if (!t || nt != 4) goto out;
	m = _fsi_tokenize(t[3], ",", 1, &nm);
	if (nm && (!m || fsi_tokens_count(m) != (size_t)nm)) { r = LINE_NOMEM; goto out; }
	if (!ods_grow(f->realloc_fn, (void**)&f->groups, &f->cap_groups, f->ngroups, sizeof(f->groups[0]), ODS_FLAT_MAX)) {
		r = f->ngroups >= ODS_FLAT_MAX ? LINE_BAD : LINE_NOMEM;
		goto out;
	}
	size_t total = 0, cnt = 0;
	for (int i = 0; i < nm; ++i)
		if (m[i][0]) { total += strlen(m[i]) + 1; ++cnt; }
	char* buf = flat_realloc(f, NULL, total + 1);
	if (!buf) { r = LINE_NOMEM; goto out; }
	char* p = buf;
	for (int i = 0; i < nm; ++i)
		if (m[i][0]) { size_t n = strlen(m[i]) + 1; memcpy(p, m[i], n); p += n; }
	*p = '\0';
	flat_name(f->groups[f->ngroups].name, t[0]);
	f->groups[f->ngroups].gid = (uint32_t)atoi(t[2]);
	f->groups[f->ngroups].members = buf;
	f->groups[f->ngroups++].nmembers = cnt;
	r = LINE_OK;
out:
	fsi_tokens_free(m);
	fsi_tokens_free(t);
	return r;
}

static int parse_line(ods_flat_t* f, const char* l, size_t n, int (*fn)(ods_flat_t*, char*)) {
	char buf[ODS_LINE_MAX + 1];
	size_t i = 0;
	while (i < n && (l[i] == ' ' || l[i] == '\t' || l[i] == '\r')) ++i;
	if (i == n || l[0] == '#') return LINE_OK;
	if (memchr(l, '\0', n)) return LINE_BAD;
	memcpy(buf, l, n);
	buf[n] = '\0';
	return fn(f, buf);
}

static ods_err_t parse_text(ods_flat_t* f, const char* text, size_t len, int (*fn)(ods_flat_t*, char*)) {
	if (f->failed) return ODS_E_UNAVAILABLE;
	size_t pos = 0;
	while (pos < len) {
		const char* nl = memchr(text + pos, '\n', len - pos);
		size_t n = nl ? (size_t)(nl - (text + pos)) : len - pos;
		const char* l = text + pos;
		pos += n + 1;
		/* Libinfo reads through fgets(4096): a longer line arrives as 4095-byte pieces, each its own line.
		 * Unlike _fsi_get_line, a last line without a newline is not chopped (deliberately more lenient). */
		do {
			size_t c = n > ODS_LINE_MAX ? ODS_LINE_MAX : n;
			int r = parse_line(f, l, c, fn);
			if (r == LINE_NOMEM) return flat_fail(f, ODS_E_NOMEM);
			if (r == LINE_BAD) ++f->malformed;
			l += c;
			n -= c;
		} while (n);
	}
	ods_err_t e = flat_index(f);
	return e ? flat_fail(f, e) : ODS_OK;
}

ods_err_t ods_flat_parse_passwd(ods_flat_t* f, const char* text, size_t len) { return parse_text(f, text, len, passwd_line); }
ods_err_t ods_flat_parse_group(ods_flat_t* f, const char* text, size_t len) { return parse_text(f, text, len, group_line); }

static bool flat_has_name(char* const* names, size_t n, const char* name) {
	return n && bsearch(&name, names, n, sizeof(*names), cmp_name);
}

static bool flat_has_id(const uint32_t* ids, size_t n, int32_t id) {
	uint32_t key = (uint32_t)id;
	return n && bsearch(&key, ids, n, sizeof(*ids), ods_cmp_u32);
}

bool ods_flat_has_user(const ods_flat_t* f, const char* name, int32_t uid) {
	return f->failed || flat_has_name(f->user_names, f->nuser_idx, name) || flat_has_id(f->user_ids, f->nuser_idx, uid);
}

bool ods_flat_has_group(const ods_flat_t* f, const char* name, int32_t gid) {
	return f->failed || flat_has_name(f->group_names, f->ngroup_idx, name) || flat_has_id(f->group_ids, f->ngroup_idx, gid);
}

bool ods_flat_has_uid(const ods_flat_t* f, int32_t uid) { return f->failed || flat_has_id(f->user_ids, f->nuser_idx, uid); }
bool ods_flat_has_gid(const ods_flat_t* f, int32_t gid) { return f->failed || flat_has_id(f->group_ids, f->ngroup_idx, gid); }

bool ods_flat_members_has(const char* members, size_t n, const char* name) {
	for (size_t i = 0; i < n; ++i, members += strlen(members) + 1)
		if (strcmp(members, name) == 0) return true;
	return false;
}

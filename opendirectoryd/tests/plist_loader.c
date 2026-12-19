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


#include "plist_loader.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static bool parse(const char* xml, parsed_t* d) {
	memset(d, 0, sizeof(*d));
	const char* p = xml;
	while ((p = strstr(p, "<key>"))) {
		p += 5;
		size_t k = d->n++;
		if (k >= 16 || !(d->key[k] = until(&p, "</key>")) || !(p = strstr(p, "<array"))) return false;
		if (!strncmp(p, "<array/>", 8)) { p += 8; continue; }
		p += 7;
		for (;;) {
			while (*p == '\n' || *p == '\t') ++p;
			if (!strncmp(p, "</array>", 8)) { p += 8; break; }
			if (strncmp(p, "<string>", 8)) return false;
			p += 8;
			char* v = until(&p, "</string>");
			if (!v) return false;
			d->val[k] = realloc(d->val[k], (d->nv[k] + 1) * sizeof(char*));
			d->val[k][d->nv[k]++] = v;
		}
	}
	return true;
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

ods_err_t test_plist_convert(const char* xml, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason) {
	parsed_t d;
	ods_err_t e = ODS_E_INVALID_FIELD;
	if (parse(xml, &d)) {
		ods_dsdict_t dict = {&d, rt_nkeys, rt_key, rt_nvalues, rt_value};
		e = is_group ? ods_dslocal_group(&dict, file_name, g, reason) : ods_dslocal_user(&dict, file_name, u, reason);
	} else {
		*reason = "not in the writer's layout";
	}
	parsed_free(&d);
	return e;
}

ods_err_t test_plist_load(const char* path, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason) {
	FILE* f = fopen(path, "r");
	if (!f) { *reason = "unreadable"; return ODS_E_INVALID_FIELD; }
	char* buf = calloc(1, ODS_DSLOCAL_FILE_MAX + 1);
	size_t n = buf ? fread(buf, 1, ODS_DSLOCAL_FILE_MAX, f) : 0;
	fclose(f);
	if (!buf) return ODS_E_NOMEM;
	buf[n] = '\0';
	ods_err_t e = test_plist_convert(buf, file_name, is_group, u, g, reason);
	free(buf);
	return e;
}

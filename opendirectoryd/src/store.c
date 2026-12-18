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

#define _POSIX_C_SOURCE 200809L // strnlen, strcasecmp under -std=c11
#include "store.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static ods_err_t check_text(const char* s, size_t size) {
	size_t n = strnlen(s, size);
	if (n == size) return ODS_E_TOO_LONG;
	if (strchr(s, '\n')) return ODS_E_INVALID_FIELD;
	return ODS_OK;
}

static ods_err_t check_name(const char* s) {
	size_t n = strnlen(s, ODS_NAME_SIZE);
	if (n == ODS_NAME_SIZE) return ODS_E_TOO_LONG;
	if (n == 0 || s[0] == '-' || strcmp(s, ".") == 0 || strcmp(s, "..") == 0) return ODS_E_INVALID_NAME;
	for (const char* p = s; *p; ++p)
		if ((unsigned char)*p <= ' ' || *p == 0x7f || *p == '/' || *p == ':' || *p == ',') return ODS_E_INVALID_NAME;
	return ODS_OK;
}

static ods_err_t check_uuid(const char* s) {
	if (strnlen(s, ODS_UUID_SIZE) != 36) return ODS_E_INVALID_FIELD;
	for (int i = 0; i < 36; ++i) {
		bool dash = i == 8 || i == 13 || i == 18 || i == 23;
		char c = s[i];
		bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
		if (dash ? c != '-' : !hex) return ODS_E_INVALID_FIELD;
	}
	return ODS_OK;
}

static ods_err_t check_user(const ods_user_t* u) {
	ods_err_t e;
	if ((e = check_name(u->name))) return e;
	if (u->uid < 0 || u->gid < 0) return ODS_E_INVALID_ID;
	if ((e = check_text(u->realname, sizeof(u->realname)))) return e;
	if ((e = check_text(u->home, sizeof(u->home)))) return e;
	if ((e = check_text(u->shell, sizeof(u->shell)))) return e;
	return check_uuid(u->uuid);
}

void ods_store_init(ods_store_t* s) { memset(s, 0, sizeof(*s)); }

void ods_store_free(ods_store_t* s) {
	free(s->users);
	ods_store_init(s);
}

/* skip is the record being replaced. */
static bool uuid_used(const ods_store_t* s, const char* uuid, const ods_user_t* skip) {
	for (size_t i = 0; i < s->nusers; ++i)
		if (&s->users[i] != skip && strcasecmp(s->users[i].uuid, uuid) == 0) return true;
	return false;
}

static ods_user_t* find_user(const ods_store_t* s, const char* name) {
	for (size_t i = 0; i < s->nusers; ++i)
		if (strcmp(s->users[i].name, name) == 0) return &s->users[i];
	return NULL;
}

static ods_err_t put_user(ods_store_t* s, const ods_user_t* u, bool replace) {
	ods_err_t e = check_user(u);
	if (e) return e;
	ods_user_t* old = find_user(s, u->name);
	if (replace ? old == NULL : old != NULL) return replace ? ODS_E_NOT_FOUND : ODS_E_DUPLICATE;
	for (size_t i = 0; i < s->nusers; ++i)
		if (&s->users[i] != old && s->users[i].uid == u->uid) return ODS_E_DUPLICATE;
	if (uuid_used(s, u->uuid, old)) return ODS_E_DUPLICATE;
	if (!old) {
		if (s->nusers >= ODS_RECORDS_MAX) return ODS_E_FULL;
		if (!ods_grow(NULL, (void**)&s->users, &s->cap_users, s->nusers, sizeof(*s->users), ODS_RECORDS_MAX)) return ODS_E_NOMEM;
		old = &s->users[s->nusers++];
	}
	*old = *u;
	return ODS_OK;
}

ods_err_t ods_store_add_user(ods_store_t* s, const ods_user_t* u) { return put_user(s, u, false); }
ods_err_t ods_store_replace_user(ods_store_t* s, const ods_user_t* u) { return put_user(s, u, true); }

ods_err_t ods_store_remove_user(ods_store_t* s, const char* name) {
	ods_user_t* u = find_user(s, name);
	if (!u) return ODS_E_NOT_FOUND;
	memmove(u, u + 1, (size_t)(s->users + s->nusers - (u + 1)) * sizeof(*u));
	--s->nusers;
	return ODS_OK;
}

#define LOOKUP(fn, kind, T, arg_t, match) \
	const T* fn(const ods_store_t* s, arg_t key) { \
		for (size_t i = 0; i < s->n##kind##s; ++i) { \
			const T* r = &s->kind##s[i]; \
			if (match) return r; \
		} \
		return NULL; \
	}

LOOKUP(ods_store_user_by_name, user, ods_user_t, const char*, strcmp(r->name, key) == 0)
LOOKUP(ods_store_user_by_uid, user, ods_user_t, int32_t, r->uid == key)
LOOKUP(ods_store_user_by_uuid, user, ods_user_t, const char*, strcasecmp(r->uuid, key) == 0)

const ods_user_t* ods_store_next_user(const ods_store_t* s, size_t* cursor) {
	while (*cursor < s->nusers) {
		const ods_user_t* u = &s->users[(*cursor)++];
		return u;
	}
	return NULL;
}
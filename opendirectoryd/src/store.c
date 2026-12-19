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
#define _POSIX_C_SOURCE 200809L // strnlen, strcasecmp under -std=c11
#endif
#include "store.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static ods_err_t check_text(const char* s, size_t size) {
	size_t n = strnlen(s, size);
	if (n == size) return ODS_E_TOO_LONG;
	for (const char* p = s; *p; ++p)
		if ((unsigned char)*p < ' ' || *p == 0x7f) return ODS_E_INVALID_FIELD; /* keeps XML 1.0 output well formed */
	return ODS_OK;
}

/* Lookup sanity: names that could never be a flat-file or directory account. Used for names that are only
 * searched for (group members, getgrouplist), so a flat-file account that already exists keeps resolving. */
static ods_err_t check_name(const char* s) {
	size_t n = strnlen(s, ODS_NAME_SIZE);
	if (n == ODS_NAME_SIZE) return ODS_E_TOO_LONG;
	if (n == 0 || s[0] == '-' || strcmp(s, ".") == 0 || strcmp(s, "..") == 0) return ODS_E_INVALID_NAME;
	for (const char* p = s; *p; ++p)
		if ((unsigned char)*p <= ' ' || *p == 0x7f || *p == '/' || *p == ':' || *p == ',') return ODS_E_INVALID_NAME;
	return ODS_OK;
}

/* The rule for creating a directory record, whose name is also its file name: a leading '.' is refused because
 * the loader ignores such files (DSLOCAL-FORMAT.md), and the temp name must fit a file name (ODS_RECORD_NAME_MAX). */
static ods_err_t check_record_name(const char* s) {
	ods_err_t e = check_name(s);
	if (e) return e;
	if (s[0] == '.') return ODS_E_INVALID_NAME;
	return strlen(s) > ODS_RECORD_NAME_MAX ? ODS_E_TOO_LONG : ODS_OK;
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
	if ((e = check_record_name(u->name))) return e;
	if (u->uid < 0 || u->gid < 0) return ODS_E_INVALID_ID;
	if ((e = check_text(u->realname, sizeof(u->realname)))) return e;
	if ((e = check_text(u->home, sizeof(u->home)))) return e;
	if ((e = check_text(u->shell, sizeof(u->shell)))) return e;
	return check_uuid(u->uuid);
}

static ods_err_t check_group(const ods_group_t* g) {
	ods_err_t e;
	if ((e = check_record_name(g->name))) return e;
	if (g->gid < 0) return ODS_E_INVALID_ID;
	if (g->nmembers > ODS_MEMBERS_MAX) return ODS_E_TOO_MANY_MEMBERS;
	if (g->nmembers && !g->members) return ODS_E_INVALID_FIELD;
	for (size_t i = 0; i < g->nmembers; ++i) {
		if ((e = check_name(g->members[i]))) return e;
		for (size_t j = 0; j < i; ++j)
			if (strcmp(g->members[i], g->members[j]) == 0) return ODS_E_DUPLICATE;
	}
	return check_uuid(g->uuid);
}

void ods_store_init(ods_store_t* s) { memset(s, 0, sizeof(*s)); }

void ods_store_free(ods_store_t* s) {
	for (size_t i = 0; i < s->ngroups; ++i) free(s->groups[i].members);
	free(s->users);
	free(s->groups);
	ods_store_init(s);
}

void ods_store_set_flat(ods_store_t* s, const ods_flat_t* f) { s->flat = f; }

static bool user_hidden(const ods_store_t* s, const ods_user_t* u) { return s->flat && ods_flat_has_user(s->flat, u->name, u->uid); }
static bool group_hidden(const ods_store_t* s, const ods_group_t* g) { return s->flat && ods_flat_has_group(s->flat, g->name, g->gid); }

/* A uuid identifies one record across both kinds; skip_* is the record being replaced. */
static bool uuid_used(const ods_store_t* s, const char* uuid, const ods_user_t* skip_u, const ods_group_t* skip_g) {
	for (size_t i = 0; i < s->nusers; ++i)
		if (&s->users[i] != skip_u && strcasecmp(s->users[i].uuid, uuid) == 0) return true;
	for (size_t i = 0; i < s->ngroups; ++i)
		if (&s->groups[i] != skip_g && strcasecmp(s->groups[i].uuid, uuid) == 0) return true;
	return false;
}

static ods_user_t* find_user(const ods_store_t* s, const char* name) {
	for (size_t i = 0; i < s->nusers; ++i)
		if (strcmp(s->users[i].name, name) == 0) return &s->users[i];
	return NULL;
}

static ods_group_t* find_group(const ods_store_t* s, const char* name) {
	for (size_t i = 0; i < s->ngroups; ++i)
		if (strcmp(s->groups[i].name, name) == 0) return &s->groups[i];
	return NULL;
}

static ods_err_t flat_ready(const ods_store_t* s) { return s->flat && s->flat->failed ? ODS_E_UNAVAILABLE : ODS_OK; }

static ods_err_t put_user(ods_store_t* s, const ods_user_t* u, bool replace, bool shadowed) {
	ods_err_t e = flat_ready(s);
	if (e) return e;
	if ((e = check_user(u))) return e;
	ods_user_t* old = find_user(s, u->name);
	if (replace ? old == NULL : old != NULL) return replace ? ODS_E_NOT_FOUND : ODS_E_DUPLICATE;
	if (!shadowed && user_hidden(s, u)) return ODS_E_COLLISION;
	for (size_t i = 0; i < s->nusers; ++i)
		if (&s->users[i] != old && s->users[i].uid == u->uid) return ODS_E_DUPLICATE;
	if (uuid_used(s, u->uuid, old, NULL)) return ODS_E_DUPLICATE;
	if (!old) {
		if (s->nusers >= ODS_RECORDS_MAX) return ODS_E_FULL;
		if (!ods_grow(NULL, (void**)&s->users, &s->cap_users, s->nusers, sizeof(*s->users), ODS_RECORDS_MAX)) return ODS_E_NOMEM;
		old = &s->users[s->nusers++];
	}
	*old = *u;
	return ODS_OK;
}

static ods_err_t put_group(ods_store_t* s, const ods_group_t* g, bool replace, bool shadowed) {
	ods_err_t e = flat_ready(s);
	if (e) return e;
	if ((e = check_group(g))) return e;
	ods_group_t* old = find_group(s, g->name);
	if (replace ? old == NULL : old != NULL) return replace ? ODS_E_NOT_FOUND : ODS_E_DUPLICATE;
	if (!shadowed && group_hidden(s, g)) return ODS_E_COLLISION;
	for (size_t i = 0; i < s->ngroups; ++i)
		if (&s->groups[i] != old && s->groups[i].gid == g->gid) return ODS_E_DUPLICATE;
	if (uuid_used(s, g->uuid, NULL, old)) return ODS_E_DUPLICATE;
	char (*m)[ODS_NAME_SIZE] = NULL;
	if (g->nmembers) {
		m = malloc(g->nmembers * sizeof(*m));
		if (!m) return ODS_E_NOMEM;
		memcpy(m, g->members, g->nmembers * sizeof(*m));
	}
	if (!old) {
		if (s->ngroups >= ODS_RECORDS_MAX) { free(m); return ODS_E_FULL; }
		if (!ods_grow(NULL, (void**)&s->groups, &s->cap_groups, s->ngroups, sizeof(*s->groups), ODS_RECORDS_MAX)) { free(m); return ODS_E_NOMEM; }
		old = &s->groups[s->ngroups++];
	} else {
		free(old->members);
	}
	*old = *g;
	old->members = m;
	return ODS_OK;
}

ods_err_t ods_store_add_user(ods_store_t* s, const ods_user_t* u) { return put_user(s, u, false, false); }
ods_err_t ods_store_replace_user(ods_store_t* s, const ods_user_t* u) { return put_user(s, u, true, false); }
ods_err_t ods_store_add_group(ods_store_t* s, const ods_group_t* g) { return put_group(s, g, false, false); }
ods_err_t ods_store_replace_group(ods_store_t* s, const ods_group_t* g) { return put_group(s, g, true, false); }
ods_err_t ods_store_add_shadowed_user(ods_store_t* s, const ods_user_t* u) { return put_user(s, u, false, true); }
ods_err_t ods_store_add_shadowed_group(ods_store_t* s, const ods_group_t* g) { return put_group(s, g, false, true); }

bool ods_store_has_user(const ods_store_t* s, const char* name) { return find_user(s, name) != NULL; }
bool ods_store_has_group(const ods_store_t* s, const char* name) { return find_group(s, name) != NULL; }

ods_err_t ods_store_remove_user(ods_store_t* s, const char* name) {
	ods_err_t e = flat_ready(s);
	if (e) return e;
	ods_user_t* u = find_user(s, name);
	if (!u) return ODS_E_NOT_FOUND;
	memmove(u, u + 1, (size_t)(s->users + s->nusers - (u + 1)) * sizeof(*u));
	--s->nusers;
	return ODS_OK;
}

ods_err_t ods_store_remove_group(ods_store_t* s, const char* name) {
	ods_err_t e = flat_ready(s);
	if (e) return e;
	ods_group_t* g = find_group(s, name);
	if (!g) return ODS_E_NOT_FOUND;
	free(g->members);
	memmove(g, g + 1, (size_t)(s->groups + s->ngroups - (g + 1)) * sizeof(*g));
	--s->ngroups;
	return ODS_OK;
}

ods_err_t ods_store_next_free_id(const ods_store_t* s, ods_id_kind_t kind, int32_t min, int32_t* out) {
	ods_err_t e = flat_ready(s);
	if (e) return e;
	if (min < 0) return ODS_E_INVALID_ID;
	size_t n = kind == ODS_ID_UID ? s->nusers : s->ngroups;
	for (int64_t id = min; id <= INT32_MAX; ++id) {
		bool used = s->flat && (kind == ODS_ID_UID ? ods_flat_has_uid(s->flat, (int32_t)id) : ods_flat_has_gid(s->flat, (int32_t)id));
		/* Hidden records count: they still own their id and file. */
		for (size_t i = 0; i < n && !used; ++i)
			used = (kind == ODS_ID_UID ? s->users[i].uid : s->groups[i].gid) == id;
		if (!used) {
			*out = (int32_t)id;
			return ODS_OK;
		}
	}
	return ODS_E_FULL;
}

#define LOOKUP(fn, kind, T, arg_t, match) \
	const T* fn(const ods_store_t* s, arg_t key) { \
		for (size_t i = 0; i < s->n##kind##s; ++i) { \
			const T* r = &s->kind##s[i]; \
			if (match && !kind##_hidden(s, r)) return r; \
		} \
		return NULL; \
	}

LOOKUP(ods_store_user_by_name, user, ods_user_t, const char*, strcmp(r->name, key) == 0)
LOOKUP(ods_store_user_by_uid, user, ods_user_t, int32_t, r->uid == key)
LOOKUP(ods_store_user_by_uuid, user, ods_user_t, const char*, strcasecmp(r->uuid, key) == 0)
LOOKUP(ods_store_group_by_name, group, ods_group_t, const char*, strcmp(r->name, key) == 0)
LOOKUP(ods_store_group_by_gid, group, ods_group_t, int32_t, r->gid == key)
LOOKUP(ods_store_group_by_uuid, group, ods_group_t, const char*, strcasecmp(r->uuid, key) == 0)

const ods_user_t* ods_store_next_user(const ods_store_t* s, size_t* cursor) {
	while (*cursor < s->nusers) {
		const ods_user_t* u = &s->users[(*cursor)++];
		if (!user_hidden(s, u)) return u;
	}
	return NULL;
}

const ods_group_t* ods_store_next_group(const ods_store_t* s, size_t* cursor) {
	while (*cursor < s->ngroups) {
		const ods_group_t* g = &s->groups[(*cursor)++];
		if (!group_hidden(s, g)) return g;
	}
	return NULL;
}

ods_err_t ods_store_grouplist(const ods_store_t* s, const char* user, const uint32_t* base, int32_t* out, size_t cap, size_t* count) {
	ods_err_t e = flat_ready(s);
	if (e) return e;
	if ((e = check_name(user))) return e;
	/* Sized by the data, never by the caller's capacity. */
	size_t max = 1 + s->ngroups + (s->flat ? s->flat->ngroups : 0);
	uint32_t* all = malloc(max * sizeof(*all));
	if (!all) return ODS_E_NOMEM;
	size_t head = base ? 1 : 0, n = head;
	if (base) all[0] = *base;
	for (size_t i = 0; i < s->ngroups; ++i) {
		const ods_group_t* g = &s->groups[i];
		if (group_hidden(s, g)) continue;
		for (size_t j = 0; j < g->nmembers; ++j)
			if (strcmp(g->members[j], user) == 0) { all[n++] = (uint32_t)g->gid; break; }
	}
	for (size_t i = 0; s->flat && i < s->flat->ngroups; ++i)
		if (ods_flat_members_has(s->flat->groups[i].members, s->flat->groups[i].nmembers, user)) all[n++] = s->flat->groups[i].gid;
	/* The base (if any) first, then the rest sorted without duplicates. */
	qsort(all + head, n - head, sizeof(*all), ods_cmp_u32);
	size_t w = head;
	for (size_t i = head; i < n; ++i)
		if ((!base || all[i] != all[0]) && (w == head || all[i] != all[w - 1])) all[w++] = all[i];
	for (size_t i = 0; i < w && i < cap; ++i) out[i] = (int32_t)all[i];
	*count = w;
	free(all);
	return ODS_OK;
}

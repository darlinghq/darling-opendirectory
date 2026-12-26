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
#define _POSIX_C_SOURCE 200809L // O_CLOEXEC under -std=c11
#endif
#include "api.h"

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dslocal.h"
#include "record_write.h"

bool ods_api_authorized(uid_t euid) { return euid == 0; }

ods_api_status_t ods_api_status_of(ods_err_t e) {
	switch (e) {
		case ODS_OK: return ODS_API_OK;
		case ODS_E_DUPLICATE:
		case ODS_E_COLLISION: return ODS_API_ALREADY_EXISTS;
		case ODS_E_INVALID_NAME:
		case ODS_E_INVALID_ID:
		case ODS_E_INVALID_FIELD:
		case ODS_E_TOO_LONG:
		case ODS_E_TOO_MANY_MEMBERS: return ODS_API_VALUE_SCHEMA;
		case ODS_E_NOT_FOUND: return ODS_API_NO_LONGER_EXISTS;
		case ODS_E_UNAVAILABLE: return ODS_API_DAEMON;
		case ODS_E_FULL:
		case ODS_E_NOMEM:
		case ODS_E_IO: return ODS_API_PLUGIN;
	}
	return ODS_API_PLUGIN; /* an error this table does not know is the daemon's fault, not the caller's */
}

ods_err_t ods_api_uuid_v4_from(char out[ODS_UUID_SIZE], ssize_t (*rd)(int, void*, size_t)) {
	unsigned char b[16];
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd < 0) return ODS_E_IO;
	size_t got = 0;
	while (got < sizeof(b)) {
		ssize_t r = rd(fd, b + got, sizeof(b) - got);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) break;
		got += (size_t)r;
	}
	close(fd);
	if (got != sizeof(b)) return ODS_E_IO;
	b[6] = (unsigned char)((b[6] & 0x0f) | 0x40);
	b[8] = (unsigned char)((b[8] & 0x3f) | 0x80);
	snprintf(out, ODS_UUID_SIZE, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1], b[2], b[3], b[4],
	         b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
	return ODS_OK;
}

ods_err_t ods_api_uuid_v4(char out[ODS_UUID_SIZE]) { return ods_api_uuid_v4_from(out, read); }

void ods_api_env_init(ods_api_env_t* env, const char* users_dir, const char* groups_dir) {
	env->users_dir = users_dir;
	env->groups_dir = groups_dir;
	env->write_user = ods_record_write_user;
	env->write_group = ods_record_write_group;
	env->remove_record = ods_record_remove;
	env->new_uuid = ods_api_uuid_v4;
}

void ods_api_result_free(ods_api_result_t* r) {
	free(r->group.members);
	r->group.members = NULL;
}

static void fail(ods_api_result_t* r, ods_api_status_t status, const char* info) {
	r->status = status;
	r->info = info;
}

static void fail_err(ods_api_result_t* r, ods_err_t e, const char* info) { fail(r, ods_api_status_of(e), info); }

/* Reloads the world; a failure leaves it failed closed (world.h), reported as a plugin error. */
static bool refresh(ods_world_t* w, ods_api_result_t* r) {
	bool changed = false;
	ods_err_t e = ods_world_refresh(w, &changed);
	if (changed) r->changed = true;
	if (e) fail_err(r, e, "reloading the directory failed");
	return e == ODS_OK;
}

/* Copies the stored record of this name into the result; false when there is none (the file was not loaded back). */
static bool fetch(ods_world_t* w, ods_rec_kind_t kind, const char* name, bool written, ods_api_result_t* r) {
	if (kind == ODS_REC_USER) {
		const ods_user_t* u = ods_store_user_by_name(&w->store, name);
		if (u) r->user = *u;
		return u != NULL;
	}
	const ods_group_t* g = ods_store_group_by_name(&w->store, name);
	if (!g) return false;
	r->group = *g;
	r->group.members = NULL;
	if (g->nmembers) {
		r->group.members = malloc(g->nmembers * sizeof(*g->members));
		if (!r->group.members) {
			r->group.nmembers = 0;
			fail(r, ODS_API_PLUGIN, written ? "out of memory copying the record; the record file was written, read it back before retrying"
			                                : "out of memory copying the record");
			return true;
		}
		memcpy(r->group.members, g->members, g->nmembers * sizeof(*g->members));
	}
	return true;
}

void ods_api_create_record(const ods_api_env_t* env, ods_world_t* w, uid_t euid, ods_rec_kind_t kind, const char* name, ods_api_result_t* r) {
	memset(r, 0, sizeof(*r));
	if (!ods_api_authorized(euid)) { fail(r, ODS_API_PERMISSION, "only root may change records"); return; }
	if (kind != ODS_REC_USER && kind != ODS_REC_GROUP) { fail(r, ODS_API_INVALID_TYPE, "only users and groups can be created"); return; }
	if (!refresh(w, r)) return;

	ods_err_t e;
	char uuid[ODS_UUID_SIZE];
	if ((e = env->new_uuid(uuid))) { fail_err(r, e, "no random source for GeneratedUID"); return; }
	int32_t id;
	if ((e = ods_store_next_free_id(&w->store, kind == ODS_REC_USER ? ODS_ID_UID : ODS_ID_GID, ODS_API_FIRST_ID, &id))) { fail_err(r, e, "no free id"); return; }
	if (kind == ODS_REC_USER) {
		ods_user_t u;
		memset(&u, 0, sizeof(u));
		snprintf(u.name, sizeof(u.name), "%s", name);
		u.uid = id;
		u.gid = ODS_API_DEFAULT_GID;
		snprintf(u.home, sizeof(u.home), "%s", ODS_API_DEFAULT_HOME);
		snprintf(u.shell, sizeof(u.shell), "%s", ODS_API_DEFAULT_SHELL);
		snprintf(u.uuid, sizeof(u.uuid), "%s", uuid);
		if ((e = ods_store_add_user(&w->store, &u))) { fail_err(r, e, "the record was refused"); return; }
		if ((e = env->write_user(env->users_dir, &u))) {
			ods_store_remove_user(&w->store, name);
			fail_err(r, e, "the record file could not be written");
			return;
		}
	} else {
		ods_group_t g;
		memset(&g, 0, sizeof(g));
		snprintf(g.name, sizeof(g.name), "%s", name);
		g.gid = id;
		snprintf(g.uuid, sizeof(g.uuid), "%s", uuid);
		if ((e = ods_store_add_group(&w->store, &g))) { fail_err(r, e, "the record was refused"); return; }
		if ((e = env->write_group(env->groups_dir, &g))) {
			ods_store_remove_group(&w->store, name);
			fail_err(r, e, "the record file could not be written");
			return;
		}
	}
	/* The reload makes the in-memory state the on-disk state. If it fails the file stays (the outcome is unknown). */
	if (!refresh(w, r)) {
		r->info = "reloading the directory failed; the record file was written, read it back before retrying";
		return;
	}
	if (fetch(w, kind, name, true, r)) return;
	/* Not visible after the reload (refused by the loader, or a flat account took the name): take the file back out. */
	ods_err_t e2 = env->remove_record(kind == ODS_REC_USER ? env->users_dir : env->groups_dir, name);
	bool changed = false;
	ods_world_refresh(w, &changed);
	if (changed) r->changed = true;
	fail(r, ODS_API_PLUGIN, e2 == ODS_OK ? "the written record was not loaded back; its file was removed"
	                                     : "the written record was not loaded back and its file could not be removed");
}

void ods_api_delete_record(const ods_api_env_t* env, ods_world_t* w, uid_t euid, ods_rec_kind_t kind, const char* name, ods_api_result_t* r) {
	memset(r, 0, sizeof(*r));
	if (!ods_api_authorized(euid)) { fail(r, ODS_API_PERMISSION, "only root may change records"); return; }
	if (kind != ODS_REC_USER && kind != ODS_REC_GROUP) { fail(r, ODS_API_INVALID_TYPE, "only users and groups can be deleted"); return; }
	if (!refresh(w, r)) return;
	bool user = kind == ODS_REC_USER;
	if (!(user ? ods_store_has_user(&w->store, name) : ods_store_has_group(&w->store, name))) {
		fail(r, ODS_API_NO_LONGER_EXISTS, "not a directory record");
		return;
	}
	/* The file goes first, so a failure leaves the store untouched; a file that is already gone is the goal reached. */
	ods_err_t e = env->remove_record(user ? env->users_dir : env->groups_dir, name);
	if (e != ODS_OK && e != ODS_E_NOT_FOUND) { fail_err(r, e, "the record file could not be removed"); return; }
	if (!refresh(w, r)) return;
	if (user ? ods_store_has_user(&w->store, name) : ods_store_has_group(&w->store, name)) fail(r, ODS_API_PLUGIN, "the record is still present after its file was removed");
}

/* The attributes a change may touch. */
typedef enum { F_TEXT, F_ID, F_PASSWORD, F_NAME, F_MEMBERS } attr_type_t;
typedef struct {
	const char* key;
	ods_rec_kind_t kind;
	attr_type_t type;
	size_t offset, size; /* of the field in the record: a char array, or an int32 for F_ID */
	bool optional; /* may be empty */
} attr_t;

#define USER_ATTR(key, type, field, optional) {key, ODS_REC_USER, type, offsetof(ods_user_t, field), sizeof(((ods_user_t*)0)->field), optional}
#define GROUP_ATTR(key, type, field, optional) {key, ODS_REC_GROUP, type, offsetof(ods_group_t, field), sizeof(((ods_group_t*)0)->field), optional}
static const attr_t attrs[] = {
	GROUP_ATTR(K_NAME, F_NAME, name, false),
	GROUP_ATTR(K_GID, F_ID, gid, false),
	GROUP_ATTR(K_UUID, F_TEXT, uuid, false),
	GROUP_ATTR(K_MEMBERS, F_MEMBERS, members, true),
	{K_PASSWORD, ODS_REC_GROUP, F_PASSWORD, 0, 0, true},
	USER_ATTR(K_NAME, F_NAME, name, false),
	USER_ATTR(K_UID, F_ID, uid, false),
	USER_ATTR(K_GID, F_ID, gid, false),
	USER_ATTR(K_UUID, F_TEXT, uuid, false), /* the store checks the format */
	USER_ATTR(K_REALNAME, F_TEXT, realname, true),
	USER_ATTR(K_HOME, F_TEXT, home, false),
	USER_ATTR(K_SHELL, F_TEXT, shell, false),
	{K_PASSWORD, ODS_REC_USER, F_PASSWORD, 0, 0, true},
};

static const attr_t* find_attr(ods_rec_kind_t kind, const char* key) {
	for (size_t i = 0; i < sizeof(attrs) / sizeof(*attrs); ++i)
		if (attrs[i].kind == kind && strcmp(attrs[i].key, key) == 0) return &attrs[i];
	return NULL;
}

/* GroupMembership: a list of user names (not required to exist, as the prefix user lives in the flat files). The
 * record's members array has room for ODS_MEMBERS_MAX names. Duplicates in a Set are refused by the store. */
static ods_api_status_t apply_members(ods_group_t* g, ods_attr_op_t op, const char* const* v, size_t n, const char** info) {
	for (size_t i = 0; i < n; ++i)
		if (strnlen(v[i], ODS_NAME_SIZE) == ODS_NAME_SIZE) { *info = "a member name is too long"; return ODS_API_VALUE_SCHEMA; }
	if (op == ODS_ATTR_SET) {
		if (n > ODS_MEMBERS_MAX) { *info = "too many members"; return ODS_API_VALUE_SCHEMA; }
		for (size_t i = 0; i < n; ++i)
			for (size_t j = 0; j < i; ++j)
				if (strcmp(v[i], v[j]) == 0) { *info = "the member list names the same user twice"; return ODS_API_VALUE_SCHEMA; }
		for (size_t i = 0; i < n; ++i) memcpy(g->members[i], v[i], strlen(v[i]) + 1);
		g->nmembers = n;
		return ODS_API_OK;
	}
	if (n != 1) { *info = "exactly one member is added or removed at a time"; return ODS_API_VALUE_SCHEMA; }
	size_t at = 0;
	while (at < g->nmembers && strcmp(g->members[at], v[0]) != 0) ++at;
	if (op == ODS_ATTR_ADD) {
		if (at < g->nmembers) { *info = "already a member"; return ODS_API_VALUE_SCHEMA; }
		if (g->nmembers >= ODS_MEMBERS_MAX) { *info = "too many members"; return ODS_API_VALUE_SCHEMA; }
		memcpy(g->members[g->nmembers++], v[0], strlen(v[0]) + 1);
		return ODS_API_OK;
	}
	if (g->nmembers == 0) return ODS_API_OK; /* nothing set, nothing to remove */
	if (at == g->nmembers) { *info = "not a member"; return ODS_API_VALUE_NOT_FOUND; }
	memmove(g->members[at], g->members[at + 1], (g->nmembers - at - 1) * sizeof(*g->members));
	--g->nmembers;
	return ODS_API_OK;
}

/* Applies one operation to a copy of the record; *info explains a refusal. */
static ods_api_status_t apply(const attr_t* a, void* rec, ods_attr_op_t op, const char* const* v, size_t n, const char** info) {
	if (!a) return ODS_API_OK; /* deleting or removing from an attribute that is not there */
	char* field = (char*)rec + a->offset;
	if (a->type == F_MEMBERS) return apply_members(rec, op, v, n, info);
	if (a->type == F_ID) {
		/* The same rules on the id's decimal text, converted back afterwards. */
		attr_t as_text = *a;
		char text[16];
		snprintf(text, sizeof(text), "%d", *(int32_t*)field);
		as_text.type = F_TEXT;
		as_text.size = sizeof(text);
		as_text.offset = 0;
		ods_api_status_t st = apply(&as_text, text, op, v, n, info);
		if (st != ODS_API_OK) return st;
		if (!ods_dslocal_parse_id(text, (int32_t*)field)) { *info = "the value is not a decimal id"; return ODS_API_VALUE_SCHEMA; }
		return ODS_API_OK;
	}
	if (a->type == F_PASSWORD) {
		if (op == ODS_ATTR_REMOVE || (op == ODS_ATTR_SET && n == 0)) return ODS_API_OK;
		if (n == 1 && strcmp(v[0], "*") == 0) return ODS_API_OK;
		*info = "only \"*\" is accepted as a password";
		return ODS_API_VALUE_SCHEMA;
	}
	if (op == ODS_ATTR_SET && n == 0) {
		if (!a->optional) { *info = "a required attribute cannot be empty"; return ODS_API_VALUE_SCHEMA; }
		field[0] = '\0';
		return ODS_API_OK;
	}
	if (n != 1) { *info = "the attribute takes exactly one value"; return ODS_API_VALUE_SCHEMA; }
	if (op == ODS_ATTR_REMOVE) {
		if (a->optional && !field[0]) return ODS_API_OK; /* nothing set, nothing to remove */
		if (strcmp(field, v[0]) != 0) { *info = "the record does not have that value"; return ODS_API_VALUE_NOT_FOUND; }
		if (!a->optional) { *info = "a required attribute cannot be emptied"; return ODS_API_VALUE_SCHEMA; }
		field[0] = '\0';
		return ODS_API_OK;
	}
	if (!a->optional && !v[0][0]) { *info = "a required attribute cannot be empty"; return ODS_API_VALUE_SCHEMA; }
	if (a->type == F_NAME) {
		if (strcmp(field, v[0]) == 0) return ODS_API_OK;
		*info = "a record cannot be renamed";
		return ODS_API_PERMISSION;
	}
	if (op == ODS_ATTR_ADD && field[0]) { *info = "the attribute already has a value"; return ODS_API_VALUE_SCHEMA; }
	if (strnlen(v[0], a->size) == a->size) { *info = "the value is too long"; return ODS_API_VALUE_SCHEMA; }
	memcpy(field, v[0], strlen(v[0]) + 1);
	return ODS_API_OK;
}

/* Reloads after a changed record file and returns the record; the file stays when the reload fails (outcome unknown). */
static void finish_change(ods_world_t* w, ods_rec_kind_t kind, const char* name, ods_api_result_t* r) {
	if (!refresh(w, r)) { r->info = "reloading the directory failed; the record file was written, read it back before retrying"; return; }
	if (!fetch(w, kind, name, true, r)) fail(r, ODS_API_PLUGIN, "the changed record was not loaded back");
}

static void store_refused(ods_api_result_t* r, ods_err_t e) {
	if (e == ODS_E_DUPLICATE || e == ODS_E_COLLISION) fail(r, ODS_API_VALUE_SCHEMA, "the value is already used by another record or an account");
	else fail_err(r, e, "the record would be invalid");
}

static void change_user(const ods_api_env_t* env, ods_world_t* w, const char* name, const attr_t* a, ods_attr_op_t op, const char* const* v, size_t n, ods_api_result_t* r) {
	const ods_user_t* stored = ods_store_user_by_name(&w->store, name);
	if (!stored) { fail(r, ODS_API_NO_LONGER_EXISTS, "not a directory record"); return; }
	ods_user_t before, after;
	memcpy(&before, stored, sizeof(before));
	memcpy(&after, stored, sizeof(after));
	const char* info = NULL;
	ods_api_status_t st = apply(a, &after, op, v, n, &info);
	if (st != ODS_API_OK) { fail(r, st, info); return; }
	if (memcmp(&before, &after, sizeof(before)) != 0) {
		ods_err_t e = ods_store_replace_user(&w->store, &after);
		if (e) { store_refused(r, e); return; }
		if ((e = env->write_user(env->users_dir, &after))) {
			ods_store_replace_user(&w->store, &before);
			fail_err(r, e, "the record file could not be written");
			return;
		}
	} else if (fetch(w, ODS_REC_USER, name, false, r)) {
		return;
	}
	finish_change(w, ODS_REC_USER, name, r);
}

static void change_group(const ods_api_env_t* env, ods_world_t* w, const char* name, const attr_t* a, ods_attr_op_t op, const char* const* v, size_t n, ods_api_result_t* r) {
	const ods_group_t* stored = ods_store_group_by_name(&w->store, name);
	if (!stored) { fail(r, ODS_API_NO_LONGER_EXISTS, "not a directory record"); return; }
	/* Both copies own a members array with room for the maximum, so the store's own array is never touched. */
	ods_group_t before = *stored, after = *stored;
	before.members = calloc(ODS_MEMBERS_MAX, sizeof(*before.members));
	after.members = calloc(ODS_MEMBERS_MAX, sizeof(*after.members));
	if (!before.members || !after.members) { fail(r, ODS_API_PLUGIN, "out of memory"); goto done; }
	if (stored->nmembers) {
		memcpy(before.members, stored->members, stored->nmembers * sizeof(*before.members));
		memcpy(after.members, stored->members, stored->nmembers * sizeof(*after.members));
	}
	const char* info = NULL;
	ods_api_status_t st = apply(a, &after, op, v, n, &info);
	if (st != ODS_API_OK) { fail(r, st, info); goto done; }
	bool same = strcmp(before.name, after.name) == 0 && before.gid == after.gid && strcmp(before.uuid, after.uuid) == 0 &&
	            before.nmembers == after.nmembers && memcmp(before.members, after.members, before.nmembers * sizeof(*before.members)) == 0;
	if (same && fetch(w, ODS_REC_GROUP, name, false, r)) goto done;
	ods_err_t e = ods_store_replace_group(&w->store, &after);
	if (e) { store_refused(r, e); goto done; }
	if ((e = env->write_group(env->groups_dir, &after))) {
		if (ods_store_replace_group(&w->store, &before) != ODS_OK) {
			w->loaded = false;
			memset(w->sig, 0, sizeof(w->sig));
		}
		fail_err(r, e, "the record file could not be written");
		goto done;
	}
	finish_change(w, ODS_REC_GROUP, name, r);
done:
	free(before.members);
	free(after.members);
}

void ods_api_change_attribute(const ods_api_env_t* env, ods_world_t* w, uid_t euid, ods_rec_kind_t kind, const char* name, ods_attr_op_t op,
                              const char* attr, const char* const* values, size_t nvalues, ods_api_result_t* r) {
	memset(r, 0, sizeof(*r));
	if (!ods_api_authorized(euid)) { fail(r, ODS_API_PERMISSION, "only root may change records"); return; }
	if (kind != ODS_REC_USER && kind != ODS_REC_GROUP) { fail(r, ODS_API_INVALID_TYPE, "only users and groups can be changed"); return; }
	if (!refresh(w, r)) return;
	const attr_t* a = find_attr(kind, attr);
	if (!a && op != ODS_ATTR_REMOVE && !(op == ODS_ATTR_SET && nvalues == 0)) {
		/* the record must exist for this to be an attribute problem */
		bool held = kind == ODS_REC_USER ? ods_store_user_by_name(&w->store, name) != NULL : ods_store_group_by_name(&w->store, name) != NULL;
		if (held) fail(r, ODS_API_UNKNOWN_ATTRIBUTE, "the attribute is not supported");
		else fail(r, ODS_API_NO_LONGER_EXISTS, "not a directory record");
		return;
	}
	if (kind == ODS_REC_USER) change_user(env, w, name, a, op, values, nvalues, r);
	else change_group(env, w, name, a, op, values, nvalues, r);
}

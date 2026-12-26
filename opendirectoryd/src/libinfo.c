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

#include "libinfo.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <opendirectory/odipc.h>

static xpc_object_t not_found(void) {
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	if (r) xpc_dictionary_set_int64(r, OD_RPC_ERROR, ENOENT);
	return r;
}

static xpc_object_t ok_reply(void) {
	xpc_object_t r = xpc_dictionary_create(NULL, NULL, 0);
	if (r) xpc_dictionary_set_int64(r, OD_RPC_ERROR, 0);
	return r;
}

/* Request keys are read only when the value has the type ds_module.c sends. */
static const char* req_string(xpc_object_t req, const char* key) {
	xpc_object_t v = xpc_dictionary_get_value(req, key);
	return v && xpc_get_type(v) == XPC_TYPE_STRING ? xpc_string_get_string_ptr(v) : NULL;
}

static int req_int64(xpc_object_t req, const char* key, int64_t* out) {
	xpc_object_t v = xpc_dictionary_get_value(req, key);
	if (!v || xpc_get_type(v) != XPC_TYPE_INT64) return 0;
	*out = xpc_int64_get_value(v);
	return 1;
}

/* An id as Libinfo sends it: an id_t widened to int64. Store ids are 0..INT32_MAX, so nothing else can match. */
static int req_id(xpc_object_t req, const char* key, int32_t* out) {
	int64_t v;
	if (!req_int64(req, key, &v) || v < 0 || v > INT32_MAX) return 0;
	*out = (int32_t)v;
	return 1;
}

static int req_uuid(xpc_object_t req, const char* key, char out[ODS_UUID_SIZE]) {
	xpc_object_t v = xpc_dictionary_get_value(req, key);
	if (!v || xpc_get_type(v) != XPC_TYPE_UUID) return 0;
	const uint8_t* b = xpc_uuid_get_bytes(v);
	if (!b) return 0;
	snprintf(out, ODS_UUID_SIZE, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
	return 1;
}

/* Ids go out as int64 of the uint32 value; the decoder takes (uint32_t)int64. */
static int set_user(xpc_object_t d, const ods_user_t* u) {
	xpc_dictionary_set_string(d, "pw_name", u->name);
	xpc_dictionary_set_string(d, "pw_passwd", "*"); /* a hash is never served; "*" as in the flat passwd file (darling.c:2709) */
	xpc_dictionary_set_int64(d, "pw_uid", (int64_t)(uint32_t)u->uid);
	xpc_dictionary_set_int64(d, "pw_gid", (int64_t)(uint32_t)u->gid);
	xpc_dictionary_set_string(d, "pw_gecos", u->realname);
	xpc_dictionary_set_string(d, "pw_dir", u->home);
	xpc_dictionary_set_string(d, "pw_shell", u->shell);
	return 1;
}

static int set_group(xpc_object_t d, const ods_group_t* g) {
	xpc_object_t mem = xpc_array_create(NULL, 0);
	if (!mem) return 0;
	for (size_t i = 0; i < g->nmembers; ++i) {
		xpc_object_t s = xpc_string_create(g->members[i]);
		if (!s) { xpc_release(mem); return 0; }
		xpc_array_append_value(mem, s);
		xpc_release(s);
	}
	xpc_dictionary_set_string(d, "gr_name", g->name);
	xpc_dictionary_set_string(d, "gr_passwd", "*");
	xpc_dictionary_set_int64(d, "gr_gid", (int64_t)(uint32_t)g->gid);
	xpc_dictionary_set_value(d, "gr_mem", mem);
	xpc_release(mem);
	return 1;
}

static xpc_object_t user_reply(const ods_user_t* u) {
	if (!u) return not_found();
	xpc_object_t r = ok_reply();
	if (r) set_user(r, u);
	return r;
}

static xpc_object_t group_reply(const ods_group_t* g) {
	if (!g) return not_found();
	xpc_object_t r = ok_reply();
	if (r && !set_group(r, g)) { xpc_release(r); return NULL; }
	return r;
}

static xpc_object_t list_reply(const ods_store_t* s, int groups) {
	if (s->flat && s->flat->failed) return not_found();
	xpc_object_t r = ok_reply(), arr = xpc_array_create(NULL, 0);
	if (!r || !arr) goto fail;
	size_t cur = 0;
	for (;;) {
		const void* rec = groups ? (const void*)ods_store_next_group(s, &cur) : (const void*)ods_store_next_user(s, &cur);
		if (!rec) break;
		xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
		if (!d) goto fail;
		int ok = groups ? set_group(d, rec) : set_user(d, rec);
		if (ok) xpc_array_append_value(arr, d);
		xpc_release(d);
		if (!ok) goto fail;
	}
	xpc_dictionary_set_value(r, OD_RPC_RESULT, arr);
	xpc_release(arr);
	return r;
fail:
	if (r) xpc_release(r);
	if (arr) xpc_release(arr);
	return NULL;
}

/* Libinfo adds its own basegid (libinfo.c:726), so the reply carries only the groups found. */
static xpc_object_t grouplist_reply(const ods_store_t* s, xpc_object_t req) {
	const char* name = req_string(req, "name");
	int64_t ngroups;
	if (!name || !req_int64(req, "ngroups", &ngroups)) return not_found();
	size_t total = 0;
	if (ods_store_grouplist(s, name, NULL, NULL, 0, &total) != ODS_OK || total == 0) return not_found();
	int32_t* all = malloc(total * sizeof(*all));
	if (!all) return NULL;
	size_t again = 0;
	if (ods_store_grouplist(s, name, NULL, all, total, &again) != ODS_OK || again != total) {
		free(all);
		return not_found();
	}
	xpc_object_t r = ok_reply();
	if (r) {
		xpc_dictionary_set_int64(r, "count", (int64_t)total);
		xpc_dictionary_set_data(r, "groups", all, total * sizeof(*all));
	}
	free(all);
	return r;
}

xpc_object_t odd_libinfo_reply(const ods_store_t* s, xpc_object_t req) {
	if (!req || xpc_get_type(req) != XPC_TYPE_DICTIONARY) return not_found();
	const char* proc = req_string(req, OD_RPC_NAME);
	if (!proc) return not_found();
	const char* name;
	int32_t id;
	char uuid[ODS_UUID_SIZE];
	if (!strcmp(proc, "getpwnam")) return (name = req_string(req, "name")) ? user_reply(ods_store_user_by_name(s, name)) : not_found();
	if (!strcmp(proc, "getpwuid")) return req_id(req, "uid", &id) ? user_reply(ods_store_user_by_uid(s, id)) : not_found();
	if (!strcmp(proc, "getpwuuid")) return req_uuid(req, "uuid", uuid) ? user_reply(ods_store_user_by_uuid(s, uuid)) : not_found();
	if (!strcmp(proc, "getpwent")) return list_reply(s, 0);
	if (!strcmp(proc, "getgrnam")) return (name = req_string(req, "name")) ? group_reply(ods_store_group_by_name(s, name)) : not_found();
	if (!strcmp(proc, "getgrgid")) return req_id(req, "gid", &id) ? group_reply(ods_store_group_by_gid(s, id)) : not_found();
	if (!strcmp(proc, "getgruuid")) return req_uuid(req, "uuid", uuid) ? group_reply(ods_store_group_by_uuid(s, uuid)) : not_found();
	if (!strcmp(proc, "getgrent")) return list_reply(s, 1);
	if (!strcmp(proc, "getgrouplist")) return grouplist_reply(s, req);
	return not_found();
}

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

#include "dslocal.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* Attribute names are the string values of the public CFOpenDirectory constants
 * (CFOpenDirectory/src/constants.c: kODAttributeType RecordName :243, UniqueID :175, PrimaryGroupID :141,
 * FullName :105, NFSHomeDirectory :127, UserShell :178, GUID :111, GroupMembership :210). */
#define K_NAME "dsAttrTypeStandard:RecordName"
#define K_UID "dsAttrTypeStandard:UniqueID"
#define K_GID "dsAttrTypeStandard:PrimaryGroupID"
#define K_REALNAME "dsAttrTypeStandard:RealName"
#define K_HOME "dsAttrTypeStandard:NFSHomeDirectory"
#define K_SHELL "dsAttrTypeStandard:UserShell"
#define K_UUID "dsAttrTypeStandard:GeneratedUID"
#define K_MEMBERS "dsAttrTypeStandard:GroupMembership"

#define ONE 1
#define ANY (-2) /* zero or more values */

typedef struct { const char* key; int count; } spec_t;

static const spec_t user_spec[] = {
	{ODS_DSLOCAL_VERSION_KEY, ONE}, {K_NAME, ONE}, {K_UID, ONE}, {K_GID, ONE},
	{K_REALNAME, ONE}, {K_HOME, ONE}, {K_SHELL, ONE}, {K_UUID, ONE},
};
static const spec_t group_spec[] = {
	{ODS_DSLOCAL_VERSION_KEY, ONE}, {K_NAME, ONE}, {K_GID, ONE}, {K_UUID, ONE}, {K_MEMBERS, ANY},
};

static ods_err_t check_shape(const ods_dsdict_t* d, const spec_t* spec, size_t n, const char** reason) {
	for (size_t i = 0; i < n; ++i) {
		int c = d->nvalues(d->ctx, spec[i].key);
		if (c < 0) { *reason = "missing key or value is not an array of strings"; return ODS_E_INVALID_FIELD; }
		if (spec[i].count == ONE && c != 1) { *reason = "key must have exactly one value"; return ODS_E_INVALID_FIELD; }
	}
	size_t nk = d->nkeys(d->ctx);
	for (size_t k = 0; k < nk; ++k) {
		const char* key = d->key(d->ctx, k);
		size_t i = 0;
		while (i < n && strcmp(key, spec[i].key) != 0) ++i;
		if (i == n) { *reason = "unknown key"; return ODS_E_INVALID_FIELD; }
	}
	if (strcmp(d->value(d->ctx, ODS_DSLOCAL_VERSION_KEY, 0), ODS_DSLOCAL_VERSION) != 0) {
		*reason = "unsupported format version";
		return ODS_E_INVALID_FIELD;
	}
	return ODS_OK;
}

static bool parse_id(const char* s, int32_t* out) {
	if (!*s) return false;
	long long v = 0;
	for (const char* p = s; *p; ++p) {
		if (*p < '0' || *p > '9') return false;
		v = v * 10 + (*p - '0');
		if (v > INT32_MAX) return false;
	}
	*out = (int32_t)v;
	return true;
}

static bool copy(char* dst, size_t size, const char* src) {
	size_t n = strlen(src);
	if (n >= size) return false;
	memcpy(dst, src, n + 1);
	return true;
}

static bool name_matches_file(const char* name, const char* file_name) {
	size_t n = strlen(file_name);
	return n > 6 && strcmp(file_name + n - 6, ".plist") == 0 && strlen(name) == n - 6 && strncmp(name, file_name, n - 6) == 0;
}

#define V(key) d->value(d->ctx, key, 0)

ods_err_t ods_dslocal_user(const ods_dsdict_t* d, const char* file_name, ods_user_t* out, const char** reason) {
	ods_err_t e = check_shape(d, user_spec, sizeof(user_spec) / sizeof(*user_spec), reason);
	if (e) return e;
	memset(out, 0, sizeof(*out));
	if (!name_matches_file(V(K_NAME), file_name)) { *reason = "RecordName does not match the file name"; return ODS_E_INVALID_FIELD; }
	if (!parse_id(V(K_UID), &out->uid)) { *reason = "UniqueID is not a decimal id"; return ODS_E_INVALID_FIELD; }
	if (!parse_id(V(K_GID), &out->gid)) { *reason = "PrimaryGroupID is not a decimal id"; return ODS_E_INVALID_FIELD; }
	if (!copy(out->name, sizeof(out->name), V(K_NAME)) || !copy(out->realname, sizeof(out->realname), V(K_REALNAME)) ||
	    !copy(out->home, sizeof(out->home), V(K_HOME)) || !copy(out->shell, sizeof(out->shell), V(K_SHELL)) ||
	    !copy(out->uuid, sizeof(out->uuid), V(K_UUID))) {
		*reason = "a value is too long";
		return ODS_E_TOO_LONG;
	}
	return ODS_OK;
}

ods_err_t ods_dslocal_group(const ods_dsdict_t* d, const char* file_name, ods_group_t* out, const char** reason) {
	ods_err_t e = check_shape(d, group_spec, sizeof(group_spec) / sizeof(*group_spec), reason);
	if (e) return e;
	memset(out, 0, sizeof(*out));
	if (!name_matches_file(V(K_NAME), file_name)) { *reason = "RecordName does not match the file name"; return ODS_E_INVALID_FIELD; }
	if (!parse_id(V(K_GID), &out->gid)) { *reason = "PrimaryGroupID is not a decimal id"; return ODS_E_INVALID_FIELD; }
	if (!copy(out->name, sizeof(out->name), V(K_NAME)) || !copy(out->uuid, sizeof(out->uuid), V(K_UUID))) {
		*reason = "a value is too long";
		return ODS_E_TOO_LONG;
	}
	int n = d->nvalues(d->ctx, K_MEMBERS);
	if (n > ODS_MEMBERS_MAX) { *reason = "too many members"; return ODS_E_TOO_MANY_MEMBERS; }
	if (n > 0) {
		out->members = malloc((size_t)n * sizeof(*out->members));
		if (!out->members) return ODS_E_NOMEM;
		for (int i = 0; i < n; ++i) {
			if (!copy(out->members[i], ODS_NAME_SIZE, d->value(d->ctx, K_MEMBERS, (size_t)i))) {
				free(out->members);
				out->members = NULL;
				*reason = "a member name is too long";
				return ODS_E_TOO_LONG;
			}
		}
		out->nmembers = (size_t)n;
	}
	return ODS_OK;
}

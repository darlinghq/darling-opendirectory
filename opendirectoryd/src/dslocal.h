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

#ifndef OPENDIRECTORYD_DSLOCAL_H
#define OPENDIRECTORYD_DSLOCAL_H

#include <stdbool.h>
#include <stddef.h>

#include "store.h"

/* Converts one dslocal record (see DSLOCAL-FORMAT.md) to a store record. The record is read through a
 * minimal dictionary of "key -> array of strings", so the converter has no CoreFoundation dependency and
 * host tests drive it with a plain table; dslocal_cf.c adapts a property list to it.
 *
 * Validation is strict: the format-version key must be "1", every key of the record type must be present
 * with exactly the number of values the format gives it, any other key is refused, ids are plain decimal,
 * and RecordName must equal the record's file name without ".plist". On refusal the return is
 * ODS_E_INVALID_FIELD (or the store's own error from the field checks done later by ods_store_add_*) and
 * *reason names the first problem (a string literal). */
typedef struct {
	void* ctx;
	size_t (*nkeys)(void* ctx);
	const char* (*key)(void* ctx, size_t i);
	/* Number of values of `key`; -1 when the key is absent or its value is not an array of strings. */
	int (*nvalues)(void* ctx, const char* key);
	const char* (*value)(void* ctx, const char* key, size_t i);
} ods_dsdict_t;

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

/* kODAttributeTypePassword (CFOpenDirectory/Core/constants.c): accepted by the api, never stored in a record. */
#define K_PASSWORD "dsAttrTypeStandard:Password"

#define ODS_DSLOCAL_FILE_MAX (1u << 20) /* the loader refuses larger record files; the writer never produces them */

/* A plain decimal id, 0 to 2147483647 (no sign, no whitespace, not empty). */
bool ods_dslocal_parse_id(const char* s, int32_t* out);

#define ODS_DSLOCAL_VERSION_KEY "dsAttrTypeDarling:DSLocalFormatVersion"
#define ODS_DSLOCAL_VERSION "1"

ods_err_t ods_dslocal_user(const ods_dsdict_t*, const char* file_name, ods_user_t* out, const char** reason);
/* out->members is malloc'd (NULL when empty); the caller frees it, also after ods_store_add_group (which copies). */
ods_err_t ods_dslocal_group(const ods_dsdict_t*, const char* file_name, ods_group_t* out, const char** reason);

#endif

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

#ifndef OPENDIRECTORYD_STORE_H
#define OPENDIRECTORYD_STORE_H

#include "flat.h"

#define ODS_STR_SIZE 1024
#define ODS_UUID_SIZE 37
#define ODS_MEMBERS_MAX 256
#define ODS_RECORDS_MAX 4096 /* per kind */
/* A record file is "<name>.plist" and is written through ".<name>.plist.tmp", which must fit a 255-byte file name. */
#define ODS_FILE_NAME_MAX 255
#define ODS_TMP_PREFIX "."
#define ODS_TMP_SUFFIX ".plist.tmp"
#define ODS_RECORD_NAME_MAX (ODS_FILE_NAME_MAX - (sizeof(ODS_TMP_PREFIX) - 1) - (sizeof(ODS_TMP_SUFFIX) - 1))

typedef struct {
	char name[ODS_NAME_SIZE];
	int32_t uid, gid;
	char realname[ODS_STR_SIZE], home[ODS_STR_SIZE], shell[ODS_STR_SIZE];
	char uuid[ODS_UUID_SIZE];
} ods_user_t;

typedef struct {
	char name[ODS_NAME_SIZE];
	int32_t gid;
	char uuid[ODS_UUID_SIZE];
	size_t nmembers;
	char (*members)[ODS_NAME_SIZE]; /* user names; copied by the store */
} ods_group_t;

typedef struct {
	ods_user_t* users;
	size_t nusers, cap_users;
	ods_group_t* groups;
	size_t ngroups, cap_groups;
	const ods_flat_t* flat; /* not owned; may change between calls; NULL means empty */
} ods_store_t;

void ods_store_init(ods_store_t*);
void ods_store_free(ods_store_t*);
void ods_store_set_flat(ods_store_t*, const ods_flat_t*);

/* Returned pointers are valid until the next add/replace/remove/free. Hidden records are never returned. */
ods_err_t ods_store_add_user(ods_store_t*, const ods_user_t*);
ods_err_t ods_store_replace_user(ods_store_t*, const ods_user_t*); /* matched by name */
ods_err_t ods_store_remove_user(ods_store_t*, const char* name);
ods_err_t ods_store_add_group(ods_store_t*, const ods_group_t*);
ods_err_t ods_store_replace_group(ods_store_t*, const ods_group_t*);
ods_err_t ods_store_remove_group(ods_store_t*, const char* name);

/* Adds a record whose name or id a flat-file account already holds, as a hidden record: it is never returned,
 * but its id and uuid stay taken (ods_store_next_free_id) and it is visible again if the flat entry goes away.
 * Every other check of add applies. The world loads such files this way so they are not forgotten. */
ods_err_t ods_store_add_shadowed_user(ods_store_t*, const ods_user_t*);
ods_err_t ods_store_add_shadowed_group(ods_store_t*, const ods_group_t*);
/* Whether a record of this name is held, hidden or not. */
bool ods_store_has_user(const ods_store_t*, const char* name);
bool ods_store_has_group(const ods_store_t*, const char* name);

const ods_user_t* ods_store_user_by_name(const ods_store_t*, const char*);
const ods_user_t* ods_store_user_by_uid(const ods_store_t*, int32_t);
const ods_user_t* ods_store_user_by_uuid(const ods_store_t*, const char*);
const ods_group_t* ods_store_group_by_name(const ods_store_t*, const char*);
const ods_group_t* ods_store_group_by_gid(const ods_store_t*, int32_t);
const ods_group_t* ods_store_group_by_uuid(const ods_store_t*, const char*);

/* Lowest id >= min used by no directory record (hidden ones included, they still own a file) and no flat-file account.
 * ODS_E_FULL when none is left below 2^31. */
typedef enum { ODS_ID_UID, ODS_ID_GID } ods_id_kind_t;
ods_err_t ods_store_next_free_id(const ods_store_t*, ods_id_kind_t, int32_t min, int32_t* out);

/* Enumerate in insertion order: start with *cursor = 0, stop on NULL. */
const ods_user_t* ods_store_next_user(const ods_store_t*, size_t* cursor);
const ods_group_t* ods_store_next_group(const ods_store_t*, size_t* cursor);

/* base (NULL: no base slot, no base dedupe) first, then visible directory groups and flat-file groups listing `user`, no duplicates.
 * Writes at most cap entries; *count is the true total. After the base gid the list is ascending (as uint32). */
ods_err_t ods_store_grouplist(const ods_store_t*, const char* user, const uint32_t* base, int32_t* out, size_t cap, size_t* count);

#endif

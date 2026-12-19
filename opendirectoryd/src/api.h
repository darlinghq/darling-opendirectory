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

#ifndef OPENDIRECTORYD_API_H
#define OPENDIRECTORYD_API_H

#include <stdbool.h>
#include <sys/types.h>

#include "ods_err.h"
#include "store.h"
#include "world.h"

/* The record-changing operations behind the api service (create and delete here; attribute changes later).
 * Everything is a plain function over ods_world_t, so host tests drive it without XPC or CoreFoundation;
 * api_cf.c adapts requests and replies. The caller holds the world lock for the whole call. */

typedef enum { ODS_REC_USER, ODS_REC_GROUP } ods_rec_kind_t;

/* What the client sees; api_cf.c maps each to a kODError code of the public Open Directory constants. */
typedef enum {
	ODS_API_OK,
	ODS_API_PERMISSION, /* kODErrorRecordPermissionError */
	ODS_API_INVALID_TYPE, /* kODErrorRecordInvalidType */
	ODS_API_ALREADY_EXISTS, /* kODErrorRecordAlreadyExists */
	ODS_API_NO_LONGER_EXISTS, /* kODErrorRecordNoLongerExists: not a directory record (the client then tries the flat files) */
	ODS_API_VALUE_SCHEMA, /* kODErrorRecordAttributeValueSchemaError */
	ODS_API_PLUGIN, /* kODErrorPluginError */
	ODS_API_DAEMON, /* kODErrorDaemonError */
	ODS_API_UNKNOWN_ATTRIBUTE, /* kODErrorRecordAttributeUnknownType */
	ODS_API_VALUE_NOT_FOUND, /* kODErrorRecordAttributeValueNotFound */
} ods_api_status_t;

/* Only euid 0 may change records. This is macOS-parity policy, NOT a security boundary in Darling: any process
 * in a guest can become euid 0 and the host user can write the dslocal files directly. Nothing may build an
 * access decision on it (known-issues.md, plan task 1.6). (uid_t)-1 means the peer's euid is unknown: refused. */
bool ods_api_authorized(uid_t euid);

/* Store errors as the client sees them. */
ods_api_status_t ods_api_status_of(ods_err_t);

/* A random (version 4) UUID in the lowercase text form the store accepts; ODS_E_IO when no randomness. */
ods_err_t ods_api_uuid_v4(char out[ODS_UUID_SIZE]);
/* The same with the read function of the random source given (tests make it return short or interrupted reads). */
ods_err_t ods_api_uuid_v4_from(char out[ODS_UUID_SIZE], ssize_t (*rd)(int fd, void* buf, size_t n));

/* The collaborators of a call; a test replaces the writer (to force a write failure) or the uuid source. */
typedef struct {
	const char* users_dir;
	const char* groups_dir;
	ods_err_t (*write_user)(const char* dir, const ods_user_t*);
	ods_err_t (*write_group)(const char* dir, const ods_group_t*);
	ods_err_t (*remove_record)(const char* dir, const char* name);
	ods_err_t (*new_uuid)(char out[ODS_UUID_SIZE]);
} ods_api_env_t;

/* The real writer (record_write.c) and ods_api_uuid_v4. */
void ods_api_env_init(ods_api_env_t*, const char* users_dir, const char* groups_dir);

typedef struct {
	ods_api_status_t status;
	const char* info; /* a literal saying what went wrong; NULL on success */
	bool changed; /* the world changed during the call: the caller posts the cache invalidations after unlocking */
	ods_user_t user; /* the stored record (kind ODS_REC_USER) */
	ods_group_t group; /* (kind ODS_REC_GROUP); members is malloc'd, ods_api_result_free releases it */
} ods_api_result_t;

void ods_api_result_free(ods_api_result_t*);

/* New records are complete at once, so Libinfo sees them immediately: a user gets the lowest free UniqueID from
 * 501, PrimaryGroupID 20 (staff), no real name, home /var/empty and shell /usr/bin/false; a group gets the lowest
 * free gid from 501 and no members; both get a random GeneratedUID. Later calls change what a client wants. */
#define ODS_API_FIRST_ID 501
#define ODS_API_DEFAULT_GID 20
#define ODS_API_DEFAULT_HOME "/var/empty"
#define ODS_API_DEFAULT_SHELL "/usr/bin/false"

/* ODNodeCreateRecord for /Local/Default. Refuses a name that is a flat-file account or an existing record
 * (ODS_API_ALREADY_EXISTS), validates the name through the store, writes the file, reloads the world and
 * returns the record as it was read back. A failed write is rolled back: the store and the files are as before.
 * If the record is not visible after the reload (the loader refused the file, or a flat account took the name
 * meanwhile) its file is removed again and the call fails. If the reload itself fails, or copying the result runs
 * out of memory, the file stays and the info text says so: the outcome is unknown, read it back before retrying. */
void ods_api_create_record(const ods_api_env_t*, ods_world_t*, uid_t euid, ods_rec_kind_t, const char* name, ods_api_result_t* out);

/* ODRecordDelete for /Local/Default. Only directory records are deleted, including one shadowed by a flat-file
 * account of the same name (its file goes so it cannot return when the flat entry does; the flat account stays).
 * A name that is a flat-file account or unknown is ODS_API_NO_LONGER_EXISTS, which tells the client to try the flat files. If the file cannot be removed the call
 * fails and the record stays. Only status, info and changed of the result are set. */
void ods_api_delete_record(const ods_api_env_t*, ods_world_t*, uid_t euid, ods_rec_kind_t, const char* name, ods_api_result_t* out);

typedef enum {
	ODS_ATTR_SET, /* ODRecordSetValue: replace all values; no values deletes the attribute */
	ODS_ATTR_ADD, /* ODRecordAddValue: one value */
	ODS_ATTR_REMOVE, /* ODRecordRemoveValue: one value */
} ods_attr_op_t;

/* ODRecordSetValue/AddValue/RemoveValue for a record of /Local/Default; attr is the attribute's string constant
 * ("dsAttrTypeStandard:RealName"). Takes effect at once (the file is written and the world reloaded), so a client
 * has nothing to synchronize. Only attributes of the daemon's table are accepted:
 *  - a name outside the table: Set/Add give ODS_API_UNKNOWN_ATTRIBUTE; deleting it (Set with no values) or
 *    removing a value is a no-op success, as removing an attribute that is not there is for Open Directory;
 *  - single-valued attributes: Set takes one value (none deletes an optional one, a required one is a schema error),
 *    Add refuses when a value exists, Remove needs the current value (else ODS_API_VALUE_NOT_FOUND; an optional
 *    attribute that is not set is a no-op success) and refuses to empty a required attribute; a required attribute
 *    is never set to an empty value;
 *  - GroupMembership (groups) is a list of user names, which need not exist: Set replaces the list (none empties
 *    it; a name twice is a schema error), Add appends one name and refuses a name already there, Remove takes one
 *    name that must be there (else ODS_API_VALUE_NOT_FOUND; from an empty list it is a no-op success);
 *  - Password accepts only "*" and stores nothing (real passwords are later work); RecordName accepts only its
 *    current value, a rename is ODS_API_PERMISSION.
 * A record that is not a directory record is ODS_API_NO_LONGER_EXISTS. A change that alters nothing writes nothing.
 * The result carries the stored record. */
void ods_api_change_attribute(const ods_api_env_t*, ods_world_t*, uid_t euid, ods_rec_kind_t, const char* name, ods_attr_op_t,
                              const char* attr, const char* const* values, size_t nvalues, ods_api_result_t* out);

#endif

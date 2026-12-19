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

#endif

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

#ifndef OPENDIRECTORYD_WORLD_H
#define OPENDIRECTORYD_WORLD_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "store.h"

/* Everything the daemon answers from: the flat-file account set (the three files Libinfo's file module
 * reads: _PATH_PASSWD, _PATH_MASTERPASSWD, _PATH_GROUP; file_module.c:259-261) and the directory store
 * loaded from the dslocal record files (DSLOCAL-FORMAT.md): every "<name>.plist" in a users and a groups directory. Not thread-safe: the caller serializes refresh and every use of `store`.
 *
 * Change detection is a stat of each flat file, each record file and both directories (device, inode, size, mtime in ns) on every refresh, so the
 * caller decides when to look: before each request, and from a timer so clients that cache are
 * invalidated even when nobody asks. A rename-over write (od_passwd_file.c) changes the inode, an
 * in-place edit changes size or mtime. */

typedef struct {
	bool present;
	dev_t dev;
	ino_t ino;
	off_t size;
	int64_t sec, nsec;
} ods_sig_t;

enum { ODS_WATCH_PASSWD, ODS_WATCH_MASTER, ODS_WATCH_GROUP, ODS_WATCH_USERS_DIR, ODS_WATCH_GROUPS_DIR, ODS_WATCH_COUNT };

/* Reads one record file. Fills *u (is_group false) or *g (members malloc'd, the caller frees) and returns
 * ODS_OK, or an error with *reason set to a string literal. file_name is the base name with ".plist". */
typedef ods_err_t (*ods_record_loader_t)(const char* path, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason);

#define ODS_REJECTS_KEPT 8
typedef struct {
	char path[256]; /* truncated */
	const char* reason; /* a string literal */
} ods_reject_t;

typedef struct {
	char* path;
	ods_sig_t sig;
} ods_watched_t;

typedef struct {
	const char* path[ODS_WATCH_COUNT]; /* not owned */
	ods_sig_t sig[ODS_WATCH_COUNT];
	ods_record_loader_t loader;
	ods_watched_t* records; /* the record files of the last load, with their signatures */
	size_t nrecords, cap_records;
	bool loaded;
	size_t rejected; /* record files of the last load that were refused */
	ods_reject_t rejects[ODS_REJECTS_KEPT]; /* the first ones, with reasons; the daemon has no logging, a debug RPC can read these */
	size_t nrejects_kept;
	ods_flat_t flat;
	ods_store_t store;
} ods_world_t;

void ods_world_init(ods_world_t*, const char* passwd, const char* master, const char* group, const char* users_dir, const char* groups_dir, ods_record_loader_t loader);
void ods_world_free(ods_world_t*);

/* Reloads everything when this is the first call or any file's signature differs. A missing file is an
 * empty file; a flat file that exists but cannot be read, or exceeds 16 MiB, fails the flat set closed (the
 * store then hides every directory record, ods_flat_t.failed). A missing directory is an empty one;
 * a refused record file (including a symlink or a non-regular file) is skipped,
 * counted in `rejected` and its reason kept in `rejects`. Any error return (ODS_E_NOMEM) leaves the world
 * failed closed (flat set failed, store empty) and forgets the signatures, so the next refresh reloads.
 * *changed is true when a reload happened. Returns ODS_OK or ODS_E_NOMEM. */
ods_err_t ods_world_refresh(ods_world_t*, bool* changed);

#endif

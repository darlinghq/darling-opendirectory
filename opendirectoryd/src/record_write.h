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

#ifndef OPENDIRECTORYD_RECORD_WRITE_H
#define OPENDIRECTORYD_RECORD_WRITE_H

#include "store.h"

/* Renders and writes one dslocal record (DSLOCAL-FORMAT.md) as an XML property list. The store checks a record
 * (store.c); the writer refuses only what would corrupt the file or its path: a name that is empty, starts
 * with '.', contains '/' or a control character or is too long for a file name, and any string that is not
 * valid UTF-8 without control characters (ODS_E_INVALID_NAME / ODS_E_INVALID_FIELD). Output over the loader's
 * 1 MiB limit is ODS_E_TOO_LONG. */

/* Renders the file contents into a malloc'd, NUL-terminated buffer (*len excludes the NUL); the caller frees. */
ods_err_t ods_record_render_user(const ods_user_t*, char** out, size_t* len);
ods_err_t ods_record_render_group(const ods_group_t*, char** out, size_t* len);

/* Writes dir/<name>.plist atomically: the bytes go to the dot file dir/.<name>.plist.tmp (which the loader
 * ignores), are fsync'd, and are renamed over the target; the directory is then fsync'd. On any failure the
 * temp file is removed and the old target, if any, is untouched (ODS_E_IO). Replaces an existing record. */
ods_err_t ods_record_write_user(const char* dir, const ods_user_t*);
ods_err_t ods_record_write_group(const char* dir, const ods_group_t*);

/* A directory fsync that fails after the rename or unlink does not fail the call (the change is made); it is
 * reported to this function, once per call. The default writes a line to stderr. NULL restores the default. */
typedef void (*ods_record_log_t)(const char* dir, int err);
void ods_record_set_log(ods_record_log_t);

/* Unlinks dir/<name>.plist and fsyncs dir. ODS_E_NOT_FOUND when there is no such file. */
ods_err_t ods_record_remove(const char* dir, const char* name);

/* Creates dir and any missing parent directories (mode 0755, masked by umask). Returns
 * ODS_E_INVALID_NAME, ODS_E_TOO_LONG, or ODS_E_IO; ods_record_write_* still fails on missing dirs. */
ods_err_t ods_record_ensure_dir(const char* dir);

#endif

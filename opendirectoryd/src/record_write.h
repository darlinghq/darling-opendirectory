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

/* Renders one dslocal record (DSLOCAL-FORMAT.md) as an XML property list. The store checks a record
 * (store.c); the writer refuses only what would corrupt the file or its path: a name that is empty, starts
 * with '.', contains '/' or a control character or is too long for a file name, and any string that is not
 * valid UTF-8 without control characters (ODS_E_INVALID_NAME / ODS_E_INVALID_FIELD). Output over the loader's
 * 1 MiB limit is ODS_E_TOO_LONG. */

/* Renders the file contents into a malloc'd, NUL-terminated buffer (*len excludes the NUL); the caller frees. */
ods_err_t ods_record_render_user(const ods_user_t*, char** out, size_t* len);
ods_err_t ods_record_render_group(const ods_group_t*, char** out, size_t* len);

#endif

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

// Test-only reader for the XML property lists record_write.c produces: the daemon's real loader (dslocal_cf.c)
// needs CoreFoundation, so host tests read the writer's own layout (keys with arrays of strings) and hand the
// table to the real converter (dslocal.c).
#ifndef OPENDIRECTORYD_TESTS_PLIST_LOADER_H
#define OPENDIRECTORYD_TESTS_PLIST_LOADER_H

#include "dslocal.h"
#include "world.h"

/* Parses xml and converts it as ods_dslocal_user or _group does for a file named file_name ("ann.plist").
 * ODS_E_INVALID_FIELD (reason set) when the text is not in the writer's layout. */
ods_err_t test_plist_convert(const char* xml, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason);

/* An ods_record_loader_t reading the file at path. */
ods_err_t test_plist_load(const char* path, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason);

#endif

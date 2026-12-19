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

#ifndef OPENDIRECTORYD_DSLOCAL_CF_H
#define OPENDIRECTORYD_DSLOCAL_CF_H

#include "world.h"

/* ods_record_loader_t: reads the property list at `path` with CoreFoundation and converts it with
 * ods_dslocal_user / ods_dslocal_group. Refuses files over 1 MiB and anything that is not a dictionary of
 * arrays of strings. Not host-testable (needs CoreFoundation); the converter it feeds is. */
ods_err_t odd_dslocal_load(const char* path, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason);

#endif

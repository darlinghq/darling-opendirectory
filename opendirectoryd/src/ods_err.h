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

#ifndef OPENDIRECTORYD_ODS_ERR_H
#define OPENDIRECTORYD_ODS_ERR_H

#include <stddef.h>

typedef enum {
	ODS_OK = 0,
	ODS_E_INVALID_NAME,
	ODS_E_INVALID_ID,
	ODS_E_INVALID_FIELD,
	ODS_E_TOO_LONG,
	ODS_E_TOO_MANY_MEMBERS,
	ODS_E_FULL,
	ODS_E_DUPLICATE, /* name, id or uuid already used by a directory record */
	ODS_E_COLLISION, /* name or id used by a flat-file account */
	ODS_E_NOT_FOUND,
	ODS_E_NOMEM,
	ODS_E_UNAVAILABLE, /* the flat-file set failed to load; reload it (ods_flat_clear, then parse) */
	ODS_E_IO, /* a record file could not be written or removed */
} ods_err_t;

static inline const char* ods_strerror(ods_err_t e) {
	static const char* const names[] = {
		"ok", "invalid name", "invalid id", "invalid field", "too long", "too many members",
		"store full", "duplicate", "collides with flat file", "not found", "out of memory",
		"flat-file set unavailable", "i/o error",
	};
	return (size_t)e < sizeof(names) / sizeof(names[0]) ? names[e] : "unknown";
}

#endif

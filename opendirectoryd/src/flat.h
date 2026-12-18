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

#ifndef OPENDIRECTORYD_FLAT_H
#define OPENDIRECTORYD_FLAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ods_err.h"

#define ODS_NAME_SIZE 256 /* names are at most 255 bytes */
#define ODS_FLAT_MAX 65536 /* per kind; further lines count as malformed */
#define ODS_LINE_MAX 4095 /* Libinfo reads flat-file lines through a 4096-byte buffer */

/* Flat-file account set. Users from passwd and master.passwd form one union set: a name or id in
 * either shadows a directory record. That is deliberately stricter than Libinfo, which reads one
 * file per caller. Parsing follows Libinfo's file module: fields are trimmed, ids are atoi()
 * values taken as uint32 ("-2" is 4294967294), members are trimmed. A line with the right field
 * count always records its name and id; only a wrong field count (or a line with a NUL,
 * or past ODS_FLAT_MAX entries) is counted in `malformed` and skipped. */
typedef struct {
	struct { char name[ODS_NAME_SIZE]; uint32_t uid; } *users;
	size_t nusers, cap_users;
	struct { char name[ODS_NAME_SIZE]; uint32_t gid; char *members; size_t nmembers; } *groups; /* members: NUL-separated */
	size_t ngroups, cap_groups;
	size_t malformed;
} ods_flat_t;

void ods_flat_init(ods_flat_t*);
void ods_flat_clear(ods_flat_t*); /* drops entries and the failed state, keeps buffers */
void ods_flat_free(ods_flat_t*);
/* 7-field passwd and 10-field master.passwd lines; text need not be NUL-terminated. */
ods_err_t ods_flat_parse_passwd(ods_flat_t*, const char* text, size_t len);
ods_err_t ods_flat_parse_group(ods_flat_t*, const char* text, size_t len);

/* Grow an array by doubling up to max (re == NULL means realloc). */
bool ods_grow(void* (*re)(void*, size_t), void** arr, size_t* cap, size_t n, size_t elem, size_t max);

#endif

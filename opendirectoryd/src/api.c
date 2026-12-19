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

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L // O_CLOEXEC under -std=c11
#endif
#include "api.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

bool ods_api_authorized(uid_t euid) { return euid == 0; }

ods_api_status_t ods_api_status_of(ods_err_t e) {
	switch (e) {
		case ODS_OK: return ODS_API_OK;
		case ODS_E_DUPLICATE:
		case ODS_E_COLLISION: return ODS_API_ALREADY_EXISTS;
		case ODS_E_INVALID_NAME:
		case ODS_E_INVALID_ID:
		case ODS_E_INVALID_FIELD:
		case ODS_E_TOO_LONG:
		case ODS_E_TOO_MANY_MEMBERS: return ODS_API_VALUE_SCHEMA;
		case ODS_E_NOT_FOUND: return ODS_API_NO_LONGER_EXISTS;
		case ODS_E_UNAVAILABLE: return ODS_API_DAEMON;
		case ODS_E_FULL:
		case ODS_E_NOMEM:
		case ODS_E_IO: return ODS_API_PLUGIN;
	}
	return ODS_API_PLUGIN; /* an error this table does not know is the daemon's fault, not the caller's */
}

ods_err_t ods_api_uuid_v4_from(char out[ODS_UUID_SIZE], ssize_t (*rd)(int, void*, size_t)) {
	unsigned char b[16];
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
	if (fd < 0) return ODS_E_IO;
	size_t got = 0;
	while (got < sizeof(b)) {
		ssize_t r = rd(fd, b + got, sizeof(b) - got);
		if (r < 0 && errno == EINTR) continue;
		if (r <= 0) break;
		got += (size_t)r;
	}
	close(fd);
	if (got != sizeof(b)) return ODS_E_IO;
	b[6] = (unsigned char)((b[6] & 0x0f) | 0x40);
	b[8] = (unsigned char)((b[8] & 0x3f) | 0x80);
	snprintf(out, ODS_UUID_SIZE, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1], b[2], b[3], b[4],
	         b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
	return ODS_OK;
}

ods_err_t ods_api_uuid_v4(char out[ODS_UUID_SIZE]) { return ods_api_uuid_v4_from(out, read); }

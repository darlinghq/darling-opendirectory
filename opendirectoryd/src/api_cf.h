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

#ifndef OPENDIRECTORYD_API_CF_H
#define OPENDIRECTORYD_API_CF_H

#include <CoreFoundation/CoreFoundation.h>

#include "api.h"

/* The api service's request handler (wire format: WIRE.md). It decodes one request (a binary plist,
 * opendirectory_internal's schema codec), runs the matching ods_api call and encodes the reply, with no XPC
 * in it so a host test can drive it with any CoreFoundation. The caller holds the world lock for the call.
 *
 * Returns the kODError code the client receives with the reply (0 on success). *reply is the encoded reply
 * (a binary plist the caller releases), also for an error, since it carries the error text; it is NULL only
 * when encoding itself failed (then the code is kODErrorDaemonError). *changed is set as ods_api_result_t.changed:
 * the caller posts the cache invalidations after unlocking.
 * A request whose version, envelope or function is not understood, or which is too large, is
 * kODErrorPluginOperationNotSupported; a wrong parameter list or type is kODErrorRecordParameterError. */
uint64_t odd_api_handle(const ods_api_env_t*, ods_world_t*, uid_t euid, CFDataRef request, CFDataRef* reply, bool* changed);

/* The kODError constants used (CFOpenDirectoryConstants.h), kept as numbers so the host test and the daemon agree. */
enum {
	ODD_OD_PARAMETER = 4100,
	ODD_OD_PERMISSION = 4001,
	ODD_OD_INVALID_TYPE = 4101,
	ODD_OD_ALREADY_EXISTS = 4102,
	ODD_OD_NO_LONGER_EXISTS = 4104,
	ODD_OD_UNKNOWN_ATTRIBUTE = 4200,
	ODD_OD_VALUE_SCHEMA = 4202,
	ODD_OD_VALUE_NOT_FOUND = 4203,
	ODD_OD_NOT_SUPPORTED = 10000,
	ODD_OD_PLUGIN = 10001,
	ODD_OD_DAEMON = 10002,
};

#endif

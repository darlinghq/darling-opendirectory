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

#ifndef OPENDIRECTORYD_LIBINFO_H
#define OPENDIRECTORYD_LIBINFO_H

#include <xpc/xpc.h>

#include "store.h"

/* Answers one request of Libinfo's ds module (request keys per ds_module.c) from the directory
 * store. Returns a new reply the caller releases, or NULL only when allocation fails.
 * A miss, an unknown procedure, a failed flat set and a malformed request all give a reply
 * with a nonzero "error" key and no data, which Libinfo reads as not-found and answers from
 * its next module (the file module). The audit token the ds module checks is added by the
 * transport, not here. */
xpc_object_t odd_libinfo_reply(const ods_store_t* store, xpc_object_t request);

#endif

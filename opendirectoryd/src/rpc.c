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

#include "rpc.h"

#include <string.h>

static const struct {
	const char* name;
	odd_rpc_t rpc;
} rpc_names[] = {
	{ "mbr_identifier_translate",       odd_rpc_mbr_identifier_translate },
	{ "mbr_check_service_membership",   odd_rpc_mbr_check_service_membership },
	{ "mbr_set_identifier_ttl",         odd_rpc_mbr_set_identifier_ttl },
	{ "mbr_check_membership",           odd_rpc_mbr_check_membership },
	{ "mbr_cache_flush",                odd_rpc_mbr_cache_flush },
};

odd_rpc_t odd_rpc_from_name(const char* name) {
	if (!name) {
		return odd_rpc_unknown;
	}
	for (size_t i = 0; i < sizeof(rpc_names) / sizeof(rpc_names[0]); ++i) {
		if (strcmp(name, rpc_names[i].name) == 0) {
			return rpc_names[i].rpc;
		}
	}
	return odd_rpc_unknown;
}

/*
 * Copyright (c) 2008-2018 Apple Inc. All rights reserved.
 *
 * @APPLE_LICENSE_HEADER_START@
 *
 * This ds contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this ds except in
 * compliance with the License. Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this
 * ds.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_LICENSE_HEADER_END@
 */

/* Extracted from Darling's Libinfo ds_module.c (pin 0f5de34) for the opendirectoryd host tests.
 * Edits are listed in opendirectoryd/PROVENANCE; everything else is verbatim. */

#include "ds_decode.h"
#include <stdlib.h>
#include <string.h>
#include <opendirectory/odipc.h>

#pragma GCC diagnostic ignored "-Wsign-compare"
#pragma GCC diagnostic ignored "-Wunknown-pragmas"
#pragma GCC diagnostic ignored "-Wunused-function"

static int
_extract_string_from_xpc_array_index(xpc_object_t reply, int index, const char **str)
{
	xpc_object_t value;

	if (xpc_array_get_count(reply) < index) return -1;

	value = xpc_array_get_value(reply, index);
	if (xpc_get_type(value) != XPC_TYPE_STRING) return -1;

	*str = xpc_string_get_string_ptr(value);
	return 0;
}

static int
_extract_string_from_xpc_object(xpc_object_t value, const char **str)
{
	if (value == NULL) return -1;
	else if (xpc_get_type(value) == XPC_TYPE_STRING)
	{
		*str = xpc_string_get_string_ptr(value);
		return 0;
	}
	else if (xpc_get_type(value) == XPC_TYPE_ARRAY)
	{
		return _extract_string_from_xpc_array_index(value, 0, str);
	}

	return -1;
}

static int
_extract_uint32_from_xpc_object(xpc_object_t value, uint32_t *val32)
{
	xpc_type_t type;

	if (value == NULL) return -1;
	type = xpc_get_type(value);

	if (type == XPC_TYPE_STRING)
	{
		*val32 = atoi(xpc_string_get_string_ptr(value));
		return 0;
	}
	else if (type == XPC_TYPE_INT64)
	{
		*val32 = (uint32_t)xpc_int64_get_value(value);
		return 0;
	}
	else if (type == XPC_TYPE_BOOL)
	{
		*val32 = (uint32_t)xpc_bool_get_value(value);
		return 0;
	}
	else if (type == XPC_TYPE_ARRAY)
	{
		if (xpc_array_get_count(value) == 0) return -1;
		return _extract_uint32_from_xpc_object(xpc_array_get_value(value, 0), val32);
	}

	return -1;
}

static int
_extract_string_list_from_xpc_array_index(xpc_object_t reply, int index, unsigned int *len, char ***list)
{
	char **result;
	xpc_object_t xpc_array = xpc_array_get_value(reply, index);

	if ((xpc_array == NULL) || (xpc_get_type(xpc_array) != XPC_TYPE_ARRAY)) return -1;

		result = calloc(xpc_array_get_count(xpc_array) + 1, sizeof(*result));
	if (result == NULL) return -1;

	/* include trailing NULL */
	if (len != NULL) (*len) = xpc_array_get_count(xpc_array) + 1;

	for (size_t idx = 0; idx < xpc_array_get_count(xpc_array); idx++) {
		result[idx] = (char *)xpc_string_get_string_ptr(xpc_array_get_value(xpc_array, idx));
	}

	*list = result;
	return 0;
}

static int
_extract_uint32_from_xpc_array_index(xpc_object_t reply, int index, uint32_t *val32)
{
	xpc_object_t value = xpc_array_get_value(reply, index);
	return _extract_uint32_from_xpc_object(value, val32);
}

static int
_extract_string_list_from_xpc_array(xpc_object_t xpc_array, unsigned int *len, char ***list)
{
	char **result;

	if ((xpc_array == NULL) || (xpc_get_type(xpc_array) != XPC_TYPE_ARRAY)) return -1;

		result = calloc(xpc_array_get_count(xpc_array) + 1, sizeof(*result));
	if (result == NULL) return -1;

	/* include trailing NULL */
	if (len != NULL) (*len) = xpc_array_get_count(xpc_array) + 1;

	for (size_t idx = 0; idx < xpc_array_get_count(xpc_array); idx++) {
		result[idx] = (char *)xpc_string_get_string_ptr(xpc_array_get_value(xpc_array, idx));
	}

	*list = result;
	return 0;
}

static int
_extract_string_from_xpc_dict(xpc_object_t reply, const char *key, const char **str)
{
	xpc_object_t value = xpc_dictionary_get_value(reply, key);
	const char *result;

	if (value == NULL) return -1;

	if (xpc_get_type(value) != XPC_TYPE_STRING) return -1;

	result = xpc_string_get_string_ptr(value);
	if (result == NULL) return -1;

	*str = result;
	return 0;
}

static int
_extract_uint32_from_xpc_dict(xpc_object_t reply, const char *key, uint32_t *val32)
{
	xpc_object_t value = xpc_dictionary_get_value(reply, key);
	return _extract_uint32_from_xpc_object(value, val32);
}

#pragma mark -

/*
 * user schema
 *
 *				name	: string
 *				passwd	: string
 *				uid		: uint32
 *				gid		: uint32
 *				gecos	: string
 *				dir		: string
 *				shell	: string
 */

static si_item_t *
_extract_user_array(si_mod_t *si, xpc_object_t reply, uint64_t valid_global, uint64_t valid_cat)
{
	struct passwd tmp;
	int i = 0;

	if (xpc_array_get_count(reply) < 7) return NULL;

	if (0 != _extract_string_from_xpc_array_index(reply, i++, (const char **)&tmp.pw_name)) return NULL;
	if (0 != _extract_string_from_xpc_array_index(reply, i++, (const char **)&tmp.pw_passwd)) return NULL;
	if (0 != _extract_uint32_from_xpc_array_index(reply, i++, (uint32_t *)&tmp.pw_uid)) return NULL;
	if (0 != _extract_uint32_from_xpc_array_index(reply, i++, (uint32_t *)&tmp.pw_gid)) return NULL;
	if (0 != _extract_string_from_xpc_array_index(reply, i++, (const char **)&tmp.pw_gecos)) return NULL;
	if (0 != _extract_string_from_xpc_array_index(reply, i++, (const char **)&tmp.pw_dir)) return NULL;
	if (0 != _extract_string_from_xpc_array_index(reply, i++, (const char **)&tmp.pw_shell)) return NULL;

	/* default values */
	tmp.pw_change = (time_t)0;
	tmp.pw_expire = (time_t)0;
	tmp.pw_class = (char *)"";

	return (si_item_t *)LI_ils_create("L4488ss44LssssL", (unsigned long)si, CATEGORY_USER, 1, valid_global, valid_cat, tmp.pw_name, tmp.pw_passwd, tmp.pw_uid, tmp.pw_gid, tmp.pw_change, tmp.pw_class, tmp.pw_gecos, tmp.pw_dir, tmp.pw_shell, tmp.pw_expire);
}

struct _extract_user_dict_ctx { struct passwd *tmp; int *status; int *parts; };
#define tmp (*c->tmp)
#define status (*c->status)
#define parts (*c->parts)
static bool
_extract_user_dict_applier(void *ctx, const char *key, xpc_object_t value)
{
	struct _extract_user_dict_ctx *c = ctx;
		if (key == NULL) return true;
		else if (!strcmp(key, "pw_name"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.pw_name);
			if (status == 0) parts--;
		}
		else if (!strcmp(key, "pw_passwd"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.pw_passwd);
			/* no parts check - this value is optional */
		}
		else if (!strcmp(key, "pw_uid"))
		{
			status |= _extract_uint32_from_xpc_object(value, (uint32_t *)&tmp.pw_uid);
			if (status == 0) parts--;
		}
		else if (!strcmp(key, "pw_gid"))
		{
			status |= _extract_uint32_from_xpc_object(value, (uint32_t *)&tmp.pw_gid);
			if (status == 0) parts--;
		}
		else if (!strcmp(key, "pw_change"))
		{
			status |= _extract_uint32_from_xpc_object(value, (uint32_t *)&tmp.pw_change);
			/* no parts check - this value is optional */
		}
		else if (!strcmp(key, "pw_expire"))
		{
			status |= _extract_uint32_from_xpc_object(value, (uint32_t *)&tmp.pw_expire);
			/* no parts check - this value is optional */
		}
		else if (!strcmp(key, "pw_class"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.pw_class);
			/* no parts check - this value is optional */
		}
		else if (!strcmp(key, "pw_gecos"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.pw_gecos);
			/* no parts check - this value is optional */
		}
		else if (!strcmp(key, "pw_dir"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.pw_dir);
			/* no parts check - this value is optional */
		}
		else if (!strcmp(key, "pw_shell"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.pw_shell);
			/* no parts check - this value is optional */
		}
		return true;
}
#undef tmp
#undef status
#undef parts

static si_item_t *
_extract_user_dict(si_mod_t *si, xpc_object_t reply, uint64_t valid_global, uint64_t valid_cat)
{
	struct passwd tmp;
	int status = 0;
	int parts = 3;

	tmp.pw_name = (char *)"";
	tmp.pw_passwd = (char *)"*";
	tmp.pw_uid = (uid_t)0;
	tmp.pw_gid = (gid_t)0;
	tmp.pw_change = (time_t)0;
	tmp.pw_expire = (time_t)0;
	tmp.pw_class = (char *)"";
	tmp.pw_gecos = (char *)"";
	tmp.pw_dir = (char *)"/var/empty";
	tmp.pw_shell = (char *)"/usr/bin/false";

	{ struct _extract_user_dict_ctx ctx = { &tmp, &status, &parts }; xpc_dictionary_apply_f(reply, _extract_user_dict_applier, &ctx); }

	if ((status != 0) || (parts != 0)) return NULL;

	return (si_item_t *)LI_ils_create("L4488ss44LssssL", (unsigned long)si, CATEGORY_USER, 1, valid_global, valid_cat, tmp.pw_name, tmp.pw_passwd, tmp.pw_uid, tmp.pw_gid, tmp.pw_change, tmp.pw_class, tmp.pw_gecos, tmp.pw_dir, tmp.pw_shell, tmp.pw_expire);
}

si_item_t *
_extract_user(si_mod_t *si, xpc_object_t reply, __unused const void *ignored, uint64_t valid_global, uint64_t valid_cat)
{
	xpc_type_t type;

	if (si == NULL) return NULL;
	if (reply == NULL) return NULL;

	type = xpc_get_type(reply);

	if (type == XPC_TYPE_ARRAY) return _extract_user_array(si, reply, valid_global, valid_cat);
	else if (type == XPC_TYPE_DICTIONARY) return _extract_user_dict(si, reply, valid_global, valid_cat);

	return NULL;
}

/*
 * group schema
 *
 *				name	: string
 *				gid		: uint32
 * optional		members	: array of string
 *
 */

static si_item_t *
_extract_group_array(si_mod_t *si, xpc_object_t reply, uint64_t valid_global, uint64_t valid_cat)
{
	si_item_t *item;
	struct group tmp;
	int i = 0;
	int arraycount = xpc_array_get_count(reply);

	if ((arraycount < 2) || (arraycount > 3)) return NULL;

	memset(&tmp, 0, sizeof(tmp));

	if (0 != _extract_string_from_xpc_array_index(reply, i++, (const char **)&tmp.gr_name)) return NULL;
	if (0 != _extract_uint32_from_xpc_array_index(reply, i++, (uint32_t *)&tmp.gr_gid)) return NULL;

	if (arraycount == 3)
	{
		if (0 != _extract_string_list_from_xpc_array_index(reply, i++, NULL, (char ***)&tmp.gr_mem)) return NULL;
	}

	/* default value */
	tmp.gr_passwd = (char *)"*";

	item = (si_item_t *) LI_ils_create("L4488ss4*", (unsigned long)si, CATEGORY_GROUP, 1, valid_global, valid_cat, tmp.gr_name, tmp.gr_passwd, tmp.gr_gid, tmp.gr_mem);

	free(tmp.gr_mem);

	return item;
}

struct _extract_group_dict_ctx { struct group *tmp; int *status; int *parts; };
#define tmp (*c->tmp)
#define status (*c->status)
#define parts (*c->parts)
static bool
_extract_group_dict_applier(void *ctx, const char *key, xpc_object_t value)
{
	struct _extract_group_dict_ctx *c = ctx;
		if (key == NULL) return true;
		else if (!strcmp(key, "gr_name"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.gr_name);
			if (status == 0) parts--;
		}
		else if (!strcmp(key, "gr_passwd"))
		{
			status |= _extract_string_from_xpc_object(value, (const char **)&tmp.gr_passwd);
			/* no parts check - this value is optional */
		}
		else if (!strcmp(key, "gr_gid"))
		{
			status |= _extract_uint32_from_xpc_object(value, (uint32_t *)&tmp.gr_gid);
			if (status == 0) parts--;
		}
		else if (!strcmp(key, "gr_mem"))
		{
			status |= _extract_string_list_from_xpc_array(value, NULL, (char ***)&tmp.gr_mem);
			/* no parts check - this value is optional */
		}
		return true;
}
#undef tmp
#undef status
#undef parts

static si_item_t *
_extract_group_dict(si_mod_t *si, xpc_object_t reply, uint64_t valid_global, uint64_t valid_cat)
{
	si_item_t *item;
	struct group tmp;
	int status = 0;
	int parts = 2;

	tmp.gr_name = (char *)"";
	tmp.gr_passwd = (char *)"*";
	tmp.gr_gid = (gid_t)0;
	tmp.gr_mem = NULL;

	{ struct _extract_group_dict_ctx ctx = { &tmp, &status, &parts }; xpc_dictionary_apply_f(reply, _extract_group_dict_applier, &ctx); }

	if ((status != 0) || (parts != 0))
	{
		free(tmp.gr_mem);
		return NULL;
	}

	item = (si_item_t *) LI_ils_create("L4488ss4*", (unsigned long)si, CATEGORY_GROUP, 1, valid_global, valid_cat, tmp.gr_name, tmp.gr_passwd, tmp.gr_gid, tmp.gr_mem);

	free(tmp.gr_mem);

	return item;
}

si_item_t *
_extract_group(si_mod_t *si, xpc_object_t reply, __unused const void *ignored, uint64_t valid_global, uint64_t valid_cat)
{
	xpc_type_t type;

	if (si == NULL) return NULL;
	if (reply == NULL) return NULL;

	type = xpc_get_type(reply);
	if (type == XPC_TYPE_ARRAY) return _extract_group_array(si, reply, valid_global, valid_cat);
	else if (type == XPC_TYPE_DICTIONARY) return _extract_group_dict(si, reply, valid_global, valid_cat);

	return NULL;
}

/*
 * netgroup schema
 *
 *				host	: string
 *				user	: string
 *				domain	: string
 *
 */

/* ---- reply handling of _ds_list, _ds_item, ds_grouplist and getgrouplist_internal (edited) ----
 * Each body is the Libinfo code that runs after the RPC returns; the RPC, validation and
 * si_list plumbing around it is dropped, and the reply is passed in. */

size_t
ds_decode_list(xpc_object_t reply, od_extract_t extract, si_item_t ***items)
{
	size_t n = 0;
	xpc_object_t result;
	*items = NULL;
	uint64_t va = 0, vb = 0;
	si_mod_t *si = (si_mod_t *)1;
	const void *extra = NULL;

	if (reply != NULL) {
		result = xpc_dictionary_get_value(reply, OD_RPC_RESULT);
		if (result != NULL && xpc_get_type(result) == XPC_TYPE_ARRAY) {
			for (size_t index = 0; index < xpc_array_get_count(result); index++) {
				xpc_object_t value = xpc_array_get_value(result, index);
				si_item_t *item = extract(si, value, extra, va, vb);
				if (item == NULL) continue; /* si_list_add ignores a NULL item */
				*items = realloc(*items, (n + 1) * sizeof(**items));
				(*items)[n++] = item;
			}
		}
	}
	return n;
}

si_item_t *
ds_decode_item(xpc_object_t result, od_extract_t extract)
{
	uint64_t va = 0, vb = 0;
	si_mod_t *si = (si_mod_t *)1;
	const void *extra = NULL;
	si_item_t *item = NULL;

	if (result != NULL) {
		if (xpc_dictionary_get_int64(result, OD_RPC_ERROR) == 0) {
			item = extract(si, result, extra, va, vb);
		}
	}

	return item;
}

si_item_t *
ds_decode_grouplist(xpc_object_t reply, const char *name)
{
	si_mod_t *si = (si_mod_t *)1;
	si_item_t *item = NULL;

	if (reply != NULL) {
		size_t gidptrsz;
		const gid_t *gidptr = xpc_dictionary_get_data(reply, "groups", &gidptrsz);
		uint32_t count = 0;
		uint64_t va = 0, vb = 0;

		/* see what we were sent */
		if (0 == _extract_uint32_from_xpc_dict(reply, "count", &count))
		{
			if (count != 0)
			{
				item = (si_item_t *)LI_ils_create("L4488s4@", (unsigned long)si, CATEGORY_GROUPLIST, 1, va, vb, name, count,
												  gidptrsz, gidptr);
			}
		}
	}

	return item;
}

int
libinfo_merge_grouplist(const si_item_t *item, int basegid, int32_t *groups_, uint32_t *ngroups)
{
	int i, j, x, g, add, max;
	gid_t *groups = (gid_t *)groups_;
	struct { int gl_count; gid_t *gl_gid; } gl_ = { (int)item->gl_count, (gid_t *)item->gl_gid }, *gl = &gl_;

	max = (*ngroups);
	*ngroups = 0;
	if (max <= 0) return 0;

	groups[0] = basegid;
	*ngroups = 1;

	x = 1;

	for (i = 0; i < gl->gl_count; i++)
	{
		g = gl->gl_gid[i];
		add = 1;
		for (j = 0; j < x; j++) {
			if (groups[j] == g) {
				add = 0;
				break;
			}
		}
		if (add == 0) continue;

		if (x >= max) return -1;
		groups[x] = g;
		x++;
		*ngroups = x;
	}

	return 0;
}

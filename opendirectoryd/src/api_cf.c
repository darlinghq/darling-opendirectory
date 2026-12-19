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

#include "api_cf.h"

#include <opendirectory/odutils.h>
#include <stdlib.h>
#include <string.h>

#include "dslocal.h"

static uint64_t code_of(ods_api_status_t s) {
	switch (s) {
		case ODS_API_OK: return 0;
		case ODS_API_PERMISSION: return ODD_OD_PERMISSION;
		case ODS_API_INVALID_TYPE: return ODD_OD_INVALID_TYPE;
		case ODS_API_ALREADY_EXISTS: return ODD_OD_ALREADY_EXISTS;
		case ODS_API_NO_LONGER_EXISTS: return ODD_OD_NO_LONGER_EXISTS;
		case ODS_API_VALUE_SCHEMA: return ODD_OD_VALUE_SCHEMA;
		case ODS_API_PLUGIN: return ODD_OD_PLUGIN;
		case ODS_API_DAEMON: return ODD_OD_DAEMON;
		case ODS_API_UNKNOWN_ATTRIBUTE: return ODD_OD_UNKNOWN_ATTRIBUTE;
		case ODS_API_VALUE_NOT_FOUND: return ODD_OD_VALUE_NOT_FOUND;
	}
	return ODD_OD_PLUGIN; /* a new status needs a row */
}

/* ---- request parameters: every value is type checked here, nothing is assumed from the codec ---- */

typedef struct {
	CFArrayRef list;
} params_t;

/* The UTF-8 text of parameter i into out (SCHEMA_MAX_STRING + 1 bytes); false when it is missing, not a string, or has an embedded NUL. */
static bool text_param(const params_t* p, CFIndex i, char out[SCHEMA_MAX_STRING + 1]) {
	CFTypeRef v = schema_get_value_at_index(p->list, (int)i);
	CFIndex used = 0;
	if (v == NULL || CFGetTypeID(v) != CFStringGetTypeID()) return false;
	if (CFStringGetBytes(v, CFRangeMake(0, CFStringGetLength(v)), kCFStringEncodingUTF8, 0, false, (UInt8*)out, SCHEMA_MAX_STRING, &used) != CFStringGetLength(v)) return false;
	out[used] = 0;
	return strlen(out) == (size_t)used;
}

static bool kind_of(const char* type, ods_rec_kind_t* kind) {
	if (!strcmp(type, "dsRecTypeStandard:Users")) { *kind = ODS_REC_USER; return true; }
	if (!strcmp(type, "dsRecTypeStandard:Groups")) { *kind = ODS_REC_GROUP; return true; }
	return false;
}

/* ---- reply values ---- */

static CFStringRef cfs(const char* s) { return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8); }

static void put(CFMutableDictionaryRef d, const char* key, CFArrayRef values) {
	CFStringRef k = cfs(key);
	CFDictionarySetValue(d, k, values);
	CFRelease(k);
	CFRelease(values);
}

static void put_text(CFMutableDictionaryRef d, const char* key, const char* text) {
	CFStringRef s = cfs(text);
	put(d, key, CFArrayCreate(NULL, (const void**)&s, 1, &kCFTypeArrayCallBacks));
	CFRelease(s);
}

static void put_id(CFMutableDictionaryRef d, const char* key, int32_t id) {
	char buf[16];
	snprintf(buf, sizeof(buf), "%d", id);
	put_text(d, key, buf);
}

/* The stored record as {attribute: [values]}; optional attributes that are empty are left out. */
static CFDictionaryRef record_attrs(const ods_api_result_t* r, ods_rec_kind_t kind) {
	CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	if (kind == ODS_REC_USER) {
		put_text(d, K_NAME, r->user.name);
		put_id(d, K_UID, r->user.uid);
		put_id(d, K_GID, r->user.gid);
		put_text(d, K_UUID, r->user.uuid);
		if (r->user.realname[0]) put_text(d, K_REALNAME, r->user.realname);
		put_text(d, K_HOME, r->user.home);
		put_text(d, K_SHELL, r->user.shell);
	} else {
		put_text(d, K_NAME, r->group.name);
		put_id(d, K_GID, r->group.gid);
		put_text(d, K_UUID, r->group.uuid);
		if (r->group.nmembers) {
			CFMutableArrayRef m = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
			for (size_t i = 0; i < r->group.nmembers; ++i) {
				CFStringRef s = cfs(r->group.members[i]);
				CFArrayAppendValue(m, s);
				CFRelease(s);
			}
			put(d, K_MEMBERS, m);
		}
	}
	return d;
}

static CFDataRef encode(CFDictionaryRef dict) {
	CFDataRef data = dict ? CFPropertyListCreateData(NULL, dict, kCFPropertyListBinaryFormat_v1_0, 0, NULL) : NULL;
	if (dict) CFRelease(dict);
	return data;
}

/* Error replies carry only the text: result [info] for create (the client reads index 0), [NULL, info] for the
 * others, [info, info] when the function is not known (whichever index the client reads). */
typedef enum { SHAPE_CREATE, SHAPE_OTHER, SHAPE_BOTH } shape_t;

static uint64_t fail(CFStringRef function, shape_t shape, uint64_t code, const char* info, CFDataRef* reply) {
	CFStringRef text = cfs(info);
	*reply = encode(shape == SHAPE_CREATE ? schema_construct_result(function, 1, text) :
	                shape == SHAPE_OTHER ? schema_construct_result(function, 2, NULL, text) : schema_construct_result(function, 2, text, text));
	CFRelease(text);
	return *reply ? code : ODD_OD_DAEMON;
}

typedef enum { FN_CREATE, FN_DELETE, FN_SET, FN_ADD, FN_REMOVE } fn_t;

static const struct { const char* name; fn_t fn; CFIndex nparams; } functions[] = {
	{"ODNodeCreateRecord", FN_CREATE, 2},
	{"ODRecordDelete", FN_DELETE, 2},
	{"ODRecordSetValue", FN_SET, 4},
	{"ODRecordAddValue", FN_ADD, 4},
	{"ODRecordRemoveValue", FN_REMOVE, 4},
};

static void free_values(char** v, size_t n) {
	for (size_t i = 0; i < n; ++i) free(v[i]);
	free(v);
}

/* The values of a Set (a list of strings) or the single value of Add/Remove; false on a wrong type or no memory. */
static bool value_params(const params_t* p, fn_t fn, char*** out, size_t* n) {
	CFTypeRef v = schema_get_value_at_index(p->list, 3);
	CFIndex count = 1;
	char** vals;
	*out = NULL;
	*n = 0;
	if (fn == FN_SET) {
		if (v == NULL || CFGetTypeID(v) != CFArrayGetTypeID()) return false;
		count = CFArrayGetCount(v);
	}
	vals = calloc(count + 1, sizeof(*vals));
	if (!vals) return false;
	for (CFIndex i = 0; i < count; ++i) {
		CFTypeRef e = fn == FN_SET ? CFArrayGetValueAtIndex(v, i) : v;
		CFIndex used = 0;
		if (e == kCFNull || e == NULL || CFGetTypeID(e) != CFStringGetTypeID()) { free_values(vals, count); return false; }
		vals[i] = malloc(SCHEMA_MAX_STRING + 1);
		if (!vals[i] || CFStringGetBytes(e, CFRangeMake(0, CFStringGetLength(e)), kCFStringEncodingUTF8, 0, false, (UInt8*)vals[i], SCHEMA_MAX_STRING, &used) != CFStringGetLength(e)) { free_values(vals, count); return false; }
		vals[i][used] = 0;
		if (strlen(vals[i]) != (size_t)used) { free_values(vals, count); return false; }
	}
	*out = vals;
	*n = count;
	return true;
}

uint64_t odd_api_handle(const ods_api_env_t* env, ods_world_t* world, uid_t euid, CFDataRef request, CFDataRef* reply, bool* changed) {
	CFStringRef function = NULL, error_fn = CFSTR("error");
	CFArrayRef list = NULL;
	params_t p;
	schema_status_t st;
	size_t f;
	char type[SCHEMA_MAX_STRING + 1], name[SCHEMA_MAX_STRING + 1], attr[SCHEMA_MAX_STRING + 1];
	char** values = NULL;
	size_t nvalues = 0;
	ods_rec_kind_t kind;
	ods_api_result_t res;
	uint64_t code = ODD_OD_DAEMON;
	CFDictionaryRef out = NULL;

	*reply = NULL;
	*changed = false;
	st = schema_deconstruct_request(request, &function, &list);
	if (st != SCHEMA_OK) {
		return fail(error_fn, SHAPE_BOTH, ODD_OD_NOT_SUPPORTED, st == SCHEMA_BAD_VERSION ? "unsupported protocol version" : st == SCHEMA_TOO_LARGE ? "request too large" : "malformed request", reply);
	}
	p.list = list;
	for (f = 0; f < sizeof(functions) / sizeof(*functions); ++f) {
		CFStringRef n = cfs(functions[f].name);
		bool same = CFStringCompare(function, n, 0) == kCFCompareEqualTo;
		CFRelease(n);
		if (same) break;
	}
	if (f == sizeof(functions) / sizeof(*functions)) {
		code = fail(function, SHAPE_BOTH, ODD_OD_NOT_SUPPORTED, "unknown function", reply);
		goto done;
	}
	{
		fn_t fn = functions[f].fn;
		bool create = fn == FN_CREATE;
		shape_t shape = create ? SHAPE_CREATE : SHAPE_OTHER;
		if (CFArrayGetCount(list) != functions[f].nparams || !text_param(&p, 0, type) || !text_param(&p, 1, name) || (fn >= FN_SET && !text_param(&p, 2, attr)) ||
		    (fn >= FN_SET && !value_params(&p, fn, &values, &nvalues))) {
			code = fail(function, shape, ODD_OD_PARAMETER, "wrong parameters", reply);
			goto done;
		}
		if (!kind_of(type, &kind)) {
			code = fail(function, shape, ODD_OD_INVALID_TYPE, "only users and groups are supported", reply);
			goto done;
		}
		memset(&res, 0, sizeof(res));
		if (create) ods_api_create_record(env, world, euid, kind, name, &res);
		else if (fn == FN_DELETE) ods_api_delete_record(env, world, euid, kind, name, &res);
		else ods_api_change_attribute(env, world, euid, kind, name, fn == FN_SET ? ODS_ATTR_SET : fn == FN_ADD ? ODS_ATTR_ADD : ODS_ATTR_REMOVE, attr, (const char* const*)values, nvalues, &res);
		*changed = res.changed;
		code = code_of(res.status);
		if (code != 0) {
			code = fail(function, shape, code, res.info ? res.info : "the operation failed", reply);
		} else {
			if (fn != FN_DELETE) out = record_attrs(&res, kind);
			if (create) {
				CFStringRef n = cfs(kind == ODS_REC_USER ? res.user.name : res.group.name);
				*reply = encode(schema_construct_result(function, 2, n, out));
				CFRelease(n);
			} else {
				*reply = encode(schema_construct_result(function, 2, out, NULL));
			}
			if (out) CFRelease(out);
			if (!*reply) code = ODD_OD_DAEMON;
		}
		ods_api_result_free(&res);
	}
done:
	if (values) free_values(values, nvalues);
	if (function) CFRelease(function);
	if (list) CFRelease(list);
	return code;
}

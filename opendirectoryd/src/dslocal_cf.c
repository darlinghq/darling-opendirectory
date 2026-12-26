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

#include "dslocal_cf.h"

#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "dslocal.h"

/* A CFDictionary of CFArrays of CFStrings as an ods_dsdict_t. Strings are copied into a table of
 * malloc'd UTF-8 buffers when the dictionary is built, so the accessors hand out stable pointers. */
typedef struct {
	char** keys;
	size_t nkeys;
	char*** values; /* values[k] is NULL when keys[k]'s value is not an array of strings */
	size_t* nvalues;
} cfdict_t;

/* ODS_E_NOMEM only when malloc fails; a string CoreFoundation cannot convert (a binary plist can hold an unpaired
 * surrogate, which CF does not validate on load) or one containing an embedded NUL is ODS_E_INVALID_FIELD. */
static ods_err_t utf8(CFStringRef s, char** out) {
	CFIndex slen = CFStringGetLength(s);
	CFIndex size = CFStringGetMaximumSizeForEncoding(slen, kCFStringEncodingUTF8) + 1;
	CFIndex used = 0;
	*out = malloc((size_t)size);
	if (!*out) return ODS_E_NOMEM;
	if (CFStringGetBytes(s, CFRangeMake(0, slen), kCFStringEncodingUTF8, 0, false, (UInt8*)*out, size - 1, &used) != slen) {
		free(*out);
		*out = NULL;
		return ODS_E_INVALID_FIELD;
	}
	(*out)[used] = '\0';
	if (strlen(*out) != (size_t)used) {
		free(*out);
		*out = NULL;
		return ODS_E_INVALID_FIELD;
	}
	return ODS_OK;
}

static void cfdict_free(cfdict_t* d) {
	for (size_t k = 0; k < d->nkeys; ++k) {
		free(d->keys[k]);
		if (d->values[k])
			for (size_t i = 0; i < d->nvalues[k]; ++i) free(d->values[k][i]);
		free(d->values[k]);
	}
	free(d->keys);
	free(d->values);
	free(d->nvalues);
}

/* ODS_OK; ODS_E_INVALID_FIELD with *reason for a record that cannot be a dslocal record (a non-string key);
 * ODS_E_NOMEM only for a real allocation failure. A value that is not an array of strings is not an error here:
 * the converter refuses the record when it needs that key. */
static ods_err_t cfdict_build(cfdict_t* d, CFDictionaryRef dict, const char** reason) {
	CFIndex n = CFDictionaryGetCount(dict);
	CFTypeRef* ks = calloc((size_t)n + 1, sizeof(*ks));
	CFTypeRef* vs = calloc((size_t)n + 1, sizeof(*vs));
	d->nkeys = 0;
	d->keys = calloc((size_t)n + 1, sizeof(*d->keys));
	d->values = calloc((size_t)n + 1, sizeof(*d->values));
	d->nvalues = calloc((size_t)n + 1, sizeof(*d->nvalues));
	ods_err_t err = ks && vs && d->keys && d->values && d->nvalues ? ODS_OK : ODS_E_NOMEM;
	if (!err) CFDictionaryGetKeysAndValues(dict, ks, vs);
	for (CFIndex k = 0; !err && k < n; ++k) {
		if (CFGetTypeID(ks[k]) != CFStringGetTypeID()) { *reason = "non-string key"; err = ODS_E_INVALID_FIELD; break; }
		if ((err = utf8(ks[k], &d->keys[d->nkeys]))) { if (err == ODS_E_INVALID_FIELD) *reason = "key is not valid UTF-8"; break; }
		size_t idx = d->nkeys++;
		if (CFGetTypeID(vs[k]) != CFArrayGetTypeID()) continue;
		CFIndex m = CFArrayGetCount(vs[k]);
		char** arr = calloc((size_t)m + 1, sizeof(*arr));
		if (!arr) { err = ODS_E_NOMEM; break; }
		bool strings = true;
		for (CFIndex i = 0; i < m; ++i) {
			CFTypeRef v = CFArrayGetValueAtIndex(vs[k], i);
			if (CFGetTypeID(v) != CFStringGetTypeID()) { strings = false; break; }
			if ((err = utf8(v, &arr[i]))) { if (err == ODS_E_INVALID_FIELD) *reason = "value is not valid UTF-8"; strings = false; break; }
		}
		if (strings) {
			d->values[idx] = arr;
			d->nvalues[idx] = (size_t)m;
		} else {
			for (CFIndex i = 0; i < m; ++i) free(arr[i]);
			free(arr);
		}
	}
	free(ks);
	free(vs);
	return err;
}

static size_t cf_nkeys(void* ctx) { return ((cfdict_t*)ctx)->nkeys; }
static const char* cf_key(void* ctx, size_t i) { return ((cfdict_t*)ctx)->keys[i]; }

static int cf_nvalues(void* ctx, const char* key) {
	cfdict_t* d = ctx;
	for (size_t k = 0; k < d->nkeys; ++k)
		if (strcmp(d->keys[k], key) == 0) return d->values[k] ? (int)d->nvalues[k] : -1;
	return -1;
}

static const char* cf_value(void* ctx, const char* key, size_t i) {
	cfdict_t* d = ctx;
	for (size_t k = 0; k < d->nkeys; ++k)
		if (strcmp(d->keys[k], key) == 0) return d->values[k][i];
	return NULL;
}

ods_err_t odd_dslocal_load(const char* path, const char* file_name, bool is_group, ods_user_t* u, ods_group_t* g, const char** reason) {
	/* A FIFO or device swapped in after the caller's check must not block this read, and a symlink is refused. */
	int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) { *reason = "cannot open (missing or a symlink)"; return ODS_E_INVALID_FIELD; }
	struct stat st;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); *reason = "not a regular file"; return ODS_E_INVALID_FIELD; }
	char* buf = malloc(ODS_DSLOCAL_FILE_MAX + 1);
	size_t len = 0;
	bool read_err = false;
	while (buf && len <= ODS_DSLOCAL_FILE_MAX) {
		ssize_t r = read(fd, buf + len, ODS_DSLOCAL_FILE_MAX + 1 - len);
		if (r < 0 && errno == EINTR) continue;
		if (r < 0) { read_err = true; break; }
		if (r == 0) break;
		len += (size_t)r;
	}
	close(fd);
	if (!buf) return ODS_E_NOMEM;
	if (read_err) { free(buf); *reason = "read error"; return ODS_E_IO; }
	if (len > ODS_DSLOCAL_FILE_MAX) { free(buf); *reason = "file too large"; return ODS_E_TOO_LONG; }

	CFDataRef data = CFDataCreate(kCFAllocatorDefault, (const UInt8*)buf, (CFIndex)len);
	free(buf);
	if (!data) return ODS_E_NOMEM;
	CFPropertyListRef plist = CFPropertyListCreateWithData(kCFAllocatorDefault, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (!plist) { *reason = "not a property list"; return ODS_E_INVALID_FIELD; }
	if (CFGetTypeID(plist) != CFDictionaryGetTypeID()) { CFRelease(plist); *reason = "top level is not a dictionary"; return ODS_E_INVALID_FIELD; }

	cfdict_t cd;
	memset(&cd, 0, sizeof(cd));
	ods_err_t e;
	if ((e = cfdict_build(&cd, plist, reason)) == ODS_OK) {
		ods_dsdict_t d = {&cd, cf_nkeys, cf_key, cf_nvalues, cf_value};
		e = is_group ? ods_dslocal_group(&d, file_name, g, reason) : ods_dslocal_user(&d, file_name, u, reason);
	}
	cfdict_free(&cd);
	CFRelease(plist);
	return e;
}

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

#include "world.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <dirent.h>

#define WORLD_FILE_MAX (16u << 20)

static void free_records(ods_world_t* w) {
	for (size_t i = 0; i < w->nrecords; ++i) free(w->records[i].path);
	w->nrecords = 0;
}

void ods_world_init(ods_world_t* w, const char* passwd, const char* master, const char* group, const char* users_dir, const char* groups_dir, ods_record_loader_t loader) {
	memset(w, 0, sizeof(*w));
	w->path[ODS_WATCH_PASSWD] = passwd;
	w->path[ODS_WATCH_MASTER] = master;
	w->path[ODS_WATCH_GROUP] = group;
	w->path[ODS_WATCH_USERS_DIR] = users_dir;
	w->path[ODS_WATCH_GROUPS_DIR] = groups_dir;
	w->loader = loader;
	ods_flat_init(&w->flat);
	ods_store_init(&w->store);
	ods_store_set_flat(&w->store, &w->flat);
}

void ods_world_free(ods_world_t* w) {
	free_records(w);
	free(w->records);
	ods_store_free(&w->store);
	ods_flat_free(&w->flat);
}

static ods_sig_t sig_of(const char* path) {
	ods_sig_t s;
	struct stat st;
	memset(&s, 0, sizeof(s));
	if (stat(path, &st) != 0) return s; /* missing and unreadable look the same; read_file tells them apart */
	s.present = true;
	s.dev = st.st_dev;
	s.ino = st.st_ino;
	s.size = st.st_size;
#ifdef __APPLE__
	s.sec = st.st_mtimespec.tv_sec;
	s.nsec = st.st_mtimespec.tv_nsec;
#else
	s.sec = st.st_mtim.tv_sec;
	s.nsec = st.st_mtim.tv_nsec;
#endif
	return s;
}

static bool sig_equal(const ods_sig_t* a, const ods_sig_t* b) {
	return a->present == b->present && a->dev == b->dev && a->ino == b->ino && a->size == b->size && a->sec == b->sec && a->nsec == b->nsec;
}

/* ENOENT gives an empty file (*text NULL, *len 0); any other failure returns an errno value. */
static int read_file(const char* path, char** text, size_t* len) {
	*text = NULL;
	*len = 0;
	/* O_NONBLOCK: a FIFO swapped in cannot block the open; the fstat below refuses it. Symlinks are followed as Libinfo's fopen does. */
	int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) return errno == ENOENT ? 0 : errno;
	struct stat st;
	int err = 0;
	if (fstat(fd, &st) != 0) err = errno;
	else if (!S_ISREG(st.st_mode) || st.st_size > (off_t)WORLD_FILE_MAX) err = EFBIG;
	char* buf = err ? NULL : malloc((size_t)st.st_size + 1);
	if (!err && !buf) err = ENOMEM;
	size_t n = 0;
	while (!err && n < (size_t)st.st_size) {
		ssize_t r = read(fd, buf + n, (size_t)st.st_size - n);
		if (r < 0 && errno == EINTR) continue;
		if (r < 0) err = errno;
		else if (r == 0) break; /* shrank since fstat: use what is there */
		else n += (size_t)r;
	}
	close(fd);
	if (err) {
		free(buf);
		return err;
	}
	*text = buf;
	*len = n;
	return 0;
}

static int cmp_str(const void* a, const void* b) { return strcmp(*(const char* const*)a, *(const char* const*)b); }

static bool is_record_name(const char* n) {
	size_t len = strlen(n);
	return n[0] != '.' && len > 6 && strcmp(n + len - 6, ".plist") == 0;
}

/* Loads every record file of one directory, in name order so enumeration is stable. */
static ods_err_t load_dir(ods_world_t* w, const char* dir, bool is_group) {
	DIR* d = opendir(dir);
	if (!d) return errno == ENOENT ? ODS_OK : ODS_E_IO;
	char** names = NULL;
	size_t n = 0, cap = 0;
	ods_err_t result = ODS_OK;
	for (struct dirent* de; (de = readdir(d));) {
		if (!is_record_name(de->d_name)) continue;
		if (!ods_grow(NULL, (void**)&names, &cap, n, sizeof(*names), ODS_RECORDS_MAX * 2) || !(names[n] = strdup(de->d_name))) {
			if (n >= ODS_RECORDS_MAX * 2) break; /* more files than the store holds: the rest cannot load */
			result = ODS_E_NOMEM;
			break;
		}
		++n;
	}
	closedir(d);
	if (n) qsort(names, n, sizeof(*names), cmp_str);
	for (size_t i = 0; i < n && result == ODS_OK; ++i) {
		size_t plen = strlen(dir) + strlen(names[i]) + 2;
		char* path = malloc(plen);
		if (!path) { result = ODS_E_NOMEM; break; }
		snprintf(path, plen, "%s/%s", dir, names[i]);
		if (!ods_grow(NULL, (void**)&w->records, &w->cap_records, w->nrecords, sizeof(*w->records), SIZE_MAX / 2)) {
			free(path);
			result = ODS_E_NOMEM;
			break;
		}
		w->records[w->nrecords].path = path;
		w->records[w->nrecords++].sig = sig_of(path);

		const char* reason = "";
		ods_user_t u;
		ods_group_t g;
		memset(&g, 0, sizeof(g));
		struct stat st;
		ods_err_t e;
		if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) { e = ODS_E_INVALID_FIELD; reason = "not a regular file (symlinks are refused)"; }
		else if ((e = w->loader(path, names[i], is_group, &u, &g, &reason)) == ODS_OK)
			e = is_group ? ods_store_add_group(&w->store, &g) : ods_store_add_user(&w->store, &u);
		/* Still counted as refused, but kept hidden: its id stays taken, and it returns when the flat entry goes. */
		if (e == ODS_E_COLLISION) {
			ods_err_t shadow = is_group ? ods_store_add_shadowed_group(&w->store, &g) : ods_store_add_shadowed_user(&w->store, &u);
			if (shadow == ODS_E_NOMEM) e = shadow; /* any other refusal keeps the collision as the reason */
		}
		if (is_group) free(g.members);
		if (e == ODS_E_NOMEM) { result = e; break; }
		if (e) {
			if (w->nrejects_kept < ODS_REJECTS_KEPT) {
				ods_reject_t* r = &w->rejects[w->nrejects_kept++];
				snprintf(r->path, sizeof(r->path), "%s", path);
				r->reason = *reason ? reason : ods_strerror(e);
			}
			++w->rejected;
		}
	}
	for (size_t i = 0; i < n; ++i) free(names[i]);
	free(names);
	return result;
}

static bool records_changed(const ods_world_t* w) {
	for (size_t i = 0; i < w->nrecords; ++i) {
		ods_sig_t s = sig_of(w->records[i].path);
		if (!sig_equal(&s, &w->records[i].sig)) return true;
	}
	return false;
}

/* File systems stamp mtime from a coarse clock, so two changes within one tick give a directory the same
 * signature. Before loading something that has only just changed, wait until a later change must get a new one. */
#define SETTLE_NSEC 20000000L

static bool just_changed(const ods_sig_t* s) {
	struct timespec now;
	if (!s->present || clock_gettime(CLOCK_REALTIME, &now) != 0) return false;
	long long age = ((long long)now.tv_sec - (long long)s->sec) * 1000000000LL + (now.tv_nsec - (long long)s->nsec);
	return age > -SETTLE_NSEC && age < SETTLE_NSEC;
}

static void settle(ods_world_t* w, ods_sig_t now[ODS_WATCH_COUNT]) {
	bool wait = false;
	for (int i = 0; i < ODS_WATCH_COUNT; ++i) wait = wait || just_changed(&now[i]);
	if (!wait) return;
	struct timespec ts = {0, SETTLE_NSEC};
	while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
	for (int i = 0; i < ODS_WATCH_COUNT; ++i) now[i] = sig_of(w->path[i]);
}

static ods_err_t refresh_all(ods_world_t* w, bool* changed) {
	ods_sig_t now[ODS_WATCH_COUNT];
	bool differs = !w->loaded;
	for (int i = 0; i < ODS_WATCH_COUNT; ++i) {
		now[i] = sig_of(w->path[i]);
		if (!sig_equal(&now[i], &w->sig[i])) differs = true;
	}
	differs = differs || records_changed(w);
	*changed = differs;
	if (!differs) return ODS_OK;
	settle(w, now);

	/* Signatures were taken before the reads: a write in between is seen again on the next refresh. */
	memcpy(w->sig, now, sizeof(now));
	w->loaded = true;
	ods_flat_clear(&w->flat);
	ods_store_free(&w->store);
	ods_store_set_flat(&w->store, &w->flat);
	free_records(w);
	w->rejected = 0;
	w->nrejects_kept = 0;

	for (int i = ODS_WATCH_PASSWD; i <= ODS_WATCH_GROUP; ++i) {
		char* text;
		size_t len;
		if (read_file(w->path[i], &text, &len) != 0) {
			ods_flat_clear(&w->flat);
			w->flat.failed = 1;
			break;
		}
		ods_err_t e = i == ODS_WATCH_GROUP ? ods_flat_parse_group(&w->flat, text, len) : ods_flat_parse_passwd(&w->flat, text, len);
		free(text);
		if (e == ODS_E_NOMEM) return e;
	}

	/* A failed flat set makes every add return ODS_E_UNAVAILABLE: those records are counted as refused and the store stays empty. */
	ods_err_t e = load_dir(w, w->path[ODS_WATCH_USERS_DIR], false);
	if (e == ODS_OK) e = load_dir(w, w->path[ODS_WATCH_GROUPS_DIR], true);
	return e;
}

ods_err_t ods_world_refresh(ods_world_t* w, bool* changed) {
	ods_err_t e = refresh_all(w, changed);
	if (e != ODS_OK) {
		/* Half a load must not be served until some file happens to change: fail closed and load again next time. */
		ods_store_free(&w->store);
		ods_store_set_flat(&w->store, &w->flat);
		ods_flat_clear(&w->flat);
		w->flat.failed = 1;
		w->loaded = false;
		memset(w->sig, 0, sizeof(w->sig));
		*changed = true;
	}
	return e;
}

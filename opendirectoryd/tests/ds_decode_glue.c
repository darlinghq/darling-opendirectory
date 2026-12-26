// Test glue for ds_decode.c: stands in for LI_ils_create (ils.c) by copying the item into plain memory.
#include "ds_decode.h"

#include <stdlib.h>
#include <string.h>

static char* dup_or_null(const char* s) {
	if (!s) return NULL;
	char* d = strdup(s);
	if (!d) abort();
	return d;
}

si_item_t* test_ils_create(const char* fmt, ...) {
	si_item_t* it = calloc(1, sizeof(*it));
	if (!it) abort();
	va_list ap;
	va_start(ap, fmt);
	(void)va_arg(ap, unsigned long); /* si */
	it->cat = (int)va_arg(ap, uint32_t);
	(void)va_arg(ap, uint32_t); /* version */
	(void)va_arg(ap, uint64_t); /* valid_global */
	(void)va_arg(ap, uint64_t); /* valid_cat */
	if (!strcmp(fmt, "L4488ss44LssssL")) {
		it->pw.pw_name = dup_or_null(va_arg(ap, char*));
		it->pw.pw_passwd = dup_or_null(va_arg(ap, char*));
		it->pw.pw_uid = va_arg(ap, uint32_t);
		it->pw.pw_gid = va_arg(ap, uint32_t);
		it->pw.pw_change = (time_t)va_arg(ap, unsigned long);
		it->pw.pw_class = dup_or_null(va_arg(ap, char*));
		it->pw.pw_gecos = dup_or_null(va_arg(ap, char*));
		it->pw.pw_dir = dup_or_null(va_arg(ap, char*));
		it->pw.pw_shell = dup_or_null(va_arg(ap, char*));
		it->pw.pw_expire = (time_t)va_arg(ap, unsigned long);
	} else if (!strcmp(fmt, "L4488ss4*")) {
		it->gr.gr_name = dup_or_null(va_arg(ap, char*));
		it->gr.gr_passwd = dup_or_null(va_arg(ap, char*));
		it->gr.gr_gid = va_arg(ap, uint32_t);
		char** mem = va_arg(ap, char**);
		size_t n = 0;
		while (mem && mem[n]) ++n;
		it->gr.gr_mem = calloc(n + 1, sizeof(char*));
		if (!it->gr.gr_mem) abort();
		for (size_t i = 0; i < n; ++i) it->gr.gr_mem[i] = dup_or_null(mem[i]);
	} else if (!strcmp(fmt, "L4488s4@")) {
		(void)va_arg(ap, char*); /* name */
		it->gl_count = va_arg(ap, uint32_t);
		it->gl_datalen = va_arg(ap, uint32_t);
		const void* data = va_arg(ap, const void*);
		it->gl_gid = malloc(it->gl_datalen ? it->gl_datalen : 1);
		if (!it->gl_gid) abort();
		if (it->gl_datalen && data) memcpy(it->gl_gid, data, it->gl_datalen);
	} else {
		abort();
	}
	va_end(ap);
	return it;
}

void test_item_free(si_item_t* it) {
	if (!it) return;
	free(it->pw.pw_name); free(it->pw.pw_passwd); free(it->pw.pw_class);
	free(it->pw.pw_gecos); free(it->pw.pw_dir); free(it->pw.pw_shell);
	free(it->gr.gr_name); free(it->gr.gr_passwd);
	for (size_t i = 0; it->gr.gr_mem && it->gr.gr_mem[i]; ++i) free(it->gr.gr_mem[i]);
	free(it->gr.gr_mem);
	free(it->gl_gid);
	free(it);
}

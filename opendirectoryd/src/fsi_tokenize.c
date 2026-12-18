/*
 * Copyright (c) 2008-2015 Apple Inc.  All rights reserved.
 *
 * @APPLE_LICENSE_HEADER_START@
 * 
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this
 * file.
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

/*
 * _fsi_tokenize is copied unmodified from Libinfo lookup.subproj/file_module.c
 * (Darling's src/external/Libinfo pin 0f5de34, where it is identical to the copy at
 * 2622f881 that lines 158-237 were taken from), so the daemon splits flat-file lines exactly as Libinfo's
 * file module does. Only _fsi_append_string differs: Libinfo's rescans the list
 * on every call and uses BSD reallocf, so this one keeps the length in a header
 * (O(1) appends) and fsi_tokens_* wrap it.
 */

#include "fsi_tokenize.h"

#include <stdlib.h>
#include <string.h>

typedef struct { size_t len, cap; } fsi_hdr_t;

static char**
_fsi_append_string(char* s, char** l) {
	fsi_hdr_t* h = l ? (fsi_hdr_t*)l - 1 : NULL;
	if (s == NULL) return l;
	if (h == NULL || h->len + 2 > h->cap) {
		size_t cap = h ? h->cap * 2 : 8;
		fsi_hdr_t* n = realloc(h, sizeof(*h) + cap * sizeof(char*));
		if (n == NULL) { free(h); return NULL; }
		if (h == NULL) n->len = 0;
		n->cap = cap;
		h = n;
	}
	l = (char**)(h + 1);
	l[h->len] = s;
	l[h->len + 1] = NULL;
	++h->len;
	return l;
}

size_t fsi_tokens_count(char** t) { return t ? ((fsi_hdr_t*)t - 1)->len : 0; }
void fsi_tokens_free(char** t) { if (t) free((fsi_hdr_t*)t - 1); }

char **
_fsi_tokenize(char *data, const char *sep, int trailing_empty, int *ntokens)
{
	char **tokens;
	int p, i, start, end, more, len, end_on_sep;
	int scanning;

	tokens = NULL;
	end_on_sep = 0;

	if (data == NULL) return NULL;

	if (ntokens != NULL) *ntokens = 0;
	if (sep == NULL)
	{
		tokens = _fsi_append_string(data, tokens);
		if (ntokens != NULL) *ntokens = *ntokens + 1;
		return tokens;
	}

	len = strlen(sep);
	p = 0;

	while (data[p] != '\0')
	{
		end_on_sep = 1;
		/* skip leading white space */
		while ((data[p] == ' ') || (data[p] == '\t') || (data[p] == '\n')) p++;

		/* check for end of line */
		if (data[p] == '\0') break;

		/* scan for separator */
		start = p;
		end = p;
		scanning = 1;
		end_on_sep = 0;

		while (scanning == 1)
		{
			if (data[p] == '\0') break;

			for (i = 0; i < len; i++)
			{
				if (data[p] == sep[i])
				{
					scanning = 0;
					end_on_sep = 1;
					break;
				}
			}

			/* end is last non-whitespace character */
			if ((scanning == 1) && (data[p] != ' ') && (data[p] != '\t') && (data[p] != '\n')) end = p;

			p += scanning;
		}

		/* see if there's data left after p */
		more = 0;
		if (data[p] != '\0') more = 1;

		/* set the character following the token to nul */
		if (start == p) data[p] = '\0';
		else data[end + 1] = '\0';

		tokens = _fsi_append_string(data + start, tokens);
		if (ntokens != NULL) *ntokens = *ntokens + 1;
		p += more;
	}

	if ((end_on_sep == 1) && (trailing_empty != 0))
	{
		/* if the scan ended on an empty token, add a null string */
		tokens = _fsi_append_string(data + p, tokens);
		if (ntokens != NULL) *ntokens = *ntokens + 1;
	}

	return tokens;
}

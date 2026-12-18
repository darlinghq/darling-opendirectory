#ifndef OPENDIRECTORYD_FSI_TOKENIZE_H
#define OPENDIRECTORYD_FSI_TOKENIZE_H

#include <stddef.h>

/* Splits `data` in place at any byte of `sep`, trimming spaces, tabs and newlines around each token.
 * Free the result with fsi_tokens_free; fsi_tokens_count is the number of tokens actually stored. */
char** _fsi_tokenize(char* data, const char* sep, int trailing_empty, int* ntokens);
size_t fsi_tokens_count(char** tokens);
void fsi_tokens_free(char** tokens);

#endif

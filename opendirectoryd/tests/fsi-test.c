// Host test for src/fsi_tokenize.c. Run from the repository root:
//   cc -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -I opendirectoryd/src opendirectoryd/tests/fsi-test.c opendirectoryd/src/fsi_tokenize.c -o fsi-test && ./fsi-test
#include "check.h"
#include "fsi_tokenize.h"

static void tokens(const char* in, const char* sep, int trailing, size_t n, const char* const* want) {
	char buf[128];
	snprintf(buf, sizeof(buf), "%s", in);
	int nt = 0;
	char** t = _fsi_tokenize(buf, sep, trailing, &nt);
	CHECK((size_t)nt == n && fsi_tokens_count(t) == n);
	for (size_t i = 0; i < n && i < fsi_tokens_count(t); ++i) CHECK(strcmp(t[i], want[i]) == 0);
	fsi_tokens_free(t);
}

int main(void) {
	tokens("sp : *: 602 :1", ":", 1, 4, (const char* const[]){"sp", "*", "602", "1"});
	tokens("root, alice ,,bob", ",", 1, 4, (const char* const[]){"root", "alice", "", "bob"});
	tokens("a:b:", ":", 1, 3, (const char* const[]){"a", "b", ""});
	tokens("a:b:", ":", 0, 2, (const char* const[]){"a", "b"});
	tokens("  \t ", ":", 1, 1, (const char* const[]){""}); /* an empty last token is kept */
	tokens("  \t ", ":", 0, 0, NULL);
	tokens("", ",", 1, 0, NULL);
	char many[4000];
	size_t p = 0;
	for (int i = 0; i < 500; ++i) p += (size_t)sprintf(many + p, "m%d,", i);
	int nt = 0;
	char** t = _fsi_tokenize(many, ",", 1, &nt);
	CHECK(nt == 501 && fsi_tokens_count(t) == 501 && strcmp(t[499], "m499") == 0);
	fsi_tokens_free(t);
	return finish("fsi-test");
}

// Shared by the host tests: count failures, exit nonzero from main.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ods_err.h"

static int failures = 0;

#define CHECK(cond) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); ++failures; } } while (0)
#define CHECK_ERR(expected, expr) do { ods_err_t e_ = (expr); if (e_ != (expected)) { fprintf(stderr, "FAIL %s:%d: %s -> %s, expected %s\n", __FILE__, __LINE__, #expr, ods_strerror(e_), ods_strerror(expected)); ++failures; } } while (0)

static int finish(const char* name) {
	if (failures) {
		fprintf(stderr, "%s: %d failure(s)\n", name, failures);
		return 1;
	}
	printf("%s: ok\n", name);
	return 0;
}

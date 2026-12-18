// Host test for src/rpc.c. Run from the repository root:
//   cc -std=c11 -Wall -Wextra -Werror -I opendirectoryd/src opendirectoryd/tests/rpc-test.c opendirectoryd/src/rpc.c -o rpc-test && ./rpc-test
#include <stdio.h>

#include "rpc.h"

static int failures = 0;

static void check(const char* name, odd_rpc_t expected) {
	odd_rpc_t got = odd_rpc_from_name(name);
	if (got != expected) {
		fprintf(stderr, "FAIL: \"%s\" -> %d, expected %d\n", name ? name : "(null)", (int)got, (int)expected);
		++failures;
	}
}

int main(void) {
	check("mbr_identifier_translate", odd_rpc_mbr_identifier_translate);
	check("mbr_check_service_membership", odd_rpc_mbr_check_service_membership);
	check("mbr_set_identifier_ttl", odd_rpc_mbr_set_identifier_ttl);
	check("mbr_check_membership", odd_rpc_mbr_check_membership);
	check("mbr_cache_flush", odd_rpc_mbr_cache_flush);
	check(NULL, odd_rpc_unknown);
	check("", odd_rpc_unknown);
	check("bogus", odd_rpc_unknown);
	check("mbr_check", odd_rpc_unknown);
	check("mbr_cache_flushX", odd_rpc_unknown);
	if (failures) {
		return 1;
	}
	puts("ok");
	return 0;
}

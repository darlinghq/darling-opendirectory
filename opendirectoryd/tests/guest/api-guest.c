// Guest test for the opendirectoryd api service: records written through the api (by the daemon's C XML
// writer) are read back through libc, so the CF loader (dslocal_cf.c) must agree with the writer.
// Needs a daemon with the api service registered and the opendirectory_internal codec linked in:
//   api-guest            run as any user; the steps that change records need euid 0, which the process takes with seteuid
// Prints one PASS/FAIL line per check; exit 1 on a FAIL, 3 when it cannot become euid 0.
#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <grp.h>
#include <opendirectory/odconstants.h>
#include <opendirectory/odutils.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

#define USERS CFSTR("dsRecTypeStandard:Users")
#define GROUPS CFSTR("dsRecTypeStandard:Groups")
#define REALNAME CFSTR("dsAttrTypeStandard:RealName")
#define MEMBERS CFSTR("dsAttrTypeStandard:GroupMembership")
#define NAME "oddapi1"
#define GROUP "oddapig"
// Markup characters, quotes and a non-ASCII letter: what the XML writer has to escape and the loader to restore.
#define REAL_TEXT "A&B <\"x\"> 'y' \xc3\xa9"

static int failures;

static void check(int ok, const char* what) {
	printf("%s %s\n", ok ? "PASS" : "FAIL", what);
	if (!ok) ++failures;
}

typedef struct {
	uint64_t code; /* kODXPCReplyError; UINT64_MAX when there was no reply at all */
	CFArrayRef result;
} answer_t;

static void answer_free(answer_t* a) {
	if (a->result) CFRelease(a->result);
}

/* One call on a fresh connection (the peer's credentials are read when the first message arrives). */
static answer_t call(CFDictionaryRef request) {
	answer_t a = {UINT64_MAX, NULL};
	CFDataRef data = CFPropertyListCreateData(NULL, request, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
	if (!data) return a;
	xpc_connection_t c = xpc_connection_create_mach_service(kODAPIPortName, NULL, 0);
	xpc_connection_set_event_handler(c, ^(xpc_object_t e) { (void)e; });
	xpc_connection_resume(c);
	xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_data(m, kODXPCMessageRequest, CFDataGetBytePtr(data), CFDataGetLength(data));
	xpc_object_t r = xpc_connection_send_message_with_reply_sync(c, m);
	if (xpc_get_type(r) == XPC_TYPE_DICTIONARY) {
		a.code = xpc_dictionary_get_uint64(r, kODXPCReplyError);
		size_t len = 0;
		const void* bytes = xpc_dictionary_get_data(r, kODXPCReplyData, &len);
		if (bytes) {
			CFDataRef rd = CFDataCreate(NULL, bytes, len);
			CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, rd, kCFPropertyListImmutable, NULL, NULL);
			CFStringRef fn = NULL;
			schema_deconstruct_result(plist, &fn, &a.result);
			if (fn) CFRelease(fn);
			if (plist) CFRelease(plist);
			CFRelease(rd);
		}
	}
	xpc_release(r);
	xpc_release(m);
	xpc_connection_cancel(c);
	xpc_release(c);
	CFRelease(data);
	return a;
}

#define CALL(fn, n, ...) ({ CFDictionaryRef q_ = schema_construct_request(CFSTR(fn), n, __VA_ARGS__); answer_t a_ = call(q_); CFRelease(q_); a_; })

static int wait_until(int (*pred)(void), int seconds) {
	for (int i = 0; i <= seconds * 5; ++i) {
		if (pred()) return 1;
		usleep(200000);
	}
	return 0;
}

static int user_gone(void) { return getpwnam(NAME) == NULL; }
static int user_here(void) { return getpwnam(NAME) != NULL; }
static int user_realname(void) { struct passwd* p = getpwnam(NAME); return p && !strcmp(p->pw_gecos, REAL_TEXT); }
static int group_has_member(void) {
	struct group* g = getgrnam(GROUP);
	for (char** m = g ? g->gr_mem : NULL; m && *m; ++m) if (!strcmp(*m, NAME)) return 1;
	return 0;
}
static int group_gone(void) { return getgrnam(GROUP) == NULL; }
static int group_here(void) { return getgrnam(GROUP) != NULL; }

int main(void) {
	uid_t start = geteuid();
	printf("euid at start: %d\n", (int)start);
	check(getpwnam(NAME) == NULL && getgrnam(GROUP) == NULL, "the test names are free");
	if (failures) return 1;

	if (start != 0) {
		// The peer's euid reaches the daemon: the policy refuses a non-root caller (policy, not a security boundary).
		answer_t a = CALL("ODNodeCreateRecord", 2, USERS, CFSTR(NAME));
		check(a.code == 4001, "a non-root create is kODErrorRecordPermissionError");
		answer_free(&a);
		check(getpwnam(NAME) == NULL, "and creates nothing");
		if (seteuid(0) != 0 || geteuid() != 0) { printf("FAIL cannot become euid 0 (errno %d)\n", errno); return 3; }
	}

	answer_t a = CALL("ODNodeCreateRecord", 2, USERS, CFSTR(NAME));
	check(a.code == 0 && a.result && CFArrayGetCount(a.result) == 2, "create user");
	answer_free(&a);
	check(wait_until(user_here, 5), "the new user resolves through libc");
	struct passwd* p = getpwnam(NAME);
	check(p && p->pw_uid >= 501 && p->pw_gid == 20 && !strcmp(p->pw_dir, "/var/empty") && !strcmp(p->pw_shell, "/usr/bin/false") && !strcmp(p->pw_gecos, ""),
		"the loader reads the writer's defaults back (uid >= 501, gid 20, home, shell, no real name)");
	uid_t uid = p ? p->pw_uid : 0;
	p = getpwuid(uid);
	check(p && !strcmp(p->pw_name, NAME), "and by uid");

	a = CALL("ODNodeCreateRecord", 2, USERS, CFSTR(NAME));
	check(a.code == 4102, "a second create is kODErrorRecordAlreadyExists");
	answer_free(&a);

	CFStringRef real = CFStringCreateWithCString(NULL, REAL_TEXT, kCFStringEncodingUTF8);
	CFArrayRef vals = CFArrayCreate(NULL, (const void**)&real, 1, &kCFTypeArrayCallBacks);
	a = CALL("ODRecordSetValue", 4, USERS, CFSTR(NAME), REALNAME, vals);
	check(a.code == 0, "set RealName");
	answer_free(&a);
	CFRelease(vals);
	CFRelease(real);
	check(wait_until(user_realname, 5), "markup, quotes and a non-ASCII letter survive the writer and the loader");

	a = CALL("ODNodeCreateRecord", 2, GROUPS, CFSTR(GROUP));
	check(a.code == 0, "create group");
	answer_free(&a);
	check(wait_until(group_here, 5), "the new group resolves");
	a = CALL("ODRecordAddValue", 4, GROUPS, CFSTR(GROUP), MEMBERS, CFSTR(NAME));
	check(a.code == 0, "add a member");
	answer_free(&a);
	check(wait_until(group_has_member, 5), "the member list round-trips");

	a = CALL("ODRecordFrobnicate", 0, NULL);
	check(a.code == 10000, "an unknown function is kODErrorPluginOperationNotSupported");
	answer_free(&a);

	a = CALL("ODRecordDelete", 2, GROUPS, CFSTR(GROUP));
	check(a.code == 0, "delete group");
	answer_free(&a);
	a = CALL("ODRecordDelete", 2, USERS, CFSTR(NAME));
	check(a.code == 0, "delete user");
	answer_free(&a);
	check(wait_until(user_gone, 5) && wait_until(group_gone, 5), "both are gone from libc");
	a = CALL("ODRecordDelete", 2, USERS, CFSTR(NAME));
	check(a.code == 4104, "deleting again is kODErrorRecordNoLongerExists");
	answer_free(&a);

	printf(failures ? "SOME FAILED\n" : "ALL PASS\n");
	return failures != 0;
}

// Host test of the api request handler (api_cf.c) over the real codec, with any CoreFoundation.
// Needs the codec of opendirectory_internal (src/odutils.c, -I its include dir). See run.sh in the plan notes for the line.
#include <stdlib.h>
#include <opendirectory/odutils.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include "api_cf.h"
#include "check.h"
#include "plist_loader.h"

typedef struct {
	char dir[512], passwd[600], master[600], group[600], users[600], groups[600];
	ods_world_t world;
	ods_api_env_t env;
} fixture_t;

static void put_file(const char* path, const char* text) {
	FILE* f = fopen(path, "w");
	fputs(text, f);
	fclose(f);
}

static void fx_init(fixture_t* fx, const char* base) {
	snprintf(fx->dir, sizeof(fx->dir), "%s/w", base);
	snprintf(fx->passwd, sizeof(fx->passwd), "%s/passwd", fx->dir);
	snprintf(fx->master, sizeof(fx->master), "%s/master.passwd", fx->dir);
	snprintf(fx->group, sizeof(fx->group), "%s/group", fx->dir);
	snprintf(fx->users, sizeof(fx->users), "%s/users", fx->dir);
	snprintf(fx->groups, sizeof(fx->groups), "%s/groups", fx->dir);
	CHECK(mkdir(fx->dir, 0755) == 0 && mkdir(fx->users, 0755) == 0 && mkdir(fx->groups, 0755) == 0);
	put_file(fx->passwd, "root:*:0:0:System Administrator:/var/root:/bin/sh\n");
	put_file(fx->group, "wheel:*:0:root\n");
	ods_world_init(&fx->world, fx->passwd, fx->master, fx->group, fx->users, fx->groups, test_plist_load);
	ods_api_env_init(&fx->env, fx->users, fx->groups);
}

static void unlink_all(const char* dir) {
	DIR* d = opendir(dir);
	for (struct dirent* e; d && (e = readdir(d));) {
		char p[1200];
		snprintf(p, sizeof(p), "%s/%s", dir, e->d_name);
		unlink(p);
	}
	if (d) closedir(d);
}

static void fx_free(fixture_t* fx) {
	ods_world_free(&fx->world);
	unlink_all(fx->users);
	unlink_all(fx->groups);
	unlink(fx->passwd);
	unlink(fx->master);
	unlink(fx->group);
	rmdir(fx->users);
	rmdir(fx->groups);
	rmdir(fx->dir);
}

typedef struct {
	uint64_t code;
	bool changed;
	CFArrayRef result; /* decoded reply, NULL when there was none */
	CFStringRef function;
} answer_t;

static answer_t handle_data(fixture_t* fx, uid_t euid, CFDataRef data) {
	answer_t a = {0, false, NULL, NULL};
	CFDataRef reply = NULL;
	a.code = odd_api_handle(&fx->env, &fx->world, euid, data, &reply, &a.changed);
	if (reply) {
		CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, reply, kCFPropertyListImmutable, NULL, NULL);
		schema_deconstruct_result(plist, &a.function, &a.result);
		if (plist) CFRelease(plist);
		CFRelease(reply);
	}
	return a;
}

static void answer_free(answer_t* a) {
	if (a->result) CFRelease(a->result);
	if (a->function) CFRelease(a->function);
}

#define STR(s) CFSTR(s)
#define USERS STR("dsRecTypeStandard:Users")
#define GROUPS STR("dsRecTypeStandard:Groups")

static CFDataRef wire(CFDictionaryRef d) {
	CFDataRef data = CFPropertyListCreateData(NULL, d, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
	CFRelease(d);
	return data;
}

/* Calls with the arguments given to schema_construct_request. */
#define CALL(fx, euid, fn, n, ...) call_(fx, euid, wire(schema_construct_request(STR(fn), n, __VA_ARGS__)))
static answer_t call_(fixture_t* fx, uid_t euid, CFDataRef data) {
	answer_t a = handle_data(fx, euid, data);
	CFRelease(data);
	return a;
}

static bool is_text(CFTypeRef v, const char* want) {
	CFStringRef w = CFStringCreateWithCString(NULL, want, kCFStringEncodingUTF8);
	bool same = v && CFGetTypeID(v) == CFStringGetTypeID() && CFEqual(v, w);
	CFRelease(w);
	return same;
}

/* The first value of attribute key in a reply's attribute dictionary. */
static const char* attr_first(CFTypeRef attrs, const char* key, char* buf, size_t cap) {
	CFStringRef k = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
	CFArrayRef vals = attrs && CFGetTypeID(attrs) == CFDictionaryGetTypeID() ? CFDictionaryGetValue(attrs, k) : NULL;
	CFRelease(k);
	if (!vals || CFArrayGetCount(vals) < 1) return NULL;
	return CFStringGetCString(CFArrayGetValueAtIndex(vals, 0), buf, cap, kCFStringEncodingUTF8) ? buf : NULL;
}

static void create_and_read_back(fixture_t* fx) {
	char buf[128];
	answer_t a = CALL(fx, 0, "ODNodeCreateRecord", 2, USERS, STR("ann"));
	CHECK(a.code == 0 && a.changed);
	CHECK(a.result && is_text(schema_get_value_at_index(a.result, 0), "ann"));
	CHECK(CFEqual(a.function, STR("ODNodeCreateRecord")));
	CFTypeRef attrs = schema_get_value_at_index(a.result, 1);
	CHECK(attr_first(attrs, "dsAttrTypeStandard:UniqueID", buf, sizeof(buf)) && !strcmp(buf, "501"));
	CHECK(attr_first(attrs, "dsAttrTypeStandard:PrimaryGroupID", buf, sizeof(buf)) && !strcmp(buf, "20"));
	CHECK(attr_first(attrs, "dsAttrTypeStandard:NFSHomeDirectory", buf, sizeof(buf)) && !strcmp(buf, "/var/empty"));
	CHECK(attr_first(attrs, "dsAttrTypeStandard:GeneratedUID", buf, sizeof(buf)) && strlen(buf) == 36);
	CHECK(ods_store_user_by_name(&fx->world.store, "ann") != NULL);
	answer_free(&a);

	a = CALL(fx, 0, "ODNodeCreateRecord", 2, GROUPS, STR("staffers"));
	CHECK(a.code == 0 && is_text(schema_get_value_at_index(a.result, 0), "staffers"));
	CHECK(ods_store_group_by_name(&fx->world.store, "staffers") != NULL);
	answer_free(&a);

	/* a second create, an unknown type and a name that is not allowed: the error text is at index 0 */
	a = CALL(fx, 0, "ODNodeCreateRecord", 2, USERS, STR("ann"));
	CHECK(a.code == ODD_OD_ALREADY_EXISTS && !a.changed && schema_get_value_at_index(a.result, 0) != NULL);
	answer_free(&a);
	a = CALL(fx, 0, "ODNodeCreateRecord", 2, STR("dsRecTypeStandard:Computers"), STR("c1"));
	CHECK(a.code == ODD_OD_INVALID_TYPE && schema_get_value_at_index(a.result, 0) != NULL);
	answer_free(&a);
	a = CALL(fx, 0, "ODNodeCreateRecord", 2, USERS, STR("bad/name"));
	CHECK(a.code == ODD_OD_VALUE_SCHEMA);
	answer_free(&a);
	a = CALL(fx, 501, "ODNodeCreateRecord", 2, USERS, STR("bob"));
	CHECK(a.code == ODD_OD_PERMISSION && ods_store_user_by_name(&fx->world.store, "bob") == NULL);
	answer_free(&a);
	a = CALL(fx, (uid_t)-1, "ODNodeCreateRecord", 2, USERS, STR("bob"));
	CHECK(a.code == ODD_OD_PERMISSION);
	answer_free(&a);
}

static void delete_records(fixture_t* fx) {
	answer_t a = CALL(fx, 0, "ODRecordDelete", 2, USERS, STR("ann"));
	CHECK(a.code == 0 && a.changed && a.result && CFArrayGetCount(a.result) == 2);
	CHECK(schema_get_value_at_index(a.result, 0) == NULL && schema_get_value_at_index(a.result, 1) == NULL);
	CHECK(ods_store_user_by_name(&fx->world.store, "ann") == NULL);
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordDelete", 2, USERS, STR("ann"));
	CHECK(a.code == ODD_OD_NO_LONGER_EXISTS && schema_get_value_at_index(a.result, 1) != NULL); /* text at index 1 */
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordDelete", 2, USERS, STR("root")); /* a flat-file account */
	CHECK(a.code == ODD_OD_NO_LONGER_EXISTS);
	answer_free(&a);
}

static void change_attributes(fixture_t* fx) {
	char buf[128];
	CFTypeRef two[2] = {STR("Ann Example"), NULL};
	CFArrayRef one_name = CFArrayCreate(NULL, (const void**)two, 1, &kCFTypeArrayCallBacks);
	CFArrayRef none = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
	answer_t a = CALL(fx, 0, "ODNodeCreateRecord", 2, USERS, STR("ann"));
	answer_free(&a);

	a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:RealName"), one_name);
	CHECK(a.code == 0 && a.changed);
	CHECK(attr_first(schema_get_value_at_index(a.result, 0), "dsAttrTypeStandard:RealName", buf, sizeof(buf)) && !strcmp(buf, "Ann Example"));
	CHECK(schema_get_value_at_index(a.result, 1) == NULL);
	CHECK(!strcmp(ods_store_user_by_name(&fx->world.store, "ann")->realname, "Ann Example"));
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:RealName"), none);
	CHECK(a.code == 0 && !ods_store_user_by_name(&fx->world.store, "ann")->realname[0]);
	CHECK(attr_first(schema_get_value_at_index(a.result, 0), "dsAttrTypeStandard:RealName", buf, sizeof(buf)) == NULL); /* an empty optional attribute is left out */
	CHECK(attr_first(schema_get_value_at_index(a.result, 0), "dsAttrTypeStandard:RecordName", buf, sizeof(buf)) != NULL);
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:Bogus"), one_name);
	CHECK(a.code == ODD_OD_UNKNOWN_ATTRIBUTE && schema_get_value_at_index(a.result, 1) != NULL);
	answer_free(&a);

	a = CALL(fx, 0, "ODNodeCreateRecord", 2, GROUPS, STR("g1"));
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordAddValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), STR("ann"));
	CHECK(a.code == 0 && ods_store_group_by_name(&fx->world.store, "g1")->nmembers == 1);
	CHECK(attr_first(schema_get_value_at_index(a.result, 0), "dsAttrTypeStandard:GroupMembership", buf, sizeof(buf)) && !strcmp(buf, "ann"));
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordAddValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), STR("ann"));
	CHECK(a.code == ODD_OD_VALUE_SCHEMA);
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordRemoveValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), STR("zed"));
	CHECK(a.code == ODD_OD_VALUE_NOT_FOUND);
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordRemoveValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), STR("ann"));
	CHECK(a.code == 0 && ods_store_group_by_name(&fx->world.store, "g1")->nmembers == 0);
	answer_free(&a);
	a = CALL(fx, 501, "ODRecordRemoveValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), STR("ann"));
	CHECK(a.code == ODD_OD_PERMISSION);
	answer_free(&a);
	CFRelease(one_name);
	CFRelease(none);
}

static void bad_requests(fixture_t* fx) {
	answer_t a;
	CFStringRef nul_text;
	UniChar nul[2] = {'a', 0};
	CFDataRef junk = CFDataCreate(NULL, (const UInt8*)"nope", 4);
	CFArrayRef not_strings = CFArrayCreate(NULL, (const void*[]){kCFBooleanTrue}, 1, &kCFTypeArrayCallBacks);
	SInt32 v2 = 2;
	CFNumberRef two = CFNumberCreate(NULL, kCFNumberSInt32Type, &v2);

	/* an undecodable or oversize request, another version, an unknown function: not supported, text at both indexes */
	a = handle_data(fx, 0, junk);
	CHECK(a.code == ODD_OD_NOT_SUPPORTED && is_text(schema_get_value_at_index(a.result, 0), "malformed request") && is_text(schema_get_value_at_index(a.result, 1), "malformed request"));
	answer_free(&a);
	{
		CFMutableDataRef big = CFDataCreateMutable(NULL, 0);
		CFDataSetLength(big, SCHEMA_MAX_REQUEST_BYTES + 1);
		a = handle_data(fx, 0, big);
		CHECK(a.code == ODD_OD_NOT_SUPPORTED && is_text(schema_get_value_at_index(a.result, 0), "request too large"));
		answer_free(&a);
		CFRelease(big);
	}
	{
		CFMutableDictionaryRef d = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
		CFArrayRef empty = CFArrayCreate(NULL, NULL, 0, &kCFTypeArrayCallBacks);
		CFDictionarySetValue(d, STR("version"), two);
		CFDictionarySetValue(d, STR("function"), STR("ODRecordDelete"));
		CFDictionarySetValue(d, STR("parameters"), empty);
		CFDataRef data = wire(d);
		a = handle_data(fx, 0, data);
		CHECK(a.code == ODD_OD_NOT_SUPPORTED && is_text(schema_get_value_at_index(a.result, 0), "unsupported protocol version"));
		answer_free(&a);
		CFRelease(data);
		CFRelease(empty);
	}
	a = CALL(fx, 0, "ODRecordFrobnicate", 0, NULL);
	CHECK(a.code == ODD_OD_NOT_SUPPORTED && schema_get_value_at_index(a.result, 1) != NULL);
	answer_free(&a);

	/* wrong parameter lists and types are parameter errors, never a crash or a silent success */
	a = CALL(fx, 0, "ODNodeCreateRecord", 1, USERS);
	CHECK(a.code == ODD_OD_PARAMETER);
	answer_free(&a);
	a = CALL(fx, 0, "ODNodeCreateRecord", 3, USERS, STR("x"), STR("y"));
	CHECK(a.code == ODD_OD_PARAMETER);
	answer_free(&a);
	a = CALL(fx, 0, "ODNodeCreateRecord", 2, USERS, kCFBooleanTrue);
	CHECK(a.code == ODD_OD_PARAMETER);
	answer_free(&a);
	a = CALL(fx, 0, "ODNodeCreateRecord", 2, NULL, STR("x"));
	CHECK(a.code == ODD_OD_PARAMETER);
	answer_free(&a);
	nul_text = CFStringCreateWithCharacters(NULL, nul, 2);
	a = CALL(fx, 0, "ODNodeCreateRecord", 2, USERS, nul_text);
	CHECK(a.code == ODD_OD_PARAMETER && ods_store_user_by_name(&fx->world.store, "a") == NULL);
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:RealName"), STR("not an array"));
	CHECK(a.code == ODD_OD_PARAMETER);
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:RealName"), not_strings);
	CHECK(a.code == ODD_OD_PARAMETER);
	answer_free(&a);
	a = CALL(fx, 0, "ODRecordAddValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), kCFBooleanTrue);
	CHECK(a.code == ODD_OD_PARAMETER);
	answer_free(&a);
	{
		SInt32 n = 7;
		CFNumberRef num = CFNumberCreate(NULL, kCFNumberSInt32Type, &n);
		CFArrayRef with_null = CFArrayCreate(NULL, (const void*[]){kCFNull}, 1, &kCFTypeArrayCallBacks);
		CFArrayRef with_num = CFArrayCreate(NULL, (const void*[]){num}, 1, &kCFTypeArrayCallBacks);
		CFArrayRef with_nul = CFArrayCreate(NULL, (const void*[]){nul_text}, 1, &kCFTypeArrayCallBacks);
		a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:RealName"), with_null);
		CHECK(a.code == ODD_OD_PARAMETER);
		answer_free(&a);
		a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:RealName"), with_num);
		CHECK(a.code == ODD_OD_PARAMETER);
		answer_free(&a);
		a = CALL(fx, 0, "ODRecordSetValue", 4, USERS, STR("ann"), STR("dsAttrTypeStandard:RealName"), with_nul);
		CHECK(a.code == ODD_OD_PARAMETER);
		answer_free(&a);
		a = CALL(fx, 0, "ODRecordAddValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), num);
		CHECK(a.code == ODD_OD_PARAMETER);
		answer_free(&a);
		a = CALL(fx, 0, "ODRecordAddValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), nul_text);
		CHECK(a.code == ODD_OD_PARAMETER);
		answer_free(&a);
		a = CALL(fx, 0, "ODRecordAddValue", 4, GROUPS, STR("g1"), STR("dsAttrTypeStandard:GroupMembership"), NULL);
		CHECK(a.code == ODD_OD_PARAMETER);
		answer_free(&a);
		CFRelease(with_null); CFRelease(with_num); CFRelease(with_nul); CFRelease(num);
	}
	CFRelease(nul_text); CFRelease(junk); CFRelease(not_strings); CFRelease(two);
}

int main(int argc, char** argv) {
	fixture_t fx;
	if (argc != 2) { fprintf(stderr, "usage: api_cf-test DIR\n"); return 2; }
	fx_init(&fx, argv[1]);
	create_and_read_back(&fx);
	delete_records(&fx);
	change_attributes(&fx);
	bad_requests(&fx);
	fx_free(&fx);
	return finish("api_cf-test");
}

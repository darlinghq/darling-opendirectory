/**
 * This file is part of Darling.
 *
 * Copyright (C) 2021 Darling developers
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

#include <xpc/xpc.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <opendirectory/odipc.h>
#include <errno.h>
#include <membership.h>
#include <membershipPriv.h>
#include <pwd.h>
#include <grp.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>
#include <uuid/uuid.h>
#include <notify.h>
#include <notify_keys.h>
#include <pthread.h>

#include <opendirectory/odconstants.h>
#include <opendirectory/odutils.h>

#include "api_cf.h"
#include "dslocal_cf.h"
#include "libinfo.h"
#include "log.h"
#include "record_write.h"
#include "rpc.h"
#include "world.h"

// Libinfo's search-order switch (lookup.subproj/libinfo.c:105-109, search_module.c:101-122). Not in a public header.
extern void si_search_module_set_flags(const char* name, uint32_t flag);

#define GET_LOG(_name) os_log_t _name ## _get_log(void) { \
		static dispatch_once_t once_token; \
		static os_log_t log = NULL; \
		dispatch_once(&once_token, ^{ \
			log = os_log_create("com.apple.opendirectoryd", #_name); \
			if (!log) { \
				abort(); \
			} \
		}); \
		return log; \
	};

GET_LOG(general);
GET_LOG(membership);

// ODD = *O*pen*D*irectory*D*

#define ODD_PRIVATE_RPC_SERVICE_NAME "com.apple.private.opendirectoryd.rpc"
#define ODD_LIBINFO_LEGACY_SERVICE_NAME "com.apple.system.DirectoryService.libinfo_v1"
#define ODD_MEMBERSHIP_LEGACY_SERVICE_NAME "com.apple.system.DirectoryService.membership_v1"
#define ODD_API_SERVICE_NAME "com.apple.system.opendirectoryd.api"
#define ODD_LIBINFO_SERVICE_NAME "com.apple.system.opendirectoryd.libinfo"
#define ODD_MEMBERSHIP_SERVICE_NAME "com.apple.system.opendirectoryd.membership"

#define ODD_MEMBERSHIP_CURRENT_RPC_VERSION 2
#define ODD_LIBINFO_CURRENT_RPC_VERSION 2 // what Libinfo sends: ds_module.c:_od_rpc_call

// The flat files Libinfo's file module reads (file_module.c:259-261) and the directory store (DSLOCAL-FORMAT.md).
#define ODD_PASSWD_PATH "/etc/passwd"
#define ODD_MASTER_PASSWD_PATH "/etc/master.passwd"
#define ODD_GROUP_PATH "/etc/group"
#define ODD_DSLOCAL_USERS_DIR "/var/db/dslocal/nodes/Default/users"
#define ODD_DSLOCAL_GROUPS_DIR "/var/db/dslocal/nodes/Default/groups"
#define ODD_WATCH_INTERVAL_SECONDS 2

static dispatch_queue_t membership_service_queue = NULL;
static xpc_connection_t membership_service_listener = NULL;

static void membership_reply_with_error(xpc_object_t incoming_message, int error) {
	xpc_object_t reply = xpc_dictionary_create_reply(incoming_message);
	xpc_dictionary_set_int64(reply, OD_RPC_ERROR, error);
	xpc_connection_send_message(xpc_dictionary_get_remote_connection(incoming_message), reply);
	xpc_release(reply);
};

// The compatibility UUIDs: a UUID that carries the numeric id in its last four
// bytes. Users and groups that have a record use their own prefix; a gid that
// has no group record gets the third prefix.
static const uuid_t _user_compat_prefix = {0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa, 0x00, 0x00, 0x00, 0x00};
static const uuid_t _group_compat_prefix = {0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0xab, 0xcd, 0xef, 0x00, 0x00, 0x00, 0x00};
static const uuid_t _unknown_gid_compat_prefix = {0xaa, 0xaa, 0xbb, 0xbb, 0xcc, 0xcc, 0xdd, 0xdd, 0xee, 0xee, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00};
#define COMPAT_PREFIX_LEN	(sizeof(uuid_t) - sizeof(id_t))

static void build_uuid(const uuid_t prefix, id_t id, uuid_t dest) {
	uint32_t be_id = htonl(id);

	uuid_copy(dest, prefix);
	memcpy(&dest[COMPAT_PREFIX_LEN], &be_id, sizeof(be_id));
};

static void membership_reply_with_identifier(xpc_object_t incoming_message, const void* identifier, size_t identifier_size, int rec_type) {
	xpc_object_t reply = xpc_dictionary_create_reply(incoming_message);

	xpc_dictionary_set_data(reply, "identifier", identifier, identifier_size);
	xpc_dictionary_set_int64(reply, "rectype", rec_type);
	xpc_dictionary_set_int64(reply, OD_RPC_ERROR, 0);
	xpc_connection_send_message(xpc_dictionary_get_remote_connection(incoming_message), reply);
	xpc_release(reply);
};

static void rpc_mbr_identifier_translate(xpc_object_t message) {
	int target_type = xpc_dictionary_get_int64(message, "requesting");
	int id_type = xpc_dictionary_get_int64(message, "type");
	size_t identifier_size = 0;
	const void* identifier = xpc_dictionary_get_data(message, "identifier", &identifier_size);

	if (identifier == NULL) {
		membership_reply_with_error(message, EINVAL);
		return;
	}

	if ((id_type == ID_TYPE_USERNAME || id_type == ID_TYPE_GROUPNAME) && target_type == ID_TYPE_UUID) {
		char tmp_string[256];
		uuid_t tmp_uuid;

		strncpy(tmp_string, identifier, (identifier_size < sizeof(tmp_string)) ? identifier_size : sizeof(tmp_string));
		tmp_string[(identifier_size < sizeof(tmp_string)) ? identifier_size : sizeof(tmp_string) - 1] = '\0';

		if (id_type == ID_TYPE_USERNAME) {
			struct passwd* pw = getpwnam(tmp_string);

			if (!pw) {
				membership_reply_with_error(message, ENOENT);
				return;
			}

			build_uuid(_user_compat_prefix, pw->pw_uid, tmp_uuid);
			membership_reply_with_identifier(message, tmp_uuid, sizeof(tmp_uuid), MBR_REC_TYPE_USER);
		} else {
			struct group* gr = getgrnam(tmp_string);

			if (!gr) {
				membership_reply_with_error(message, ENOENT);
				return;
			}

			build_uuid(_group_compat_prefix, gr->gr_gid, tmp_uuid);
			membership_reply_with_identifier(message, tmp_uuid, sizeof(tmp_uuid), MBR_REC_TYPE_GROUP);
		}
	} else if ((id_type == ID_TYPE_UID || id_type == ID_TYPE_GID) && target_type == ID_TYPE_UUID) {
		id_t id;
		uuid_t tmp_uuid;

		if (identifier_size != sizeof(id)) {
			membership_reply_with_error(message, EINVAL);
			return;
		}
		memcpy(&id, identifier, sizeof(id));

		if (id_type == ID_TYPE_UID) {
			build_uuid(_user_compat_prefix, id, tmp_uuid);
			membership_reply_with_identifier(message, tmp_uuid, sizeof(tmp_uuid), MBR_REC_TYPE_USER);
		} else {
			build_uuid((getgrgid(id) != NULL) ? _group_compat_prefix : _unknown_gid_compat_prefix, id, tmp_uuid);
			membership_reply_with_identifier(message, tmp_uuid, sizeof(tmp_uuid), MBR_REC_TYPE_GROUP);
		}
	} else if (id_type == ID_TYPE_UUID && (target_type == ID_TYPE_UID_OR_GID || target_type == ID_TYPE_UID || target_type == ID_TYPE_GID)) {
		uuid_t uu;
		uint32_t be_id;
		id_t id;
		int rec_type;

		if (identifier_size != sizeof(uu)) {
			membership_reply_with_error(message, EINVAL);
			return;
		}
		memcpy(uu, identifier, sizeof(uu));
		memcpy(&be_id, &uu[COMPAT_PREFIX_LEN], sizeof(be_id));
		id = ntohl(be_id);

		if (memcmp(uu, _user_compat_prefix, COMPAT_PREFIX_LEN) == 0) {
			rec_type = MBR_REC_TYPE_USER;
		} else if (memcmp(uu, _group_compat_prefix, COMPAT_PREFIX_LEN) == 0 || memcmp(uu, _unknown_gid_compat_prefix, COMPAT_PREFIX_LEN) == 0) {
			rec_type = MBR_REC_TYPE_GROUP;
		} else {
			membership_reply_with_error(message, ENOENT);
			return;
		}

		if ((target_type == ID_TYPE_UID && rec_type != MBR_REC_TYPE_USER) || (target_type == ID_TYPE_GID && rec_type != MBR_REC_TYPE_GROUP)) {
			membership_reply_with_error(message, ENOENT);
			return;
		}

		membership_reply_with_identifier(message, &id, sizeof(id), rec_type);
	} else {
		membership_reply_with_error(message, ENOSYS);
	}
};

static void rpc_mbr_check_service_membership(xpc_object_t message) {
	int user_id_type = xpc_dictionary_get_int64(message, "user_idtype");
	size_t user_id_size = 0;
	const uint8_t* user_id = xpc_dictionary_get_data(message, "user_id", &user_id_size);
	const char* service = xpc_dictionary_get_string(message, "service");

	if (user_id_type != ID_TYPE_UUID || user_id_size != sizeof(uuid_t)) {
		membership_reply_with_error(message, EINVAL);
		return;
	}

	xpc_object_t reply = xpc_dictionary_create_reply(message);

	// Darling doesn't really need permissions checking since everything happens within a container anyways, so just report that the user is allowed by the service.
	xpc_dictionary_set_bool(reply, "ismember", true);

	xpc_dictionary_set_int64(reply, OD_RPC_ERROR, 0);
	xpc_connection_send_message(xpc_dictionary_get_remote_connection(message), reply);
	xpc_release(reply);
};

static void rpc_mbr_set_identifier_ttl(xpc_object_t message) {
	int id_type = xpc_dictionary_get_int64(message, "type");
	size_t id_size = 0;
	const void* id = xpc_dictionary_get_data(message, "identifier", &id_size);
	unsigned int ttl_seconds = xpc_dictionary_get_int64(message, "ttl");

	// just ignore this and return success

	xpc_object_t reply = xpc_dictionary_create_reply(message);
	xpc_dictionary_set_int64(reply, OD_RPC_ERROR, 0);
	xpc_connection_send_message(xpc_dictionary_get_remote_connection(message), reply);
	xpc_release(reply);
};

static void rpc_mbr_check_membership(xpc_object_t message) {
	int user_id_type = xpc_dictionary_get_int64(message, "user_idtype");
	int group_id_type = xpc_dictionary_get_int64(message, "group_idtype");
	size_t user_id_size = 0;
	const void* user_id = xpc_dictionary_get_data(message, "user_id", &user_id_size);
	size_t group_id_size = 0;
	const void* group_id = xpc_dictionary_get_data(message, "group_id", &group_id_size);
	bool refresh = xpc_dictionary_get_bool(message, "refresh");

	xpc_object_t reply = xpc_dictionary_create_reply(message);

	// TODO: actually implement this
	//
	// While Darling doesn't need permissions checking, it may be useful to correctly determine whether a user is part of a given group.
	xpc_dictionary_set_bool(reply, "ismember", true);

	xpc_dictionary_set_int64(reply, OD_RPC_ERROR, 0);
	xpc_connection_send_message(xpc_dictionary_get_remote_connection(message), reply);
	xpc_release(reply);
};

static void rpc_mbr_cache_flush(xpc_object_t message) {
	// just ignore this and return success

	xpc_object_t reply = xpc_dictionary_create_reply(message);
	xpc_dictionary_set_int64(reply, OD_RPC_ERROR, 0);
	xpc_connection_send_message(xpc_dictionary_get_remote_connection(message), reply);
	xpc_release(reply);
};

static void handle_new_membership_connection(xpc_connection_t connection) {
	xpc_connection_set_event_handler(connection, ^(xpc_object_t object) {
		xpc_type_t type = xpc_get_type(object);

		if (type == XPC_TYPE_DICTIONARY) {
			membership_log_debug("membership connection received dictionary: %@", object);

			int rpc_version = xpc_dictionary_get_int64(object, OD_RPC_VERSION);

			if (rpc_version != ODD_MEMBERSHIP_CURRENT_RPC_VERSION) {
				membership_log_error("invalid RPC version %d in message: %@", rpc_version, object);
				membership_reply_with_error(object, EINVAL);
				return;
			}

			const char* rpc_name = xpc_dictionary_get_string(object, OD_RPC_NAME);

			membership_log_debug("RPC procedure call message: %@", object);

			switch (odd_rpc_from_name(rpc_name)) {
				case odd_rpc_mbr_identifier_translate:
					rpc_mbr_identifier_translate(object);
					break;
				case odd_rpc_mbr_check_service_membership:
					rpc_mbr_check_service_membership(object);
					break;
				case odd_rpc_mbr_set_identifier_ttl:
					rpc_mbr_set_identifier_ttl(object);
					break;
				case odd_rpc_mbr_check_membership:
					rpc_mbr_check_membership(object);
					break;
				case odd_rpc_mbr_cache_flush:
					rpc_mbr_cache_flush(object);
					break;
				case odd_rpc_unknown:
					membership_log_error("missing or invalid RPC procedure name \"%s\" in message: %@", rpc_name ? rpc_name : "", object);
					membership_reply_with_error(object, EINVAL);
					break;
			}
		} else if (type == XPC_TYPE_ERROR) {
			if (object == XPC_ERROR_CONNECTION_INVALID) {
				membership_log_debug("membership connection invalidated");
			} else {
				membership_log_error("membership connection received XPC error: %@", object);
			}
		} else {
			membership_log_error("unknown XPC object received in service listener: %@", object);
		}
	});
	xpc_connection_resume(connection);
};

// ---- libinfo service ----

static dispatch_queue_t libinfo_service_queue = NULL;
static xpc_connection_t libinfo_service_listener = NULL;
static dispatch_source_t libinfo_watch_timer = NULL;
static pthread_mutex_t world_lock = PTHREAD_MUTEX_INITIALIZER;
static ods_world_t world;

// Called without world_lock held: notifyd may itself be waiting on this daemon.
static void post_cache_invalidations(void) {
	notify_post(kNotifyDSCacheInvalidation);
	notify_post(kNotifyDSCacheInvalidationUser);
	notify_post(kNotifyDSCacheInvalidationGroup);
}

static bool refresh_world_locked(void) {
	bool changed = false;
	ods_err_t e = ods_world_refresh(&world, &changed);
	if (e != ODS_OK) {
		general_log_error("reloading accounts failed: %s", ods_strerror(e));
	} else if (changed) {
		general_log_info("accounts reloaded: %zu directory users, %zu groups, %zu record files refused, flat set %s",
			world.store.nusers, world.store.ngroups, world.rejected, world.flat.failed ? "FAILED" : "ok");
	}
	return changed;
}

// The pipe reply must come from xpc_dictionary_create_reply (it carries the client's reply port), so the
// answer built by odd_libinfo_reply is copied into one.
static void libinfo_send_reply(xpc_object_t request, xpc_object_t answer) {
	xpc_connection_t conn = xpc_dictionary_get_remote_connection(request);
	xpc_object_t reply = conn ? xpc_dictionary_create_reply(request) : NULL;
	if (!conn || !reply) {
		if (answer) xpc_release(answer);
		if (reply) xpc_release(reply);
		return;
	}
	if (answer) {
		xpc_dictionary_apply(answer, ^bool(const char* key, xpc_object_t value) {
			xpc_dictionary_set_value(reply, key, value);
			return true;
		});
		xpc_release(answer);
	} else {
		xpc_dictionary_set_int64(reply, OD_RPC_ERROR, ENOMEM);
	}
	xpc_connection_send_message(conn, reply);
	xpc_release(reply);
}

static void handle_libinfo_request(xpc_object_t request) {
	if (xpc_dictionary_get_int64(request, OD_RPC_VERSION) != ODD_LIBINFO_CURRENT_RPC_VERSION) {
		membership_reply_with_error(request, EINVAL);
		return;
	}

	// Looking at the files before every request is four stat calls and means a change is visible to the
	// very next lookup; the timer below covers clients that hold cached answers and send nothing.
	pthread_mutex_lock(&world_lock);
	bool changed = refresh_world_locked();
	xpc_object_t answer = odd_libinfo_reply(&world.store, request);
	pthread_mutex_unlock(&world_lock);

	libinfo_send_reply(request, answer);
	if (changed) {
		post_cache_invalidations();
	}
}

static void handle_new_libinfo_connection(xpc_connection_t connection) {
	xpc_connection_set_event_handler(connection, ^(xpc_object_t object) {
		xpc_type_t type = xpc_get_type(object);

		if (type == XPC_TYPE_DICTIONARY) {
			handle_libinfo_request(object);
		} else if (type == XPC_TYPE_ERROR && object != XPC_ERROR_CONNECTION_INVALID) {
			general_log_error("libinfo connection received XPC error: %@", object);
		}
	});
	xpc_connection_resume(connection);
}

// ---- api service (WIRE.md) ----

static dispatch_queue_t api_service_queue = NULL;
static xpc_connection_t api_service_listener = NULL;
static ods_api_env_t api_env;

static void record_write_log(const char* dir, int err) {
	general_log_error("cannot fsync %s: %s", dir, strerror(err));
}

static void handle_api_request(xpc_object_t request) {
	xpc_connection_t conn = xpc_dictionary_get_remote_connection(request);
	xpc_object_t reply = conn ? xpc_dictionary_create_reply(request) : NULL;
	if (!conn || !reply) {
		if (reply) xpc_release(reply);
		return;
	}

	size_t length = 0;
	const void* bytes = xpc_dictionary_get_data(request, kODXPCMessageRequest, &length);
	CFDataRef reply_data = NULL;
	bool changed = false;
	bool reloaded = false;
	uint64_t code;

	if (length > SCHEMA_MAX_REQUEST_BYTES) {
		CFStringRef msg = CFSTR("request too large");
		CFDictionaryRef err = schema_construct_result(CFSTR("error"), 2, msg, msg);
		if (err) {
			reply_data = CFPropertyListCreateData(NULL, err, kCFPropertyListBinaryFormat_v1_0, 0, NULL);
			CFRelease(err);
		}
		code = reply_data ? ODD_OD_NOT_SUPPORTED : ODD_OD_DAEMON;
	} else {
		// No copy: length is already bounded by SCHEMA_MAX_REQUEST_BYTES above.
		CFDataRef data = bytes ? CFDataCreateWithBytesNoCopy(NULL, bytes, (CFIndex)length, kCFAllocatorNull) : NULL;
		// (uid_t)-1 when the peer's euid is unknown: refused by ods_api_authorized.
		uid_t euid = xpc_connection_get_euid(conn);

		pthread_mutex_lock(&world_lock);
		reloaded = refresh_world_locked();
		code = odd_api_handle(&api_env, &world, euid, data, &reply_data, &changed);
		pthread_mutex_unlock(&world_lock);
		if (data) {
			CFRelease(data);
		}
	}

	// Before the reply, so the client that just changed a record finds the caches already invalidated.
	if (reloaded || changed) {
		post_cache_invalidations();
	}

	if (reply_data) {
		xpc_dictionary_set_data(reply, kODXPCReplyData, CFDataGetBytePtr(reply_data), CFDataGetLength(reply_data));
		CFRelease(reply_data);
	}
	xpc_dictionary_set_uint64(reply, kODXPCReplyError, code);
	xpc_connection_send_message(conn, reply);
	xpc_release(reply);
}

static void handle_new_api_connection(xpc_connection_t connection) {
	xpc_connection_set_event_handler(connection, ^(xpc_object_t object) {
		xpc_type_t type = xpc_get_type(object);

		if (type == XPC_TYPE_DICTIONARY) {
			handle_api_request(object);
		} else if (type == XPC_TYPE_ERROR && object != XPC_ERROR_CONNECTION_INVALID) {
			general_log_error("api connection received XPC error: %@", object);
		}
	});
	xpc_connection_resume(connection);
}

static void start_api_service(void) {
	ods_record_set_log(record_write_log);
	ods_api_env_init(&api_env, ODD_DSLOCAL_USERS_DIR, ODD_DSLOCAL_GROUPS_DIR);

	api_service_queue = dispatch_queue_create(ODD_API_SERVICE_NAME, DISPATCH_QUEUE_CONCURRENT);
	if (!api_service_queue) {
		abort();
	}

	api_service_listener = xpc_connection_create_mach_service(ODD_API_SERVICE_NAME, api_service_queue, XPC_CONNECTION_MACH_SERVICE_LISTENER);
	if (!api_service_listener) {
		abort();
	}

	xpc_connection_set_event_handler(api_service_listener, ^(xpc_object_t object) {
		xpc_type_t type = xpc_get_type(object);

		if (type == XPC_TYPE_CONNECTION) {
			handle_new_api_connection(object);
		} else if (type == XPC_TYPE_ERROR) {
			general_log_error("api service listener received XPC error: %@", object);
		}
	});
	xpc_connection_resume(api_service_listener);
}

// Nothing else creates the store in a prefix, and the record writer needs both record directories.
static void create_record_dirs(void) {
	static const char* const dirs[] = {
		"/var/db", "/var/db/dslocal", "/var/db/dslocal/nodes", "/var/db/dslocal/nodes/Default",
		ODD_DSLOCAL_USERS_DIR, ODD_DSLOCAL_GROUPS_DIR,
	};
	for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
		if (mkdir(dirs[i], 0755) != 0 && errno != EEXIST) {
			general_log_error("cannot create %s: %s", dirs[i], strerror(errno));
		}
	}
}

static void start_libinfo_service(void) {
	// Libinfo's ds module would send this daemon's own getpw*/getgr* calls (the membership service makes
	// them) back to this daemon. Flat files only, from the first call on.
	si_search_module_set_flags("ds", 1);

	create_record_dirs();
	ods_world_init(&world, ODD_PASSWD_PATH, ODD_MASTER_PASSWD_PATH, ODD_GROUP_PATH, ODD_DSLOCAL_USERS_DIR, ODD_DSLOCAL_GROUPS_DIR, odd_dslocal_load);
	refresh_world_locked();

	libinfo_service_queue = dispatch_queue_create(ODD_LIBINFO_SERVICE_NAME, DISPATCH_QUEUE_CONCURRENT);
	if (!libinfo_service_queue) {
		abort();
	}

	libinfo_service_listener = xpc_connection_create_mach_service(ODD_LIBINFO_SERVICE_NAME, libinfo_service_queue, XPC_CONNECTION_MACH_SERVICE_LISTENER);
	if (!libinfo_service_listener) {
		abort();
	}

	xpc_connection_set_event_handler(libinfo_service_listener, ^(xpc_object_t object) {
		xpc_type_t type = xpc_get_type(object);

		if (type == XPC_TYPE_CONNECTION) {
			handle_new_libinfo_connection(object);
		} else if (type == XPC_TYPE_ERROR) {
			general_log_error("libinfo service listener received XPC error: %@", object);
		}
	});
	xpc_connection_resume(libinfo_service_listener);

	libinfo_watch_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, libinfo_service_queue);
	if (!libinfo_watch_timer) {
		abort();
	}
	dispatch_source_set_timer(libinfo_watch_timer, dispatch_time(DISPATCH_TIME_NOW, ODD_WATCH_INTERVAL_SECONDS * NSEC_PER_SEC), ODD_WATCH_INTERVAL_SECONDS * NSEC_PER_SEC, NSEC_PER_SEC / 4);
	dispatch_source_set_event_handler(libinfo_watch_timer, ^{
		pthread_mutex_lock(&world_lock);
		bool changed = refresh_world_locked();
		pthread_mutex_unlock(&world_lock);
		if (changed) {
			post_cache_invalidations();
		}
	});
	dispatch_resume(libinfo_watch_timer);
}

int main(int argc, char** argv) {
	start_libinfo_service();
	start_api_service();

	membership_service_queue = dispatch_queue_create(ODD_MEMBERSHIP_SERVICE_NAME, DISPATCH_QUEUE_CONCURRENT);
	if (!membership_service_queue) {
		abort();
	}

	membership_service_listener = xpc_connection_create_mach_service(ODD_MEMBERSHIP_SERVICE_NAME, membership_service_queue, XPC_CONNECTION_MACH_SERVICE_LISTENER);
	if (!membership_service_listener) {
		abort();
	}

	xpc_connection_set_event_handler(membership_service_listener, ^(xpc_object_t object) {
		xpc_type_t type = xpc_get_type(object);

		if (type == XPC_TYPE_CONNECTION) {
			handle_new_membership_connection(object);
		} else if (type == XPC_TYPE_ERROR) {
			general_log_error("service listener received XPC error: %@", object);
		} else {
			general_log_error("unknown XPC object received in service listener: %@", object);
		}
	});

	xpc_connection_resume(membership_service_listener);

	dispatch_main();
	return 0;
};

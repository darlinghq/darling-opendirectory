project(OpenDirectory-opendirectoryd)

include_directories(
	include/
)

add_darling_executable(opendirectoryd
	src/main.c
	src/rpc.c
	src/libinfo.c
	src/store.c
	src/flat.c
	src/fsi_tokenize.c
	src/dslocal.c
	src/dslocal_cf.c
	src/world.c
	src/record_write.c
	src/api.c
	src/api_cf.c
)

target_link_libraries(opendirectoryd CoreFoundation opendirectory_internal)

install(TARGETS opendirectoryd DESTINATION libexec/darling/usr/libexec)
install(FILES com.apple.opendirectoryd.plist DESTINATION libexec/darling/System/Library/LaunchDaemons)

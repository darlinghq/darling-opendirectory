# The api service wire format

Service `com.apple.system.opendirectoryd.api`, served by opendirectoryd. The format is defined by Darling
(implemented in `opendirectory_internal`'s schema codec, `odutils.c`, shared by client and daemon) and makes no
claim of compatibility with macOS. Version 1.

## Transport

One XPC dictionary per call.

- Request: `kODXPCMessageRequest` (data): a binary property list, at most 64 KiB.
- Reply (`xpc_dictionary_create_reply`): `kODXPCReplyData` (data, a binary plist; absent only if the daemon
  could not encode it) and `kODXPCReplyError` (uint64, a `kODError` code, 0 for success).

The daemon reads the caller's effective uid from the XPC connection. Only euid 0 may change anything.
**This is policy, not a security boundary**: any process in a Darling guest can become euid 0 and the host user can
write the dslocal files directly. Nothing may build an access decision on it (known-issues.md, plan task 1.6).
An unknown euid is refused.

## Envelope

Request: `{version: 1, function: <string>, parameters: [..]}`. Reply: `{version: 1, function: <string>, result: [..]}`.

A binary plist cannot hold NULL, so NULL is the one-key dictionary `{kODSchemaNull: true}`; the codec maps it to
and from `kCFNull` (`schema_get_value_at_index` returns NULL for it). Values are strings, string arrays and, in
replies, a dictionary of string arrays.

Limits (`odutils.h`): 64 KiB per request, 256 entries per array or dictionary, 1024 UTF-8 bytes per string or key,
nesting depth 8, 1024 objects in the plist. A request over a limit, in another version, not a plist of this shape,
or naming an unknown function gets `kODErrorPluginOperationNotSupported` (10000) with the error text at result[0]
and result[1] (below).

A request that cannot be decoded at all (not a binary plist, another version, over a limit) is answered with the
function name `error` and `[text, text]`, so a client reading index 0 or 1 gets the text; an unknown function
keeps the name the client sent and the same shape.

## Functions (users and groups of /Local/Default only)

Record types are `dsRecTypeStandard:Users` and `dsRecTypeStandard:Groups` (another type: `kODErrorRecordInvalidType`).
Attribute names are the `dsAttrTypeStandard:` constants of `dslocal.h`.

| function | parameters | success result |
| --- | --- | --- |
| `ODNodeCreateRecord` | type, name | `[name, attributes]` |
| `ODRecordDelete` | type, name | `[NULL, NULL]` |
| `ODRecordSetValue` | type, name, attribute, `[values]` | `[attributes, NULL]` |
| `ODRecordAddValue` | type, name, attribute, value | `[attributes, NULL]` |
| `ODRecordRemoveValue` | type, name, attribute, value | `[attributes, NULL]` |

`attributes` is the stored record as `{attribute: [values]}` (ids as decimal strings). A wrong parameter count or
type is `kODErrorRecordParameterError` (4100). The semantics of each call (defaults, collisions, the attribute
table) are in `src/api.h`.

On an error the reply is `[text]` for `ODNodeCreateRecord` (the client reads index 0) and `[NULL, text]` for the
others (index 1), as Core indexes the error text. Codes: 4001 permission, 4100 parameter, 4101 invalid type, 4102
already exists, 4104 no longer exists (not a directory record: the client tries the flat files), 4200 unknown
attribute, 4202 value schema, 4203 value not found, 10000 not supported, 10001 plugin error, 10002 daemon error.

## Timeouts

A client that gets no reply (the client bounds the wait, 5 s) must treat the outcome as unknown: the daemon may
have committed the change. Read the record back before retrying a create.

## Timing

A change is on disk and in the daemon's world before the reply, and the cache invalidations are posted before
the reply; a Libinfo client with a cache may still need a moment to see it.

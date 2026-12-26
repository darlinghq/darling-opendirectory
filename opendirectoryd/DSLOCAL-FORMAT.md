# dslocal record format (Darling, version 1)

The directory store of opendirectoryd is one property list per record:

- users: `/var/db/dslocal/nodes/Default/users/<name>.plist`
- groups: `/var/db/dslocal/nodes/Default/groups/<name>.plist`

This is a Darling format. It does not claim compatibility with the on-disk files of any other system.
The converter is `src/dslocal.c`; the CoreFoundation reader is `src/dslocal_cf.c`.

Each file is a dictionary whose keys are the string values of the public CFOpenDirectory attribute
constants (`CFOpenDirectory/src/constants.c`) and whose values are all arrays of strings. Ids are plain
decimal (`0` to `2147483647`, no sign, no whitespace).

| Key | Users | Groups |
| --- | --- | --- |
| `dsAttrTypeDarling:DSLocalFormatVersion` | `["1"]` | `["1"]` |
| `dsAttrTypeStandard:RecordName` (kODAttributeTypeRecordName) | 1 value, equals the file name without `.plist` | same |
| `dsAttrTypeStandard:UniqueID` | 1 value | not used |
| `dsAttrTypeStandard:PrimaryGroupID` | 1 value | 1 value (the gid) |
| `dsAttrTypeStandard:RealName` | 1 value (may be empty) | not used |
| `dsAttrTypeStandard:NFSHomeDirectory` | 1 value | not used |
| `dsAttrTypeStandard:UserShell` | 1 value | not used |
| `dsAttrTypeStandard:GeneratedUID` | 1 value, a UUID | 1 value, a UUID |
| `dsAttrTypeStandard:GroupMembership` | not used | 0 or more user names |

A file is refused, skipped, counted and given a reason (kept in memory by the daemon; there is no logging yet) when a key is missing, has the wrong number of values
or is not an array of strings, when any other key is present, when the version is not `1`, when
`RecordName` and the file name differ, or when the store's own checks fail (duplicate name, id or UUID,
collision with a flat-file account, invalid field). A refused file does not stop the others. Files whose
name starts with `.` or does not end in `.plist` are ignored, so writers create a temporary name and rename it
into place. Files over 1 MiB are refused. Record files must be regular files: a symlink, FIFO or device is refused without being read. (The flat files follow symlinks, as Libinfo's `fopen` does, but must resolve to a regular file.) Passwords are not stored here and are never served to Libinfo.

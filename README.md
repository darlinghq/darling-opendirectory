# darling-opendirectory

The daemons that answer group membership and user and group ID lookups in [Darling](https://github.com/darlinghq/darling), and the client code of `DirectoryService.framework`.

| Path | Contents |
|---|---|
| `opendirectoryd` | Darling's own `opendirectoryd`, installed in `/usr/libexec` |
| `memberd-21.1` | Apple's `memberd`, installed in `/usr/sbin` |
| `DirectoryService` | Sources that Darling's `src/frameworks/DirectoryServices` compiles |
| `Core`, `Framework`, `Tests`, `OpenDirectory.xcodeproj` | Apple's OpenDirectory sources, which Darling's build doesn't use. Its `OpenDirectory.framework` is in `src/frameworks/OpenDirectory` in the main repository |

## Building

This repository is built as part of Darling, where it's the `src/external/OpenDirectory` submodule. See the [build instructions](https://docs.darlinghq.org/build-instructions.html).

## Testing

`opendirectoryd/tests/rpc-test.c` checks how `opendirectoryd` recognizes requests. It runs on the host, without Darling. Run this in the root of the repository:

```sh
cc -std=c11 -Wall -Wextra -Werror -I opendirectoryd/src opendirectoryd/tests/rpc-test.c opendirectoryd/src/rpc.c -o rpc-test && ./rpc-test
```

## Contributing

See [Contributing](https://docs.darlinghq.org/contributing/index.html) for how to submit a pull request.

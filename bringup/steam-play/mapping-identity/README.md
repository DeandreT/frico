# Linux file mapping identity control

Run `control.c` in a private writable directory on each filesystem under
comparison. The mount must allow executable mappings. The control creates
its own temporary directory, writes inert bytes and reads only its own
mapping table. It never calls mapped code or loads a provider.

```sh
cc -std=c11 -Wall -Wextra -Werror -O2 control.c -o "$WORK/control"
(cd "$WORK" && ./control)
```

The first view is a held private read/execute mapping. The second is a
private read-only mapping of the descriptor used for `fstat` and the
complete byte comparison. The test also maps rejected candidates so the
individual failures stay visible. Each view must occupy one exact page
at the returned address with the expected protections and file offset.

- `legacy` compares the held mapping with `fstat`; `maps` compares the two
  kernel mapping records. Each pair reports device then inode equality.
  The legacy device result is an observation, not a required mismatch.
- `stat` compares the opened descriptor with the current name. `origin`
  compares it with a fixed hard link, and `owner` with the original
  descriptor identity. `path` checks the held mapping's displayed name.
- `bytes` compares the entire candidate with the generated constant.
  `address` checks a known interior pointer. It does not resolve a symbol.

Changing bytes in place can preserve both identities. A fresh copy can
preserve every byte while losing identity. Generated records separately
cover mixed devices with equal inode numbers, missing and duplicate
address hits, and multiple possible origins with the same visible tuple.

This cannot exclude hidden collisions between layers or subvolumes, an
overlay copy-up retaining the visible identity while the old mapping
survives, or replacement between observations. Neither tuple agreement
nor a matching ELF build ID proves the backing provider. No merged mount,
ELF, symbol owner, manifest or presentation path is exercised here.

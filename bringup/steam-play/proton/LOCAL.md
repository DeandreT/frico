# Offer ARM64 UMU-Proton in native Steam

Leave Steam's default Proton selection in place for ordinary use. If you
need another choice for one Windows title, the native ARM64 Frame client
supports [Valve's local tool layout](https://github.com/ValveSoftware/Proton/blob/proton-11.0-3/README.md#install-proton-locally).
The x86 Steam client under FEX cannot use ARM64 Proton.

## Install for the current user

Use a persistent, executable home. Let the stock client finish its first
installation and create `~/.steam/root`. Exit Steam completely before
adding the tool. On a service-managed session, use an independent terminal
as `steamos` and stop `steam.service` with `systemctl --user stop steam.service`
after games and downloads finish.

Obtain the `aarch64` archive and matching `.sha512sum` from
[UMU-Proton 11.0-2e](https://github.com/Open-Wine-Components/umu-proton/releases/tag/UMU-Proton-11.0-2e).
From the directory containing both files, run this as the same user:

```bash
(
  set -eu
  umask 077
  name=UMU-Proton-11.0-2e-aarch64
  sha256sum -c - <<EOF
ba50374a2c0a6898074e1481f51802e2cfb3b617d1a9c40fe8a56dfc88da690e  $name.tar.gz
bd9519080dfbd676035e70d839e01d743ea8bc6db2422f262ccc2d989daa6be5  $name.sha512sum
EOF
  sha512sum -c "$name.sha512sum"
  root=$HOME/.steam/root
  test -d "$root" && test -O "$root" || exit 1
  tools=$root/compatibilitytools.d
  mkdir -p "$tools"
  test ! -e "$tools/$name" && test ! -L "$tools/$name" || exit 1
  stage=$(mktemp -d "$root/.umu-stage.XXXXXXXX")
  tar --no-same-owner -xf "$name.tar.gz" -C "$stage"
  test -x "$stage/$name/proton"
  test -f "$stage/$name/compatibilitytool.vdf"
  test -f "$stage/$name/toolmanifest.vdf"
  mv -nT "$stage/$name" "$tools/$name"
  rmdir "$stage"
)
```

Keep the entire release directory intact. Start Steam normally again
(`systemctl --user start steam.service` if stopped above). No Frico Wine
layer, replacement launcher or mapping edit is required.

## Check discovery

Inspect only the current start in `~/.steam/root/logs/compat_log.txt`
locally. Look for **Registering tool** and **Loaded manifest for tool**
with the exact name `UMU-Proton-11.0-2e-aarch64`. A directory scan or
manifest read alone cannot establish registration. Keep logs private.

To repeat the offline check, use a disposable persistent home with the
native client and no account or network. Compare an empty local tool
directory, the installation above and a cold boot with that same home.
Separate each start's diagnostics while Steam is stopped. Require both
messages on the latter two starts and neither on the first. Verify a
normal client exit and helper shutdown before unmounting the home.

The Frame client can register this tool before sign-in. Its
[ARM64 manifest](https://github.com/Open-Wine-Components/umu-proton/blob/3240600a809a8cac7c3ffc90f883f977c4eec75d/toolmanifest_arm64.vdf)
requires Steam Linux Runtime 4 for ARM64 (`4185400`). Leave dependency
installation to Steam. Keep [standalone runtime archives](../STEAMRT4.md)
outside `steamapps`; do not create depot or app manifests.

With an authorized library, check **Properties → Compatibility** for
the intended Windows game. Select this tool only if offered and needed.
Registration alone leaves menu availability, runtime provisioning,
per-title selection and game launch unverified. The separate
[D3D11](D3D11.md) and [D3D12](D3D12.md) probes use developer launch paths.

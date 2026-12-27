# Code signing policy

Windows releases of this fork are built from source by GitHub Actions
(`.github/workflows/release.yml`) from a tagged commit of this repository.
Each release publishes SHA-256 checksums of its files in `SHA256SUMS.txt`.

## Release signature (offline Ed25519)

Release binaries are not Authenticode-signed by a third-party CA. Instead,
promoted releases carry `SHA256SUMS.txt.sig` - an offline Ed25519 signature
over the repository name, the release version, and the exact bytes of
`SHA256SUMS.txt`:

- The private key is kept offline on the maintainer's machine and is never
  available to GitHub Actions.
- The pinned public keys are compiled into `wdtt-svc.exe` (`updater/release_sig.go`):
  - key ID `aaad8af84e9fa9b7`: `e5947fc274e783c2d341508db0bad62923fa9f677560853e08a1a523f0f1277e`
- If `SHA256SUMS.txt.sig` is present, the updater rejects the release unless
  the signature is valid for that exact repository, version, and checksums
  file (even when `allow_unsigned_updates` is enabled).
- The Windows service rejects third-party Authenticode certificates unless a
  specific publisher is explicitly pinned.

To verify a downloaded release manually:

```
go run ./cmd/release-sign verify -repo avanturist888/proxy-turn-vk-windows -version A.B.C.N -in SHA256SUMS.txt -sig SHA256SUMS.txt.sig
```

## Team roles

- Maintainer and release signer: [avanturist888](https://github.com/avanturist888)

All maintainers use multi-factor authentication for GitHub.

## Privacy

The program connects only to what it needs to work, or to what the user
configures:

- VK API and VK TURN relays, to obtain relay credentials and carry the tunnel;
- the tunnel servers the user adds;
- the GitHub Releases API of this repository, to check for a newer version.

It does not send telemetry or usage data anywhere. Logs and settings stay on
the user's computer (`%APPDATA%\wdtt`).

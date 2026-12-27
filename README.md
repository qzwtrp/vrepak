# vrepak

> **Fork of [`repak`](https://github.com/trumank/repak)** — library and CLI tool for working with Unreal Engine .pak files.

Library and CLI tool for working with Unreal Engine .pak files.

 - Supports reading and writing a wide range of versions
 - Easy to use API while providing low level control:
   - Only parses index initially and reads file data upon request
   - Can rewrite index in place to perform append or delete operations without rewriting entire pak

`vrepak` CLI
 - Sane handling of mount points: defaults to `../../../` but can be configured via flag
 - 2x faster unpacking over `UnrealPak`
 - Unpacking is guarded against malicious pak that attempt to write to parent directories
 - FModel-compatible AES endpoint configuration: fetch main + dynamic (per-GUID) keys from a JSON endpoint

## cli
```console
$ vrepak --help
Usage: vrepak [OPTIONS] <COMMAND>

Commands:
  info           Print .pak info
  list           List .pak files
  hash-list      List .pak files and the SHA256 of their contents. Useful for finding differences between paks
  unpack         Unpack .pak file
  pack           Pack directory into .pak file
  get            Reads a single file to stdout
  diff           Compare two .pak files and list differences (exit code 1 when different)
  endpoint-test  Test endpoint configuration (AES) - FModel compatible
  help           Print this message or the help of the given subcommand(s)

Options:
  -a, --aes-key <AES_KEY>        256 bit AES encryption key as base64 or hex string if the pak is encrypted
      --endpoint <ENDPOINT>      Endpoint URL returning JSON with AES keys (FModel compatible). If set, keys are auto-resolved per-pak GUID (main key fallback)
      --expression <EXPRESSION>  JSONPath expression for endpoint, e.g. $['mainKey', 'dynamicKeys']. Supports up to 2 elements: main key + dynamic [{guid, key}] list [default: ]
      --engine <ENGINE>          Engine profile for game-specific pak quirks (e.g. wuthering-waves for the modified Kuro Games engine with scrambled index entries and partially encrypted file data) [possible values: stock, wuthering-waves]
  -h, --help                     Print help
  -V, --version                  Print version
```

### packing
```console
$ find mod
mod
mod/assets
mod/assets/AssetA.uasset
mod/assets/AssetA.uexp

$ vrepak pack -v mod
packing assets/AssetA.uasset
packing assets/AssetA.uexp
Packed 2 files to mod.pak

$ vrepak list mod.pak
assets/AssetA.uasset
assets/AssetA.uexp
```

### unpacking
```console
$ vrepak --aes-key 0x12345678 unpack MyEncryptedGame.pak
Unpacked 12345 files to MyEncryptedGame from MyEncryptedGame.pak
```

Existing payload files are preserved unless you pass `unpack --force` or
select *Overwrite existing files* in the GUI. This also
applies to explicit output directories. Each file is published after it
has been decoded and checked. A failure on a later file can leave earlier
files in place. Use a private destination directory that other processes
cannot modify during extraction. Links and Windows reparse points inside
the output tree are rejected.

Write the destination archive outside the input tree. Packing uses a
temporary file in the destination directory and replaces the previous
archive only after the index and file buffers have been written successfully.

### comparing two paks

```console
$ vrepak diff old.pak new.pak
--- old.pak (V11, 4 files)
+++ new.pak (V11, 5 files)
Only in old.pak (0):
Only in new.pak (1):
  point/root/extra.txt
Differing (0):
Identical files: 4
```

Lists files only present on either side plus files with different content
(compared by size, then SHA256). Exits with code 1 when the paks differ, so
scripts can distinguish differences from operational errors (code 2). `--names-only` skips content hashing. In the GUI,
fill *Pak file 2* and press *Diff vs below*.

### endpoint configuration (AES)

Instead of passing `--aes-key` manually, `vrepak` can fetch keys from a JSON endpoint,
using the same concept as FModel's *Endpoint Configuration (AES)*.
The endpoint must return JSON, and a JSONPath expression selects the key(s) from it.

The expression supports up to 2 elements:
- element 1 (mandatory): the main AES key — hex string with optional `0x` prefix (base64 also accepted);
- element 2 (optional): list of dynamic keys, each an object with at least `guid` and `key`
  (plus optional `name`):
```json
[
    {
        "guid": "00000000000000000000000000000000",
        "key": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "name": "pakchunk0-WindowsClient.pak"
    }
]
```

```console
$ vrepak endpoint-test --endpoint https://example.com/keys.json --expression "$['mainKey', 'dynamicKeys']"
Your endpoint configuration is valid! Please, avoid any unnecessary modifications!
main key: [redacted]
dynamic keys: 512

$ vrepak --endpoint https://example.com/keys.json --expression "$['mainKey', 'dynamicKeys']" info MyGame.pak
$ vrepak --endpoint https://example.com/keys.json --expression "$['mainKey', 'dynamicKeys']" unpack MyGame.pak
```

For each `.pak`, `vrepak` peeks its encryption GUID from the (unencrypted) footer and
picks the matching dynamic key, falling back to the main key. An explicitly passed
`--aes-key` always wins over the endpoint.

The GUI (`vrepak-gui`) persists the endpoint configuration to
`%APPDATA%\vrepak\endpoint.json` on Windows or `~/.config/vrepak/endpoint.json` otherwise.

### wuthering waves (modified engine)

Wuthering Waves runs on a modified Unreal Engine by Kuro Games whose `.pak`
files differ from stock UE: V11+ encoded index entries use a scrambled bitfield
with an extra `CustomData` byte and swapped offset/size, and file data is only
AES-encrypted for a `CustomData`-dependent prefix (like FModel's
`GAME_WutheringWaves` handling). Select it explicitly, mirroring FModel's
engine picker:

```console
$ vrepak --engine wuthering-waves --endpoint https://example.com/keys.json unpack MyGame.pak
```

In the GUI, pick *Wuthering Waves* in the *Engine* selector in the top bar.
Stock UE paks keep working with the default `stock` engine.

### packing back with encryption

Passing a key when packing a fresh directory encrypts the index and file data.
The key comes from `--aes-key` or the configured endpoint. With a GUID,
the endpoint supplies the matching dynamic key if present and falls back
to its main key otherwise. `--encryption-guid` records the key GUID in the footer
(Wuthering Waves paks use zeros):

```console
$ vrepak --engine wuthering-waves --aes-key 0x1234... pack mymod --encryption-guid B8BB... --version V11
Packed 65 files to mymod.pak
```

With `--engine wuthering-waves`, fresh entries get `--wuwa-custom-data`
(0 means fully encrypted, 1 means first 0x200000 bytes, 2 means first
0x800 bytes, 4 means plaintext) and index records use the scrambled WuWa
layout. This profile defaults to V12. A V11 request also produces a V12
footer. Older versions cannot preserve the CustomData byte and are rejected
by the CLI and GUI. Stock defaults to V8B.

The WuWa writer uses 64 KiB blocks and Oodle Kraken at Optimal4 when
Oodle is selected. This can take longer than the stock Mermaid preset.
Matching the original bytes also depends on the compressor version,
file order and settings used when the game archive was built.

### Repacking WuWa files

Unpack with the current version to record file order and 2 KiB sector
boundaries. For encrypted archives, supply the same key or endpoint options
on each command. The examples omit those options.

```sh
vrepak --engine wuthering-waves unpack original.pak -o files
vrepak pack files rebuilt.pak --reuse-from original.pak
```

The optional `--reuse-from` flag corresponds to **Reuse blocks** in the GUI.
Use a separate output file. The packer checks the source entry, decodes it
and compares its bytes with the input before reusing its compressed blocks
and padding. It compresses edited files again and rebuilds the headers and
indexes. New files follow the usual pack settings. Without this flag the
packer compresses every compressed entry from scratch.

For uncompressed WuWa entries with header flags `0x09` and CustomData 2,
the format stores a SHA-1 checksum of only the first 2048 encrypted bytes.
Changes to the remaining bytes are outside that checksum. For a full content
comparison use `vrepak diff` with the engine and key options for both paks.

### unpack manifest (`vrepak-manifest.json`)

Unpacking records the selected files with their paths relative to the
output directory, compression, encryption flag and WuWa CustomData.
The manifest also records the engine, original version, mount point,
directory prefix, path hash seed, GUID and index encryption state.

**Keys are omitted by default.** Supply the key or endpoint again when
repacking encrypted files. For offline reuse, `unpack --store-keys` or
the GUI checkbox saves plaintext AES keys alongside your files. Keep this
directory private. Merging into an existing directory may retain previously
exported keys. Do not share the manifest.

Packing reads the root manifest automatically. Errors in the manifest
stop the operation. Compatible manifests may be merged on unpack. If
the entries require different keys, supply a single explicit key when
packing or keep the archives separate.

- An explicit key takes priority over stored keys. For encrypted entries,
  the endpoint key is the fallback. The saved index key is considered
  separately, including for archives with only the index encrypted.
- Existing entries retain their encryption flags. New entries use encryption
  when an explicit or endpoint key is available.
- Explicit compression, engine, GUID and CustomData settings take priority
  over the manifest. Fresh WuWa entries default to CustomData 2.
- `--encrypt-index=true` or `--encrypt-index=false` overrides the saved
  index flag. Fresh archives with a key default to an encrypted index.
- Packing reuses the original version for the same engine and restores
  the path hash seed. Override either with `--version` or `--path-hash-seed`.
- Leave the mount point on Auto to restore the original mount. The packer
  removes the matching directory prefix from entry names. Older manifests,
  mixed mounts and files outside that prefix fall back to `../../../`.
  An explicit `--mount-point` uses paths relative to the input directory.
  The root manifest is never included in the archive.

## gui

`vrepak-gui` is a native GUI wrapper around the `vrepak` library (no WebView needed)
with an *Endpoint Configuration (AES)* dialog: Endpoint + Send, instruction,
Expression + Test, validity status bar, plus *Pak Tools* (`info` / `list` /
`unpack`, with per-pak key diagnostics) and *Pack* (directory to encrypted or
plain `.pak`, same keys/engine/manifest rules as the CLI) tabs.

```console
$ cargo run -p vrepak_gui
```

## workspace

| Crate | Description |
|-------|-------------|
| `vrepak` | Core library: reading/writing `.pak` (fork of [`repak`](https://github.com/trumank/repak)) |
| `vrepak_app` | Shared packing, extraction, manifest handling and file checks |
| `vrepak_cli` | `vrepak` binary: `info` / `list` / `hash-list` / `unpack` / `pack` / `get` / `diff` / `endpoint-test` |
| `vrepak_endpoint` | Endpoint configuration (AES): fetch JSON + JSONPath evaluation + key validation (FModel compatible) |
| `vrepak_gui` | `vrepak-gui` binary: native egui GUI |
| `oodle_loader` | Oodle loader with SHA-256 verification for downloaded and cached libraries |

## compatibility

| UE Version   | Version | Version Feature       | Read               | Write                  |
|--------------|---------|-----------------------|--------------------|------------------------|
|              | 1       | Initial               | :grey_question:    | :grey_question:        |
| 4.0-4.2      | 2       | NoTimestamps          | :heavy_check_mark: | :heavy_check_mark:     |
| 4.3-4.15     | 3       | CompressionEncryption | :heavy_check_mark: | :heavy_check_mark:     |
| 4.16-4.19    | 4       | IndexEncryption       | :heavy_check_mark: | :heavy_check_mark:     |
| 4.20         | 5       | RelativeChunkOffsets  | :heavy_check_mark: | :heavy_check_mark:     |
|              | 6       | DeleteRecords         | :grey_question:    | :grey_question:        |
| 4.21         | 7       | EncryptionKeyGuid     | :heavy_check_mark: | :heavy_check_mark:     |
| 4.22         | 8A      | FNameBasedCompression | :heavy_check_mark: | :heavy_check_mark:     |
| 4.23-4.24    | 8B      | FNameBasedCompression | :heavy_check_mark: | :heavy_check_mark:     |
| 4.25         | 9       | FrozenIndex           | :heavy_check_mark: | :heavy_check_mark:[^1] |
|              | 10      | PathHashIndex         | :grey_question:    | :grey_question:        |
| 4.26-5.3[^2] | 11      | Fnv64BugFix           | :heavy_check_mark: | :heavy_check_mark:     |

| Engine profile (`--engine`)                        | Read               | Write                  |
|----------------------------------------------------|--------------------|------------------------|
| `stock` (plain Unreal Engine)                      | :heavy_check_mark: | :heavy_check_mark:     |
| `wuthering-waves` (`GAME_WutheringWaves`, Kuro modded UE 4.26: scrambled V11+ index entries, partially encrypted file data) | :heavy_check_mark: | :heavy_check_mark:[^4] |

| Feature         | Read               | Write                 |
|-----------------|--------------------|-----------------------|
| Compression     | :heavy_check_mark: | :wavy_dash:[^3]       |
| Encrypted Index | :heavy_check_mark: | :heavy_check_mark:[^4] |
| Encrypted Data  | :heavy_check_mark: | :heavy_check_mark:[^4] |


[^1]: Except for paks compressed using frozen index which has significant
    complexity and only existed for UE 4.25 anyway.
[^2]: As of writing. Later versions are likely supported but untested.
[^3]: Zlib, Gzip, Zstd, LZ4 and optionally Oodle are supported. Not all compression algorithms are
    available in all games.
[^4]: Writing encrypted paks needs a key from the CLI, endpoint
    or `vrepak-manifest.json`. WuWa paks additionally need
    `--engine wuthering-waves` (and matching `--wuwa-custom-data`).

Supports reading and writing encrypted (both index and/or data) and
compressed paks. Use `--store-keys` only if the manifest should include plaintext keys.

## development

Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-features --all-targets -- -D warnings`
and `cargo test --workspace --locked -- --skip test_oodle` locally.
The separate `cargo test -p oodle_loader` test requires the pinned native
library and may download it. Both the CLI and GUI verify the library digest
before loading. LZ4 and Oodle decoding use at most 64 MiB of scratch space
per block.

## notes

### determinism

As far as I can tell, the index is not necessarily written deterministically by `UnrealPak`. `vrepak` uses `BTreeMap` in place of `HashMap` to deterministically write the index and *happens* to rewrite the test paks in the same order, but this more likely than not stops happening on larger pak files.

### full directory index

`UnrealPak` includes a directory entry in the full directory index for all parent directories back to the pak root for a given file path regardless of whether those directories contain any files or just other directories. `vrepak` only includes directories that contain files. So far no functional differences have been observed as a result.

## acknowledgements
- [repak](https://github.com/trumank/repak): upstream project this is forked from
- [unpak](https://github.com/bananaturtlesandwich/unpak): original crate featuring read-only pak operations
- [rust-u4pak](https://github.com/panzi/rust-u4pak)'s README detailing the pak file layout
- [jieyouxu](https://github.com/jieyouxu) for serialization implementation of the significantly more complex V11 index
- [FModel](https://github.com/4sval/FModel): inspiration for the endpoint configuration (AES) concept

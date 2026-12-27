use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use clap::builder::TypedValueParser;
use clap::{Parser, Subcommand};
use itertools::Itertools;
use path_slash::PathExt;
use rayon::prelude::*;
use strum::VariantNames;

#[derive(Parser, Debug)]
struct ActionInfo {
    /// Input .pak path
    #[arg(index = 1)]
    input: String,
}

#[derive(Parser, Debug)]
struct ActionList {
    /// Input .pak path
    #[arg(index = 1)]
    input: String,

    /// Prefix to strip from entry path
    #[arg(short, long, default_value = "../../../")]
    strip_prefix: String,
}

#[derive(Parser, Debug)]
struct ActionHashList {
    /// Input .pak path
    #[arg(index = 1)]
    input: String,

    /// Prefix to strip from entry path
    #[arg(short, long, default_value = "../../../")]
    strip_prefix: String,
}

#[derive(Parser, Debug)]
struct ActionUnpack {
    /// Input .pak path
    #[arg(index = 1, required = true)]
    input: Vec<String>,

    /// Store plaintext AES keys in the unpack manifest
    #[arg(long)]
    store_keys: bool,

    /// Output directory. Defaults to next to input pak
    #[arg(short, long)]
    output: Option<String>,

    /// Prefix to strip from entry path
    #[arg(short, long, default_value = "../../../")]
    strip_prefix: String,

    /// Verbose
    #[arg(short, long, default_value = "false")]
    verbose: bool,

    /// Hides normal output such as progress bar and completion status
    #[arg(short, long, default_value = "false")]
    quiet: bool,

    /// Force overwrite existing files/directories.
    #[arg(short, long, default_value = "false")]
    force: bool,

    /// Files or directories to include. Can be specified multiple times. If not specified, everything is extracted.
    #[arg(action = clap::ArgAction::Append, short, long)]
    include: Vec<glob::Pattern>,
}

#[derive(Parser, Debug)]
struct ActionPack {
    /// Input directory
    #[arg(index = 1)]
    input: String,

    /// Output directory. Defaults to next to input dir
    #[arg(index = 2)]
    output: Option<String>,

    /// Override the unpacked mount and use paths relative to the input directory
    #[arg(short, long)]
    mount_point: Option<String>,

    /// Version
    #[arg(
        long,
        value_parser = clap::builder::PossibleValuesParser::new(vrepak::Version::VARIANTS).map(|s| s.parse::<vrepak::Version>().unwrap())
    )]
    version: Option<vrepak::Version>,

    /// Compression
    #[arg(
        long,
        value_parser = clap::builder::PossibleValuesParser::new(vrepak::Compression::VARIANTS).map(|s| s.parse::<vrepak::Compression>().unwrap())
    )]
    compression: Option<vrepak::Compression>,

    /// Reuse verified compressed blocks of unchanged files from a WuWa pak
    #[arg(long)]
    reuse_from: Option<PathBuf>,

    /// Path hash seed for V10+ (defaults to the manifest value or zero)
    #[arg(short, long)]
    path_hash_seed: Option<u64>,

    /// Encryption GUID recorded in the footer (32 hex chars).
    /// When absent on pack, the unpack manifest decides, otherwise zeros.
    /// Only used when packing with a key (--aes-key/--endpoint).
    #[arg(long)]
    encryption_guid: Option<String>,

    /// CustomData byte for fresh entries when packing with
    /// --engine wuthering-waves (0: full, 1: 0x200000, 2: 0x800, 4: plaintext).
    /// When absent, the unpack manifest decides, otherwise 2.
    #[arg(long)]
    wuwa_custom_data: Option<u8>,

    /// Force the packed index to be encrypted (true) or plaintext (false).
    /// When absent, the unpack manifest decides, otherwise a key being set does.
    #[arg(long)]
    encrypt_index: Option<bool>,

    /// Verbose
    #[arg(short, long, default_value = "false")]
    verbose: bool,

    /// Hides normal output such as progress bar and completion status
    #[arg(short, long, default_value = "false")]
    quiet: bool,
}

#[derive(Parser, Debug)]
struct ActionGet {
    /// Input .pak path
    #[arg(index = 1)]
    input: String,

    /// Path to file to read to stdout
    #[arg(index = 2)]
    file: String,

    /// Prefix to strip from entry path
    #[arg(short, long, default_value = "../../../")]
    strip_prefix: String,
}

#[derive(Parser, Debug)]
struct ActionDiff {
    /// First .pak path
    #[arg(index = 1)]
    input1: String,

    /// Second .pak path
    #[arg(index = 2)]
    input2: String,

    /// Prefix to strip from entry path
    #[arg(short, long, default_value = "../../../")]
    strip_prefix: String,

    /// Only compare file lists, skip content hashing
    #[arg(long, default_value = "false")]
    names_only: bool,
}

#[derive(Subcommand, Debug)]
enum Action {
    /// Print .pak info
    Info(ActionInfo),
    /// List .pak files
    List(ActionList),
    /// List .pak files and the SHA256 of their contents. Useful for finding differences between paks
    HashList(ActionHashList),
    /// Unpack .pak file
    Unpack(ActionUnpack),
    /// Pack directory into .pak file
    Pack(ActionPack),
    /// Reads a single file to stdout
    Get(ActionGet),
    /// Compare two .pak files and list differences (exit code 1 when different)
    Diff(ActionDiff),
    /// Test endpoint configuration (AES) - FModel compatible
    EndpointTest(ActionEndpointTest),
}

#[derive(Parser, Debug)]
struct ActionEndpointTest {
    /// Endpoint URL returning JSON with keys
    #[arg(long)]
    endpoint: String,
    /// JSONPath expression, e.g. $['mainKey', 'dynamicKeys']
    #[arg(long, default_value = "")]
    expression: String,
}

#[derive(Parser, Debug)]
#[command(author, version, bin_name = "vrepak")]
struct Args {
    /// 256 bit AES encryption key as base64 or hex string if the pak is encrypted
    #[arg(short, long)]
    aes_key: Option<KeyBytes>,

    /// Endpoint URL returning JSON with AES keys (FModel compatible).
    /// If set, keys are auto-resolved per-pak GUID (main key fallback).
    #[arg(long)]
    endpoint: Option<String>,

    /// JSONPath expression for endpoint, e.g. $['mainKey', 'dynamicKeys'].
    /// Supports up to 2 elements: main key + dynamic [{guid, key}] list.
    #[arg(long, default_value = "")]
    expression: String,

    /// Engine profile for game-specific pak quirks (e.g. wuthering-waves
    /// for the modified Kuro Games engine with scrambled index entries
    /// and partially encrypted file data).
    #[arg(
        long,
        global = true, value_parser = clap::builder::PossibleValuesParser::new(vrepak::Engine::VARIANTS).map(|s| s.parse::<vrepak::Engine>().unwrap())
    )]
    engine: Option<vrepak::Engine>,

    #[command(subcommand)]
    action: Action,
}

/// 256-bit AES key bytes (hex with optional `0x`, or base64).
/// Keeps the raw bytes (unlike a cipher object) so unpack can record the
/// effective key per file into `vrepak-manifest.json`.
#[derive(Debug, Clone, Copy)]
struct KeyBytes([u8; 32]);
impl std::str::FromStr for KeyBytes {
    type Err = vrepak_endpoint::EndpointError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        vrepak_endpoint::parse_aes_key(s).map(KeyBytes)
    }
}
impl KeyBytes {
    fn cipher(&self) -> aes::Aes256 {
        use aes::cipher::KeyInit;
        aes::Aes256::new_from_slice(&self.0).expect("32-byte key")
    }
    fn hex(&self) -> String {
        vrepak_endpoint::key_to_hex(&self.0)
    }
}

/// Key resolved for one pak file, with provenance for manifests/status.
#[derive(Debug, Clone)]
struct ResolvedPakKey {
    cipher: aes::Aes256,
    hex: String,
    source: vrepak_endpoint::KeySource,
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {e}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), vrepak::Error> {
    let args = Args::parse();
    let explicit_key = args.aes_key;
    let engine = args.engine.unwrap_or(vrepak::Engine::Stock);

    // Endpoint cache: fetch once per invocation if needed
    let endpoint_cache: Option<EndpointCache> = match (&explicit_key, &args.endpoint) {
        (None, Some(endpoint)) => {
            let cfg =
                vrepak_endpoint::EndpointConfig::new(endpoint.clone(), args.expression.clone());
            match vrepak_endpoint::fetch_and_resolve(&cfg) {
                Ok((_json, resolved)) => Some(EndpointCache { resolved }),
                Err(e) => {
                    eprintln!("endpoint error: {e}");
                    eprintln!(
                        "hint: use `vrepak endpoint-test --endpoint <URL> --expression <EXPR>` to debug"
                    );
                    std::process::exit(2);
                }
            }
        }
        _ => None,
    };

    // helper: resolve key for a pak file (explicit > endpoint-by-guid > none)
    let resolve_for_file = |pak_path: &str| -> Option<ResolvedPakKey> {
        if let Some(k) = explicit_key {
            return Some(ResolvedPakKey {
                cipher: k.cipher(),
                hex: k.hex(),
                source: vrepak_endpoint::KeySource::Explicit,
            });
        }
        if let Some(cache) = &endpoint_cache {
            // peek guid without key
            let guid = File::open(pak_path).ok().and_then(|mut f| {
                vrepak::PakReader::peek_encryption_guid(&mut BufReader::new(&mut f))
            });
            let bytes = cache.resolved.key_for_guid(guid);
            let matched = guid.and_then(|g| {
                cache
                    .resolved
                    .dynamic_keys
                    .iter()
                    .find(|d| d.guid == g)
                    .map(|_| g)
            });
            let source = match matched {
                Some(g) => vrepak_endpoint::KeySource::EndpointDynamic { guid: g },
                None => vrepak_endpoint::KeySource::EndpointMain {
                    guid,
                    dynamics: cache.resolved.dynamic_keys.len(),
                },
            };
            use aes::cipher::KeyInit;
            return aes::Aes256::new_from_slice(&bytes)
                .ok()
                .map(|cipher| ResolvedPakKey {
                    cipher,
                    hex: vrepak_endpoint::key_to_hex(&bytes),
                    source,
                });
        }
        None
    };

    match args.action {
        Action::Info(action) => {
            let k = resolve_for_file(&action.input).map(|k| k.cipher);
            info(k, engine, action)
        }
        Action::List(action) => {
            let k = resolve_for_file(&action.input).map(|k| k.cipher);
            list(k, engine, action)
        }
        Action::HashList(action) => {
            let k = resolve_for_file(&action.input).map(|k| k.cipher);
            hash_list(k, engine, action)
        }
        Action::Unpack(action) => {
            // per-file keys for multi-input unpack
            let mut per_file_keys: Vec<Option<ResolvedPakKey>> = Vec::new();
            for input in &action.input {
                per_file_keys.push(resolve_for_file(input));
            }
            unpack_with_keys(per_file_keys, engine, action)
        }
        Action::Pack(action) => pack(
            explicit_key,
            endpoint_cache.map(|c| c.resolved),
            args.engine,
            action,
        ),
        Action::Get(action) => {
            let k = resolve_for_file(&action.input).map(|k| k.cipher);
            get(k, engine, action)
        }
        Action::Diff(action) => {
            let k1 = resolve_for_file(&action.input1).map(|k| k.cipher);
            let k2 = resolve_for_file(&action.input2).map(|k| k.cipher);
            diff(k1, k2, engine, action)
        }
        Action::EndpointTest(action) => endpoint_test(action),
    }
}

#[derive(Debug)]
struct EndpointCache {
    resolved: vrepak_endpoint::ResolvedKeys,
}

fn endpoint_test(action: ActionEndpointTest) -> Result<(), vrepak::Error> {
    let cfg = vrepak_endpoint::EndpointConfig::new(&action.endpoint, &action.expression);
    println!("expression: {}", cfg.expression);
    match vrepak_endpoint::fetch_and_resolve(&cfg) {
        Ok((_json, resolved)) => {
            println!(
                "Your endpoint configuration is valid! Please, avoid any unnecessary modifications!"
            );
            println!("main key: [redacted]");
            println!("dynamic keys: {}", resolved.dynamic_keys.len());
            for d in resolved.dynamic_keys.iter().take(10) {
                println!("  {} => [redacted]", d.guid_str);
            }
            if resolved.dynamic_keys.len() > 10 {
                println!("  ... and {} more", resolved.dynamic_keys.len() - 10);
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("Your endpoint configuration is NOT valid: {e}");
            eprintln!(
                "Instruction: expression must return 1-2 elements: main AES key (hex, 256-bit) and optional dynamic list [{{guid, key}}]. Example: $['mainKey', 'dynamicKeys']"
            );
            std::process::exit(2);
        }
    }
}

fn info(
    aes_key: Option<aes::Aes256>,
    engine: vrepak::Engine,
    action: ActionInfo,
) -> Result<(), vrepak::Error> {
    let mut builder = vrepak::PakBuilder::new().engine(engine);
    if let Some(aes_key) = aes_key {
        builder = builder.key(aes_key);
    }
    let pak = builder.reader(&mut BufReader::new(File::open(action.input)?))?;
    println!("mount point: {}", pak.mount_point());
    println!("version: {}", pak.version());
    println!("version major: {}", pak.version().version_major());
    println!("encrypted index: {}", pak.encrypted_index());
    println!("encrytion guid: {:032X?}", pak.encryption_guid());
    let compression = pak.used_compression();
    if compression.is_empty() {
        println!("compression: None");
    } else {
        println!("compression: {}", compression.iter().join(" ,"));
    }
    println!("path hash seed: {:08X?}", pak.path_hash_seed());
    println!("{} file entries", pak.files().len());
    Ok(())
}

fn list(
    aes_key: Option<aes::Aes256>,
    engine: vrepak::Engine,
    action: ActionList,
) -> Result<(), vrepak::Error> {
    let mut builder = vrepak::PakBuilder::new().engine(engine);
    if let Some(aes_key) = aes_key {
        builder = builder.key(aes_key);
    }
    let pak = builder.reader(&mut BufReader::new(File::open(action.input)?))?;

    let mount_point = PathBuf::from(pak.mount_point());
    let prefix = Path::new(&action.strip_prefix);

    let full_paths = pak
        .files()
        .into_iter()
        .map(|f| mount_point.join(f))
        .collect::<Vec<_>>();
    let stripped = full_paths
        .iter()
        .map(|f| {
            f.strip_prefix(prefix)
                .map_err(|_| vrepak::Error::PrefixMismatch {
                    path: f.to_string_lossy().to_string(),
                    prefix: prefix.to_string_lossy().to_string(),
                })
        })
        .collect::<Result<Vec<_>, _>>()?;

    for f in stripped {
        println!("{}", f.to_slash_lossy());
    }

    Ok(())
}

fn hash_list(
    aes_key: Option<aes::Aes256>,
    engine: vrepak::Engine,
    action: ActionHashList,
) -> Result<(), vrepak::Error> {
    let mut builder = vrepak::PakBuilder::new().engine(engine);
    if let Some(aes_key) = aes_key {
        builder = builder.key(aes_key);
    }
    let pak = builder.reader(&mut BufReader::new(File::open(&action.input)?))?;

    let mount_point = PathBuf::from(pak.mount_point());
    let prefix = Path::new(&action.strip_prefix);

    let full_paths = pak
        .files()
        .into_iter()
        .map(|f| (mount_point.join(&f), f))
        .collect::<Vec<_>>();
    let stripped = full_paths
        .iter()
        .map(|(full_path, _path)| {
            full_path
                .strip_prefix(prefix)
                .map_err(|_| vrepak::Error::PrefixMismatch {
                    path: full_path.to_string_lossy().to_string(),
                    prefix: prefix.to_string_lossy().to_string(),
                })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let hashes: std::sync::Arc<std::sync::Mutex<BTreeMap<std::borrow::Cow<'_, str>, Vec<u8>>>> =
        Default::default();
    full_paths.par_iter().zip(stripped).try_for_each_init(
        || (hashes.clone(), File::open(&action.input)),
        |(hashes, file), ((_full_path, path), stripped)| -> Result<(), vrepak::Error> {
            use sha2::Digest;

            let mut hasher = sha2::Sha256::new();
            pak.read_file(
                path,
                &mut BufReader::new(
                    file.as_ref()
                        .map_err(|e| vrepak::Error::Other(e.to_string()))?,
                ),
                &mut hasher,
            )?;
            let hash = hasher.finalize();
            hashes
                .lock()
                .unwrap()
                .insert(stripped.to_slash_lossy(), hash.to_vec());
            Ok(())
        },
    )?;

    for (file, hash) in hashes.lock().unwrap().iter() {
        println!("{} {}", hex::encode(hash), file);
    }

    Ok(())
}

fn diff(
    aes_key1: Option<aes::Aes256>,
    aes_key2: Option<aes::Aes256>,
    engine: vrepak::Engine,
    action: ActionDiff,
) -> Result<(), vrepak::Error> {
    fn open(
        input: &str,
        aes_key: Option<aes::Aes256>,
        engine: vrepak::Engine,
    ) -> Result<vrepak::PakReader, vrepak::Error> {
        let mut builder = vrepak::PakBuilder::new().engine(engine);
        if let Some(aes_key) = aes_key {
            builder = builder.key(aes_key);
        }
        builder.reader(&mut BufReader::new(File::open(input)?))
    }
    fn stripped(
        pak: &vrepak::PakReader,
        strip_prefix: &str,
    ) -> Result<BTreeMap<String, (String, u64)>, vrepak::Error> {
        let mount_point = PathBuf::from(pak.mount_point());
        let prefix = Path::new(strip_prefix);
        let mut map = BTreeMap::new();
        for f in pak.files() {
            let full = mount_point.join(&f);
            let stripped = full
                .strip_prefix(prefix)
                .map_err(|_| vrepak::Error::PrefixMismatch {
                    path: full.to_string_lossy().to_string(),
                    prefix: prefix.to_string_lossy().to_string(),
                })?
                .to_slash_lossy()
                .into_owned();
            let size = pak.entry_info(&f).map(|i| i.uncompressed_size).unwrap_or(0);
            map.insert(stripped, (f, size));
        }
        Ok(map)
    }
    fn hash_one(
        pak: &vrepak::PakReader,
        input: &str,
        paths: &[String],
    ) -> Result<BTreeMap<String, Vec<u8>>, vrepak::Error> {
        let hashes: std::sync::Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>> =
            Default::default();
        paths.par_iter().try_for_each_init(
            || (hashes.clone(), File::open(input)),
            |(hashes, file), path| -> Result<(), vrepak::Error> {
                use sha2::Digest;

                let mut hasher = sha2::Sha256::new();
                pak.read_file(
                    path,
                    &mut BufReader::new(
                        file.as_ref()
                            .map_err(|e| vrepak::Error::Other(e.to_string()))?,
                    ),
                    &mut hasher,
                )?;
                let hash = hasher.finalize();
                hashes.lock().unwrap().insert(path.clone(), hash.to_vec());
                Ok(())
            },
        )?;
        Ok(hashes.lock().unwrap().clone())
    }

    let pak1 = open(&action.input1, aes_key1, engine)?;
    let pak2 = open(&action.input2, aes_key2, engine)?;
    let map1 = stripped(&pak1, &action.strip_prefix)?;
    let map2 = stripped(&pak2, &action.strip_prefix)?;

    println!(
        "--- {} ({}, {} files)",
        action.input1,
        pak1.version(),
        map1.len()
    );
    println!(
        "+++ {} ({}, {} files)",
        action.input2,
        pak2.version(),
        map2.len()
    );

    let only1: Vec<&String> = map1.keys().filter(|k| !map2.contains_key(*k)).collect();
    let only2: Vec<&String> = map2.keys().filter(|k| !map1.contains_key(*k)).collect();
    println!("Only in {} ({}):", action.input1, only1.len());
    for f in &only1 {
        println!("  {f}");
    }
    println!("Only in {} ({}):", action.input2, only2.len());
    for f in &only2 {
        println!("  {f}");
    }

    let common: Vec<&String> = map1.keys().filter(|k| map2.contains_key(*k)).collect();
    let mut differing: Vec<(String, String)> = vec![];
    let mut identical = 0;
    if action.names_only {
        identical = common.len();
    } else {
        // same-size files go to content hashing; size mismatches are decisive
        let mut pending: Vec<(&String, &String, &String, u64)> = vec![];
        for f in &common {
            let (p1, size1) = &map1[*f];
            let (p2, size2) = &map2[*f];
            if size1 != size2 {
                differing.push(((*f).clone(), format!("{size1} -> {size2} bytes")));
            } else {
                pending.push((*f, p1, p2, *size1));
            }
        }
        if !pending.is_empty() {
            let to_hash1: Vec<String> = pending.iter().map(|(_, p1, _, _)| (*p1).clone()).collect();
            let to_hash2: Vec<String> = pending.iter().map(|(_, _, p2, _)| (*p2).clone()).collect();
            let h1 = hash_one(&pak1, &action.input1, &to_hash1)?;
            let h2 = hash_one(&pak2, &action.input2, &to_hash2)?;
            for (f, p1, p2, size) in pending {
                if h1[p1] != h2[p2] {
                    differing.push((f.clone(), format!("{size} bytes, content differs")));
                } else {
                    identical += 1;
                }
            }
        }
    }
    differing.sort();
    println!("Differing ({}):", differing.len());
    for (f, detail) in &differing {
        println!("  {f} ({detail})");
    }
    println!("Identical files: {identical}");

    if !only1.is_empty() || !only2.is_empty() || !differing.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}

fn unpack_with_keys(
    per_file_keys: Vec<Option<ResolvedPakKey>>,
    engine: vrepak::Engine,
    action: ActionUnpack,
) -> Result<(), vrepak::Error> {
    for (idx, input) in action.input.iter().enumerate() {
        let resolved = per_file_keys.get(idx).cloned().flatten();
        let mut builder = vrepak::PakBuilder::new().engine(engine);
        if let Some(k) = resolved.as_ref() {
            builder = builder.key(k.cipher.clone());
        }
        let pak = builder.reader(&mut BufReader::new(File::open(input)?))?;
        let output = action
            .output
            .as_ref()
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(input).with_extension(""));
        let progress = (!action.quiet).then(indicatif::ProgressBar::new_spinner);
        let saved_key = resolved
            .filter(|_| action.store_keys)
            .map(|k| (k.hex, k.source.describe()));
        let count = vrepak_app::unpack(
            Path::new(input),
            &output,
            &pak,
            vrepak_app::UnpackOptions {
                prefix: Path::new(&action.strip_prefix),
                engine,
                force: action.force,
                saved_key,
            },
            |rel| {
                let options = glob::MatchOptions {
                    case_sensitive: true,
                    require_literal_separator: true,
                    require_literal_leading_dot: false,
                };
                action.include.is_empty()
                    || action.include.iter().any(|i| {
                        rel.ancestors().any(|p| {
                            i.matches_path_with(p, options)
                                || i.matches_path_with(&p.join(""), options)
                        })
                    })
            },
            |path| {
                if let Some(p) = &progress {
                    p.inc(1);
                }
                if action.verbose {
                    eprintln!("unpacking {path}");
                }
            },
        )?;
        if let Some(p) = progress {
            p.finish_and_clear();
        }
        if !action.quiet {
            println!(
                "Unpacked {count} files to {} from {input}",
                output.display()
            );
        }
    }
    Ok(())
}

fn pack(
    aes_key: Option<KeyBytes>,
    endpoint: Option<vrepak_endpoint::ResolvedKeys>,
    engine: Option<vrepak::Engine>,
    args: ActionPack,
) -> Result<(), vrepak::Error> {
    let input = Path::new(&args.input);
    let output = match args.output {
        Some(p) => PathBuf::from(p),
        None => vrepak_app::default_output(input)?,
    };
    let guid = args
        .encryption_guid
        .as_deref()
        .map(vrepak_endpoint::parse_guid)
        .transpose()
        .map_err(|e| vrepak::Error::Other(e.to_string()))?
        .map(|g| g.0);
    let progress = (!args.quiet).then(indicatif::ProgressBar::new_spinner);
    let count = vrepak_app::pack(
        input,
        &output,
        args.mount_point.as_deref(),
        vrepak_app::PackOptions {
            engine,
            version: args.version,
            compression: args.compression,
            explicit: aes_key.map(|k| k.0),
            endpoint,
            guid,
            custom: args.wuwa_custom_data,
            encrypt_index: args.encrypt_index,
            seed: args.path_hash_seed,
            reuse_from: args.reuse_from,
        },
        |path| {
            if let Some(p) = &progress {
                p.inc(1);
            }
            if args.verbose {
                eprintln!("packing {path}");
            }
        },
    )?;
    if let Some(p) = progress {
        p.finish_and_clear();
    }
    if !args.quiet {
        println!("Packed {count} files to {}", output.display());
    }
    Ok(())
}

fn get(
    aes_key: Option<aes::Aes256>,
    engine: vrepak::Engine,
    args: ActionGet,
) -> Result<(), vrepak::Error> {
    let mut reader = BufReader::new(File::open(&args.input)?);
    let mut builder = vrepak::PakBuilder::new().engine(engine);
    if let Some(aes_key) = aes_key {
        builder = builder.key(aes_key);
    }
    let pak = builder.reader(&mut reader)?;
    let mount_point = PathBuf::from(pak.mount_point());
    let prefix = Path::new(&args.strip_prefix);

    let full_path = prefix.join(args.file);
    let file = full_path
        .strip_prefix(&mount_point)
        .map_err(|_| vrepak::Error::PrefixMismatch {
            path: full_path.to_string_lossy().to_string(),
            prefix: mount_point.to_string_lossy().to_string(),
        })?;

    use std::io::Write;
    std::io::stdout().write_all(&pak.get(&file.to_slash_lossy(), &mut reader)?)?;
    Ok(())
}

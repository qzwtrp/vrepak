//! Archive operations shared by the GUI and CLI.
use aes::cipher::KeyInit;
use path_slash::PathExt;
use rayon::prelude::*;
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{self, BufReader, BufWriter, Write},
    path::{Component, Path, PathBuf},
};
use tempfile::NamedTempFile;
use vrepak::{
    Compression, Engine, Error, MANIFEST_FILENAME, PakBuilder, PakManifest, PakReader, Version,
};

type Result<T> = std::result::Result<T, Error>;
type Key = [u8; 32];

fn invalid(msg: impl Into<String>) -> Error {
    Error::Other(msg.into())
}

pub fn default_output(input: &Path) -> Result<PathBuf> {
    if input.file_name().is_none() && input.parent().is_some() {
        return default_output(&input.canonicalize()?);
    }
    let mut name = input
        .file_name()
        .ok_or_else(|| invalid("specify an output path for this directory"))?
        .to_os_string();
    name.push(".pak");
    Ok(input.with_file_name(name))
}

fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) if is_link(&m) => Err(invalid(format!(
            "refusing link or reparse point: {}",
            path.display()
        ))),
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn collect(dir: &Path, root: &Path, paths: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = metadata(&path)?.ok_or_else(|| invalid("input disappeared"))?;
        let rel = path
            .strip_prefix(root)
            .map_err(|_| invalid("invalid input path"))?
            .to_slash()
            .ok_or_else(|| invalid("non-UTF8 input path"))?
            .into_owned();
        if meta.is_dir() {
            collect(&path, root, paths)?
        } else if meta.is_file() && !rel.eq_ignore_ascii_case(MANIFEST_FILENAME) {
            paths.push(rel)
        }
    }
    Ok(())
}

#[derive(Default)]
pub struct PackOptions {
    pub engine: Option<Engine>,
    pub version: Option<Version>,
    pub compression: Option<Compression>,
    pub explicit: Option<Key>,
    pub endpoint: Option<vrepak_endpoint::ResolvedKeys>,
    pub guid: Option<u128>,
    pub custom: Option<u8>,
    pub encrypt_index: Option<bool>,
    pub seed: Option<u64>,
    pub reuse_from: Option<PathBuf>,
}

fn parse_key(s: &str) -> Result<Key> {
    vrepak_endpoint::parse_aes_key(s).map_err(|_| invalid("invalid key in manifest"))
}

pub fn pack(
    input: &Path,
    output: &Path,
    mount: Option<&str>,
    opts: PackOptions,
    progress: impl Fn(&str) + Sync,
) -> Result<usize> {
    if !input.is_dir() {
        return Err(Error::InputNotADirectory(input.display().to_string()));
    }
    let root = input.canonicalize()?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    if parent.starts_with(&root) {
        return Err(invalid(
            "output archive must be outside the input directory",
        ));
    }
    metadata(output)?;
    metadata(&root.join(MANIFEST_FILENAME))?;
    let mut paths = vec![];
    collect(&root, &root, &mut paths)?;
    paths.sort();
    let manifest = PakManifest::load_if_present(&root)?;
    let m = manifest.as_ref();
    let engine = match opts.engine {
        Some(e) => e,
        None => m
            .map(|m| m.engine.parse::<Engine>())
            .transpose()?
            .unwrap_or_default(),
    };
    let version = match opts.version {
        Some(v) => v,
        None => match m.filter(|m| m.engine == engine.to_string()) {
            Some(m) => m.pak_version.parse::<Version>()?,
            None if engine == Engine::WutheringWaves => Version::V12,
            None => Version::V8B,
        },
    };
    let seed = opts.seed.or_else(|| m.and_then(|m| m.path_hash_seed));
    // Restore the original mount only when every input still fits under
    // it. Read files and look up metadata using their on-disk names.
    let (mount, subdir) = match (mount, m) {
        (Some(mount), _) => (mount, ""),
        (None, Some(m))
            if let Some(prefix) = m.mount_subdir.as_deref()
                && (prefix.is_empty() || prefix.ends_with('/'))
                && paths.iter().all(|p| p.starts_with(prefix)) =>
        {
            (m.mount_point.as_str(), prefix)
        }
        _ => ("../../../", ""),
    };
    if engine == Engine::WutheringWaves && version < Version::V11 {
        return Err(invalid("Wuthering Waves requires V11 or V12"));
    }
    if opts.custom.is_some_and(|n| !matches!(n, 0 | 1 | 2 | 4)) {
        return Err(invalid("invalid CustomData"));
    }
    let guid = match opts.guid {
        Some(g) => g,
        None => m
            .and_then(|m| m.encryption_guid.as_deref())
            .map(vrepak_endpoint::parse_guid)
            .transpose()
            .map_err(|_| invalid("invalid GUID in manifest"))?
            .map(|g| g.0)
            .unwrap_or(0),
    };
    let endpoint = opts
        .endpoint
        .as_ref()
        .map(|keys| keys.key_for_guid((version >= Version::V7).then_some(guid)));
    let files: BTreeMap<_, _> = m
        .into_iter()
        .flat_map(|m| &m.files)
        .map(|f| (f.path.as_str(), f))
        .collect();
    let source_offset = |path: &str| files.get(path).and_then(|f| f.source_offset);
    if engine == Engine::WutheringWaves {
        // Stable sort keeps new entries and legacy manifests alphabetical.
        paths.sort_by_key(|path| source_offset(path).unwrap_or(u64::MAX));
    }
    let mut settings = Vec::with_capacity(paths.len());
    let mut data_key = None;
    for path in &paths {
        let meta = files.get(path.as_str());
        // Older manifests used archive names rather than output paths. Refuse
        // an ambiguous suffix instead of silently packing the file as new.
        if meta.is_none()
            && let Some(manifest) = m
        {
            for (i, _) in path.match_indices('/') {
                let (prefix, suffix) = path.split_at(i + 1);
                if manifest
                    .mount_point
                    .trim_end_matches('/')
                    .ends_with(prefix.trim_end_matches('/'))
                    && files.contains_key(suffix)
                    && !root.join(suffix).exists()
                {
                    return Err(invalid(format!(
                        "ambiguous legacy manifest path for {path}; unpack again"
                    )));
                }
            }
        }
        let method = match opts.compression {
            Some(c) => Some(c),
            None => meta
                .and_then(|f| f.compression.as_deref())
                .map(str::parse)
                .transpose()?,
        };
        let custom = opts
            .custom
            .or_else(|| meta.map(|f| f.custom_data))
            .unwrap_or(2);
        let encrypt = meta
            .map(|f| f.encrypted)
            .unwrap_or(opts.explicit.is_some() || endpoint.is_some());
        let key = if encrypt {
            let key = match opts.explicit {
                Some(k) => k,
                None => meta
                    .and_then(|f| f.key.as_deref())
                    .map(parse_key)
                    .transpose()?
                    .or(endpoint)
                    .ok_or_else(|| invalid(format!("no key for encrypted file {path}")))?,
            };
            if data_key.is_some_and(|k| k != key) {
                return Err(invalid(
                    "mixed keys cannot be read as one pak; supply an explicit key",
                ));
            }
            data_key = Some(key);
            Some(key)
        } else {
            None
        };
        settings.push((path, method, key, custom));
    }
    let encrypted = opts
        .encrypt_index
        .or_else(|| m.map(|m| m.index_encrypted))
        .unwrap_or(opts.explicit.is_some() || endpoint.is_some());
    let mut builder = PakBuilder::new().engine(engine).encrypt_index(encrypted);
    if encrypted {
        let key = match opts.explicit {
            Some(k) => k,
            None => m
                .and_then(|m| m.index_key.as_deref())
                .map(parse_key)
                .transpose()?
                .or(data_key)
                .or(endpoint)
                .ok_or_else(|| invalid("no key for encrypted index"))?,
        };
        if data_key.is_some_and(|k| k != key) {
            return Err(invalid(
                "index and data keys differ; supply an explicit key",
            ));
        }
        builder = builder.key(aes::Aes256::new_from_slice(&key).expect("32 bytes"));
    }
    if (encrypted || data_key.is_some()) && guid != 0 {
        builder = builder.encryption_guid(guid)
    }
    let source = if let Some(path) = &opts.reuse_from {
        if engine != Engine::WutheringWaves {
            return Err(invalid("block reuse requires the Wuthering Waves profile"));
        }
        let source = path.canonicalize()?;
        if source.starts_with(&root) || (output.exists() && output.canonicalize()? == source) {
            return Err(invalid(
                "the source pak must be outside the input and distinct from the output",
            ));
        }
        let mut file = BufReader::new(File::open(source)?);
        let mut source_builder = PakBuilder::new().engine(engine);
        let source_guid = PakReader::peek_encryption_guid(&mut file);
        let source_key = opts
            .explicit
            .or_else(|| {
                opts.endpoint
                    .as_ref()
                    .map(|keys| keys.key_for_guid(source_guid))
            })
            .or(data_key);
        if let Some(key) = source_key {
            source_builder =
                source_builder.key(aes::Aes256::new_from_slice(&key).expect("32 bytes"));
        }
        let pak = source_builder.reader(&mut file)?;
        Some((pak, std::sync::Mutex::new(file)))
    } else {
        None
    };
    let mut tmp = NamedTempFile::new_in(&parent)?;
    let mut pak = builder.writer(
        BufWriter::new(tmp.as_file_mut()),
        version,
        mount.to_owned(),
        seed,
    );
    // Bound the number of pending buffers and preserve sorted output order.
    for batch in settings.chunks(rayon::current_num_threads()) {
        let entries = batch
            .par_iter()
            .map(|(path, method, key, custom)| {
                let name = path
                    .strip_prefix(subdir)
                    .ok_or_else(|| invalid("invalid mount prefix"))?;
                let input = fs::read(root.join(path))?;
                let reused = match (&source, method) {
                    (Some((reader, file)), Some(method)) => {
                        let mut file = file
                            .lock()
                            .map_err(|_| invalid("source reader unavailable"))?;
                        reader.verified_compressed_entry(&mut *file, name, *method, &input)?
                    }
                    _ => None,
                };
                let entry = match reused {
                    Some(entry) => entry,
                    None => pak.entry_builder_for(*method).build_entry(true, input)?,
                };
                Ok((*path, name, entry, *key, *custom))
            })
            .collect::<Result<Vec<_>>>()?;
        for (path, name, entry, key, custom) in entries {
            pak.align_to_source(source_offset(path))?;
            pak.write_entry_with_key(name.to_owned(), entry, key, custom)?;
            progress(path);
        }
    }
    pak.write_index()?.flush()?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| invalid(format!("syncing archive: {e}")))?;
    let destination = parent.join(
        output
            .file_name()
            .ok_or_else(|| invalid("missing output name"))?,
    );
    tmp.persist(destination)
        .map_err(|e| invalid(format!("finalizing archive: {}", e.error)))?;
    Ok(paths.len())
}

fn checked_path(path: &Path) -> Result<()> {
    let bad = || Error::WriteOutsideOutput(path.display().to_string());
    if path.as_os_str().is_empty() {
        return Err(bad());
    }
    for component in path.components() {
        let Component::Normal(name) = component else {
            return Err(bad());
        };
        let s = name.to_str().ok_or_else(bad)?;
        if s.contains([':', '\\']) || s.ends_with([' ', '.']) {
            return Err(bad());
        }
        let device = s
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        if matches!(
            device.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || (device.starts_with("COM") || device.starts_with("LPT"))
            && device[3..].chars().count() == 1
            && device[3..].starts_with(|c: char| c.is_ascii_digit() || "¹²³".contains(c))
        {
            return Err(bad());
        }
    }
    Ok(())
}

fn check_destination(root: &Path, rel: &Path, replace: bool) -> Result<PathBuf> {
    let mut path = root.to_owned();
    for part in rel.components() {
        path.push(part);
        if let Some(m) = metadata(&path)? {
            if path == root.join(rel) {
                if !replace || !m.is_file() {
                    return Err(Error::OutputNotEmpty(path.display().to_string()));
                }
            } else if !m.is_dir() {
                return Err(invalid(format!("not a directory: {}", path.display())));
            }
        }
    }
    Ok(path)
}

pub struct UnpackOptions<'a> {
    pub prefix: &'a Path,
    pub engine: Engine,
    pub force: bool,
    pub saved_key: Option<(String, String)>,
}

pub fn unpack(
    input: &Path,
    output: &Path,
    pak: &PakReader,
    opts: UnpackOptions<'_>,
    include: impl Fn(&Path) -> bool,
    progress: impl Fn(&str) + Sync,
) -> Result<usize> {
    metadata(output)?;
    fs::create_dir_all(output)?;
    let root = output.canonicalize()?;
    let manifest_path = check_destination(&root, Path::new(MANIFEST_FILENAME), true)?;
    let source_file = input.canonicalize()?;
    let existing = PakManifest::load_if_present(&root)?;
    let mount = Path::new(pak.mount_point());
    let mut selected = Vec::new();
    let mut names = HashSet::new();
    for path in pak.files() {
        let full = mount.join(&path);
        let rel = full
            .strip_prefix(opts.prefix)
            .map_err(|_| Error::PrefixMismatch {
                path: full.display().to_string(),
                prefix: opts.prefix.display().to_string(),
            })?;
        if !include(rel) {
            continue;
        }
        checked_path(rel)?;
        let name = rel.to_slash_lossy().into_owned();
        let normalized = name.to_lowercase();
        if normalized.split('/').next() == Some(MANIFEST_FILENAME) || !names.insert(normalized) {
            return Err(invalid(format!(
                "reserved or duplicate output path: {name}"
            )));
        }
        let dest = check_destination(&root, rel, opts.force)?;
        if opts.force && dest.exists() && dest.canonicalize()? == source_file {
            return Err(invalid(
                "cannot overwrite the source archive during extraction",
            ));
        }
        selected.push((path, name));
    }
    for name in &names {
        if Path::new(name)
            .ancestors()
            .skip(1)
            .any(|p| names.contains(p.to_slash_lossy().as_ref()))
        {
            return Err(invalid(format!("file and directory collision: {name}")));
        }
    }
    let count = selected.len();
    let fresh = PakManifest::from_selection(
        pak,
        opts.engine,
        opts.saved_key.as_ref().map(|v| v.0.clone()),
        selected.iter().cloned(),
        |path| {
            opts.saved_key
                .as_ref()
                .filter(|_| pak.entry_info(path).is_some_and(|e| e.encrypted))
                .map(|(key, source)| (key.clone(), Some(source.clone())))
        },
    );
    let manifest = if let Some(mut m) = existing {
        if m.engine != fresh.engine
            || m.encryption_guid != fresh.encryption_guid
            || m.index_encrypted != fresh.index_encrypted
            || (m.index_key.is_some()
                && fresh.index_key.is_some()
                && m.index_key != fresh.index_key)
        {
            return Err(invalid(
                "incompatible manifests; use separate output directories",
            ));
        }
        m.merge(fresh);
        m
    } else {
        fresh
    };
    let mut sidecar = NamedTempFile::new_in(&root)?;
    sidecar.write_all(manifest.to_json_pretty()?.as_bytes())?;
    selected.par_iter().try_for_each_init(
        || File::open(input).map(BufReader::new),
        |reader, (source, relative)| -> Result<()> {
            let rel = Path::new(relative);
            let dest = check_destination(&root, rel, opts.force)?;
            let parent = dest
                .parent()
                .ok_or_else(|| invalid("invalid output path"))?;
            fs::create_dir_all(parent)?;
            check_destination(&root, rel, opts.force)?;
            let mut tmp = NamedTempFile::new_in(parent)?;
            pak.read_file(
                source,
                reader.as_mut().map_err(|e| invalid(e.to_string()))?,
                tmp.as_file_mut(),
            )?;
            if opts.force {
                tmp.persist(dest)
            } else {
                tmp.persist_noclobber(dest)
            }
            .map_err(|e| e.error)?;
            progress(source);
            Ok(())
        },
    )?;
    sidecar.persist(manifest_path).map_err(|e| e.error)?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing_uses_the_key_matching_the_output_guid() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("test"), b"data").unwrap();
        let output = d.path().join("output.pak");
        let keys = vrepak_endpoint::ResolvedKeys {
            main_key: [11; 32],
            main_key_str: String::new(),
            dynamic_keys: vec![vrepak_endpoint::DynamicKey {
                guid: 42,
                guid_str: format!("{:032X}", 42),
                key: [12; 32],
                key_str: String::new(),
                name: None,
            }],
        };
        pack(
            &src,
            &output,
            None,
            PackOptions {
                endpoint: Some(keys),
                guid: Some(42),
                ..Default::default()
            },
            |_| {},
        )
        .unwrap();
        let mut f = File::open(output).unwrap();
        let pak = PakBuilder::new()
            .key(aes::Aes256::new_from_slice(&[12; 32]).unwrap())
            .reader(&mut f)
            .unwrap();
        assert_eq!(pak.encryption_guid(), Some(42));
        assert_eq!(pak.get("test", &mut f).unwrap(), b"data");
    }

    #[test]
    fn wuwa_manifest_keeps_physical_order_and_sector_boundaries() {
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        let original = d.path().join("original.pak");
        let output = d.path().join("out.pak");
        let engine = Engine::WutheringWaves;
        let builder = || PakBuilder::new().engine(engine);
        let mut writer = builder().writer(
            io::Cursor::new(vec![]),
            Version::V12,
            "../../../".into(),
            Some(12),
        );
        writer.write_file("z/a/test", false, b"first").unwrap();
        writer.write_file("z/a/next", false, b"second").unwrap();
        writer.align_to_source(Some(2048)).unwrap();
        writer.write_file("a", false, b"last").unwrap();
        let mut bytes = writer.write_index().unwrap();
        fs::write(&original, bytes.get_ref()).unwrap();
        let pak = builder().reader(&mut bytes).unwrap();
        assert_eq!(pak.entry_info("a").unwrap().offset, 2048);
        assert_eq!(pak.entry_info("z/a/next").unwrap().offset, 58);
        unpack(
            &original,
            &src,
            &pak,
            UnpackOptions {
                prefix: Path::new("../../../"),
                engine,
                force: false,
                saved_key: None,
            },
            |_| true,
            |_| {},
        )
        .unwrap();
        pack(&src, &output, None, PackOptions::default(), |_| {}).unwrap();
        assert_eq!(&fs::read(&output).unwrap(), bytes.get_ref());

        fs::write(src.join("z/a/test"), vec![1; 3000]).unwrap();
        fs::write(src.join("added"), b"new").unwrap();
        pack(&src, &output, None, PackOptions::default(), |_| {}).unwrap();
        let mut f = File::open(output).unwrap();
        let pak = builder().reader(&mut f).unwrap();
        assert_eq!(pak.entry_info("a").unwrap().offset, 4096);
        assert!(pak.entry_info("added").unwrap().offset > 4096);
        assert_eq!(pak.get("z/a/test", &mut f).unwrap(), vec![1; 3000]);
    }

    #[test]
    fn trailing_separator_and_dots() {
        assert_eq!(
            default_output(Path::new("dir/mod.1/")).unwrap(),
            Path::new("dir/mod.1.pak")
        );
    }

    #[test]
    fn invalid_output_names() {
        for name in [
            "",
            "../a",
            "a/../../b",
            "/a",
            "CON",
            "aux.txt",
            "a:stream",
            "a/COM1.bin",
            "NUL.",
            "a\\..\\b",
        ] {
            assert!(checked_path(Path::new(name)).is_err(), "{name}");
        }
        checked_path(Path::new("data/test.txt")).unwrap();
    }

    #[test]
    fn no_output_inside_source() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("out.pak");
        assert!(pack(d.path(), &path, None, PackOptions::default(), |_| {}).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn failed_decode_does_not_replace_an_existing_file() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("source.pak");
        let mut writer = PakBuilder::new().writer(
            io::Cursor::new(vec![]),
            Version::V11,
            "../../../".into(),
            None,
        );
        writer.write_file("a", false, b"file").unwrap();
        let mut bytes = writer.write_index().unwrap();
        let pak = PakBuilder::new().reader(&mut bytes).unwrap();
        bytes.get_mut()[53] ^= 1;
        fs::write(&path, bytes.get_ref()).unwrap();
        let old = d.path().join("a");
        fs::write(&old, b"original").unwrap();
        assert!(
            unpack(
                &path,
                d.path(),
                &pak,
                UnpackOptions {
                    prefix: Path::new("../../../"),
                    engine: Engine::Stock,
                    force: true,
                    saved_key: None
                },
                |_| true,
                |_| {}
            )
            .is_err()
        );
        assert_eq!(fs::read(&old).unwrap(), b"original");
        assert!(!d.path().join(MANIFEST_FILENAME).exists());
    }
}

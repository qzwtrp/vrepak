//! Unpack manifest sidecar (`vrepak-manifest.json`).
//!
//! Records the archive layout and per-file settings for repacking.
//! Keys are optional. Treat manifests exported with keys as secrets.

use serde::{Deserialize, Serialize};

pub const MANIFEST_FILENAME: &str = "vrepak-manifest.json";
const MANIFEST_FORMAT: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMeta {
    /// Path relative to the extraction directory, with / separators.
    pub path: String,
    /// Original header location, used only to recover order and alignment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_offset: Option<u64>,
    /// compression method name (`Zlib`, `Gzip`, `Zstd`, `LZ4`, `Oodle`) or null
    pub compression: Option<String>,
    /// whether the stored bytes were encrypted
    pub encrypted: bool,
    /// effective AES key as `0x`-hex, if the file was encrypted
    pub key: Option<String>,
    /// where the key came from (informational, e.g. endpoint description)
    pub key_source: Option<String>,
    /// Wuthering Waves CustomData (meaningful for `wuthering-waves` engine)
    pub custom_data: u8,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PakManifest {
    pub format: u32,
    /// engine profile name (`stock`, `wuthering-waves`)
    pub engine: String,
    /// pak version name (`V11`, …)
    pub pak_version: String,
    pub mount_point: String,
    /// Directory prefix added to entry names during extraction, including
    /// the trailing slash. Empty for a fully stripped mount, absent if unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_subdir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_hash_seed: Option<u64>,
    /// footer encryption guid as 32 hex chars, if any
    pub encryption_guid: Option<String>,
    /// whether the index itself was encrypted (missing in old manifests)
    #[serde(default)]
    pub index_encrypted: bool,
    /// key the index was encrypted with, as `0x`-hex (missing in old manifests)
    #[serde(default)]
    pub index_key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileMeta>,
}

impl PakManifest {
    pub fn new(
        engine: crate::Engine,
        pak_version: crate::Version,
        mount_point: &str,
        encryption_guid: Option<u128>,
        index_encrypted: bool,
        index_key: Option<String>,
    ) -> Self {
        Self {
            format: MANIFEST_FORMAT,
            engine: engine.to_string(),
            pak_version: pak_version.to_string(),
            mount_point: mount_point.to_string(),
            mount_subdir: None,
            path_hash_seed: None,
            encryption_guid: encryption_guid.map(|g| format!("{g:032X}")),
            index_encrypted,
            index_key: index_key.filter(|_| index_encrypted),
            files: vec![],
        }
    }

    pub fn to_json_pretty(&self) -> Result<String, crate::Error> {
        serde_json::to_string_pretty(self)
            .map_err(|e| crate::Error::Other(format!("manifest serialize: {e}")))
    }

    pub fn from_json(s: &str) -> Result<Self, crate::Error> {
        let manifest: Self = serde_json::from_str(s)
            .map_err(|e| crate::Error::Other(format!("manifest parse: {e}")))?;
        let mut paths = std::collections::HashSet::new();
        if manifest.files.iter().any(|f| !paths.insert(&f.path)) {
            return Err(crate::Error::Other("duplicate manifest path".into()));
        }
        if manifest.format != MANIFEST_FORMAT {
            return Err(crate::Error::Other(format!(
                "unsupported manifest format {}",
                manifest.format
            )));
        }
        Ok(manifest)
    }

    pub fn find(&self, path: &str) -> Option<&FileMeta> {
        self.files.iter().find(|f| f.path == path)
    }

    /// Build a manifest from an open pak. `index_key_hex` is the `0x`-hex key
    /// the index was encrypted with (if it was); `key_hex_for` maps a
    /// pak-relative file path to the effective key (`0x`-hex) used for it,
    /// if any.
    pub fn from_reader<F>(
        reader: &crate::PakReader,
        engine: crate::Engine,
        index_key_hex: Option<String>,
        key_hex_for: F,
    ) -> Self
    where
        F: FnMut(&str) -> Option<(String, Option<String>)>,
    {
        Self::from_selection(
            reader,
            engine,
            index_key_hex,
            reader.files().into_iter().map(|p| (p.clone(), p)),
            key_hex_for,
        )
    }

    /// Include only extracted files, with both their archive and on-disk paths.
    pub fn from_selection<F>(
        reader: &crate::PakReader,
        engine: crate::Engine,
        index_key_hex: Option<String>,
        selected: impl IntoIterator<Item = (String, String)>,
        mut key_hex_for: F,
    ) -> Self
    where
        F: FnMut(&str) -> Option<(String, Option<String>)>,
    {
        let index_encrypted = reader.encrypted_index();
        let mut manifest = Self::new(
            engine,
            reader.version(),
            reader.mount_point(),
            reader.encryption_guid(),
            index_encrypted,
            index_key_hex,
        );
        manifest.path_hash_seed = reader.path_hash_seed();
        for (path, relative) in selected {
            let prefix = relative
                .strip_suffix(&path)
                .filter(|s| s.is_empty() || s.ends_with('/'));
            if manifest.files.is_empty() {
                manifest.mount_subdir = prefix.map(str::to_owned);
            } else if manifest.mount_subdir.as_deref() != prefix {
                manifest.mount_subdir = None;
            }
            let info = reader.entry_info(&path);
            let (key, key_source) = key_hex_for(&path).unzip();
            let key_source = key_source.flatten();
            manifest.files.push(FileMeta {
                path: relative,
                source_offset: info.as_ref().map(|i| i.offset),
                compression: info
                    .as_ref()
                    .and_then(|i| i.compression)
                    .map(|c| c.to_string()),
                encrypted: info.as_ref().map(|i| i.encrypted).unwrap_or(false),
                key,
                key_source,
                custom_data: info.as_ref().map(|i| i.custom_data).unwrap_or(0),
                compressed_size: info.as_ref().map(|i| i.compressed_size).unwrap_or(0),
                uncompressed_size: info.as_ref().map(|i| i.uncompressed_size).unwrap_or(0),
            });
        }
        manifest
    }

    /// Merge another manifest in (used when unpacking several paks into one
    /// directory): per-file entries from `other` win, pak-level fields too.
    pub fn merge(&mut self, other: Self) {
        let mut files = std::collections::BTreeMap::new();
        for f in self.files.drain(..).chain(other.files) {
            files.insert(f.path.clone(), f);
        }
        self.files = files.into_values().collect();
        self.engine = other.engine;
        self.pak_version = other.pak_version;
        if self.mount_point != other.mount_point || self.mount_subdir != other.mount_subdir {
            self.mount_subdir = None;
        }
        self.mount_point = other.mount_point;
        self.path_hash_seed = other.path_hash_seed;
        self.encryption_guid = other.encryption_guid;
        self.index_encrypted = other.index_encrypted;
        self.index_key = other.index_key;
    }

    pub fn load_if_present(dir: &std::path::Path) -> Result<Option<Self>, crate::Error> {
        match std::fs::read_to_string(dir.join(MANIFEST_FILENAME)) {
            Ok(text) => Self::from_json(&text).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, dir: &std::path::Path) -> Result<(), crate::Error> {
        let text = self.to_json_pretty()?;
        std::fs::write(dir.join(MANIFEST_FILENAME), text)
            .map_err(|e| crate::Error::Other(format!("manifest write: {e}")))?;
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn manifest_json_roundtrip() {
        let mut m = PakManifest::new(
            crate::Engine::WutheringWaves,
            crate::Version::V11,
            "../../../",
            Some(0xB8BBEF2CF08D46FAAD154EA2B0F2856F),
            true,
            Some("0x00".to_string()),
        );
        m.files.push(FileMeta {
            path: "a/b.uasset".to_string(),
            source_offset: Some(2048),
            compression: Some("Zlib".to_string()),
            encrypted: true,
            key: Some(
                "0x00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF".to_string(),
            ),
            key_source: Some("endpoint dynamic".to_string()),
            custom_data: 2,
            compressed_size: 100,
            uncompressed_size: 200,
        });
        let json = m.to_json_pretty().unwrap();
        let back = PakManifest::from_json(&json).unwrap();
        assert_eq!(back.files.len(), 1);
        assert_eq!(back.files[0].custom_data, 2);
        assert_eq!(back.engine, "wuthering-waves");
        assert!(back.find("a/b.uasset").is_some());
        assert!(back.find("nope").is_none());
        assert!(PakManifest::from_json("{\"format\": 999}").is_err());
    }

    #[test]
    fn manifest_index_fields() {
        let m = PakManifest::new(
            crate::Engine::Stock,
            crate::Version::V11,
            "../../../",
            None,
            true,
            Some("0x00".to_string()),
        );
        let back = PakManifest::from_json(&m.to_json_pretty().unwrap()).unwrap();
        assert!(back.index_encrypted);
        assert_eq!(back.index_key.as_deref(), Some("0x00"));
        // manifests written before these fields existed still parse
        let old = PakManifest::from_json(
            r#"{"format":1,"engine":"stock","pak_version":"V11","mount_point":"../../../","encryption_guid":null,"files":[]}"#,
        )
        .unwrap();
        assert!(!old.index_encrypted);
        assert_eq!(old.index_key, None);
        assert_eq!(old.mount_subdir, None);
        assert_eq!(old.path_hash_seed, None);
    }
}

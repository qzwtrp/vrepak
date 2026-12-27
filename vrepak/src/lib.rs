#![cfg_attr(
    not(all(feature = "encryption", feature = "compression")),
    allow(dead_code)
)]
mod data;
mod entry;
mod error;
mod ext;
mod footer;
mod manifest;
mod pak;

pub use {data::PartialEntry, error::*, manifest::*, pak::*};

pub const MAGIC: u32 = 0x5A6F12E1;

#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Debug,
    strum::Display,
    strum::FromRepr,
    strum::EnumIter,
    strum::EnumString,
    strum::VariantNames,
)]
pub enum Version {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8A,
    V8B,
    V9,
    V10,
    V11,
    /// Kuro Games' modified UE 4.26 (Wuthering Waves): V11-compatible
    /// index content, but pak version 12 stamped in the footer.
    /// Requested implicitly via the WuWa engine, never stock behavior.
    V12,
}

#[repr(u32)]
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Debug, strum::Display, strum::FromRepr, strum::EnumIter,
)]
/// Version actually written to the pak file
pub enum VersionMajor {
    Unknown,               // v0 unknown (mostly just for padding)
    Initial,               // v1 initial specification
    NoTimestamps,          // v2 timestamps removed
    CompressionEncryption, // v3 compression and encryption support
    IndexEncryption,       // v4 index encryption support
    RelativeChunkOffsets,  // v5 offsets are relative to header
    DeleteRecords,         // v6 record deletion support
    EncryptionKeyGuid,     // v7 include key GUID
    FNameBasedCompression, // v8 compression names included
    FrozenIndex,           // v9 frozen index byte included
    PathHashIndex,         // v10
    Fnv64BugFix,           // v11
    KuroV12,               // v12: Kuro Games' modified UE 4.26 (Wuthering Waves)
}

// strum shouldn't need to be installed by users
impl Version {
    pub fn iter() -> std::iter::Rev<VersionIter> {
        <Version as strum::IntoEnumIterator>::iter().rev()
    }

    pub fn size(self) -> i64 {
        // (magic + version): u32 + (offset + size): u64 + hash: [u8; 20]
        let mut size = 4 + 4 + 8 + 8 + 20;
        if self.version_major() >= VersionMajor::EncryptionKeyGuid {
            // encryption uuid: u128
            size += 16;
        }
        if self.version_major() >= VersionMajor::IndexEncryption {
            // encrypted: bool
            size += 1;
        }
        if self.version_major() == VersionMajor::FrozenIndex {
            // frozen index: bool
            size += 1;
        }
        if self >= Version::V8A {
            // compression names: [[u8; 32]; 4]
            size += 32 * 4;
        }
        if self >= Version::V8B {
            // additional compression name
            size += 32;
        }
        size
    }

    /// Losslessly convert full version into major version
    pub fn version_major(&self) -> VersionMajor {
        match self {
            Version::V0 => VersionMajor::Unknown,
            Version::V1 => VersionMajor::Initial,
            Version::V2 => VersionMajor::NoTimestamps,
            Version::V3 => VersionMajor::CompressionEncryption,
            Version::V4 => VersionMajor::IndexEncryption,
            Version::V5 => VersionMajor::RelativeChunkOffsets,
            Version::V6 => VersionMajor::DeleteRecords,
            Version::V7 => VersionMajor::EncryptionKeyGuid,
            Version::V8A => VersionMajor::FNameBasedCompression,
            Version::V8B => VersionMajor::FNameBasedCompression,
            Version::V9 => VersionMajor::FrozenIndex,
            Version::V10 => VersionMajor::PathHashIndex,
            Version::V11 => VersionMajor::Fnv64BugFix,
            Version::V12 => VersionMajor::KuroV12,
        }
    }
}

#[derive(
    Clone, Copy, PartialEq, Eq, Debug, strum::Display, strum::EnumString, strum::VariantNames,
)]
pub enum Compression {
    Zlib,
    Gzip,
    Oodle,
    Zstd,
    LZ4,
}

/// Engine profile selecting game-specific pak layout/decryption quirks.
///
/// `Stock` is plain Unreal Engine behavior. `WutheringWaves` targets the
/// modified engine by Kuro Games: V11+ encoded index entries use a scrambled
/// bitfield with an extra `CustomData` byte and swapped offset/size, and
/// entry data is only AES-encrypted for a `CustomData`-dependent prefix
/// (0: fully encrypted, 1: first 0x200000 bytes, 2: first 0x800 bytes,
/// 4: plaintext), mirroring FModel's `GAME_WutheringWaves` handling.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    Debug,
    Default,
    strum::Display,
    strum::EnumString,
    strum::VariantNames,
)]
#[strum(serialize_all = "kebab-case")]
pub enum Engine {
    #[default]
    Stock,
    WutheringWaves,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Default)]
pub(crate) enum Key {
    #[cfg(feature = "encryption")]
    Some(aes::Aes256),
    #[default]
    None,
}

#[cfg(feature = "encryption")]
impl From<aes::Aes256> for Key {
    fn from(value: aes::Aes256) -> Self {
        Self::Some(value)
    }
}

use crate::{
    Hash,
    ext::{BoolExt, WriteExt},
};

use super::{Compression, Version, VersionMajor, ext::ReadExt};
use byteorder::{LE, ReadBytesExt, WriteBytesExt};
use std::str::FromStr;

#[derive(Debug)]
pub struct Footer {
    pub encryption_uuid: Option<u128>,
    pub encrypted: bool,
    pub magic: u32,
    pub version: Version,
    pub version_major: VersionMajor,
    pub index_offset: u64,
    pub index_size: u64,
    pub hash: Hash,
    pub frozen: bool,
    pub compression: Vec<Option<Compression>>,
}

impl Footer {
    pub fn read<R: std::io::Read>(reader: &mut R, version: Version) -> Result<Self, super::Error> {
        let encryption_uuid = (version.version_major() >= VersionMajor::EncryptionKeyGuid)
            .then_try(|| -> std::io::Result<u128> {
                // Unreal serializes FGuid as four little-endian u32 fields.
                // The textual GUID keeps their original A, B, C, D order.
                let mut guid = 0;
                for _ in 0..4 {
                    guid = (guid << 32) | u128::from(reader.read_u32::<LE>()?);
                }
                Ok(guid)
            })?;
        let encrypted =
            version.version_major() >= VersionMajor::IndexEncryption && reader.read_bool()?;
        let magic = reader.read_u32::<LE>()?;
        let version_major =
            VersionMajor::from_repr(reader.read_u32::<LE>()?).unwrap_or(version.version_major());
        let index_offset = reader.read_u64::<LE>()?;
        let index_size = reader.read_u64::<LE>()?;
        let hash = Hash(reader.read_guid()?);
        let frozen = version.version_major() == VersionMajor::FrozenIndex && reader.read_bool()?;
        let compression = {
            let mut compression = Vec::with_capacity(match version {
                ver if ver < Version::V8A => 0,
                ver if ver < Version::V8B => 4,
                _ => 5,
            });
            for _ in 0..compression.capacity() {
                compression.push(
                    Compression::from_str(
                        &reader
                            .read_len(32)?
                            .iter()
                            // filter out whitespace and convert to char
                            .filter_map(|&ch| (ch != 0).then_some(ch as char))
                            .collect::<String>(),
                    )
                    .ok(),
                )
            }
            if version.version_major() < VersionMajor::FNameBasedCompression {
                compression.push(Some(Compression::Zlib));
                compression.push(Some(Compression::Gzip));
                compression.push(Some(Compression::Oodle));
            }
            compression
        };
        if super::MAGIC != magic {
            return Err(super::Error::Magic(magic));
        }
        if version.version_major() != version_major {
            return Err(super::Error::Version {
                used: version.version_major(),
                version: version_major,
            });
        }
        Ok(Self {
            encryption_uuid,
            encrypted,
            magic,
            version,
            version_major,
            index_offset,
            index_size,
            hash,
            frozen,
            compression,
        })
    }

    pub fn write<W: std::io::Write>(&self, writer: &mut W) -> Result<(), super::Error> {
        if self.version_major >= VersionMajor::EncryptionKeyGuid {
            let guid = self.encryption_uuid.unwrap_or(0);
            for shift in [96, 64, 32, 0] {
                writer.write_u32::<LE>((guid >> shift) as u32)?;
            }
        }
        if self.version_major >= VersionMajor::IndexEncryption {
            writer.write_bool(self.encrypted)?;
        }
        writer.write_u32::<LE>(self.magic)?;
        writer.write_u32::<LE>(self.version_major as u32)?;
        writer.write_u64::<LE>(self.index_offset)?;
        writer.write_u64::<LE>(self.index_size)?;
        writer.write_all(&self.hash.0)?;
        if self.version_major == VersionMajor::FrozenIndex {
            writer.write_bool(self.frozen)?;
        }
        let algo_size = match self.version {
            ver if ver < Version::V8A => 0,
            ver if ver < Version::V8B => 4,
            _ => 5,
        };
        // TODO: handle if compression.len() > algo_size
        for i in 0..algo_size {
            let mut name = [0; 32];
            if let Some(algo) = self.compression.get(i).cloned().flatten() {
                for (i, b) in algo.to_string().as_bytes().iter().enumerate() {
                    name[i] = *b;
                }
            }
            writer.write_all(&name)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{PakBuilder, PakReader, Version};
    use std::io::Cursor;

    #[test]
    fn unreal_guid_preserves_field_order() {
        let guid = 0x00112233_44556677_8899AABB_CCDDEEFF;
        let mut bytes = PakBuilder::new()
            .encryption_guid(guid)
            .writer(
                Cursor::new(Vec::new()),
                Version::V12,
                "../../../".into(),
                None,
            )
            .write_index()
            .unwrap();
        let start = bytes.get_ref().len() - Version::V12.size() as usize;
        assert_eq!(
            &bytes.get_ref()[start..start + 16],
            &[
                0x33, 0x22, 0x11, 0, 0x77, 0x66, 0x55, 0x44, 0xbb, 0xaa, 0x99, 0x88, 0xff, 0xee,
                0xdd, 0xcc
            ]
        );
        assert_eq!(PakReader::peek_encryption_guid(&mut bytes), Some(guid));
    }
}

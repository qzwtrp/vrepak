use std::io::Write;

use crate::{
    Compression, Engine, Error, Hash, Version, VersionMajor,
    entry::{Block, Entry, WriteCrypt},
};

type Result<T, E = Error> = std::result::Result<T, E>;

pub struct PartialEntry<D: AsRef<[u8]>> {
    compression: Option<Compression>,
    compressed_size: u64,
    uncompressed_size: u64,
    compression_block_size: u32,
    data: PartialEntryData<D>,
    hash: Hash,
}
pub(crate) struct PartialBlock {
    // A reused block can retain the source padding past its logical end.
    logical_len: usize,
    data: Vec<u8>,
}
pub(crate) enum PartialEntryData<D> {
    Slice(D),
    Blocks(Vec<PartialBlock>),
}

#[cfg(feature = "compression")]
fn get_compression_slot(
    version: Version,
    compression_slots: &mut Vec<Option<Compression>>,
    compression: Compression,
) -> Result<u32> {
    let slot = compression_slots
        .iter()
        .enumerate()
        .find(|(_, s)| **s == Some(compression));
    Ok(if let Some((i, _)) = slot {
        // existing found
        i
    } else {
        if version.version_major() < VersionMajor::FNameBasedCompression {
            return Err(Error::Other(format!(
                "cannot use {compression:?} prior to FNameBasedCompression (pak version 8)"
            )));
        }

        // find empty slot
        if let Some((i, empty_slot)) = compression_slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.is_none())
        {
            // empty found, set it to used compression type
            *empty_slot = Some(compression);
            i
        } else {
            // no empty slot found, add a new one
            compression_slots.push(Some(compression));
            compression_slots.len() - 1
        }
    } as u32)
}

impl<D: AsRef<[u8]>> PartialEntry<D> {
    /// Reconstruct a compressed entry from validated WuWa blocks. Keep the
    /// original padding for encrypted output, but hash only logical bytes here.
    #[cfg(feature = "compression")]
    pub(crate) fn from_compressed(
        entry: &Entry,
        method: Compression,
        version: Version,
        data: &[u8],
    ) -> Result<Self> {
        use sha1::{Digest, Sha1};
        let invalid = || Error::Other("invalid source block layout".into());
        let source = entry
            .blocks
            .as_ref()
            .filter(|b| !b.is_empty())
            .ok_or_else(invalid)?;
        let mut pos =
            Entry::get_serialized_size(version, entry.compression_slot, source.len() as u32);
        let mut remaining = data;
        let mut blocks = Vec::with_capacity(source.len());
        let mut compressed_size = 0;
        let mut digest = Sha1::new();
        for block in source {
            if block.start != pos || block.end <= pos {
                return Err(invalid());
            }
            let logical_len = usize::try_from(block.end - pos).map_err(|_| invalid())?;
            let len = if entry.is_encrypted() {
                logical_len
                    .checked_next_multiple_of(16)
                    .ok_or_else(invalid)?
            } else {
                logical_len
            };
            let (stored, rest) = remaining.split_at_checked(len).ok_or_else(invalid)?;
            digest.update(&stored[..logical_len]);
            compressed_size += logical_len as u64;
            blocks.push(PartialBlock {
                logical_len,
                data: stored.to_vec(),
            });
            pos = pos.checked_add(len as u64).ok_or_else(invalid)?;
            remaining = rest;
        }
        if !remaining.is_empty() {
            return Err(invalid());
        }
        let compression_block_size = if blocks.len() == 1 {
            entry.uncompressed.try_into().map_err(|_| invalid())?
        } else {
            entry.compression_block_size
        };
        Ok(Self {
            compression: Some(method),
            compressed_size,
            uncompressed_size: entry.uncompressed,
            compression_block_size,
            data: PartialEntryData::Blocks(blocks),
            hash: Hash(digest.finalize().into()),
        })
    }

    pub(crate) fn build_entry(
        &self,
        version: Version,
        #[allow(unused)] compression_slots: &mut Vec<Option<Compression>>,
        file_offset: u64,
    ) -> Result<Entry> {
        #[cfg(feature = "compression")]
        let compression_slot = self
            .compression
            .map(|c| get_compression_slot(version, compression_slots, c))
            .transpose()?;
        #[cfg(not(feature = "compression"))]
        let compression_slot = None;

        assert!(
            compression_slot.is_none()
                || !matches!(&self.data, PartialEntryData::Blocks(b) if b.is_empty()),
            "compressed entry must have at least one block"
        );

        let blocks = match &self.data {
            PartialEntryData::Slice(_) => None,
            PartialEntryData::Blocks(blocks) => {
                let entry_size =
                    Entry::get_serialized_size(version, compression_slot, blocks.len() as u32);

                let mut offset = entry_size;
                if version.version_major() < VersionMajor::RelativeChunkOffsets {
                    offset += file_offset;
                };

                Some(
                    blocks
                        .iter()
                        .map(|block| {
                            let start = offset;
                            offset += block.logical_len as u64;
                            let end = offset;
                            Block { start, end }
                        })
                        .collect(),
                )
            }
        };

        Ok(Entry {
            offset: file_offset,
            compressed: self.compressed_size,
            uncompressed: self.uncompressed_size,
            compression_slot,
            timestamp: None,
            hash: Some(self.hash),
            blocks,
            flags: 0,
            compression_block_size: self.compression_block_size,
            custom_data: 0,
        })
    }
    pub(crate) fn write<W: Write + std::io::Seek>(
        #[allow(unused_mut)] mut self,
        writer: &mut W,
        version: Version,
        slots: &mut Vec<Option<Compression>>,
        crypt: Option<WriteCrypt>,
        custom_data: u8,
    ) -> Result<Entry> {
        if crypt.is_some_and(|c| c.partial_limit.is_some()) && version < Version::V11 {
            return Err(Error::Other(
                "WuWa encrypted entries require V11 or V12".into(),
            ));
        }
        let mut entry = self.build_entry(version, slots, writer.stream_position()?)?;
        entry.custom_data = custom_data;
        if version >= Version::V10
            && entry
                .blocks
                .as_ref()
                .is_some_and(|b| b.len() > u16::MAX as usize)
        {
            return Err(Error::Other(
                "too many compression blocks for encoded entry".into(),
            ));
        }
        if version < Version::V3 && (crypt.is_some() || entry.compression_slot.is_some()) {
            return Err(Error::Other(
                "compression and encryption require V3 or newer".into(),
            ));
        }
        // The index keeps the logical block lengths. The next block starts
        // after padding, and the stored size includes all compressed padding.
        #[allow(unused_mut)]
        let mut encrypted_slice: Option<Vec<u8>> = None;
        #[cfg(feature = "encryption")]
        if let Some(c) = crypt {
            use aes::cipher::BlockEncrypt;
            use sha1::{Digest, Sha1};
            let crate::Key::Some(key) = c.key else {
                return Err(Error::Encrypted);
            };
            let partial = c.partial_limit.is_some() && custom_data == 2;
            if partial {
                entry.flags |= 0x08;
            }
            let mut remaining = c.partial_limit.unwrap_or(u64::MAX);
            let mut encode = |bytes: &mut Vec<u8>| {
                crate::entry::pad16(bytes);
                let count = remaining.min(bytes.len() as u64) as usize;
                for block in bytes[..count].as_chunks_mut::<16>().0 {
                    key.encrypt_block(aes::Block::from_mut_slice(block));
                }
                remaining -= count as u64;
            };
            let mut digest = Sha1::new();
            match &mut self.data {
                PartialEntryData::Slice(input) => {
                    let mut bytes = input.as_ref().to_vec();
                    encode(&mut bytes);
                    let len = if partial {
                        self.uncompressed_size
                            .min(crate::entry::wuwa_decrypt_limit(2)?)
                    } else {
                        self.uncompressed_size
                    };
                    digest.update(&bytes[..len as usize]);
                    encrypted_slice = Some(bytes);
                }
                PartialEntryData::Blocks(chunks) => {
                    let blocks = entry
                        .blocks
                        .as_mut()
                        .ok_or_else(|| Error::Other("missing compression blocks".into()))?;
                    let base = blocks[0].start;
                    let mut pos = base;
                    for (block, chunk) in blocks.iter_mut().zip(chunks) {
                        block.start = pos;
                        block.end = pos + chunk.logical_len as u64;
                        encode(&mut chunk.data);
                        digest.update(&chunk.data);
                        pos += chunk.data.len() as u64;
                    }
                    entry.compressed = pos - base;
                }
            }
            entry.hash = Some(Hash(digest.finalize().into()));
            entry.flags |= 1;
        }
        entry.write(writer, version, crate::entry::EntryLocation::Data)?;
        match &self.data {
            PartialEntryData::Slice(data) => {
                writer.write_all(encrypted_slice.as_deref().unwrap_or(data.as_ref()))?
            }
            PartialEntryData::Blocks(blocks) => {
                for block in blocks {
                    let len = if crypt.is_some() {
                        block.data.len()
                    } else {
                        block.logical_len
                    };
                    writer.write_all(&block.data[..len])?;
                }
            }
        }
        Ok(entry)
    }
}

pub(crate) fn build_partial_entry<D>(
    #[cfg_attr(not(feature = "compression"), allow(unused))] engine: Engine,
    allowed_compression: &[Compression],
    data: D,
) -> Result<PartialEntry<D>>
where
    D: AsRef<[u8]>,
{
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();

    // Empty data cannot be compressed (would produce empty blocks causing decompression failures)
    let compression = if data.as_ref().is_empty() {
        None
    } else {
        // TODO possibly select best compression based on some criteria instead of picking first
        allowed_compression.first().cloned()
    };
    let uncompressed_size = data.as_ref().len() as u64;
    let compression_block_size;

    let (data, compressed_size) = match compression {
        #[cfg(not(feature = "compression"))]
        Some(_) => return Err(Error::Compression),
        #[cfg(feature = "compression")]
        Some(compression) => {
            compression_block_size = match engine {
                // Keep the stock block size representable in the six-bit index field.
                Engine::Stock => 0x3e << 11,
                // WuWa records the actual block length for short files.
                Engine::WutheringWaves => uncompressed_size.min(64 * 1024) as u32,
            };
            let mut compressed_size = 0;
            let mut blocks = vec![];
            for chunk in data.as_ref().chunks(compression_block_size as usize) {
                let data = compress(engine, compression, chunk)?;
                compressed_size += data.len() as u64;
                hasher.update(&data);
                blocks.push(PartialBlock {
                    logical_len: data.len(),
                    data,
                })
            }

            (PartialEntryData::Blocks(blocks), compressed_size)
        }
        None => {
            compression_block_size = 0;
            hasher.update(data.as_ref());
            (PartialEntryData::Slice(data), uncompressed_size)
        }
    };

    Ok(PartialEntry {
        compression,
        compressed_size,
        uncompressed_size,
        compression_block_size,
        data,
        hash: Hash(hasher.finalize().into()),
    })
}

#[cfg(feature = "compression")]
fn compress(
    #[cfg_attr(not(feature = "oodle"), allow(unused))] engine: Engine,
    compression: Compression,
    data: &[u8],
) -> Result<Vec<u8>> {
    use std::io::Write;

    let compressed = match compression {
        Compression::Zlib => {
            let mut compress =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            compress.write_all(data.as_ref())?;
            compress.finish()?
        }
        Compression::Gzip => {
            let mut compress =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            compress.write_all(data.as_ref())?;
            compress.finish()?
        }
        Compression::Zstd => zstd::stream::encode_all(data, 0)?,
        Compression::LZ4 => lz4_flex::block::compress(data),
        Compression::Oodle => {
            #[cfg(not(feature = "oodle"))]
            return Err(super::Error::Oodle);
            #[cfg(feature = "oodle")]
            {
                use oodle_loader::{CompressionLevel, Compressor};
                let (codec, level) = match engine {
                    Engine::Stock => (Compressor::Mermaid, CompressionLevel::Normal),
                    Engine::WutheringWaves => (Compressor::Kraken, CompressionLevel::Optimal4),
                };
                oodle_loader::oodle()?.compress(data, codec, level)?
            }
        }
    };

    Ok(compressed)
}

use crate::{Error, Hash, data::build_partial_entry};

use super::{Compression, Version, VersionMajor, ext::BoolExt, ext::ReadExt};
use byteorder::{LE, ReadBytesExt, WriteBytesExt};
use std::io;

#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum EntryLocation {
    Data,
    Index,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Block {
    pub start: u64,
    pub end: u64,
}

impl Block {
    pub fn read<R: io::Read>(reader: &mut R) -> Result<Self, super::Error> {
        Ok(Self {
            start: reader.read_u64::<LE>()?,
            end: reader.read_u64::<LE>()?,
        })
    }

    pub fn write<W: io::Write>(&self, writer: &mut W) -> Result<(), super::Error> {
        writer.write_u64::<LE>(self.start)?;
        writer.write_u64::<LE>(self.end)?;
        Ok(())
    }
}

pub(crate) fn align(offset: u64) -> u64 {
    // add alignment (aes block size: 16) then zero out alignment bits
    (offset + 15) & !15
}

fn compression_index_size(version: Version) -> CompressionIndexSize {
    match version {
        Version::V8A => CompressionIndexSize::U8,
        _ => CompressionIndexSize::U32,
    }
}

enum CompressionIndexSize {
    U8,
    U32,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct Entry {
    pub offset: u64,
    pub compressed: u64,
    pub uncompressed: u64,
    pub compression_slot: Option<u32>,
    pub timestamp: Option<u64>,
    pub hash: Option<Hash>,
    pub blocks: Option<Vec<Block>>,
    pub flags: u8,
    pub compression_block_size: u32,
    /// Wuthering Waves `CustomData` byte (encoded index entries, V11+).
    /// Selects how many leading bytes of the entry data are AES-encrypted.
    /// Always 0 (fully encrypted when the entry is flagged) for stock paks.
    pub custom_data: u8,
}

/// Encryption parameters for writing an entry (crate-internal).
#[derive(Clone, Copy)]
pub(crate) struct WriteCrypt<'a> {
    pub key: &'a super::Key,
    /// Wuthering Waves partial prefix length; `None` = full-buffer AES.
    pub partial_limit: Option<u64>,
    /// CustomData byte for WuWa index records (ignored for stock).
    pub custom_data: u8,
}

/// Pad buffer length up to 16 bytes (AES block size) with zeros.
pub(crate) fn pad16(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(16) {
        buf.push(0);
    }
}

/// Undo the Wuthering Waves bitfield scrambling for V11+ encoded entries
/// (mirrors CUE4Parse `FPakEntry` handling for `GAME_WutheringWaves`).
fn wuwa_descramble(bitfield: u32) -> u32 {
    ((bitfield >> 16) & 0x3F)
        | ((bitfield & 0xFFFF) << 6)
        | ((bitfield & (1 << 28)) >> 6)
        | ((bitfield & 0x0FC0_0000) << 1)
        | ((bitfield & 0xC000_0000) >> 1)
        | ((bitfield & 0x2000_0000) << 2)
}

/// Number of leading entry-data bytes that are AES-encrypted for a
/// Wuthering Waves entry (`u64::MAX` = whole entry). Mirrors CUE4Parse
/// `CalculateEncryptedBytesCountForWutheringWaves`.
pub(crate) fn wuwa_decrypt_limit(custom_data: u8) -> Result<u64, super::Error> {
    match custom_data {
        0 => Ok(u64::MAX),
        1 => Ok(0x200000),
        2 => Ok(0x800),
        4 => Ok(0),
        other => Err(super::Error::Other(format!(
            "unknown Wuthering Waves CustomData {other} for partially encrypted file"
        ))),
    }
}

/// Whether the Wuthering Waves encoded-entry layout applies.
fn wuwa_entries(version: super::Version, engine: super::Engine) -> bool {
    engine == super::Engine::WutheringWaves && version >= super::Version::V11
}

/// Inverse of [`wuwa_descramble`]: scramble stock bitfield bits into the
/// on-disk Wuthering Waves layout for writing.
fn wuwa_scramble(bits: u32) -> u32 {
    ((bits & 0x3F) << 16)
        | ((bits >> 6) & 0xFFFF)
        | ((bits & (1 << 22)) << 6)
        | ((bits & 0x1F80_0000) >> 1)
        | ((bits & (1 << 29)) << 1)
        | ((bits & (1 << 30)) << 1)
        | ((bits & (1 << 31)) >> 2)
}

pub(crate) struct ReadContext<'a> {
    pub version: Version,
    pub compression: &'a [Option<Compression>],
    pub key: &'a super::Key,
    pub engine: super::Engine,
    pub index_offset: u64,
}

impl Entry {
    pub fn is_encrypted(&self) -> bool {
        0 != (self.flags & 1)
    }
    pub fn get_serialized_size(
        version: super::Version,
        compression: Option<u32>,
        block_count: u32,
    ) -> u64 {
        let mut size = 0;
        size += 8; // offset
        size += 8; // compressed
        size += 8; // uncompressed
        size += match compression_index_size(version) {
            CompressionIndexSize::U8 => 1,  // 8 bit compression
            CompressionIndexSize::U32 => 4, // 32 bit compression
        };
        size += match version.version_major() == VersionMajor::Initial {
            true => 8, // timestamp
            false => 0,
        };
        size += 20; // hash
        size += match compression {
            Some(_) => 4 + (8 + 8) * block_count as u64, // blocks
            None => 0,
        };
        size += 1; // encrypted
        size += match version.version_major() >= VersionMajor::CompressionEncryption {
            true => 4, // blocks uncompressed
            false => 0,
        };
        size
    }

    pub(crate) fn write_file<W: io::Write + io::Seek>(
        writer: &mut W,
        version: Version,
        compression_slots: &mut Vec<Option<Compression>>,
        engine: crate::Engine,
        allowed_compression: &[Compression],
        data: &[u8],
        crypt: Option<WriteCrypt>,
    ) -> Result<Self, Error> {
        let partial_entry = build_partial_entry(engine, allowed_compression, data)?;
        partial_entry.write(
            writer,
            version,
            compression_slots,
            crypt,
            crypt.map_or(0, |c| c.custom_data),
        )
    }

    pub fn read<R: io::Read>(
        reader: &mut R,
        version: super::Version,
    ) -> Result<Self, super::Error> {
        let ver = version.version_major();
        let offset = reader.read_u64::<LE>()?;
        let compressed = reader.read_u64::<LE>()?;
        let uncompressed = reader.read_u64::<LE>()?;
        let compression = match match compression_index_size(version) {
            CompressionIndexSize::U8 => reader.read_u8()? as u32,
            CompressionIndexSize::U32 => reader.read_u32::<LE>()?,
        } {
            0 => None,
            n => Some(n - 1),
        };
        let timestamp = (ver == VersionMajor::Initial).then_try(|| reader.read_u64::<LE>())?;
        let hash = Some(Hash(reader.read_guid()?));
        let blocks = (ver >= VersionMajor::CompressionEncryption && compression.is_some())
            .then_try(|| ReadExt::read_array(reader, Block::read))?;
        let flags = (ver >= VersionMajor::CompressionEncryption)
            .then_try(|| reader.read_u8())?
            .unwrap_or(0);
        let compression_block_size = (ver >= VersionMajor::CompressionEncryption)
            .then_try(|| reader.read_u32::<LE>())?
            .unwrap_or(0);
        Ok(Self {
            offset,
            compressed,
            uncompressed,
            compression_slot: compression,
            timestamp,
            hash,
            blocks,
            flags,
            compression_block_size,
            custom_data: 0,
        })
    }

    pub fn write<W: io::Write>(
        &self,
        writer: &mut W,
        version: super::Version,
        location: EntryLocation,
    ) -> Result<(), super::Error> {
        writer.write_u64::<LE>(match location {
            EntryLocation::Data => 0,
            EntryLocation::Index => self.offset,
        })?;
        writer.write_u64::<LE>(self.compressed)?;
        writer.write_u64::<LE>(self.uncompressed)?;
        let compression = self.compression_slot.map_or(0, |n| n + 1);
        match compression_index_size(version) {
            CompressionIndexSize::U8 => writer.write_u8(
                compression
                    .try_into()
                    .map_err(|_| Error::Other("invalid compression index".into()))?,
            )?,
            CompressionIndexSize::U32 => writer.write_u32::<LE>(compression)?,
        }

        if version.version_major() == VersionMajor::Initial {
            writer.write_u64::<LE>(self.timestamp.unwrap_or_default())?;
        }
        if let Some(hash) = self.hash {
            writer.write_all(&hash.0)?;
        } else {
            return Err(Error::Other("missing file hash".into()));
        }
        if version.version_major() >= VersionMajor::CompressionEncryption {
            if let Some(blocks) = &self.blocks {
                writer.write_u32::<LE>(blocks.len() as u32)?;
                for block in blocks {
                    block.write(writer)?;
                }
            }
            writer.write_u8(self.flags)?;
            writer.write_u32::<LE>(self.compression_block_size)?;
        }

        Ok(())
    }

    pub fn read_encoded<R: io::Read>(
        reader: &mut R,
        version: super::Version,
        engine: super::Engine,
    ) -> Result<Self, super::Error> {
        let wuwa = wuwa_entries(version, engine);
        let mut bits = reader.read_u32::<LE>()?;
        let custom_data = if wuwa {
            bits = wuwa_descramble(bits);
            reader.read_u8()?
        } else {
            0
        };
        let compression = match (bits >> 23) & 0x3f {
            0 => None,
            n => Some(n - 1),
        };

        let encrypted = (bits & (1 << 22)) != 0;
        let compression_block_count: u32 = (bits >> 6) & 0xffff;
        let mut compression_block_size = bits & 0x3f;

        if compression_block_size == 0x3f {
            compression_block_size = reader.read_u32::<LE>()?;
        } else {
            compression_block_size <<= 11;
        }

        let mut var_int = |bit: u32| -> Result<_, super::Error> {
            Ok(if (bits & (1 << bit)) != 0 {
                reader.read_u32::<LE>()? as u64
            } else {
                reader.read_u64::<LE>()?
            })
        };

        let mut offset = var_int(31)?;
        let mut uncompressed = var_int(30)?;
        if wuwa {
            // Kuro's modified engine stores these swapped.
            std::mem::swap(&mut offset, &mut uncompressed);
        }
        let compressed = match compression {
            None => uncompressed,
            _ => var_int(29)?,
        };

        // WuWa CustomData belongs only to the encoded index, not the data header.
        let offset_base = Entry::get_serialized_size(version, compression, compression_block_count);

        let blocks = if compression_block_count == 1 && !encrypted {
            Some(vec![Block {
                start: offset_base,
                end: offset_base
                    .checked_add(compressed)
                    .ok_or_else(|| Error::Other("block offset overflow".into()))?,
            }])
        } else if compression_block_count > 0 {
            let mut index = offset_base;
            Some(
                (0..compression_block_count)
                    .map(|_| {
                        let mut block_size = reader.read_u32::<LE>()? as u64;
                        let block = Block {
                            start: index,
                            end: index + block_size,
                        };
                        if encrypted {
                            block_size = align(block_size);
                        }
                        index += block_size;
                        Ok(block)
                    })
                    .collect::<Result<Vec<_>, super::Error>>()?,
            )
        } else {
            None
        };

        Ok(Entry {
            offset,
            compressed,
            uncompressed,
            timestamp: None,
            compression_slot: compression,
            hash: None,
            blocks,
            flags: encrypted as u8,
            compression_block_size,
            custom_data,
        })
    }

    pub fn write_encoded<W: io::Write>(
        &self,
        writer: &mut W,
        version: super::Version,
        engine: super::Engine,
    ) -> Result<(), super::Error> {
        let wuwa = wuwa_entries(version, engine);
        // WuWa stores offset/size swapped; compute the flags from the
        // swapped values so they round-trip through descramble + swap.
        let (offset, uncompressed) = if wuwa {
            (self.uncompressed, self.offset)
        } else {
            (self.offset, self.uncompressed)
        };
        let mut compression_block_size = (self.compression_block_size >> 11) & 0x3f;
        // WuWa truncates the single-block length to whole 2 KiB units in
        // the index. Its exact length remains available in the data header.
        let short_block = wuwa
            && self.compression_block_size < (0x3f << 11)
            && self.blocks.as_ref().is_some_and(|blocks| blocks.len() == 1);
        if !short_block && (compression_block_size << 11) != self.compression_block_size {
            compression_block_size = 0x3f;
        }
        let bad_blocks = || Error::Other("invalid compression blocks in index".into());
        let blocks = if self.compression_slot.is_some() {
            self.blocks
                .as_deref()
                .filter(|b| !b.is_empty())
                .ok_or_else(bad_blocks)?
        } else {
            &[]
        };
        let compression_blocks_count =
            u16::try_from(blocks.len()).map_err(|_| bad_blocks())? as u32;
        let is_size_32_bit_safe = self.compressed <= u32::MAX as u64;
        let is_uncompressed_size_32_bit_safe = uncompressed <= u32::MAX as u64;
        let is_offset_32_bit_safe = offset <= u32::MAX as u64;

        let flags = (compression_block_size)
            | (compression_blocks_count << 6)
            | ((self.is_encrypted() as u32) << 22)
            | (self.compression_slot.map_or(0, |n| n + 1) << 23)
            | ((is_size_32_bit_safe as u32) << 29)
            | ((is_uncompressed_size_32_bit_safe as u32) << 30)
            | ((is_offset_32_bit_safe as u32) << 31);

        if wuwa {
            writer.write_u32::<LE>(wuwa_scramble(flags))?;
            writer.write_u8(self.custom_data)?;
        } else {
            writer.write_u32::<LE>(flags)?;
        }

        if compression_block_size == 0x3f {
            writer.write_u32::<LE>(self.compression_block_size)?;
        }

        if is_offset_32_bit_safe {
            writer.write_u32::<LE>(offset as u32)?;
        } else {
            writer.write_u64::<LE>(offset)?;
        }

        if is_uncompressed_size_32_bit_safe {
            writer.write_u32::<LE>(uncompressed as u32)?
        } else {
            writer.write_u64::<LE>(uncompressed)?
        }

        if self.compression_slot.is_some() {
            if is_size_32_bit_safe {
                writer.write_u32::<LE>(self.compressed as u32)?;
            } else {
                writer.write_u64::<LE>(self.compressed)?;
            }

            if blocks.len() > 1 || self.is_encrypted() {
                for b in blocks {
                    let block_size = b.end.checked_sub(b.start).ok_or_else(bad_blocks)?;
                    writer.write_u32::<LE>(block_size.try_into().map_err(|_| bad_blocks())?)?;
                }
            }
        }

        Ok(())
    }

    pub fn read_file<R: io::Read + io::Seek, W: io::Write>(
        &self,
        reader: &mut R,
        buf: &mut W,
        ctx: ReadContext<'_>,
    ) -> Result<Vec<u8>, Error> {
        #[allow(unused_variables)]
        let ReadContext {
            version,
            compression,
            key,
            engine,
            index_offset,
        } = ctx;
        let invalid = || Error::Other(format!("invalid data bounds at {}", self.offset));
        let method = self
            .compression_slot
            .map(|slot| {
                compression
                    .get(slot as usize)
                    .copied()
                    .flatten()
                    .ok_or_else(|| Error::Other(format!("unsupported compression slot {}", slot)))
            })
            .transpose()?;
        if self.offset >= index_offset {
            return Err(invalid());
        }
        reader.seek(io::SeekFrom::Start(self.offset))?;
        let header = Entry::read(reader, version)?;
        let data_offset = reader.stream_position()?;
        let stored = if self.is_encrypted() {
            self.compressed.checked_add(15).ok_or_else(invalid)? & !15
        } else {
            self.compressed
        };
        if data_offset
            .checked_add(stored)
            .is_none_or(|end| end > index_offset)
        {
            return Err(invalid());
        }
        #[allow(unused_mut)]
        let mut data = reader.read_len(stored.try_into().map_err(|_| invalid())?)?;
        let hash = header.hash.ok_or_else(invalid)?;
        // For uncompressed WuWa CustomData 2 the 0x09 header checksums
        // only the encrypted prefix. Compressed entries hash all stored bytes.
        let prefix_digest = wuwa_entries(version, engine)
            && self.is_encrypted()
            && self.custom_data == 2
            && method.is_none()
            && header.flags == 0x09
            && header.compression_slot.is_none()
            && header.compressed == self.compressed
            && header.uncompressed == self.uncompressed;
        let digest_len = if prefix_digest {
            self.compressed.min(wuwa_decrypt_limit(2)?)
        } else {
            self.compressed
        };
        let valid = crate::pak::hash(&data[..digest_len as usize]).0 == hash.0;
        if self.is_encrypted() {
            #[cfg(not(feature = "encryption"))]
            return Err(super::Error::Encryption);
            #[cfg(feature = "encryption")]
            {
                let super::Key::Some(key) = key else {
                    return Err(super::Error::Encrypted);
                };
                // Wuthering Waves only encrypts a CustomData-dependent prefix
                // of the stored data; the rest is plaintext.
                let decrypt_len = match engine {
                    super::Engine::WutheringWaves => {
                        let limit = wuwa_decrypt_limit(self.custom_data)?;
                        // limits are AES-block multiples; floor defensively.
                        ((data.len() as u64).min(limit) & !15) as usize
                    }
                    super::Engine::Stock => data.len(),
                };
                use aes::cipher::BlockDecrypt;
                for block in data[..decrypt_len].chunks_mut(16) {
                    key.decrypt_block(aes::Block::from_mut_slice(block))
                }
                data.truncate(self.compressed as usize);
            }
        }

        // Older vrepak wrote file digests before encryption.
        if !valid && (prefix_digest || !self.is_encrypted() || crate::pak::hash(&data).0 != hash.0)
        {
            return Err(Error::Other(format!(
                "file checksum mismatch at {}",
                self.offset
            )));
        }
        match method {
            None => {
                if self.uncompressed != data.len() as u64 {
                    return Err(invalid());
                }
                buf.write_all(&data)?;
            }
            #[cfg(not(feature = "compression"))]
            Some(_) => return Err(Error::Compression),
            #[cfg(feature = "compression")]
            Some(comp) => {
                let base = if version.version_major() >= VersionMajor::RelativeChunkOffsets {
                    data_offset - self.offset
                } else {
                    data_offset
                };
                let whole = [Block {
                    start: base,
                    end: base.checked_add(data.len() as u64).ok_or_else(invalid)?,
                }];
                let blocks = self.blocks.as_deref().unwrap_or(&whole);
                let step = if blocks.len() == 1 {
                    self.uncompressed
                } else {
                    self.compression_block_size as u64
                };
                if step == 0 || self.uncompressed.div_ceil(step) != blocks.len() as u64 {
                    return Err(invalid());
                }
                let mut remaining = self.uncompressed;
                for block in blocks {
                    let offset = |p: u64| {
                        p.checked_sub(base)
                            .and_then(|n| usize::try_from(n).ok())
                            .ok_or_else(invalid)
                    };
                    let input = data
                        .get(offset(block.start)?..offset(block.end)?)
                        .ok_or_else(invalid)?;
                    let count = step.min(remaining);
                    let failed = || Error::DecompressionFailed(comp);
                    let mut stream = |decoder: &mut dyn io::Read| -> Result<(), Error> {
                        use std::io::Read;
                        let copied = io::copy(&mut decoder.take(count), buf)?;
                        if copied != count || decoder.read(&mut [0])? != 0 {
                            return Err(failed());
                        }
                        Ok(())
                    };
                    match comp {
                        Compression::Zlib => stream(&mut flate2::read::ZlibDecoder::new(input))?,
                        Compression::Gzip => stream(&mut flate2::read::GzDecoder::new(input))?,
                        Compression::Zstd => stream(&mut zstd::stream::read::Decoder::new(input)?)?,
                        #[cfg(not(feature = "oodle"))]
                        Compression::Oodle => return Err(Error::Oodle),
                        _ => {
                            // Native decoders need a contiguous output slice. Bound scratch space per block.
                            if count > 64 * 1024 * 1024 {
                                return Err(Error::Other(
                                    "compression block exceeds 64 MiB".into(),
                                ));
                            }
                            let mut decoded = vec![0; count as usize];
                            let written = match comp {
                                Compression::LZ4 => {
                                    lz4_flex::block::decompress_into(input, &mut decoded)
                                        .map_err(|_| failed())?
                                }
                                #[cfg(feature = "oodle")]
                                Compression::Oodle => oodle_loader::oodle()?
                                    .decompress(input, &mut decoded)
                                    .try_into()
                                    .map_err(|_| failed())?,
                                _ => return Err(failed()),
                            };
                            if written != decoded.len() {
                                return Err(failed());
                            }
                            buf.write_all(&decoded)?;
                        }
                    }
                    remaining -= count;
                }
            }
        }
        buf.flush()?;
        // Return the validated, decrypted buffer for optional block reuse.
        Ok(data)
    }
}

mod test {
    #[test]
    fn test_entry() {
        let data = vec![
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x54, 0x02, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x54, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0xDD, 0x94, 0xFD, 0xC3, 0x5F, 0xF5, 0x91, 0xA9, 0x9A, 0x5E, 0x14, 0xDC, 0x9B,
            0xD3, 0x58, 0x89, 0x78, 0xA6, 0x1C, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mut out = vec![];
        let entry = super::Entry::read(&mut std::io::Cursor::new(data.clone()), super::Version::V5)
            .unwrap();
        entry
            .write(&mut out, super::Version::V5, super::EntryLocation::Data)
            .unwrap();
        assert_eq!(&data, &out);
    }

    #[test]
    fn test_wuwa_descramble_is_bit_permutation() {
        // the descramble must map every input bit to exactly one distinct
        // output bit (i.e. be a bit permutation); otherwise the port of the
        // CUE4Parse formula has a typo.
        use std::collections::HashSet;
        let mut outs = HashSet::new();
        for i in 0..32u32 {
            let o = super::wuwa_descramble(1 << i);
            assert!(
                o.is_power_of_two(),
                "bit {i} must map to a single bit, got {o:#010x}"
            );
            assert!(outs.insert(o), "output collision at bit {i}");
        }
        assert_eq!(outs.len(), 32);
    }

    #[test]
    fn test_wuwa_decrypt_limit() {
        assert_eq!(super::wuwa_decrypt_limit(0).unwrap(), u64::MAX);
        assert_eq!(super::wuwa_decrypt_limit(1).unwrap(), 0x200000);
        assert_eq!(super::wuwa_decrypt_limit(2).unwrap(), 0x800);
        assert_eq!(super::wuwa_decrypt_limit(4).unwrap(), 0);
        assert!(super::wuwa_decrypt_limit(3).is_err());
        assert!(super::wuwa_decrypt_limit(9).is_err());
    }

    #[test]
    fn test_wuwa_scramble_roundtrip() {
        // scramble must be the exact inverse of descramble
        let mut x = 0x12345678u32;
        for _ in 0..1000 {
            // xorshift
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            assert_eq!(super::wuwa_descramble(super::wuwa_scramble(x)), x);
        }
    }

    #[test]
    fn test_wuwa_record_roundtrip() {
        let entry = super::Entry {
            offset: 123456,
            compressed: 70000,
            uncompressed: 70000,
            compression_slot: None,
            timestamp: None,
            hash: None,
            blocks: None,
            flags: 1,
            compression_block_size: 0,
            custom_data: 2,
        };
        let mut buf = vec![];
        entry
            .write_encoded(&mut buf, super::Version::V11, crate::Engine::WutheringWaves)
            .unwrap();
        let back = super::Entry::read_encoded(
            &mut std::io::Cursor::new(&buf),
            super::Version::V11,
            crate::Engine::WutheringWaves,
        )
        .unwrap();
        assert_eq!(back.offset, entry.offset);
        assert_eq!(back.uncompressed, entry.uncompressed);
        assert_eq!(back.compressed, entry.compressed);
        assert_eq!(back.flags, entry.flags);
        assert_eq!(back.custom_data, 2);
    }
}

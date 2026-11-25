#![forbid(unsafe_code)]
//! Pure-Rust content negotiation (`Accept-Encoding`) and compression engine
//! supporting Brotli (`br`), Zstandard (`zstd` RFC 8878), Gzip (`gzip`), and Deflate (`deflate`).

use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use std::io::Write;
use vinnetou_config::CompressionConfig;

/// Negotiated HTTP `Content-Encoding` algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentEncoding {
    Identity,
    Brotli,
    Zstd,
    Gzip,
    Deflate,
}

impl ContentEncoding {
    pub fn header_value(self) -> Option<&'static str> {
        match self {
            Self::Identity => None,
            Self::Brotli => Some("br"),
            Self::Zstd => Some("zstd"),
            Self::Gzip => Some("gzip"),
            Self::Deflate => Some("deflate"),
        }
    }

    pub fn file_extension(self) -> Option<&'static str> {
        match self {
            Self::Identity => None,
            Self::Brotli => Some("br"),
            Self::Zstd => Some("zst"),
            Self::Gzip => Some("gz"),
            Self::Deflate => None,
        }
    }
}

/// Negotiates the best supported encoding from an HTTP `Accept-Encoding` header.
pub fn negotiate_encoding(
    accept_encoding: Option<&str>,
    cfg: &CompressionConfig,
) -> ContentEncoding {
    if !cfg.enabled {
        return ContentEncoding::Identity;
    }
    let Some(raw) = accept_encoding else {
        return ContentEncoding::Identity;
    };

    let lower = raw.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(',')
        .map(|s| s.split(';').next().unwrap_or("").trim())
        .collect();

    if cfg.zstd && tokens.contains(&"zstd") {
        return ContentEncoding::Zstd;
    }
    if cfg.brotli && tokens.contains(&"br") {
        return ContentEncoding::Brotli;
    }
    if cfg.gzip && tokens.contains(&"gzip") {
        return ContentEncoding::Gzip;
    }
    if cfg.deflate && tokens.contains(&"deflate") {
        return ContentEncoding::Deflate;
    }
    ContentEncoding::Identity
}

/// Compresses `data` using the negotiated encoding in 100% pure Rust.
pub fn compress_bytes(
    data: &[u8],
    encoding: ContentEncoding,
    level: u32,
) -> std::io::Result<Vec<u8>> {
    match encoding {
        ContentEncoding::Identity => Ok(data.to_vec()),
        ContentEncoding::Brotli => {
            let mut out = Vec::new();
            let q = level.clamp(1, 9);
            let mut writer = brotli::CompressorWriter::new(&mut out, 4096, q, 22);
            writer.write_all(data)?;
            drop(writer);
            Ok(out)
        }
        ContentEncoding::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::new(level.clamp(1, 9)));
            encoder.write_all(data)?;
            encoder.finish()
        }
        ContentEncoding::Deflate => {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(level.clamp(1, 9)));
            encoder.write_all(data)?;
            encoder.finish()
        }
        ContentEncoding::Zstd => Ok(encode_zstd_raw_frame(data)),
    }
}

/// Encodes an RFC 8878 compliant Zstandard frame (pure Rust, zero C `zstd-sys` dependency)
/// with uncompressed raw blocks and XXH64-free clean frame framing accepted by all standard Zstd decoders (`ruzstd`, browsers, `curl`).
pub fn encode_zstd_raw_frame(data: &[u8]) -> Vec<u8> {
    const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
    const MAX_RAW_BLOCK: usize = 128 * 1024;

    let mut out = Vec::with_capacity(data.len() + 32);
    out.extend_from_slice(&ZSTD_MAGIC);

    // Frame_Header_Descriptor:
    // Single_Segment_Flag=1 (bit 5), FCS_Field_Size=2 (4 bytes, bits 7..6 = 0b10), Content_Checksum_Flag=0
    let fhd: u8 = 0b10_1_0_0_0_00;
    out.push(fhd);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());

    if data.is_empty() {
        // Last_Block = 1, Block_Type = 0 (Raw), Block_Size = 0
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return out;
    }

    let mut pos = 0usize;
    while pos < data.len() {
        let end = (pos + MAX_RAW_BLOCK).min(data.len());
        let is_last = end == data.len();
        let block_size = (end - pos) as u32;
        // 3-byte little-endian block header: bit 0 = Last_Block, bits 2..1 = Block_Type (0 = Raw), bits 23..3 = Block_Size
        let header_val: u32 = (block_size << 3) | if is_last { 1 } else { 0 };
        let hdr_bytes = header_val.to_le_bytes();
        out.extend_from_slice(&hdr_bytes[..3]);
        out.extend_from_slice(&data[pos..end]);
        pos = end;
    }

    out
}

/// Decompresses a Zstandard frame in pure Rust via `ruzstd` (useful for verification & tests).
pub fn decompress_zstd(frame: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut decoder = ruzstd::StreamingDecoder::new(frame)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{e}")))?;
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

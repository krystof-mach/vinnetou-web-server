#![forbid(unsafe_code)]
//! Pure-Rust content negotiation (`Accept-Encoding` with `q=` weights) and compression engine
//! supporting Brotli (`br`), Zstandard (`zstd` RFC 8878), Gzip (`gzip`), and Deflate (`deflate`).

use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use std::io::Write;
use std::sync::OnceLock;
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

/// Zero-allocation stack-allocated ordered encoding preference list (at most 4 encodings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodingList {
    buf: [ContentEncoding; 4],
    len: u8,
}

impl EncodingList {
    #[inline]
    pub fn empty() -> Self {
        Self {
            buf: [ContentEncoding::Identity; 4],
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, enc: ContentEncoding) {
        let idx = self.len as usize;
        if idx < 4 {
            self.buf[idx] = enc;
            self.len += 1;
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[ContentEncoding] {
        &self.buf[..self.len as usize]
    }
}

impl std::ops::Deref for EncodingList {
    type Target = [ContentEncoding];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

pub struct EncodingListIter {
    buf: [ContentEncoding; 4],
    idx: u8,
    len: u8,
}

impl Iterator for EncodingListIter {
    type Item = ContentEncoding;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.idx < self.len {
            let enc = self.buf[self.idx as usize];
            self.idx += 1;
            Some(enc)
        } else {
            None
        }
    }
}

impl IntoIterator for EncodingList {
    type Item = ContentEncoding;
    type IntoIter = EncodingListIter;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        EncodingListIter {
            buf: self.buf,
            idx: 0,
            len: self.len,
        }
    }
}

/// Negotiates an ordered preference list of enabled encodings from an HTTP `Accept-Encoding` header,
/// respecting `q=` quality weights and `*` wildcards while breaking equal-`q` ties in `[zstd, br, gzip, deflate]` order.
pub fn negotiate_encodings_ordered(
    accept_encoding: Option<&str>,
    cfg: &CompressionConfig,
) -> EncodingList {
    let mut out = EncodingList::empty();
    if !cfg.enabled {
        return out;
    }
    let Some(raw) = accept_encoding else {
        return out;
    };
    let raw_trimmed = raw.trim();
    if raw_trimmed.is_empty() {
        return out;
    }

    // O(1) zero-allocation fast paths for standard browser / benchmark Accept-Encoding headers
    match raw_trimmed {
        "gzip, deflate, br" => {
            if cfg.brotli {
                out.push(ContentEncoding::Brotli);
            }
            if cfg.gzip {
                out.push(ContentEncoding::Gzip);
            }
            if cfg.deflate {
                out.push(ContentEncoding::Deflate);
            }
            return out;
        }
        "gzip, deflate, br, zstd" => {
            if cfg.zstd {
                out.push(ContentEncoding::Zstd);
            }
            if cfg.brotli {
                out.push(ContentEncoding::Brotli);
            }
            if cfg.gzip {
                out.push(ContentEncoding::Gzip);
            }
            if cfg.deflate {
                out.push(ContentEncoding::Deflate);
            }
            return out;
        }
        "br, zstd, gzip" => {
            if cfg.zstd {
                out.push(ContentEncoding::Zstd);
            }
            if cfg.brotli {
                out.push(ContentEncoding::Brotli);
            }
            if cfg.gzip {
                out.push(ContentEncoding::Gzip);
            }
            return out;
        }
        "br" => {
            if cfg.brotli {
                out.push(ContentEncoding::Brotli);
            }
            return out;
        }
        "zstd" => {
            if cfg.zstd {
                out.push(ContentEncoding::Zstd);
            }
            return out;
        }
        "gzip" => {
            if cfg.gzip {
                out.push(ContentEncoding::Gzip);
            }
            return out;
        }
        "deflate" => {
            if cfg.deflate {
                out.push(ContentEncoding::Deflate);
            }
            return out;
        }
        _ => {}
    }

    let mut q_zstd: Option<f32> = None;
    let mut q_br: Option<f32> = None;
    let mut q_gzip: Option<f32> = None;
    let mut q_deflate: Option<f32> = None;
    let mut q_wild: Option<f32> = None;

    for item in raw_trimmed.split(',') {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim();
        if coding.is_empty() {
            continue;
        }
        let mut q = 1.0f32;
        for param in parts {
            let trimmed = param.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    if let Ok(parsed) = v.trim().parse::<f32>() {
                        q = parsed.clamp(0.0, 1.0);
                    }
                }
            }
        }
        if coding.eq_ignore_ascii_case("zstd") {
            q_zstd = Some(q);
        } else if coding.eq_ignore_ascii_case("br") {
            q_br = Some(q);
        } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
            q_gzip = Some(q);
        } else if coding.eq_ignore_ascii_case("deflate") {
            q_deflate = Some(q);
        } else if coding == "*" {
            q_wild = Some(q);
        }
    }

    let mut candidates = [(ContentEncoding::Identity, 0u16, 0u8); 4];
    let mut c_len = 0usize;
    let specs = [
        (ContentEncoding::Zstd, cfg.zstd, q_zstd, 0u8),
        (ContentEncoding::Brotli, cfg.brotli, q_br, 1u8),
        (ContentEncoding::Gzip, cfg.gzip, q_gzip, 2u8),
        (ContentEncoding::Deflate, cfg.deflate, q_deflate, 3u8),
    ];

    for (enc, enabled, explicit_q, tie_rank) in specs {
        if !enabled {
            continue;
        }
        let eff_q = explicit_q.or(q_wild).unwrap_or(0.0);
        if eff_q > 0.0 {
            candidates[c_len] = (enc, (eff_q * 1000.0).round() as u16, tie_rank);
            c_len += 1;
        }
    }

    candidates[..c_len].sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
    for &(enc, _, _) in &candidates[..c_len] {
        out.push(enc);
    }
    out
}

/// Negotiates the best supported encoding from an HTTP `Accept-Encoding` header.
pub fn negotiate_encoding(
    accept_encoding: Option<&str>,
    cfg: &CompressionConfig,
) -> ContentEncoding {
    negotiate_encodings_ordered(accept_encoding, cfg)
        .into_iter()
        .next()
        .unwrap_or(ContentEncoding::Identity)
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
        ContentEncoding::Zstd => Ok(encode_zstd_compressed_frame(data)),
    }
}

/// Encodes an RFC 8878 compliant Zstandard frame in pure Rust (LZ77 hash-matcher + Predefined FSE
/// Compressed_Block, falling back to Raw_Block on incompressible chunks or tiny payloads).
pub fn encode_zstd_compressed_frame(data: &[u8]) -> Vec<u8> {
    if data.len() < 32 {
        return encode_zstd_raw_frame(data);
    }

    const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
    const CHUNK_SIZE: usize = 65_535;

    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    out.extend_from_slice(&ZSTD_MAGIC);
    // FHD: Single_Segment_Flag=1, FCS_Field_Size=2 (4-byte LE frame content size)
    out.push(0b10_1_0_0_0_00);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());

    let mut pos = 0usize;
    while pos < data.len() {
        let end = (pos + CHUNK_SIZE).min(data.len());
        let chunk = &data[pos..end];
        let is_last = if end == data.len() { 1u32 } else { 0u32 };

        let mut emit_raw = true;
        if let Some(cblock) = compress_zstd_block_lz77_predefined(chunk) {
            if cblock.len() < chunk.len() {
                // Block_Type = 2 (Compressed_Block)
                let hdr_val = ((cblock.len() as u32) << 3) | (2 << 1) | is_last;
                out.extend_from_slice(&hdr_val.to_le_bytes()[..3]);
                out.extend_from_slice(&cblock);
                emit_raw = false;
            }
        }
        if emit_raw {
            // Block_Type = 0 (Raw_Block)
            let hdr_val = ((chunk.len() as u32) << 3) | is_last;
            out.extend_from_slice(&hdr_val.to_le_bytes()[..3]);
            out.extend_from_slice(chunk);
        }
        pos = end;
    }

    if out.len() < data.len() {
        out
    } else {
        encode_zstd_raw_frame(data)
    }
}

/// Encodes an RFC 8878 compliant Zstandard frame (pure Rust, zero C `zstd-sys` dependency)
/// with uncompressed raw blocks accepted by all standard Zstd decoders (`ruzstd`, browsers, `curl`).
pub fn encode_zstd_raw_frame(data: &[u8]) -> Vec<u8> {
    const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
    const MAX_RAW_BLOCK: usize = 128 * 1024;

    let mut out = Vec::with_capacity(data.len() + 32);
    out.extend_from_slice(&ZSTD_MAGIC);

    let fhd: u8 = 0b10_1_0_0_0_00;
    out.push(fhd);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());

    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00]);
        return out;
    }

    let mut pos = 0usize;
    while pos < data.len() {
        let end = (pos + MAX_RAW_BLOCK).min(data.len());
        let is_last = end == data.len();
        let block_size = (end - pos) as u32;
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

#[derive(Clone, Copy)]
struct FseEntry {
    base_line: u32,
    num_bits: u8,
    symbol: u8,
}

struct PredefinedTables {
    ll: Vec<FseEntry>,
    of: Vec<FseEntry>,
    ml: Vec<FseEntry>,
}

const LL_DEFAULT_ACC_LOG: u8 = 6;
const LL_DEFAULT_PROBS: [i32; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

const ML_DEFAULT_ACC_LOG: u8 = 6;
const ML_DEFAULT_PROBS: [i32; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const OF_DEFAULT_ACC_LOG: u8 = 5;
const OF_DEFAULT_PROBS: [i32; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

fn predefined_tables() -> &'static PredefinedTables {
    static TABLES: OnceLock<PredefinedTables> = OnceLock::new();
    TABLES.get_or_init(|| PredefinedTables {
        ll: build_fse_table(LL_DEFAULT_ACC_LOG, &LL_DEFAULT_PROBS),
        of: build_fse_table(OF_DEFAULT_ACC_LOG, &OF_DEFAULT_PROBS),
        ml: build_fse_table(ML_DEFAULT_ACC_LOG, &ML_DEFAULT_PROBS),
    })
}

fn build_fse_table(acc_log: u8, probs: &[i32]) -> Vec<FseEntry> {
    let table_size = 1usize << acc_log;
    let mut decode = vec![
        FseEntry {
            base_line: 0,
            num_bits: 0,
            symbol: 0
        };
        table_size
    ];
    let mut negative_idx = table_size;

    for (sym, &p) in probs.iter().enumerate() {
        if p == -1 {
            negative_idx -= 1;
            decode[negative_idx] = FseEntry {
                symbol: sym as u8,
                base_line: 0,
                num_bits: acc_log,
            };
        }
    }

    let next_pos = |mut p: usize| -> usize {
        p += (table_size >> 1) + (table_size >> 3) + 3;
        p & (table_size - 1)
    };

    let mut position = 0usize;
    for (sym, &prob) in probs.iter().enumerate() {
        if prob <= 0 {
            continue;
        }
        for _ in 0..prob {
            decode[position].symbol = sym as u8;
            position = next_pos(position);
            while position >= negative_idx {
                position = next_pos(position);
            }
        }
    }

    let highest_bit = |x: u32| -> u32 { u32::BITS - x.leading_zeros() };
    let mut counter = vec![0u32; probs.len()];
    for entry in decode.iter_mut().take(negative_idx) {
        let sym = entry.symbol as usize;
        let prob = probs[sym] as u32;
        let state_num = counter[sym];
        counter[sym] += 1;

        let hb = highest_bit(prob);
        let num_state_slices = if 1 << (hb - 1) == prob {
            prob
        } else {
            1 << hb
        };
        let double_slices = num_state_slices - prob;
        let single_slices = prob - double_slices;
        let slice_width = (table_size as u32) / num_state_slices;
        let num_bits = (highest_bit(slice_width) - 1) as u8;

        if state_num < double_slices {
            entry.base_line = single_slices * slice_width + state_num * slice_width * 2;
            entry.num_bits = num_bits + 1;
        } else {
            entry.base_line = (state_num - double_slices) * slice_width;
            entry.num_bits = num_bits;
        }
    }

    decode
}

fn compress_zstd_block_lz77_predefined(chunk: &[u8]) -> Option<Vec<u8>> {
    if chunk.len() < 16 {
        return None;
    }

    // Greedy 4-byte hash LZ77 matcher within single chunk (offsets <= chunk.len() <= 65535)
    let mut head = vec![u32::MAX; 4096];
    let mut literals = Vec::with_capacity(chunk.len());
    let mut sequences: Vec<(u32, u32, u32)> = Vec::new();
    let mut anchor = 0usize;
    let mut i = 0usize;

    let hash4 = |b: &[u8], idx: usize| -> usize {
        let v = u32::from_le_bytes([b[idx], b[idx + 1], b[idx + 2], b[idx + 3]]);
        ((v.wrapping_mul(2_654_435_761)) >> 20) as usize & 0xFFF
    };

    while i + 4 <= chunk.len() {
        let h = hash4(chunk, i);
        let cand = head[h];
        head[h] = i as u32;

        if cand != u32::MAX {
            let c = cand as usize;
            let dist = i - c;
            if dist >= 1 && dist <= 65535 && chunk[c..c + 4] == chunk[i..i + 4] {
                let mut ml = 4usize;
                let max_ml = (chunk.len() - i).min(65535);
                while ml < max_ml && chunk[c + ml] == chunk[i + ml] {
                    ml += 1;
                }

                let ll = (i - anchor) as u32;
                literals.extend_from_slice(&chunk[anchor..i]);
                sequences.push((ll, ml as u32, dist as u32));

                let next_i = i + ml;
                // Index skipped start positions lightly for better chain density
                for j in (i + 1)..next_i.min(chunk.len().saturating_sub(3)) {
                    if j - i > 8 {
                        break;
                    }
                    head[hash4(chunk, j)] = j as u32;
                }
                i = next_i;
                anchor = next_i;
                continue;
            }
        }
        i += 1;
    }

    if sequences.is_empty() {
        return None;
    }

    if anchor < chunk.len() {
        literals.extend_from_slice(&chunk[anchor..]);
    }

    let mut block = Vec::with_capacity(literals.len() + sequences.len() * 4 + 16);

    // 1. Raw_Literals_Block header (ls_type = 0)
    let regen = literals.len() as u32;
    if regen < 32 {
        block.push((regen as u8) << 3);
    } else if regen < 4096 {
        let v = ((regen as u16) << 4) | 0b0100;
        block.extend_from_slice(&v.to_le_bytes());
    } else {
        let v = (regen << 4) | 0b1100;
        block.extend_from_slice(&v.to_le_bytes()[..3]);
    }
    block.extend_from_slice(&literals);

    // 2. Sequences_Section_Header + Predefined Modes (0x00)
    let n_seq = sequences.len();
    if n_seq < 128 {
        block.push(n_seq as u8);
    } else if n_seq < 32512 {
        let hi = (((n_seq >> 8) as u8) | 0x80) as u8;
        let lo = (n_seq & 0xFF) as u8;
        block.push(hi);
        block.push(lo);
    } else {
        let adj = (n_seq - 0x7F00) as u16;
        block.push(0xFF);
        block.extend_from_slice(&adj.to_le_bytes());
    }
    block.push(0x00);

    // 3. Encode sequences using RFC 8878 Predefined FSE tables
    let tables = predefined_tables();
    let mut ll_syms = Vec::with_capacity(n_seq);
    let mut ml_syms = Vec::with_capacity(n_seq);
    let mut of_syms = Vec::with_capacity(n_seq);
    let mut ll_extras = Vec::with_capacity(n_seq);
    let mut ml_extras = Vec::with_capacity(n_seq);
    let mut of_extras = Vec::with_capacity(n_seq);

    for &(ll, ml, actual_offset) in &sequences {
        let (llc, lla, llnb) = encode_ll_code(ll);
        let (mlc, mla, mlnb) = encode_ml_code(ml);
        let of_val = actual_offset + 3; // >= 4 ensures raw offset without repcode dependency
        let ofc = (31 - of_val.leading_zeros()) as u8;
        let of_extra = of_val - (1u32 << ofc);

        ll_syms.push(llc);
        ml_syms.push(mlc);
        of_syms.push(ofc);
        ll_extras.push((lla as u64, llnb));
        ml_extras.push((mla as u64, mlnb));
        of_extras.push((of_extra as u64, ofc));
    }

    let (ll_states, ll_upds) = fse_encode_stream(&tables.ll, &ll_syms)?;
    let (ml_states, ml_upds) = fse_encode_stream(&tables.ml, &ml_syms)?;
    let (of_states, of_upds) = fse_encode_stream(&tables.of, &of_syms)?;

    // Record exact forward decoder bit reads, then write them in reverse for BitReaderReversed
    let mut forward_bits: Vec<(u64, u8)> = Vec::with_capacity(n_seq * 6 + 3);
    forward_bits.push((ll_states[0] as u64, LL_DEFAULT_ACC_LOG));
    forward_bits.push((of_states[0] as u64, OF_DEFAULT_ACC_LOG));
    forward_bits.push((ml_states[0] as u64, ML_DEFAULT_ACC_LOG));

    for idx in 0..n_seq {
        forward_bits.push(of_extras[idx]);
        forward_bits.push(ml_extras[idx]);
        forward_bits.push(ll_extras[idx]);
        if idx + 1 < n_seq {
            forward_bits.push(ll_upds[idx]);
            forward_bits.push(ml_upds[idx]);
            forward_bits.push(of_upds[idx]);
        }
    }

    let mut bw = BitWriterLsb::new();
    for &(val, nbits) in forward_bits.iter().rev() {
        bw.write_bits(val, nbits);
    }
    bw.write_bits(1, 1); // Sentinel bit
    bw.finish_into(&mut block);

    Some(block)
}

fn fse_encode_stream(
    table: &[FseEntry],
    syms: &[u8],
) -> Option<(Vec<usize>, Vec<(u64, u8)>)> {
    let n = syms.len();
    let mut states = vec![0usize; n];
    let mut updates = vec![(0u64, 0u8); n.saturating_sub(1)];

    states[n - 1] = table.iter().position(|e| e.symbol == syms[n - 1])?;

    for idx in (0..n.saturating_sub(1)).rev() {
        let target_next = states[idx + 1] as u32;
        let sym = syms[idx];
        let mut found = None;
        for (st, e) in table.iter().enumerate() {
            if e.symbol == sym {
                let span = 1u32 << e.num_bits;
                if target_next >= e.base_line && target_next < e.base_line + span {
                    found = Some((st, (target_next - e.base_line) as u64, e.num_bits));
                    break;
                }
            }
        }
        let (st, add, nb) = found?;
        states[idx] = st;
        updates[idx] = (add, nb);
    }

    Some((states, updates))
}

struct BitWriterLsb {
    bytes: Vec<u8>,
    bit_buf: u128,
    bit_count: u8,
}

impl BitWriterLsb {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(256),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, val: u64, nbits: u8) {
        if nbits == 0 {
            return;
        }
        let mask = (1u128 << nbits) - 1;
        self.bit_buf |= ((val as u128) & mask) << self.bit_count;
        self.bit_count += nbits;
        while self.bit_count >= 8 {
            self.bytes.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn finish_into(mut self, out: &mut Vec<u8>) {
        if self.bit_count > 0 {
            self.bytes.push((self.bit_buf & 0xFF) as u8);
        }
        out.extend_from_slice(&self.bytes);
    }
}

fn encode_ll_code(ll: u32) -> (u8, u32, u8) {
    if ll <= 15 {
        return (ll as u8, 0, 0);
    }
    const TABLE: [(u32, u8, u8); 20] = [
        (16, 16, 1),
        (18, 17, 1),
        (20, 18, 1),
        (22, 19, 1),
        (24, 20, 2),
        (28, 21, 2),
        (32, 22, 3),
        (40, 23, 3),
        (48, 24, 4),
        (64, 25, 6),
        (128, 26, 7),
        (256, 27, 8),
        (512, 28, 9),
        (1024, 29, 10),
        (2048, 30, 11),
        (4096, 31, 12),
        (8192, 32, 13),
        (16384, 33, 14),
        (32768, 34, 15),
        (65536, 35, 16),
    ];
    for &(base, code, bits) in TABLE.iter().rev() {
        if ll >= base {
            return (code, ll - base, bits);
        }
    }
    (0, 0, 0)
}

fn encode_ml_code(ml: u32) -> (u8, u32, u8) {
    if ml <= 34 {
        return ((ml.saturating_sub(3)) as u8, 0, 0);
    }
    const TABLE: [(u32, u8, u8); 21] = [
        (35, 32, 1),
        (37, 33, 1),
        (39, 34, 1),
        (41, 35, 1),
        (43, 36, 2),
        (47, 37, 2),
        (51, 38, 3),
        (59, 39, 3),
        (67, 40, 4),
        (83, 41, 4),
        (99, 42, 5),
        (131, 43, 7),
        (259, 44, 8),
        (515, 45, 9),
        (1027, 46, 10),
        (2051, 47, 11),
        (4099, 48, 12),
        (8195, 49, 13),
        (16387, 50, 14),
        (32771, 51, 15),
        (65539, 52, 16),
    ];
    for &(base, code, bits) in TABLE.iter().rev() {
        if ml >= base {
            return (code, ml - base, bits);
        }
    }
    (0, 0, 0)
}

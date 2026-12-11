//! Decompressors for packed firmware regions, each bounded by an output cap:
//! LZMA "alone" streams (EDK II LZMA sections), xz and gzip (embedded Linux),
//! Brotli (EDK II Brotli sections), and the x86 BCJ filter EDK II applies
//! before LZMA (`LzmaF86`). EFI 1.1 / Tiano decompression is in `tiano`.

use std::io::{self, Read, Write};

/// A writer that refuses to grow past `cap` bytes.
struct Capped {
    buf: Vec<u8>,
    cap: usize,
}

impl Write for Capped {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len() + data.len() > self.cap {
            return Err(io::Error::other("output cap reached"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Decompress an EDK II Brotli section payload: decoded size (u64 LE) and
/// scratch size (u64 LE), then a Brotli stream that must decode to exactly
/// the declared size.
pub fn decompress_edk2_brotli(data: &[u8], cap: usize) -> Option<Vec<u8>> {
    let size = u64::from_le_bytes(data.get(..8)?.try_into().ok()?);
    if size > cap as u64 {
        return None;
    }
    let mut out = Vec::with_capacity(size as usize);
    brotli_decompressor::Decompressor::new(data.get(16..)?, 4096)
        .take(size + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() as u64 == size).then_some(out)
}

/// Decompress an LZMA "alone" stream (5-byte properties, 8-byte size).
/// Streams whose declared size exceeds `cap`, or that do not decode to it,
/// yield `None`.
pub fn decompress_alone(data: &[u8], cap: usize) -> Option<Vec<u8>> {
    let size = u64::from_le_bytes(data.get(5..13)?.try_into().ok()?);
    // EDK II always records the size; an unknown size (all ones) or a size
    // above the cap is not decoded.
    if size == 0 || size > cap as u64 {
        return None;
    }
    // Properties byte: lc + lp*9 + pb*45 must be < 225.
    if *data.first()? >= 225 {
        return None;
    }
    let mut out = Capped {
        buf: Vec::with_capacity(size as usize),
        cap,
    };
    let opts = lzma_rs::decompress::Options {
        memlimit: Some(cap),
        ..Default::default()
    };
    lzma_rs::lzma_decompress_with_options(&mut io::BufReader::new(data), &mut out, &opts).ok()?;
    (out.buf.len() as u64 == size).then_some(out.buf)
}

/// Decompress an xz stream (bounded by `cap`).
pub fn decompress_xz(data: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Capped {
        buf: Vec::new(),
        cap,
    };
    lzma_rs::xz_decompress(&mut io::BufReader::new(data), &mut out).ok()?;
    (!out.buf.is_empty()).then_some(out.buf)
}

/// Decompress one gzip member (bounded by `cap`), tolerating trailing data.
pub fn decompress_gzip(data: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut d = flate2::read::GzDecoder::new(data);
    let mut out = Vec::new();
    let n = (&mut d).take(cap as u64 + 1).read_to_end(&mut out).ok()?;
    (n > 0 && n <= cap).then_some(out)
}

fn ms_byte(b: u8) -> bool {
    b == 0 || b == 0xff
}

/// The x86 BCJ filter (relative CALL/JMP targets made absolute before
/// compression), reversed. A port of the public-domain xz-utils / LZMA SDK
/// filter with a start position of 0, as EDK II uses it.
pub fn x86_bcj_decode(buf: &mut [u8]) {
    x86_bcj(buf, false);
}

fn x86_bcj(buf: &mut [u8], encode: bool) {
    const ALLOWED: [bool; 8] = [true, true, true, false, true, false, false, false];
    const BIT: [u32; 8] = [0, 1, 2, 2, 3, 3, 3, 3];
    if buf.len() < 5 {
        return;
    }
    let mut prev_mask: u32 = 0;
    let mut prev_pos: u32 = 0u32.wrapping_sub(5);
    let limit = buf.len() - 5;
    let mut i = 0usize;
    while i <= limit {
        let b = buf[i];
        if b != 0xe8 && b != 0xe9 {
            i += 1;
            continue;
        }
        let pos = i as u32;
        let offset = pos.wrapping_sub(prev_pos);
        prev_pos = pos;
        if offset > 5 {
            prev_mask = 0;
        } else {
            for _ in 0..offset {
                prev_mask &= 0x77;
                prev_mask <<= 1;
            }
        }
        let b4 = buf[i + 4];
        if ms_byte(b4) && ALLOWED[((prev_mask >> 1) & 7) as usize] && (prev_mask >> 1) < 0x10 {
            let mut src = u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], b4]);
            let mut dest;
            loop {
                dest = if encode {
                    src.wrapping_add(pos.wrapping_add(5))
                } else {
                    src.wrapping_sub(pos.wrapping_add(5))
                };
                if prev_mask == 0 {
                    break;
                }
                let n = BIT[(prev_mask >> 1) as usize];
                let t = (dest >> (24 - n * 8)) as u8;
                if !ms_byte(t) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - n * 8)) - 1);
            }
            buf[i + 4] = !(((dest >> 24) & 1).wrapping_sub(1)) as u8;
            buf[i + 3] = (dest >> 16) as u8;
            buf[i + 2] = (dest >> 8) as u8;
            buf[i + 1] = dest as u8;
            i += 5;
            prev_mask = 0;
        } else {
            i += 1;
            prev_mask |= 1;
            if ms_byte(b4) {
                prev_mask |= 0x10;
            }
        }
    }
}

#[cfg(test)]
pub fn compress_alone(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzma_rs::lzma_compress_with_options(
        &mut io::BufReader::new(data),
        &mut out,
        &lzma_rs::compress::Options {
            unpacked_size: lzma_rs::compress::UnpackedSize::WriteToHeader(Some(data.len() as u64)),
        },
    )
    .expect("lzma compress");
    out
}

#[cfg(test)]
pub fn x86_bcj_encode(buf: &mut [u8]) {
    x86_bcj(buf, true);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzma_alone_round_trip_and_cap() {
        let data: Vec<u8> = (0..20_000u32)
            .flat_map(|i| (i % 251).to_le_bytes())
            .collect();
        let packed = compress_alone(&data);
        assert_eq!(
            decompress_alone(&packed, 1 << 20).as_deref(),
            Some(&data[..])
        );
        // Declared size above the cap: not decoded.
        assert!(decompress_alone(&packed, 1000).is_none());
        // Garbage.
        assert!(decompress_alone(&[0xff; 64], 1 << 20).is_none());
    }

    #[test]
    fn x86_bcj_round_trips_calls() {
        let mut code = Vec::new();
        for i in 0..400u32 {
            code.push(0xe8);
            code.extend((i * 37).to_le_bytes());
            code.extend([0x90, 0x48, 0x89, 0xc3]);
            code.push(0xe9);
            code.extend((0u32.wrapping_sub(i * 11)).to_le_bytes());
        }
        let orig = code.clone();
        x86_bcj_encode(&mut code);
        assert_ne!(code, orig);
        x86_bcj_decode(&mut code);
        assert_eq!(code, orig);
    }

    #[test]
    fn gzip_and_xz_are_capped() {
        use flate2::write::GzEncoder;
        let data = vec![7u8; 100_000];
        let mut e = GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(&data).unwrap();
        let gz = e.finish().unwrap();
        assert_eq!(decompress_gzip(&gz, 200_000).as_deref(), Some(&data[..]));
        assert!(decompress_gzip(&gz, 50_000).is_none());
        let mut xz = Vec::new();
        lzma_rs::xz_compress(&mut io::BufReader::new(&data[..]), &mut xz).unwrap();
        assert_eq!(decompress_xz(&xz, 200_000).as_deref(), Some(&data[..]));
        assert!(decompress_xz(&xz, 50_000).is_none());
    }
}

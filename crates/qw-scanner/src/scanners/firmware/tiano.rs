//! EFI 1.1 and Tiano decompression (UEFI specification, "Compression
//! Algorithm Specification"): LZ77 with a 3-byte minimum match, coded with
//! three canonical Huffman sets per block (characters and lengths, the code
//! lengths of that set, and match positions). The two variants differ only
//! in how many bits carry the size of the position set: 4 for EFI 1.1, 5
//! for Tiano.
//!
//! Stream: `CompSize` u32 LE, `OrigSize` u32 LE, then `CompSize` bytes read
//! most significant bit first. Bits past the end read as zero, as in the
//! reference decoder; a stream that needs more than a few bytes of them is
//! rejected, which is how a wrong variant guess fails.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Efi,
    Tiano,
}

/// Characters 0..=255, then match lengths 3..=256.
const NC: usize = 0xff + 256 + 2 - 3;
const CBIT: u32 = 9;
/// Code lengths 0..=16 plus three run-length codes.
const NT: usize = 16 + 3;
const TBIT: u32 = 5;
/// Largest position set (5-bit count).
const NPT: usize = (1 << 5) - 1;
/// Bits of slack past the end of the stream before it counts as overrun.
const SLACK_BITS: u64 = 64;

struct Bits<'a> {
    src: &'a [u8],
    pos: u64,
}

impl Bits<'_> {
    /// The next `n` (<= 32) bits, most significant first, zero past the end.
    fn peek(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let byte = (self.pos / 8) as usize;
        let mut w: u64 = 0;
        for i in 0..5 {
            w = (w << 8) | u64::from(self.src.get(byte + i).copied().unwrap_or(0));
        }
        let shift = 40 - (self.pos % 8) as u32 - n;
        ((w >> shift) & ((1u64 << n) - 1)) as u32
    }

    fn skip(&mut self, n: u32) {
        self.pos += u64::from(n);
    }

    fn get(&mut self, n: u32) -> u32 {
        let v = self.peek(n);
        self.skip(n);
        v
    }

    fn overrun(&self) -> bool {
        self.pos > self.src.len() as u64 * 8 + SLACK_BITS
    }
}

/// A canonical Huffman code: shorter codes first, and within a length,
/// lower symbols first. `Single` is the degenerate one-symbol set, which
/// costs no bits. Codes are short-lived locals in the decoding loop, so
/// the canonical tables stay inline rather than boxed.
#[allow(clippy::large_enum_variant)]
enum Code {
    Single(u16),
    Canon {
        first: [u32; 17],
        count: [u32; 17],
        offset: [usize; 17],
        symbols: Vec<u16>,
    },
}

impl Code {
    fn build(lens: &[u8]) -> Option<Code> {
        let mut count = [0u32; 17];
        for &l in lens {
            if l > 16 {
                return None;
            }
            count[l as usize] += 1;
        }
        // The code must fill the 16-bit space exactly.
        let space: u32 = (1..=16).map(|l| count[l] << (16 - l)).sum();
        if space != 1 << 16 {
            return None;
        }
        let mut first = [0u32; 17];
        let mut offset = [0usize; 17];
        let mut code = 0u32;
        let mut idx = 0usize;
        for l in 1..=16 {
            code = (code + if l > 1 { count[l - 1] } else { 0 }) << u32::from(l > 1);
            first[l] = code;
            offset[l] = idx;
            idx += count[l] as usize;
        }
        let mut symbols = vec![0u16; idx];
        let mut next = offset;
        for (s, &l) in lens.iter().enumerate() {
            if l > 0 {
                symbols[next[l as usize]] = s as u16;
                next[l as usize] += 1;
            }
        }
        count[0] = 0;
        Some(Code::Canon {
            first,
            count,
            offset,
            symbols,
        })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Option<u16> {
        match self {
            Code::Single(s) => Some(*s),
            Code::Canon {
                first,
                count,
                offset,
                symbols,
            } => {
                let w = bits.peek(16);
                for l in 1..=16u32 {
                    let c = w >> (16 - l);
                    let d = c.wrapping_sub(first[l as usize]);
                    if d < count[l as usize] {
                        bits.skip(l);
                        return symbols.get(offset[l as usize] + d as usize).copied();
                    }
                }
                None
            }
        }
    }
}

/// Code lengths of the length-coding set (`special` = index after which a
/// 2-bit run of zeros follows) or of the position set.
fn read_pt(bits: &mut Bits<'_>, nn: usize, nbit: u32, special: Option<usize>) -> Option<Code> {
    let number = bits.get(nbit) as usize;
    if number == 0 {
        let c = bits.get(nbit) as u16;
        return (usize::from(c) < nn).then_some(Code::Single(c));
    }
    let mut lens = [0u8; NPT];
    let mut i = 0;
    while i < number && i < NPT {
        let mut c = bits.peek(3);
        if c == 7 {
            // Lengths of 7 and up: unary continuation after `111`.
            let w = bits.peek(32);
            let mut mask = 1u32 << (32 - 1 - 3);
            while mask != 0 && w & mask != 0 {
                mask >>= 1;
                c += 1;
            }
            if c > 16 {
                return None;
            }
        }
        bits.skip(if c < 7 { 3 } else { c - 3 });
        lens[i] = c as u8;
        i += 1;
        if Some(i) == special {
            let zeros = bits.get(2) as usize;
            for _ in 0..zeros {
                if i >= NPT {
                    break;
                }
                lens[i] = 0;
                i += 1;
            }
        }
    }
    Code::build(&lens[..nn])
}

/// Code lengths of the character/length set, themselves coded with `t`.
fn read_c(bits: &mut Bits<'_>, t: &Code) -> Option<Code> {
    let number = bits.get(CBIT) as usize;
    if number == 0 {
        let c = bits.get(CBIT) as u16;
        return (usize::from(c) < NC).then_some(Code::Single(c));
    }
    let mut lens = [0u8; NC];
    let mut i = 0;
    while i < number && i < NC {
        let c = t.decode(bits)?;
        if c <= 2 {
            let run = match c {
                0 => 1,
                1 => bits.get(4) as usize + 3,
                _ => bits.get(CBIT) as usize + 20,
            };
            for _ in 0..run {
                if i >= NC {
                    break;
                }
                lens[i] = 0;
                i += 1;
            }
        } else {
            lens[i] = (c - 2) as u8;
            i += 1;
        }
    }
    Code::build(&lens)
}

/// `(compressed size, original size)` from a stream header, when the
/// compressed data fits in `src`.
pub fn header(src: &[u8]) -> Option<(usize, usize)> {
    let comp = u32::from_le_bytes(src.get(..4)?.try_into().ok()?) as usize;
    let orig = u32::from_le_bytes(src.get(4..8)?.try_into().ok()?) as usize;
    (comp.checked_add(8)? <= src.len()).then_some((comp, orig))
}

/// Decompress one stream; `None` when it is not a valid stream of this
/// variant or would exceed `cap` bytes.
pub fn decompress(src: &[u8], variant: Variant, cap: usize) -> Option<Vec<u8>> {
    run(src, variant, cap).map(|(d, _)| d)
}

/// Decompress, also returning whether the stream ended where its header
/// says (the last code within the final two bytes).
fn run(src: &[u8], variant: Variant, cap: usize) -> Option<(Vec<u8>, bool)> {
    let (comp, orig) = header(src)?;
    if orig > cap {
        return None;
    }
    let pbit = match variant {
        Variant::Efi => 4,
        Variant::Tiano => 5,
    };
    let mut bits = Bits {
        src: &src[8..8 + comp],
        pos: 0,
    };
    let mut out: Vec<u8> = Vec::with_capacity(orig);
    let mut block: u16 = 0;
    let mut codes: Option<(Code, Code)> = None;
    while out.len() < orig {
        if block == 0 {
            block = bits.get(16) as u16;
            let t = read_pt(&mut bits, NT, TBIT, Some(3))?;
            let c = read_c(&mut bits, &t)?;
            let p = read_pt(&mut bits, NPT, pbit, None)?;
            codes = Some((c, p));
        }
        block = block.wrapping_sub(1);
        let (c, p) = codes.as_ref()?;
        let sym = c.decode(&mut bits)?;
        if sym < 256 {
            out.push(sym as u8);
        } else {
            let len = usize::from(sym) - 253;
            let slot = u32::from(p.decode(&mut bits)?);
            let dist = if slot > 1 {
                (1usize << (slot - 1)) + bits.get(slot - 1) as usize
            } else {
                slot as usize
            };
            let from = out.len().checked_sub(dist + 1)?;
            for k in 0..len {
                if out.len() >= orig {
                    break;
                }
                out.push(out[from + k]);
            }
        }
        if bits.overrun() {
            return None;
        }
    }
    let end = comp as u64 * 8;
    Some((out, bits.pos <= end && bits.pos + 16 > end))
}

/// Decompress a stream of unknown variant (EFI_SECTION_COMPRESSION does not
/// say which). Both variants often decode without error, so the result is
/// chosen by evidence: output that parses as a chain of EFI sections (what a
/// compression section holds), then a stream that ends where its header
/// says. On a tie, EFI 1.1 (the variant the section type names).
pub fn decompress_any(src: &[u8], cap: usize) -> Option<(Variant, Vec<u8>)> {
    let mut best: Option<((bool, bool), Variant, Vec<u8>)> = None;
    for v in [Variant::Efi, Variant::Tiano] {
        if let Some((d, tight)) = run(src, v, cap) {
            let score = (super::efi::is_section_chain(&d), tight);
            if best.as_ref().is_none_or(|(b, _, _)| score > *b) {
                best = Some((score, v, d));
            }
        }
    }
    best.map(|(_, v, d)| (v, d))
}

/// A valid literal-only stream (every byte coded with an 8-bit code), for
/// tests that need compressed fixtures built at run time.
#[cfg(test)]
pub(crate) fn literal_stream(data: &[u8], variant: Variant) -> Vec<u8> {
    struct W(Vec<u8>, u64);
    impl W {
        fn put(&mut self, n: u32, v: u32) {
            for i in (0..n).rev() {
                if self.1.is_multiple_of(8) {
                    self.0.push(0);
                }
                if (v >> i) & 1 == 1 {
                    *self.0.last_mut().unwrap() |= 0x80 >> (self.1 % 8);
                }
                self.1 += 1;
            }
        }
    }
    let pbit = if variant == Variant::Efi { 4 } else { 5 };
    let mut w = W(Vec::new(), 0);
    for block in data.chunks(0xffff) {
        w.put(16, block.len() as u32);
        // Length-coding set: the single symbol 10 (code length 8).
        w.put(TBIT, 0);
        w.put(TBIT, 10);
        // 256 characters of length 8, so each byte codes as itself.
        w.put(CBIT, 256);
        // Position set: a single unused symbol.
        w.put(pbit, 0);
        w.put(pbit, 0);
        for &b in block {
            w.put(8, u32::from(b));
        }
    }
    let mut out = (w.0.len() as u32).to_le_bytes().to_vec();
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(w.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Produced by the EDK II reference compressors (BaseTools EfiCompress /
    // TianoCompress) from TEXT below.
    const TEXT: &[u8] = b"QuantaWatch firmware test: the quick brown fox jumps over the lazy dog. \
the quick brown fox jumps over the lazy dog. 0123456789 0123456789 0123456789";

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn reference_streams_decompress() {
        let efi = hex(include_str!("testdata/text.efi.hex"));
        let tiano = hex(include_str!("testdata/text.tiano.hex"));
        assert_eq!(decompress(&efi, Variant::Efi, 1 << 20).unwrap(), TEXT);
        assert_eq!(decompress(&tiano, Variant::Tiano, 1 << 20).unwrap(), TEXT);
        assert_eq!(decompress_any(&efi, 1 << 20).unwrap().0, Variant::Efi);
        assert_eq!(decompress_any(&tiano, 1 << 20).unwrap().0, Variant::Tiano);
        // Over the cap.
        assert!(decompress(&tiano, Variant::Tiano, TEXT.len() - 1).is_none());
    }

    #[test]
    fn truncated_and_garbage_streams_are_rejected() {
        let tiano = hex(include_str!("testdata/text.tiano.hex"));
        assert!(decompress(&tiano[..tiano.len() - 1], Variant::Tiano, 1 << 20).is_none());
        let mut junk = vec![0x20, 0, 0, 0, 0x00, 0x10, 0, 0];
        junk.extend((0..32u8).map(|i| i.wrapping_mul(37) ^ 0x5a));
        assert!(decompress_any(&junk, 1 << 20).is_none());
        assert!(header(&[1, 2, 3]).is_none());
    }

    #[test]
    fn variant_is_chosen_by_the_section_chain() {
        // A RAW section (type 0x19) and a USER_INTERFACE section (0x15).
        let mut chain = vec![12, 0, 0, 0x19];
        chain.extend(b"payload!");
        chain.extend([10, 0, 0, 0x15, b'D', 0, b'x', 0, 0, 0]);
        for v in [Variant::Efi, Variant::Tiano] {
            let s = literal_stream(&chain, v);
            assert_eq!(decompress(&s, v, 1 << 16).unwrap(), chain);
            assert_eq!(decompress_any(&s, 1 << 16).unwrap(), (v, chain.clone()));
        }
        // Several blocks.
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let s = literal_stream(&big, Variant::Tiano);
        assert_eq!(decompress(&s, Variant::Tiano, 1 << 20).unwrap(), big);
    }

    #[test]
    fn canonical_codes_must_fill_the_space() {
        assert!(Code::build(&[1, 1]).is_some());
        assert!(Code::build(&[1, 2]).is_none());
        assert!(Code::build(&[1, 1, 1]).is_none());
        assert!(Code::build(&[17, 1]).is_none());
    }
}

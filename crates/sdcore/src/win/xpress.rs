use anyhow::{bail, Result};

struct BitStream<'a> {
    data: &'a [u8],
    pos: usize,
    mask: u32,
    bits: u32,
}

impl<'a> BitStream<'a> {
    fn new(data: &'a [u8], pos: usize) -> BitStream<'a> {
        let mut s = BitStream { data, pos, mask: 0, bits: 0 };
        let a = s.read16() as u32;
        let b = s.read16() as u32;
        s.mask = (a << 16) | b;
        s.bits = 0;
        s
    }
    fn read16(&mut self) -> u16 {
        if self.pos + 2 <= self.data.len() {
            let v = u16::from_le_bytes([self.data[self.pos], self.data[self.pos + 1]]);
            self.pos += 2;
            v
        } else {
            self.pos = self.data.len();
            0
        }
    }
    fn read8(&mut self) -> u8 {
        if self.pos < self.data.len() {
            let v = self.data[self.pos];
            self.pos += 1;
            v
        } else {
            0
        }
    }
    fn lookup(&self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        self.mask >> (32 - n)
    }
    fn skip(&mut self, n: u32) {
        self.mask = self.mask.wrapping_shl(n);
        self.bits += n;
        if self.bits >= 16 {
            self.bits -= 16;
            let w = self.read16() as u32;
            self.mask |= w << self.bits;
        }
    }
    fn exhausted(&self) -> bool {
        self.pos >= self.data.len() && self.mask == 0
    }
}

fn build_decode_table(table_bytes: &[u8]) -> Vec<u16> {
    let mut lengths = [0u8; 512];
    for i in 0..256 {
        let b = table_bytes[i];
        lengths[i * 2] = b & 0x0F;
        lengths[i * 2 + 1] = b >> 4;
    }
    let mut decode = vec![0u16; 1 << 15];
    let mut code: u32 = 0;
    for bit_len in 1..=15u32 {
        for (sym, len) in lengths.iter().enumerate() {
            if *len as u32 != bit_len {
                continue;
            }
            let shift = 15 - bit_len;
            let start = (code << shift) as usize;
            let end = start + (1usize << shift);
            if end <= decode.len() {
                for e in decode[start..end].iter_mut() {
                    *e = sym as u16;
                }
            }
            code += 1;
        }
        code <<= 1;
    }
    decode
}

fn symbol_bit_len(table_bytes: &[u8], sym: u16) -> u32 {
    let i = sym as usize;
    let b = table_bytes[i / 2];
    if i % 2 == 0 {
        (b & 0x0F) as u32
    } else {
        (b >> 4) as u32
    }
}

pub fn decompress_huffman(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    if input.len() < 256 {
        bail!("xpress huffman input too small");
    }
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut pos = 0usize;
    let mut guard = 0u32;
    while pos + 256 <= input.len() && out.len() < expected {
        guard += 1;
        if guard > 4096 {
            break;
        }
        let table_bytes = &input[pos..pos + 256];
        let decode = build_decode_table(table_bytes);
        let mut bs = BitStream::new(input, pos + 256);
        let chunk_end = (out.len() + 65536).min(expected);
        while out.len() < chunk_end {
            let idx = bs.lookup(15) as usize;
            let sym = decode[idx];
            let len = symbol_bit_len(table_bytes, sym);
            if len == 0 {
                return Ok(out);
            }
            bs.skip(len);
            if sym < 256 {
                out.push(sym as u8);
                continue;
            }
            let s = sym - 256;
            let mut length = (s & 15) as usize;
            let obc = (s >> 4) as u32;
            let offset = (1u32 << obc) as usize + bs.lookup(obc) as usize;
            bs.skip(obc);
            if length == 15 {
                let b = bs.read8() as usize;
                length = b + 15;
                if b == 255 {
                    let w = bs.read16() as usize;
                    if w == 0 {
                        break;
                    }
                    length = w;
                    if length < 15 + 7 {
                        break;
                    }
                    length -= 15 + 7;
                    length += 15;
                }
            }
            length += 3;
            if offset == 0 || offset > out.len() {
                return Ok(out);
            }
            for _ in 0..length {
                let b = out[out.len() - offset];
                out.push(b);
                if out.len() >= expected {
                    break;
                }
            }
            if bs.exhausted() && bs.pos >= input.len() {
                break;
            }
        }
        pos = bs.pos;
        if pos <= 256 {
            break;
        }
    }
    Ok(out)
}

pub fn decompress_plain(input: &[u8], expected_hint: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_hint.max(input.len() * 2));
    let mut i = 0usize;
    let mut nibble_index = 0usize;
    let mut flags: u32 = 0;
    let mut flag_count = 0u32;
    while i < input.len() {
        if flag_count == 0 {
            if i + 4 > input.len() {
                break;
            }
            flags = u32::from_le_bytes([input[i], input[i + 1], input[i + 2], input[i + 3]]);
            i += 4;
            flag_count = 32;
        }
        flag_count -= 1;
        if flags & 0x8000_0000 == 0 {
            if i >= input.len() {
                break;
            }
            out.push(input[i]);
            i += 1;
        } else {
            if i + 2 > input.len() {
                break;
            }
            let ol = u16::from_le_bytes([input[i], input[i + 1]]) as usize;
            i += 2;
            let offset = (ol >> 3) + 1;
            let mut length = ol & 7;
            if length == 7 {
                if nibble_index == 0 {
                    if i >= input.len() {
                        break;
                    }
                    nibble_index = i;
                    length = (input[i] & 0x0F) as usize;
                    i += 1;
                } else {
                    length = (input[nibble_index] >> 4) as usize;
                    nibble_index = 0;
                }
                if length == 15 {
                    if i >= input.len() {
                        break;
                    }
                    length = input[i] as usize;
                    i += 1;
                    if length == 255 {
                        if i + 2 > input.len() {
                            break;
                        }
                        length = u16::from_le_bytes([input[i], input[i + 1]]) as usize;
                        i += 2;
                        if length == 0 {
                            if i + 4 > input.len() {
                                break;
                            }
                            length = u32::from_le_bytes([
                                input[i],
                                input[i + 1],
                                input[i + 2],
                                input[i + 3],
                            ]) as usize;
                            i += 4;
                        }
                        if length < 15 + 7 {
                            break;
                        }
                        length -= 15 + 7;
                    }
                    length += 15;
                }
                length += 7;
            }
            length += 3;
            if offset > out.len() {
                break;
            }
            for _ in 0..length {
                let b = out[out.len() - offset];
                out.push(b);
            }
        }
        flags <<= 1;
    }
    Ok(out)
}

pub fn decompress_mam(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 8 || &data[0..3] != b"MAM" {
        bail!("not a MAM compressed file");
    }
    let algo = data[3] & 0x0F;
    let expected = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    if expected > 256 << 20 {
        bail!("MAM declared size unreasonable");
    }
    let body = &data[8..];
    match algo {
        4 => decompress_huffman(body, expected),
        3 => decompress_plain(body, expected),
        other => bail!("unsupported MAM compression algorithm {other}"),
    }
}

pub fn maybe_decompress(data: &[u8]) -> Vec<u8> {
    if data.len() > 8 && &data[0..3] == b"MAM" {
        if let Ok(d) = decompress_mam(data) {
            return d;
        }
    }
    data.to_vec()
}

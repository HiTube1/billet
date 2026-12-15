#![forbid(unsafe_code)]

//! Pure-`std` PNG decoder (8-bit Grayscale/RGB/Palette/GrayAlpha/RGBA, RFC 1950/1951),
//! area-averaging downscaler, and spec-compliant PNG encoder (for multi-frame `.ico`
//! and FreeDesktop 256x256 MIME icons).

#[derive(Clone)]
pub struct RgbaImage {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>, // width * height * 4 (RGBA)
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, String> {
        while self.bit_cnt < n {
            let b = *self
                .data
                .get(self.byte_pos)
                .ok_or_else(|| "unexpected EOF in DEFLATE stream".to_string())?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let mask = if n == 32 { u32::MAX } else { (1u32 << n) - 1 };
        let val = self.bit_buf & mask;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_u16_le_aligned(&mut self) -> Result<u16, String> {
        self.align_byte();
        let lo = self.read_bits(8)?;
        let hi = self.read_bits(8)?;
        u16::try_from(lo | (hi << 8)).map_err(|_| "u16 overflow".to_string())
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, String> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize >= 16 {
                return Err("huffman code length > 15".to_string());
            }
            if len > 0 {
                if let Some(c) = counts.get_mut(len as usize) {
                    *c = c.checked_add(1).ok_or("huffman count overflow")?;
                }
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            if let Some(off) = offsets.get_mut(bits) {
                *off = total;
            }
            if let Some(&c) = counts.get(bits) {
                total = total.checked_add(c).ok_or("huffman total overflow")?;
            }
        }
        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let off_slot = offsets
                    .get_mut(len as usize)
                    .ok_or("huffman offset out of range")?;
                let idx = usize::from(*off_slot);
                *off_slot = off_slot.checked_add(1).ok_or("huffman offset overflow")?;
                if let Some(slot) = symbols.get_mut(idx) {
                    *slot = u16::try_from(sym).map_err(|_| "symbol overflow")?;
                }
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            let bit = i32::try_from(br.read_bits(1)?).map_err(|_| "bit overflow")?;
            code |= bit;
            let count = i32::from(*self.counts.get(len).unwrap_or(&0));
            if code - count < first {
                let sym_idx = usize::try_from(index + (code - first))
                    .map_err(|_| "negative huffman index")?;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| "huffman symbol out of bounds".to_string());
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid huffman code in DEFLATE stream".to_string())
    }
}

fn inflate_raw(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];

    let mut br = BitReader::new(data);
    let mut out = Vec::new();

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_u16_le_aligned()?;
                let nlen = br.read_u16_le_aligned()?;
                if len != !nlen {
                    return Err("DEFLATE stored block length mismatch".to_string());
                }
                let n = usize::from(len);
                if out.len().saturating_add(n) > max_out {
                    return Err("DEFLATE output exceeds cap".to_string());
                }
                for _ in 0..n {
                    let b = u8::try_from(br.read_bits(8)?).map_err(|_| "byte overflow")?;
                    out.push(b);
                }
            }
            1 | 2 => {
                let (lit_tbl, dist_tbl) = if btype == 1 {
                    let mut lit_lens = [0u8; 288];
                    for slot in lit_lens.iter_mut().take(144) {
                        *slot = 8;
                    }
                    for slot in lit_lens.iter_mut().skip(144).take(112) {
                        *slot = 9;
                    }
                    for slot in lit_lens.iter_mut().skip(256).take(24) {
                        *slot = 7;
                    }
                    for slot in lit_lens.iter_mut().skip(280).take(8) {
                        *slot = 8;
                    }
                    let dist_lens = [5u8; 32];
                    (
                        HuffTable::from_lengths(&lit_lens)?,
                        HuffTable::from_lengths(&dist_lens)?,
                    )
                } else {
                    let hlit = (br.read_bits(5)? as usize) + 257;
                    let hdist = (br.read_bits(5)? as usize) + 1;
                    let hclen = (br.read_bits(4)? as usize) + 4;
                    if hlit > 286 || hdist > 32 {
                        return Err("invalid dynamic huffman header".to_string());
                    }
                    let mut cl_lens = [0u8; 19];
                    for &ord in CL_ORDER.iter().take(hclen) {
                        if let Some(slot) = cl_lens.get_mut(ord) {
                            *slot = u8::try_from(br.read_bits(3)?).map_err(|_| "cl overflow")?;
                        }
                    }
                    let cl_tbl = HuffTable::from_lengths(&cl_lens)?;
                    let total = hlit + hdist;
                    let mut lengths = Vec::with_capacity(total);
                    while lengths.len() < total {
                        let sym = cl_tbl.decode(&mut br)?;
                        match sym {
                            0..=15 => {
                                lengths.push(u8::try_from(sym).map_err(|_| "len overflow")?);
                            }
                            16 => {
                                let prev = *lengths
                                    .last()
                                    .ok_or("DEFLATE repeat with no previous length")?;
                                let rep = (br.read_bits(2)? as usize) + 3;
                                for _ in 0..rep {
                                    lengths.push(prev);
                                }
                            }
                            17 => {
                                let rep = (br.read_bits(3)? as usize) + 3;
                                lengths.resize(lengths.len().saturating_add(rep), 0);
                            }
                            18 => {
                                let rep = (br.read_bits(7)? as usize) + 11;
                                lengths.resize(lengths.len().saturating_add(rep), 0);
                            }
                            _ => return Err("invalid code-length symbol".to_string()),
                        }
                    }
                    if lengths.len() != total {
                        return Err("DEFLATE code lengths overrun".to_string());
                    }
                    let lit_slice = lengths.get(0..hlit).ok_or("hlit slice OOB")?;
                    let dist_slice = lengths.get(hlit..total).ok_or("hdist slice OOB")?;
                    (
                        HuffTable::from_lengths(lit_slice)?,
                        HuffTable::from_lengths(dist_slice)?,
                    )
                };

                loop {
                    let sym = lit_tbl.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= max_out {
                            return Err("DEFLATE output exceeds cap".to_string());
                        }
                        out.push(u8::try_from(sym).map_err(|_| "literal overflow")?);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = usize::from(sym - 257);
                        let base = usize::from(*LEN_BASE.get(lidx).ok_or("bad length code")?);
                        let extra = *LEN_EXTRA.get(lidx).ok_or("bad length extra")?;
                        let len = base + (br.read_bits(extra)? as usize);

                        let dsym = usize::from(dist_tbl.decode(&mut br)?);
                        if dsym >= 30 {
                            return Err("reserved distance symbol >= 30".to_string());
                        }
                        let dbase = usize::from(*DIST_BASE.get(dsym).ok_or("bad dist code")?);
                        let dextra = *DIST_EXTRA.get(dsym).ok_or("bad dist extra")?;
                        let dist = dbase + (br.read_bits(dextra)? as usize);

                        if dist == 0 || dist > out.len() {
                            return Err("DEFLATE distance out of range".to_string());
                        }
                        if out.len().saturating_add(len) > max_out {
                            return Err("DEFLATE output exceeds cap".to_string());
                        }
                        for _ in 0..len {
                            let idx = out.len() - dist;
                            let b = *out.get(idx).ok_or("backref OOB")?;
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err("invalid DEFLATE block type 3".to_string()),
        }
        if bfinal == 1 {
            break;
        }
    }
    Ok(out)
}

fn inflate_zlib(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if data.len() < 6 {
        return Err("zlib stream too short".to_string());
    }
    let cmf = data[0];
    let flg = data[1];
    if (cmf & 0x0F) != 8 {
        return Err("unsupported zlib compression method".to_string());
    }
    if ((u16::from(cmf) * 256 + u16::from(flg)) % 31) != 0 {
        return Err("invalid zlib header checksum".to_string());
    }
    let has_dict = (flg & 0x20) != 0;
    let start = if has_dict { 6 } else { 2 };
    let payload = data.get(start..data.len() - 4).ok_or("zlib slice OOB")?;
    let adler_bytes = data.get(data.len() - 4..).ok_or("zlib adler OOB")?;
    let expected_adler = u32::from_be_bytes([
        adler_bytes[0],
        adler_bytes[1],
        adler_bytes[2],
        adler_bytes[3],
    ]);
    let out = inflate_raw(payload, max_out)?;
    let actual_adler = adler32(&out);
    if actual_adler != expected_adler {
        return Err(format!(
            "zlib Adler-32 mismatch: expected {expected_adler:#010x}, got {actual_adler:#010x}"
        ));
    }
    Ok(out)
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let ai = i32::from(a);
    let bi = i32::from(b);
    let ci = i32::from(c);
    let p = ai + bi - ci;
    let pa = (p - ai).abs();
    let pb = (p - bi).abs();
    let pc = (p - ci).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

pub fn decode_png(bytes: &[u8]) -> Result<RgbaImage, String> {
    if bytes.len() < 33 || &bytes[0..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("invalid PNG signature".to_string());
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();
    let mut saw_ihdr = false;

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let ctype = bytes.get(pos + 4..pos + 8).ok_or("chunk type OOB")?;
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len).ok_or("chunk length overflow")?;
        if data_end + 4 > bytes.len() {
            return Err("truncated PNG chunk".to_string());
        }
        let cdata = bytes.get(data_start..data_end).ok_or("chunk data OOB")?;
        let crc_bytes = bytes.get(data_end..data_end + 4).ok_or("chunk CRC OOB")?;
        let expected_crc =
            u32::from_be_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
        let type_and_data = bytes.get(pos + 4..data_end).ok_or("chunk CRC slice OOB")?;
        let actual_crc = crc32_ieee(type_and_data);
        if actual_crc != expected_crc {
            return Err(format!(
                "PNG chunk CRC-32 mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
            ));
        }
        match ctype {
            b"IHDR" => {
                if cdata.len() != 13 {
                    return Err("invalid IHDR length".to_string());
                }
                width = u32::from_be_bytes([cdata[0], cdata[1], cdata[2], cdata[3]]);
                height = u32::from_be_bytes([cdata[4], cdata[5], cdata[6], cdata[7]]);
                bit_depth = cdata[8];
                color_type = cdata[9];
                let interlace = cdata[12];
                let ok_depth = match color_type {
                    0 | 3 => matches!(bit_depth, 1 | 2 | 4 | 8),
                    2 | 4 | 6 => bit_depth == 8,
                    _ => false,
                };
                if !ok_depth || interlace != 0 {
                    return Err(format!(
                        "unsupported PNG color_type={color_type} bit_depth={bit_depth} interlace={interlace}"
                    ));
                }
                saw_ihdr = true;
            }
            b"PLTE" => {
                for chunk in cdata.as_chunks::<3>().0 {
                    palette.push([chunk[0], chunk[1], chunk[2]]);
                }
            }
            b"tRNS" => {
                trns.extend_from_slice(cdata);
            }
            b"IDAT" => {
                idat.extend_from_slice(cdata);
            }
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }

    if !saw_ihdr || width == 0 || height == 0 || width > 4096 || height > 4096 {
        return Err(format!("invalid PNG dimensions {width}x{height}"));
    }

    let channels: usize = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return Err(format!("unsupported PNG color_type={color_type}")),
    };
    let bits_per_pixel = channels * usize::from(bit_depth);
    let bpp = bits_per_pixel.div_ceil(8).max(1);
    let stride = (width as usize)
        .checked_mul(bits_per_pixel)
        .ok_or("PNG stride overflow")?
        .div_ceil(8);
    let expected_raw = (height as usize)
        .checked_mul(stride + 1)
        .ok_or("PNG raw size overflow")?;
    let raw = inflate_zlib(&idat, expected_raw)?;
    if raw.len() < expected_raw {
        return Err("decompressed PNG data shorter than expected".to_string());
    }

    let mut prev_row = vec![0u8; stride];
    let mut cur_row = vec![0u8; stride];
    let mut pixels = Vec::with_capacity((width as usize) * (height as usize) * 4);

    for y in 0..(height as usize) {
        let row_start = y * (stride + 1);
        let filter = *raw.get(row_start).ok_or("row filter OOB")?;
        let scan = raw
            .get(row_start + 1..row_start + 1 + stride)
            .ok_or("scanline OOB")?;
        for i in 0..stride {
            let x = scan[i];
            let a = if i >= bpp { cur_row[i - bpp] } else { 0 };
            let b = prev_row[i];
            let c = if i >= bpp { prev_row[i - bpp] } else { 0 };
            cur_row[i] = match filter {
                0 => x,
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add(u8::try_from((u16::from(a) + u16::from(b)) / 2).unwrap_or(0)),
                4 => x.wrapping_add(paeth_predictor(a, b, c)),
                _ => return Err(format!("unknown PNG filter {filter}")),
            };
        }
        match color_type {
            0 => {
                if bit_depth == 8 {
                    for &g in &cur_row {
                        pixels.extend_from_slice(&[g, g, g, 255]);
                    }
                } else {
                    let mask = (1u8 << bit_depth) - 1;
                    let scale = 255u8 / mask;
                    let per_byte = 8 / usize::from(bit_depth);
                    for x in 0..(width as usize) {
                        let byte = cur_row[x / per_byte];
                        let shift = 8 - usize::from(bit_depth) * (1 + (x % per_byte));
                        let g = ((byte >> shift) & mask) * scale;
                        pixels.extend_from_slice(&[g, g, g, 255]);
                    }
                }
            }
            2 => {
                for px in cur_row.as_chunks::<3>().0 {
                    pixels.extend_from_slice(&[px[0], px[1], px[2], 255]);
                }
            }
            3 => {
                if bit_depth == 8 {
                    for &idx in &cur_row {
                        let rgb = palette.get(usize::from(idx)).copied().unwrap_or([0, 0, 0]);
                        let a = trns.get(usize::from(idx)).copied().unwrap_or(255);
                        pixels.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                    }
                } else {
                    let mask = (1u8 << bit_depth) - 1;
                    let per_byte = 8 / usize::from(bit_depth);
                    for x in 0..(width as usize) {
                        let byte = cur_row[x / per_byte];
                        let shift = 8 - usize::from(bit_depth) * (1 + (x % per_byte));
                        let idx = usize::from((byte >> shift) & mask);
                        let rgb = palette.get(idx).copied().unwrap_or([0, 0, 0]);
                        let a = trns.get(idx).copied().unwrap_or(255);
                        pixels.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                    }
                }
            }
            4 => {
                for px in cur_row.as_chunks::<2>().0 {
                    pixels.extend_from_slice(&[px[0], px[0], px[0], px[1]]);
                }
            }
            6 => {
                pixels.extend_from_slice(&cur_row);
            }
            _ => return Err("unsupported color type".to_string()),
        }
        prev_row.copy_from_slice(&cur_row);
    }

    Ok(RgbaImage {
        width,
        height,
        pixels,
    })
}

/// High-quality area-averaging downscaler (box filter) for RGBA8 images.
pub fn resize_rgba_box(src: &RgbaImage, dst_w: u32, dst_h: u32) -> RgbaImage {
    if src.width == dst_w && src.height == dst_h {
        return src.clone();
    }
    let mut out = vec![0u8; (dst_w as usize) * (dst_h as usize) * 4];
    let sw = u64::from(src.width);
    let sh = u64::from(src.height);
    let dw = u64::from(dst_w);
    let dh = u64::from(dst_h);

    for dy in 0..dst_h {
        let y0 = u32::try_from((u64::from(dy) * sh) / dh).unwrap_or(0);
        let y1 =
            u32::try_from((((u64::from(dy) + 1) * sh).div_ceil(dh)).min(sh)).unwrap_or(src.height);
        let y1 = y1.max(y0 + 1).min(src.height);
        for dx in 0..dst_w {
            let x0 = u32::try_from((u64::from(dx) * sw) / dw).unwrap_or(0);
            let x1 = u32::try_from((((u64::from(dx) + 1) * sw).div_ceil(dw)).min(sw))
                .unwrap_or(src.width);
            let x1 = x1.max(x0 + 1).min(src.width);

            let mut r_sum = 0u64;
            let mut g_sum = 0u64;
            let mut b_sum = 0u64;
            let mut a_sum = 0u64;
            let mut count = 0u64;

            for sy in y0..y1 {
                for sx in x0..x1 {
                    let off = ((sy as usize) * (src.width as usize) + (sx as usize)) * 4;
                    if let Some(px) = src.pixels.get(off..off + 4) {
                        r_sum += u64::from(px[0]);
                        g_sum += u64::from(px[1]);
                        b_sum += u64::from(px[2]);
                        a_sum += u64::from(px[3]);
                        count += 1;
                    }
                }
            }
            let c = count.max(1);
            let dst_off = ((dy as usize) * (dst_w as usize) + (dx as usize)) * 4;
            if let Some(dst_px) = out.get_mut(dst_off..dst_off + 4) {
                dst_px[0] = u8::try_from(r_sum / c).unwrap_or(255);
                dst_px[1] = u8::try_from(g_sum / c).unwrap_or(255);
                dst_px[2] = u8::try_from(b_sum / c).unwrap_or(255);
                dst_px[3] = u8::try_from(a_sum / c).unwrap_or(255);
            }
        }
    }
    RgbaImage {
        width: dst_w,
        height: dst_h,
        pixels: out,
    }
}

fn push_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(0);
    out.extend_from_slice(&len.to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let crc = crc32_ieee(out.get(crc_start..).unwrap_or(&[]));
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes an RGBA8 image into a valid 32-bit RGBA PNG (using stored zlib blocks).
pub fn encode_png_rgba(img: &RgbaImage) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&img.width.to_be_bytes());
    ihdr.extend_from_slice(&img.height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    push_png_chunk(&mut out, b"IHDR", &ihdr);

    let row_bytes = (img.width as usize) * 4;
    let mut raw = Vec::with_capacity((img.height as usize) * (row_bytes + 1));
    for y in 0..(img.height as usize) {
        raw.push(0); // filter type None
        let start = y * row_bytes;
        if let Some(row) = img.pixels.get(start..start + row_bytes) {
            raw.extend_from_slice(row);
        }
    }

    // Wrap raw scanlines in RFC 1950 zlib stream with stored DEFLATE blocks (max 65535B each).
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.push(0x78); // CMF: DEFLATE, 32K window
    zlib.push(0x01); // FLG: no dict, check bits valid (0x7801 % 31 == 0)
    let mut off = 0usize;
    while off < raw.len() {
        let chunk_len = (raw.len() - off).min(65_535);
        let is_final = off + chunk_len >= raw.len();
        zlib.push(u8::from(is_final));
        let len_u16 = u16::try_from(chunk_len).unwrap_or(u16::MAX);
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&(!len_u16).to_le_bytes());
        if let Some(slice) = raw.get(off..off + chunk_len) {
            zlib.extend_from_slice(slice);
        }
        off += chunk_len;
    }
    let checksum = adler32(&raw);
    zlib.extend_from_slice(&checksum.to_be_bytes());

    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

/// Parses the PNG IHDR dimensions `(width, height)` without decoding pixels.
pub fn png_ihdr_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || &bytes[0..8] != b"\x89PNG\r\n\x1a\n" || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    Some((w, h))
}

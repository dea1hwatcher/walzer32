use super::*;

pub(super) fn next_c_va_u32(
    args: &[u32],
    extra_sp: GuestAddr,
    mem: &(impl Memory + ?Sized),
    idx: &mut usize,
) -> Result<u32, MemoryError> {
    let val = if *idx < args.len() {
        args[*idx]
    } else {
        let offset = (*idx - args.len()) as u32 * 4;
        mem.read_u32(extra_sp.add(offset))?
    };
    *idx += 1;
    Ok(val)
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub(super) enum ScanfLength {
    Default,
    Char,
    Short,
    Long,
    LongLong,
    LongDouble,
}

pub(super) fn parse_scanset(fmt: &[u8], start: usize) -> Option<([bool; 256], usize)> {
    let mut i = start;
    if i >= fmt.len() {
        return None;
    }
    let negate = if fmt[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let mut table = [false; 256];
    let first_idx = i;
    while i < fmt.len() {
        if fmt[i] == b']' && i > first_idx {
            if negate {
                for slot in table.iter_mut() {
                    *slot = !*slot;
                }
            }
            return Some((table, i + 1));
        }
        if i + 2 < fmt.len() && fmt[i + 1] == b'-' && fmt[i + 2] != b']' && fmt[i] <= fmt[i + 2] {
            for b in fmt[i]..=fmt[i + 2] {
                table[b as usize] = true;
            }
            i += 3;
        } else {
            table[fmt[i] as usize] = true;
            i += 1;
        }
    }
    None
}

pub(super) fn write_scanf_int(
    mem: &mut (impl Memory + ?Sized),
    ptr: GuestAddr,
    len_mod: ScanfLength,
    val_u64: u64,
) -> Result<(), MemoryError> {
    if ptr.as_u32() == 0 {
        return Ok(());
    }
    match len_mod {
        ScanfLength::Char => mem.write_u8(ptr, val_u64 as u8),
        ScanfLength::Short => mem.write_bytes(ptr, &(val_u64 as u16).to_le_bytes()),
        ScanfLength::LongLong => mem.write_bytes(ptr, &val_u64.to_le_bytes()),
        ScanfLength::Default | ScanfLength::Long | ScanfLength::LongDouble => {
            mem.write_u32(ptr, val_u64 as u32)
        }
    }
}

pub(super) fn scanf_c_bytes_args(
    input: &[u8],
    fmt: &[u8],
    reg_args: &[u32],
    extra_sp: GuestAddr,
    mem: &mut (impl Memory + ?Sized),
) -> Result<(i32, usize), MemoryError> {
    let mut ipos = 0usize;
    let mut fpos = 0usize;
    let mut arg_idx = 0usize;
    let mut assigned = 0i32;

    while fpos < fmt.len() {
        if fmt[fpos].is_ascii_whitespace() {
            while fpos < fmt.len() && fmt[fpos].is_ascii_whitespace() {
                fpos += 1;
            }
            while ipos < input.len() && input[ipos].is_ascii_whitespace() {
                ipos += 1;
            }
            continue;
        }
        if fmt[fpos] != b'%' {
            if ipos >= input.len() {
                return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
            }
            if input[ipos] != fmt[fpos] {
                return Ok((assigned, ipos));
            }
            ipos += 1;
            fpos += 1;
            continue;
        }

        fpos += 1;
        if fpos >= fmt.len() {
            break;
        }
        if fmt[fpos] == b'%' {
            if ipos >= input.len() {
                return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
            }
            if input[ipos] != b'%' {
                return Ok((assigned, ipos));
            }
            ipos += 1;
            fpos += 1;
            continue;
        }

        let suppress = if fmt[fpos] == b'*' {
            fpos += 1;
            true
        } else {
            false
        };

        let mut width: Option<usize> = None;
        while fpos < fmt.len() && fmt[fpos].is_ascii_digit() {
            let d = (fmt[fpos] - b'0') as usize;
            width = Some(width.unwrap_or(0).saturating_mul(10).saturating_add(d));
            fpos += 1;
        }

        let len_mod = if fpos + 1 < fmt.len() && &fmt[fpos..fpos + 2] == b"hh" {
            fpos += 2;
            ScanfLength::Char
        } else if fpos + 1 < fmt.len() && &fmt[fpos..fpos + 2] == b"ll" {
            fpos += 2;
            ScanfLength::LongLong
        } else if fpos < fmt.len() {
            match fmt[fpos] {
                b'h' => {
                    fpos += 1;
                    ScanfLength::Short
                }
                b'l' | b'z' | b't' => {
                    fpos += 1;
                    ScanfLength::Long
                }
                b'j' | b'q' => {
                    fpos += 1;
                    ScanfLength::LongLong
                }
                b'L' => {
                    fpos += 1;
                    ScanfLength::LongDouble
                }
                _ => ScanfLength::Default,
            }
        } else {
            ScanfLength::Default
        };

        if fpos >= fmt.len() {
            break;
        }
        let spec = fmt[fpos];
        fpos += 1;

        if spec != b'c' && spec != b'[' && spec != b'n' {
            while ipos < input.len() && input[ipos].is_ascii_whitespace() {
                ipos += 1;
            }
        }
        if spec != b'n' && ipos >= input.len() {
            return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
        }

        match spec {
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' => {
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let base = match spec {
                    b'd' | b'u' => 10,
                    b'i' => 0,
                    b'o' => 8,
                    _ => 16,
                };
                let Some((mag, is_neg, overflow, consumed)) =
                    parse_c_int_bytes(&input[ipos..], base, width)
                else {
                    return Ok((assigned, ipos));
                };
                ipos += consumed;
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    let val_u64 = match (spec, len_mod) {
                        (b'd' | b'i', ScanfLength::LongLong) => {
                            c_int_to_i64(mag, is_neg, overflow) as u64
                        }
                        (b'd' | b'i', _) => c_int_to_i32(mag, is_neg, overflow) as i64 as u64,
                        (_, ScanfLength::LongLong) if spec != b'p' => {
                            c_int_to_u64(mag, is_neg, overflow)
                        }
                        _ => c_int_to_u32(mag, is_neg, overflow) as u64,
                    };
                    write_scanf_int(mem, ptr, if spec == b'p' { ScanfLength::Default } else { len_mod }, val_u64)?;
                    assigned += 1;
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let max_end = width.map_or(input.len(), |w| input.len().min(ipos.saturating_add(w)));
                let slice = &input[ipos..max_end];
                let ascii_len = slice
                    .iter()
                    .take_while(|b| b.is_ascii() && !b.is_ascii_whitespace())
                    .count();
                let ascii_str = std::str::from_utf8(&slice[..ascii_len]).unwrap_or("");
                let (val, consumed) = parse_f64_prefix(ascii_str);
                if consumed == 0 {
                    return Ok((assigned, ipos));
                }
                ipos += consumed;
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        match len_mod {
                            ScanfLength::Long | ScanfLength::LongLong | ScanfLength::LongDouble => {
                                mem.write_bytes(ptr, &val.to_le_bytes())?;
                            }
                            _ => {
                                mem.write_u32(ptr, (val as f32).to_bits())?;
                            }
                        }
                    }
                    assigned += 1;
                }
            }
            b's' => {
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let max_end = width.map_or(input.len(), |w| input.len().min(ipos.saturating_add(w)));
                let start = ipos;
                while ipos < max_end && !input[ipos].is_ascii_whitespace() {
                    ipos += 1;
                }
                if ipos == start {
                    return Ok((assigned, ipos));
                }
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        mem.write_bytes(ptr, &input[start..ipos])?;
                        mem.write_u8(ptr.add((ipos - start) as u32), 0)?;
                    }
                    assigned += 1;
                }
            }
            b'c' => {
                let count = width.unwrap_or(1);
                if count == 0 {
                    return Ok((assigned, ipos));
                }
                if ipos.saturating_add(count) > input.len() {
                    return Ok((if assigned == 0 { -1 } else { assigned }, ipos));
                }
                let start = ipos;
                ipos += count;
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        mem.write_bytes(ptr, &input[start..ipos])?;
                    }
                    assigned += 1;
                }
            }
            b'[' => {
                let Some((table, next_fpos)) = parse_scanset(fmt, fpos) else {
                    return Ok((assigned, ipos));
                };
                fpos = next_fpos;
                if width == Some(0) {
                    return Ok((assigned, ipos));
                }
                let max_end = width.map_or(input.len(), |w| input.len().min(ipos.saturating_add(w)));
                let start = ipos;
                while ipos < max_end && table[input[ipos] as usize] {
                    ipos += 1;
                }
                if ipos == start {
                    return Ok((assigned, ipos));
                }
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    if ptr.as_u32() != 0 {
                        mem.write_bytes(ptr, &input[start..ipos])?;
                        mem.write_u8(ptr.add((ipos - start) as u32), 0)?;
                    }
                    assigned += 1;
                }
            }
            b'n' => {
                if !suppress {
                    let ptr = GuestAddr::new(next_c_va_u32(reg_args, extra_sp, mem, &mut arg_idx)?);
                    write_scanf_int(mem, ptr, len_mod, ipos as u64)?;
                }
            }
            _ => return Ok((assigned, ipos)),
        }
    }

    Ok((assigned, ipos))
}

pub(super) fn format_c_string_args(
    fmt: &str,
    args: &[u32],
    extra_sp: GuestAddr,
    mem: &(impl Memory + ?Sized),
) -> Result<String, MemoryError> {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    let mut arg_idx = 0usize;

    let next_arg = |idx: &mut usize| -> Result<u32, MemoryError> {
        next_c_va_u32(args, extra_sp, mem, idx)
    };

    let next_arg64 = |idx: &mut usize| -> Result<u64, MemoryError> {
        let is_aligned = if *idx < args.len() {
            ((4 - args.len()) + *idx) % 2 == 0
        } else {
            let byte_off = (*idx - args.len()) as u32 * 4;
            extra_sp.as_u32().wrapping_add(byte_off) & 7 == 0
        };
        if !is_aligned {
            *idx += 1;
        }
        let lo = next_arg(idx)? as u64;
        let hi = next_arg(idx)? as u64;
        Ok(lo | (hi << 32))
    };

    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }

        // Parse optional flags.
        let mut left_align = false;
        let mut zero_pad = false;
        let mut alt_form = false;
        let mut plus_sign = false;
        let mut space_sign = false;
        while let Some(&f) = chars.peek() {
            match f {
                '-' => left_align = true,
                '0' => zero_pad = true,
                '#' => alt_form = true,
                '+' => plus_sign = true,
                ' ' => space_sign = true,
                '\'' => {}
                _ => break,
            }
            chars.next();
        }
        if left_align {
            zero_pad = false;
        }

        // Parse optional width.
        let mut width: Option<usize> = None;
        if chars.peek() == Some(&'*') {
            chars.next();
            let w = next_arg(&mut arg_idx)? as i32;
            if w < 0 {
                left_align = true;
                zero_pad = false;
            }
            width = Some(w.unsigned_abs() as usize);
        } else {
            let mut w = 0usize;
            let mut has_w = false;
            while let Some(&d) = chars.peek() {
                if let Some(dig) = d.to_digit(10) {
                    has_w = true;
                    w = w.saturating_mul(10).saturating_add(dig as usize);
                    chars.next();
                } else {
                    break;
                }
            }
            if has_w {
                width = Some(w);
            }
        }

        // Parse optional precision.
        let mut precision: Option<usize> = None;
        if chars.peek() == Some(&'.') {
            chars.next();
            if chars.peek() == Some(&'*') {
                chars.next();
                let p = next_arg(&mut arg_idx)? as i32;
                if p >= 0 {
                    precision = Some(p as usize);
                }
            } else {
                let mut p = 0usize;
                while let Some(&d) = chars.peek() {
                    if let Some(dig) = d.to_digit(10) {
                        p = p.saturating_mul(10).saturating_add(dig as usize);
                        chars.next();
                    } else {
                        break;
                    }
                }
                precision = Some(p);
            }
        }

        // Parse optional length modifier (`ll` / `j` consume 64-bit variadics).
        let mut is_64 = false;
        let mut is_short = false;
        let mut is_char = false;
        match chars.peek() {
            Some('l') => {
                chars.next();
                if chars.peek() == Some(&'l') {
                    chars.next();
                    is_64 = true;
                }
            }
            Some('h') => {
                chars.next();
                if chars.peek() == Some(&'h') {
                    chars.next();
                    is_char = true;
                } else {
                    is_short = true;
                }
            }
            Some('j') | Some('q') => {
                chars.next();
                is_64 = true;
            }
            Some('z') | Some('t') | Some('L') => {
                chars.next();
            }
            _ => {}
        }

        let push_padded = |dst: &mut String, piece: &str| {
            let w = width.unwrap_or(0);
            if piece.len() >= w {
                dst.push_str(piece);
                return;
            }
            let pad_len = w - piece.len();
            if left_align {
                dst.push_str(piece);
                for _ in 0..pad_len {
                    dst.push(' ');
                }
            } else if zero_pad && (piece.starts_with('-') || piece.starts_with('+') || piece.starts_with(' ')) {
                let mut piece_chars = piece.chars();
                if let Some(sign_ch) = piece_chars.next() {
                    dst.push(sign_ch);
                    for _ in 0..pad_len {
                        dst.push('0');
                    }
                    dst.push_str(piece_chars.as_str());
                }
            } else {
                let pad_ch = if zero_pad { '0' } else { ' ' };
                for _ in 0..pad_len {
                    dst.push(pad_ch);
                }
                dst.push_str(piece);
            }
        };

        match chars.next() {
            Some('s') => {
                let addr_u32 = next_arg(&mut arg_idx)?;
                let raw = if addr_u32 == 0 {
                    "(null)".to_string()
                } else if let Some(max_bytes) = precision {
                    let mut bytes = Vec::with_capacity(max_bytes.min(256));
                    let base = GuestAddr::new(addr_u32);
                    for off in 0..max_bytes {
                        let b = mem.read_u8(base.add(off as u32))?;
                        if b == 0 {
                            break;
                        }
                        bytes.push(b);
                    }
                    String::from_utf8_lossy(&bytes).to_string()
                } else {
                    BionicBridge::read_c_string(mem, GuestAddr::new(addr_u32))?
                };
                let slice = if let Some(p) = precision {
                    raw.get(..p.min(raw.len())).unwrap_or(&raw)
                } else {
                    &raw
                };
                push_padded(&mut out, slice);
            }
            Some('d') | Some('i') => {
                let val: i64 = if is_64 {
                    next_arg64(&mut arg_idx)? as i64
                } else {
                    let raw = next_arg(&mut arg_idx)?;
                    if is_char {
                        raw as i8 as i64
                    } else if is_short {
                        raw as i16 as i64
                    } else {
                        raw as i32 as i64
                    }
                };
                let mut piece = if val >= 0 {
                    if plus_sign {
                        format!("+{}", val)
                    } else if space_sign {
                        format!(" {}", val)
                    } else {
                        val.to_string()
                    }
                } else {
                    val.to_string()
                };
                if let Some(p) = precision {
                    if p == 0 && val == 0 {
                        piece.clear();
                    }
                }
                push_padded(&mut out, &piece);
            }
            Some(spec @ ('u' | 'x' | 'X' | 'o')) => {
                let val: u64 = if is_64 {
                    next_arg64(&mut arg_idx)?
                } else {
                    let raw = next_arg(&mut arg_idx)?;
                    if is_char {
                        (raw & 0xFF) as u64
                    } else if is_short {
                        (raw & 0xFFFF) as u64
                    } else {
                        raw as u64
                    }
                };
                let mut piece = match spec {
                    'u' => val.to_string(),
                    'x' => {
                        if alt_form && val != 0 {
                            format!("0x{:x}", val)
                        } else {
                            format!("{:x}", val)
                        }
                    }
                    'X' => {
                        if alt_form && val != 0 {
                            format!("0X{:X}", val)
                        } else {
                            format!("{:X}", val)
                        }
                    }
                    'o' => {
                        if alt_form && val != 0 {
                            format!("0{:o}", val)
                        } else {
                            format!("{:o}", val)
                        }
                    }
                    _ => unreachable!(),
                };
                if let Some(p) = precision {
                    if p == 0 && val == 0 {
                        piece.clear();
                    }
                }
                push_padded(&mut out, &piece);
            }
            Some(spec @ ('f' | 'F' | 'e' | 'E' | 'g' | 'G')) => {
                let val = f64::from_bits(next_arg64(&mut arg_idx)?);
                let prec = precision.unwrap_or(6);
                let piece = match spec {
                    'f' | 'F' => format!("{:.prec$}", val, prec = prec),
                    'e' => format!("{:.prec$e}", val, prec = prec),
                    'E' => format!("{:.prec$E}", val, prec = prec),
                    'g' | 'G' => format!("{}", val),
                    _ => unreachable!(),
                };
                push_padded(&mut out, &piece);
            }
            Some('p') => {
                let val = next_arg(&mut arg_idx)?;
                let piece = if val == 0 {
                    "(nil)".to_string()
                } else {
                    format!("0x{:08x}", val)
                };
                push_padded(&mut out, &piece);
            }
            Some('c') => {
                let val = (next_arg(&mut arg_idx)? & 0xFF) as u8;
                out.push(val as char);
            }
            Some('n') => {
                let _ = next_arg(&mut arg_idx)?;
            }
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    Ok(out)
}

pub(super) fn parse_c_int_bytes(
    bytes: &[u8],
    base: u32,
    max_bytes: Option<usize>,
) -> Option<(u64, bool, bool, usize)> {
    let limit = max_bytes.unwrap_or(bytes.len()).min(bytes.len());
    if limit == 0 || (base != 0 && !(2..=36).contains(&base)) {
        return None;
    }
    let mut i = 0usize;
    let is_neg = match bytes[i] {
        b'-' => {
            i += 1;
            true
        }
        b'+' => {
            i += 1;
            false
        }
        _ => false,
    };
    if i >= limit {
        return None;
    }
    let has_0x = (base == 0 || base == 16)
        && i + 2 < limit
        && bytes[i] == b'0'
        && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        && (bytes[i + 2] as char).is_digit(16);
    let radix = if has_0x {
        i += 2;
        16
    } else if base == 0 {
        if bytes[i] == b'0' {
            8
        } else {
            10
        }
    } else {
        base
    };

    let digit_start = i;
    let mut acc: u64 = 0;
    let mut overflow = false;
    while i < limit {
        let Some(d) = (bytes[i] as char).to_digit(radix) else {
            break;
        };
        if !overflow {
            match acc
                .checked_mul(radix as u64)
                .and_then(|v| v.checked_add(d as u64))
            {
                Some(next) => acc = next,
                None => {
                    acc = u64::MAX;
                    overflow = true;
                }
            }
        }
        i += 1;
    }
    if i == digit_start {
        return None;
    }
    Some((acc, is_neg, overflow, i))
}

pub(super) fn c_int_to_i32(mag: u64, is_neg: bool, overflow: bool) -> i32 {
    if is_neg {
        if overflow || mag >= 0x8000_0000 {
            i32::MIN
        } else {
            -(mag as i32)
        }
    } else if overflow || mag >= 0x8000_0000 {
        i32::MAX
    } else {
        mag as i32
    }
}

pub(super) fn c_int_to_u32(mag: u64, is_neg: bool, overflow: bool) -> u32 {
    if overflow || mag > u32::MAX as u64 {
        u32::MAX
    } else if is_neg {
        (mag as u32).wrapping_neg()
    } else {
        mag as u32
    }
}

pub(super) fn c_int_to_i64(mag: u64, is_neg: bool, overflow: bool) -> i64 {
    if is_neg {
        if overflow || mag >= 0x8000_0000_0000_0000 {
            i64::MIN
        } else {
            (mag as i64).wrapping_neg()
        }
    } else if overflow || mag >= 0x8000_0000_0000_0000 {
        i64::MAX
    } else {
        mag as i64
    }
}

pub(super) fn c_int_to_u64(mag: u64, is_neg: bool, overflow: bool) -> u64 {
    if overflow {
        u64::MAX
    } else if is_neg {
        mag.wrapping_neg()
    } else {
        mag
    }
}

pub(super) fn eval_c_int_from_cstr(s: &str, base: u32, signed: bool, is_64: bool) -> (u32, Option<u32>, usize) {
    let trimmed = s.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let ws_len = s.len() - trimmed.len();
    let Some((mag, is_neg, overflow, consumed)) = parse_c_int_bytes(trimmed.as_bytes(), base, None) else {
        return (0, if is_64 { Some(0) } else { None }, 0);
    };
    let total_consumed = ws_len + consumed;
    match (signed, is_64) {
        (true, false) => (c_int_to_i32(mag, is_neg, overflow) as u32, None, total_consumed),
        (false, false) => (c_int_to_u32(mag, is_neg, overflow), None, total_consumed),
        (true, true) => {
            let v = c_int_to_i64(mag, is_neg, overflow) as u64;
            (v as u32, Some((v >> 32) as u32), total_consumed)
        }
        (false, true) => {
            let v = c_int_to_u64(mag, is_neg, overflow);
            (v as u32, Some((v >> 32) as u32), total_consumed)
        }
    }
}

pub(super) fn parse_f64_prefix(s: &str) -> (f64, usize) {
    if s.is_empty() {
        return (0.0, 0);
    }
    let lower = s.to_ascii_lowercase();
    let (sign_str, rest) = if lower.starts_with('+') {
        ("+", &lower[1..])
    } else if lower.starts_with('-') {
        ("-", &lower[1..])
    } else {
        ("", lower.as_str())
    };

    if rest.starts_with("infinity") {
        let len = sign_str.len() + 8;
        let val = if sign_str == "-" { f64::NEG_INFINITY } else { f64::INFINITY };
        return (val, len);
    }
    if rest.starts_with("inf") {
        let len = sign_str.len() + 3;
        let val = if sign_str == "-" { f64::NEG_INFINITY } else { f64::INFINITY };
        return (val, len);
    }
    if rest.starts_with("nan") {
        let len = sign_str.len() + 3;
        return (f64::NAN, len);
    }

    let bytes = s.as_bytes();
    let mut end = 0;
    let mut has_exp = false;
    let mut has_dot = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'+' || b == b'-' {
            if i == 0 || (has_exp && (bytes[i - 1] == b'e' || bytes[i - 1] == b'E')) {
                end = i + 1;
            } else {
                break;
            }
        } else if b == b'.' {
            if !has_dot && !has_exp {
                has_dot = true;
                end = i + 1;
            } else {
                break;
            }
        } else if b == b'e' || b == b'E' {
            if !has_exp && i > 0 && (bytes[i - 1].is_ascii_digit() || bytes[i - 1] == b'.') {
                has_exp = true;
                end = i + 1;
            } else {
                break;
            }
        } else if b.is_ascii_digit() {
            end = i + 1;
        } else {
            break;
        }
    }

    while end > 0 {
        let slice = &s[..end];
        if slice.bytes().any(|b| b.is_ascii_digit()) {
            if let Ok(val) = slice.parse::<f64>() {
                return (val, end);
            }
            let norm = if slice.starts_with('.') {
                format!("0{}", slice)
            } else if slice.starts_with("+.") {
                format!("+0{}", &slice[1..])
            } else if slice.starts_with("-.") {
                format!("-0{}", &slice[1..])
            } else {
                slice.to_string()
            };
            if let Ok(val) = norm.parse::<f64>() {
                return (val, end);
            }
        }
        end -= 1;
    }
    (0.0, 0)
}


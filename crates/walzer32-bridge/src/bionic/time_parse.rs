use super::*;

pub(super) fn secs_to_tm(secs: i64) -> (i32, i32, i32, i32, i32, i32, i32, i32) {
    let s = secs.rem_euclid(86400) as i32;
    let sec = s % 60;
    let min = (s / 60) % 60;
    let hour = s / 3600;

    let mut days = secs.div_euclid(86400) as i32;
    let wday = (days + 4).rem_euclid(7);

    let mut year = 1970;
    loop {
        let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
        let days_in_year = if is_leap { 366 } else { 365 };
        if days >= days_in_year {
            days -= days_in_year;
            year += 1;
        } else if days < 0 {
            year -= 1;
            let prev_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            days += if prev_leap { 366 } else { 365 };
        } else {
            break;
        }
    }
    let yday = days;
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let month_days = [31, if is_leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mon = 0;
    for &md in &month_days {
        if days < md {
            break;
        }
        days -= md;
        mon += 1;
    }
    let mday = days + 1;
    (sec, min, hour, mday, mon, year - 1900, wday, yday)
}

pub(super) fn tm_to_secs(year_since_1900: i32, mon: i32, mday: i32, hour: i32, min: i32, sec: i32) -> i64 {
    let year = year_since_1900 + 1900;
    let mut days = 0i64;
    for y in 1970..year {
        let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        days += if is_leap { 366 } else { 365 };
    }
    for y in (year..1970).rev() {
        let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        days -= if is_leap { 366 } else { 365 };
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let month_days = [31, if is_leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 0..(mon as usize).min(11) {
        days += month_days[m] as i64;
    }
    days += (mday - 1) as i64;
    days * 86400 + (hour as i64) * 3600 + (min as i64) * 60 + (sec as i64)
}

pub(super) fn write_tm_struct(
    mem: &mut impl Memory,
    addr: GuestAddr,
    sec: i32,
    min: i32,
    hour: i32,
    mday: i32,
    mon: i32,
    year: i32,
    wday: i32,
    yday: i32,
    isdst: i32,
) -> Result<(), MemoryError> {
    mem.write_u32(addr, sec as u32)?;
    mem.write_u32(addr.add(4), min as u32)?;
    mem.write_u32(addr.add(8), hour as u32)?;
    mem.write_u32(addr.add(12), mday as u32)?;
    mem.write_u32(addr.add(16), mon as u32)?;
    mem.write_u32(addr.add(20), year as u32)?;
    mem.write_u32(addr.add(24), wday as u32)?;
    mem.write_u32(addr.add(28), yday as u32)?;
    mem.write_u32(addr.add(32), isdst as u32)?;
    mem.write_u32(addr.add(36), 0)?;
    mem.write_u32(addr.add(40), 0)?;
    Ok(())
}

pub(super) fn parse_strptime_simple(s: &str, fmt: &str, mem: &mut impl Memory, tm_ptr: GuestAddr) -> usize {
    let mut s_idx = 0;
    let s_chars: Vec<char> = s.chars().collect();
    let fmt_chars: Vec<char> = fmt.chars().collect();
    let mut f_idx = 0;

    let mut year = 1970;
    let mut mon = 0;
    let mut mday = 1;
    let mut hour = 0;
    let mut min = 0;
    let mut sec = 0;

    while f_idx < fmt_chars.len() && s_idx < s_chars.len() {
        if fmt_chars[f_idx] == '%' && f_idx + 1 < fmt_chars.len() {
            f_idx += 1;
            let spec = fmt_chars[f_idx];
            f_idx += 1;
            let mut num_str = String::new();
            while s_idx < s_chars.len() && s_chars[s_idx].is_ascii_digit() {
                num_str.push(s_chars[s_idx]);
                s_idx += 1;
            }
            let val = num_str.parse::<i32>().unwrap_or(0);
            match spec {
                'Y' => year = val,
                'm' => mon = (val - 1).max(0),
                'd' => mday = val,
                'H' => hour = val,
                'M' => min = val,
                'S' => sec = val,
                _ => {}
            }
        } else {
            if s_chars[s_idx] == fmt_chars[f_idx] {
                s_idx += 1;
                f_idx += 1;
            } else {
                return 0;
            }
        }
    }

    if tm_ptr.as_u32() != 0 {
        let (s, mi, h, md, mo, y, wd, yd) = secs_to_tm(tm_to_secs(year - 1900, mon, mday, hour, min, sec));
        let _ = write_tm_struct(mem, tm_ptr, s, mi, h, md, mo, y, wd, yd, 0);
    }
    s_idx
}


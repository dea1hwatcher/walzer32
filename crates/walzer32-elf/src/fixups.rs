use byteorder::{ByteOrder, LittleEndian};
use crate::header::*;

/// Report detailing ELF header sanitization and fixups
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ElfFixupReport {
    /// Whether a DT_TEXTREL entry was neutralized
    pub textrel_cleared: bool,
    /// Whether the DF_TEXTREL bit was stripped from DT_FLAGS
    pub df_textrel_cleared: bool,
    /// List of DT_NEEDED dependencies sanitized from absolute paths to basenames (original, basename)
    pub sanitized_needed: Vec<(String, String)>,
}

/// In-place sanitization of 32-bit ELF binaries:
/// 1. Clears `DT_TEXTREL` (tag 22) -> replaces tag with `DT_DEBUG` (21) and val with 0
/// 2. Clears `DF_TEXTREL` (0x0000_0004) in `DT_FLAGS` (tag 30)
/// 3. Normalizes `DT_NEEDED` (tag 1): if string has slashes (e.g. `/system/lib/libc.so`),
///    shifts `d_val` offset to point to basename (`libc.so`) in-place.
pub fn sanitize_elf_headers(elf: &mut [u8]) -> Result<ElfFixupReport, &'static str> {
    if elf.len() < 52 {
        return Err("ELF buffer too small for Ehdr");
    }
    if elf[0..4] != ELF_MAGIC {
        return Err("Invalid ELF magic");
    }
    if elf[4] != ELFCLASS32 || elf[5] != ELFDATA2LSB {
        return Err("Only 32-bit little-endian ELF is supported for fixups");
    }

    let phoff = LittleEndian::read_u32(&elf[28..32]) as usize;
    let phentsize = LittleEndian::read_u16(&elf[42..44]) as usize;
    let phnum = LittleEndian::read_u16(&elf[44..46]) as usize;

    if phoff == 0 || phentsize < 32 || phnum == 0 {
        return Err("Invalid program header table");
    }

    // Step 1: Collect PT_LOAD segments to translate vaddr -> file offset
    let mut pt_loads = Vec::new();
    let mut dynamic_offset = None;
    let mut dynamic_size = None;

    for i in 0..phnum {
        let entry_offset = phoff + i * phentsize;
        if entry_offset + 32 > elf.len() {
            return Err("Program header exceeds ELF size");
        }
        let p_type = LittleEndian::read_u32(&elf[entry_offset..entry_offset + 4]);
        let p_offset = LittleEndian::read_u32(&elf[entry_offset + 4..entry_offset + 8]) as usize;
        let p_vaddr = LittleEndian::read_u32(&elf[entry_offset + 8..entry_offset + 12]);
        let p_filesz = LittleEndian::read_u32(&elf[entry_offset + 16..entry_offset + 20]) as usize;

        if p_type == PT_LOAD {
            pt_loads.push((p_vaddr, p_offset, p_filesz));
        } else if p_type == PT_DYNAMIC {
            dynamic_offset = Some(p_offset);
            dynamic_size = Some(p_filesz);
        }
    }

    let (dyn_offset, dyn_size) = match (dynamic_offset, dynamic_size) {
        (Some(o), Some(s)) => (o, s),
        _ => return Ok(ElfFixupReport::default()), // No dynamic table, nothing to fixup
    };

    if dyn_offset + dyn_size > elf.len() {
        return Err("Dynamic table exceeds ELF size");
    }

    let vaddr_to_offset = |vaddr: u32| -> Option<usize> {
        for &(p_vaddr, p_offset, p_filesz) in &pt_loads {
            if vaddr >= p_vaddr && (vaddr as usize) < (p_vaddr as usize + p_filesz) {
                return Some(p_offset + (vaddr - p_vaddr) as usize);
            }
        }
        None
    };

    // Step 2: First pass on PT_DYNAMIC to find DT_STRTAB
    let mut strtab_offset = None;
    let mut strsz = None;

    let num_dyn = dyn_size / 8;
    for i in 0..num_dyn {
        let entry_pos = dyn_offset + i * 8;
        let d_tag = LittleEndian::read_u32(&elf[entry_pos..entry_pos + 4]);
        let d_val = LittleEndian::read_u32(&elf[entry_pos + 4..entry_pos + 8]);

        if d_tag == DT_NULL {
            break;
        } else if d_tag == DT_STRTAB {
            strtab_offset = vaddr_to_offset(d_val);
        } else if d_tag == DT_STRSZ {
            strsz = Some(d_val as usize);
        }
    }

    let mut report = ElfFixupReport::default();

    // Step 3: Second pass on PT_DYNAMIC to fix DT_TEXTREL, DT_FLAGS, and DT_NEEDED
    for i in 0..num_dyn {
        let entry_pos = dyn_offset + i * 8;
        let d_tag = LittleEndian::read_u32(&elf[entry_pos..entry_pos + 4]);
        let d_val = LittleEndian::read_u32(&elf[entry_pos + 4..entry_pos + 8]);

        if d_tag == DT_NULL {
            break;
        } else if d_tag == DT_TEXTREL {
            // Neutralize DT_TEXTREL: change tag to harmless DT_DEBUG and val to 0
            LittleEndian::write_u32(&mut elf[entry_pos..entry_pos + 4], DT_DEBUG);
            LittleEndian::write_u32(&mut elf[entry_pos + 4..entry_pos + 8], 0);
            report.textrel_cleared = true;
        } else if d_tag == DT_FLAGS {
            if (d_val & DF_TEXTREL) != 0 {
                let new_flags = d_val & !DF_TEXTREL;
                LittleEndian::write_u32(&mut elf[entry_pos + 4..entry_pos + 8], new_flags);
                report.df_textrel_cleared = true;
            }
        } else if d_tag == DT_NEEDED && let Some(strtab_off) = strtab_offset {
            let Some(name_off) = strtab_off.checked_add(d_val as usize) else {
                continue;
            };
            if name_off >= elf.len() {
                continue;
            }
            let max_len = match strsz {
                Some(s) => match strtab_off.checked_add(s).and_then(|end| end.checked_sub(name_off)) {
                    Some(rem) => rem,
                    None => continue,
                },
                None => 256,
            };
            let actual_max = max_len.min(elf.len() - name_off);

            let mut str_bytes = Vec::new();
            for &b in &elf[name_off..name_off + actual_max] {
                if b == 0 {
                    break;
                }
                str_bytes.push(b);
            }

            if let Ok(name_str) = std::str::from_utf8(&str_bytes)
                && let Some(slash_idx) = name_str.rfind('/')
            {
                let original = name_str.to_string();
                let basename = name_str[slash_idx + 1..].to_string();
                if let Some(new_d_val) = d_val.checked_add(slash_idx as u32 + 1) {
                    LittleEndian::write_u32(&mut elf[entry_pos + 4..entry_pos + 8], new_d_val);
                    report.sanitized_needed.push((original, basename));
                }
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixup_malformed_dt_needed_does_not_panic() {
        // Minimal 32-bit ELF with PT_DYNAMIC pointing to DT_STRTAB=0x100, DT_STRSZ=4,
        // and DT_NEEDED with out-of-bounds d_val=0xFFFF (previously panicked via underflow/slice).
        let mut elf = vec![0u8; 0x140];
        elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        elf[4] = 1; // ELFCLASS32
        elf[5] = 1; // ELFDATA2LSB
        LittleEndian::write_u32(&mut elf[28..32], 52); // e_phoff
        LittleEndian::write_u16(&mut elf[42..44], 32); // e_phentsize
        LittleEndian::write_u16(&mut elf[44..46], 2);  // e_phnum

        // Phdr 0: PT_LOAD covering 0x0..0x140 at vaddr 0x0
        let ph0 = 52;
        LittleEndian::write_u32(&mut elf[ph0..ph0 + 4], PT_LOAD);
        LittleEndian::write_u32(&mut elf[ph0 + 4..ph0 + 8], 0);
        LittleEndian::write_u32(&mut elf[ph0 + 8..ph0 + 12], 0);
        let elf_len = elf.len() as u32;
        LittleEndian::write_u32(&mut elf[ph0 + 16..ph0 + 20], elf_len);
        LittleEndian::write_u32(&mut elf[ph0 + 20..ph0 + 24], elf_len);

        // Phdr 1: PT_DYNAMIC at 0x80, size 32 (4 entries)
        let ph1 = 84;
        LittleEndian::write_u32(&mut elf[ph1..ph1 + 4], PT_DYNAMIC);
        LittleEndian::write_u32(&mut elf[ph1 + 4..ph1 + 8], 0x80);
        LittleEndian::write_u32(&mut elf[ph1 + 16..ph1 + 20], 32);

        LittleEndian::write_u32(&mut elf[0x80..0x84], DT_STRTAB);
        LittleEndian::write_u32(&mut elf[0x84..0x88], 0x100);
        LittleEndian::write_u32(&mut elf[0x88..0x8C], DT_STRSZ);
        LittleEndian::write_u32(&mut elf[0x8C..0x90], 4);
        LittleEndian::write_u32(&mut elf[0x90..0x94], DT_NEEDED);
        LittleEndian::write_u32(&mut elf[0x94..0x98], 0xFFFF);
        LittleEndian::write_u32(&mut elf[0x98..0x9C], DT_NULL);

        let report = sanitize_elf_headers(&mut elf).unwrap();
        assert!(report.sanitized_needed.is_empty());
    }
}

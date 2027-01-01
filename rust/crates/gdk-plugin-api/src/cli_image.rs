//! Bounded PE/CLI recognition shared by dissector hosts and native plugins.

fn word(data: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(at..)?.first_chunk::<2>().copied()?) as usize)
}

fn dword(data: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(at..)?.first_chunk::<4>().copied()?) as usize)
}

/// Return the disk extent of a PE32 or PE32+ CLI image, including mixed-mode files.
/// Validate both the runtime descriptor and metadata root before enabling IL.
pub fn managed_extent(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"MZ") {
        return None;
    }
    let pe = bytes.get(dword(bytes, 60)?..)?;
    if !pe.starts_with(b"PE\0\0") {
        return None;
    }
    let count = word(pe, 6)?;
    if !(1..=96).contains(&count) {
        return None;
    }
    let size = word(pe, 20)?;
    let optional = pe.get(24..24 + size)?;
    let directory = match word(optional, 0)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    if dword(optional, directory - 4)? < 15 || dword(optional, directory + 116)? < 72 {
        return None;
    }
    let sections = pe.get(24 + size..)?.get(..40 * count)?;
    let (section_headers, _) = sections.as_chunks::<40>();
    let mut extent = 0;
    for s in section_headers {
        let len = dword(s, 16)?;
        if len > 0 {
            extent = extent.max(dword(s, 20)?.checked_add(len)?);
        }
    }
    let image = bytes.get(..extent)?;
    let map = |rva: usize, len: usize| {
        section_headers.iter().find_map(|s| {
            let delta = rva.checked_sub(dword(s, 12)?)?;
            if delta.checked_add(len)? > dword(s, 16)? {
                return None;
            }
            image.get(dword(s, 20)?.checked_add(delta)?..)?.get(..len)
        })
    };
    let cli = map(dword(optional, directory + 112)?, 72)?;
    if dword(cli, 0)? < 72 {
        return None;
    }
    let root = map(dword(cli, 8)?, dword(cli, 12)?)?;
    (root.len() >= 20 && root.starts_with(b"BSJB")).then_some(extent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u16(buf: &mut [u8], at: usize, val: u16) {
        buf[at..at + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn put_u32(buf: &mut [u8], at: usize, val: u32) {
        buf[at..at + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn build_synthetic_pe32_cli(include_bsjb: bool, cli_rva: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 0x600];
        // DOS header
        buf[0..2].copy_from_slice(b"MZ");
        let pe_off = 0x80usize;
        put_u32(&mut buf, 60, pe_off as u32);
        // PE header + COFF header (1 section, 224-byte PE32 optional header)
        buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        put_u16(&mut buf, pe_off + 6, 1);
        put_u16(&mut buf, pe_off + 20, 224);
        // Optional header (PE32 magic 0x10b, NumberOfRvaAndSizes = 16, COM descriptor entry #14)
        let opt = pe_off + 24;
        put_u16(&mut buf, opt, 0x10b);
        put_u32(&mut buf, opt + 92, 16);
        put_u32(&mut buf, opt + 96 + 112, cli_rva);
        put_u32(&mut buf, opt + 96 + 116, 72);
        // Section header #0: VirtualAddress = 0x2000, SizeOfRawData = 0x200, PointerToRawData = 0x200
        let sec = opt + 224;
        put_u32(&mut buf, sec + 12, 0x2000);
        put_u32(&mut buf, sec + 16, 0x200);
        put_u32(&mut buf, sec + 20, 0x200);
        // COR20 header at raw offset 0x200 (RVA 0x2000): cb = 72, MetaData RVA = 0x2080, Size = 32
        put_u32(&mut buf, 0x200, 72);
        put_u32(&mut buf, 0x208, 0x2080);
        put_u32(&mut buf, 0x20c, 32);
        // Metadata root at raw offset 0x280 (RVA 0x2080)
        if include_bsjb {
            buf[0x280..0x284].copy_from_slice(b"BSJB");
        }
        buf
    }

    #[test]
    fn managed_extent_rejects_malformed_and_non_cli_inputs() {
        assert_eq!(managed_extent(b""), None);
        assert_eq!(managed_extent(b"MZ"), None);
        assert_eq!(managed_extent(b"NOT_A_PE_FILE"), None);
        assert_eq!(
            managed_extent(&build_synthetic_pe32_cli(false, 0x2000)),
            None
        );
        assert_eq!(
            managed_extent(&build_synthetic_pe32_cli(true, u32::MAX)),
            None
        );

        let mut bad_pe = build_synthetic_pe32_cli(true, 0x2000);
        bad_pe[0x80..0x84].copy_from_slice(b"NOPE");
        assert_eq!(managed_extent(&bad_pe), None);
    }

    #[test]
    fn managed_extent_accepts_valid_pe32_cli_image() {
        let pe = build_synthetic_pe32_cli(true, 0x2000);
        assert_eq!(managed_extent(&pe), Some(0x400));
    }
}

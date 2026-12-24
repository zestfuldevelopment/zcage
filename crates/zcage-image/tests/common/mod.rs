//! Archives written byte by byte, so that they can hold what no tool would make.
#![allow(dead_code)]

/// An entry of a `tar` stream, whole.
pub fn entry(path: &[u8], kind: u8, mode: u32, content: &[u8]) -> Vec<u8> {
    let mut header = [0; 512];
    header[..path.len()].copy_from_slice(path);
    header[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    header[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[156] = kind;
    if matches!(kind, b'1' | b'2') {
        header[157..161].copy_from_slice(b"/etc");
    }
    header[257..265].copy_from_slice(b"ustar  \0");
    let mut all = summed(header).to_vec();
    all.extend(content);
    all.resize(all.len().next_multiple_of(512), 0);
    all
}

/// The header with its sum set right.
pub fn summed(mut header: [u8; 512]) -> [u8; 512] {
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header
}

pub fn file(path: &str, content: &str) -> Vec<u8> {
    entry(path.as_bytes(), b'0', 0o755, content.as_bytes())
}

/// The entries with the end mark.
pub fn tar(entries: &[Vec<u8>]) -> Vec<u8> {
    [entries.concat(), vec![0; 1024]].concat()
}

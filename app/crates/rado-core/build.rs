//! Scrambles the rule files into the program. Left as plain text they would sit inside
//! RADO's own files, where RADO (and other scanners) would find the very strings it hunts.
//! This hides them from pattern matching only: it is not encryption.

use std::path::PathBuf;

fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    for (source, name) in [("rules.json", "rules.bin"), ("rules-more.toml", "rules-more.bin"), ("rules.yar", "rules-yar.bin")] {
        println!("cargo:rerun-if-changed={source}");
        let mut bytes = std::fs::read(source).expect(source);
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte ^= (i as u8).wrapping_mul(31).wrapping_add(0x5A);
        }
        std::fs::write(out.join(name), bytes).expect(name);
    }
}

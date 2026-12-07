//! Runs public BIP39 constructor boundaries not covered by one maintained known answer.

use mhfe_core::Phrase;

/// The BIP39 all-high 256-bit vector: 23 `zoo` words and `vote`.
const ALL_HIGH_256: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut checked = 0;
    for bytes in [16, 20, 24, 28, 32] {
        let phrase = Phrase::from_entropy(&vec![0xff; bytes])?;
        assert_eq!(phrase.words(), bytes / 4 * 3);
        assert_eq!(Phrase::read(phrase.as_str())?.as_str(), phrase.as_str());
        checked += 1;
    }
    let all_high = Phrase::from_entropy(&[0xff; 32])?;
    assert_eq!(all_high.as_str(), ALL_HIGH_256);
    checked += 1;
    for bytes in [0, 1, 15, 17, 19, 21, 25, 31, 33, 64] {
        assert!(Phrase::from_entropy(&vec![0; bytes]).is_err(), "{bytes}");
        checked += 1;
    }
    println!("{checked} public BIP39 boundary checks passed");
    Ok(())
}

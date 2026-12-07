//! A share of the full-size vector replay, so that several processes replay it at once on a
//! computer with the memory for it: `MHFE_VECTOR_SHARE=k/n` replays every n-th item, the
//! transcripts then the recovery cases, starting at item k (from 0). Without it every item is
//! replayed.

use std::env::VarError;

/// Whether the item at `index` of the replay belongs to this process. A value that is not Unicode
/// is refused, never read as no share, which would replay every item.
pub(crate) fn mine(index: usize) -> bool {
    in_share(std::env::var("MHFE_VECTOR_SHARE"), index)
}

/// Whether the item at `index` belongs to `share`, the variable as `std::env::var` reads it.
fn in_share(share: Result<String, VarError>, index: usize) -> bool {
    let share = match share {
        Ok(share) => share,
        Err(VarError::NotPresent) => return true,
        Err(VarError::NotUnicode(share)) => {
            panic!("MHFE_VECTOR_SHARE must be k/n with k < n, not {share:?}")
        }
    };
    let (part, parts) = share
        .split_once('/')
        .and_then(|(part, parts)| Some((part.parse::<usize>().ok()?, parts.parse::<usize>().ok()?)))
        .filter(|&(part, parts)| parts > 0 && part < parts)
        .unwrap_or_else(|| panic!("MHFE_VECTOR_SHARE must be k/n with k < n, not {share:?}"));
    index % parts == part
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::panic::catch_unwind;

    use super::*;

    #[test]
    fn without_a_share_every_item_is_replayed() {
        assert!((0..20).all(|index| in_share(Err(VarError::NotPresent), index)));
    }

    #[test]
    fn the_shares_of_a_count_take_every_item_once() {
        for parts in 1..=5 {
            for index in 0..40 {
                let takers = (0..parts)
                    .filter(|part| in_share(Ok(format!("{part}/{parts}")), index))
                    .collect::<Vec<_>>();
                assert_eq!(takers, [index % parts], "item {index} of {parts} shares");
            }
        }
    }

    #[test]
    fn a_malformed_share_is_refused() {
        let malformed = [
            "", "1", "1/", "/2", "a/2", "1/b", "2/2", "3/2", "0/0", "-1/2", " 1/2", "1/2 ", "1/2/3",
        ];
        for share in malformed {
            let refused = catch_unwind(|| in_share(Ok(share.to_owned()), 0));
            assert!(refused.is_err(), "{share:?} was read as a share");
        }
    }

    #[test]
    fn a_share_that_is_not_unicode_is_refused() {
        let refused = catch_unwind(|| in_share(Err(VarError::NotUnicode(not_unicode())), 0));
        assert!(refused.is_err());
    }

    /// `0/2` followed by a byte that is not UTF-8.
    #[cfg(unix)]
    fn not_unicode() -> OsString {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(b"0/2\xff".to_vec())
    }

    /// `0/2` followed by an unpaired surrogate.
    #[cfg(windows)]
    fn not_unicode() -> OsString {
        use std::os::windows::ffi::OsStringExt;
        OsString::from_wide(&[u16::from(b'0'), u16::from(b'/'), u16::from(b'2'), 0xD800])
    }
}

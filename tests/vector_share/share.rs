//! A share of the full-size vector replay, so that several processes replay it at once on a
//! computer with the memory for it: `MHFE_VECTOR_SHARE=k/n` replays every n-th item, the
//! transcripts then the recovery cases, starting at item k (from 0). Without it every item is
//! replayed.

use std::env::VarError;

/// The indexes of this process's items among the replay's `items`. A share that takes none is
/// refused, so that a replay of nothing never passes, and so is a value that is not Unicode, never
/// read as no share, which would replay every item.
pub(crate) fn mine(items: usize) -> Vec<usize> {
    chosen(std::env::var("MHFE_VECTOR_SHARE"), items)
}

/// The indexes among `items` that `share`, the variable as `std::env::var` reads it, takes.
pub(crate) fn chosen(share: Result<String, VarError>, items: usize) -> Vec<usize> {
    let chosen: Vec<usize> = match parsed(share) {
        None => (0..items).collect(),
        Some((part, parts)) => (part..items).step_by(parts).collect(),
    };
    assert!(
        !chosen.is_empty(),
        "MHFE_VECTOR_SHARE takes none of the {items} items"
    );
    chosen
}

/// The share `k/n` as `(k, n)`, or `None` without one.
fn parsed(share: Result<String, VarError>) -> Option<(usize, usize)> {
    let share = match share {
        Ok(share) => share,
        Err(VarError::NotPresent) => return None,
        Err(VarError::NotUnicode(share)) => {
            panic!("MHFE_VECTOR_SHARE must be k/n with k < n, not {share:?}")
        }
    };
    let share = share
        .split_once('/')
        .and_then(|(part, parts)| Some((part.parse::<usize>().ok()?, parts.parse::<usize>().ok()?)))
        .filter(|&(part, parts)| parts > 0 && part < parts)
        .unwrap_or_else(|| panic!("MHFE_VECTOR_SHARE must be k/n with k < n, not {share:?}"));
    Some(share)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::panic::catch_unwind;

    use super::*;

    #[test]
    fn without_a_share_every_item_is_replayed() {
        assert_eq!(
            chosen(Err(VarError::NotPresent), 20),
            (0..20).collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_shares_of_a_count_take_every_item_once() {
        for parts in 1..=5 {
            let mut taken: Vec<usize> = (0..parts)
                .flat_map(|part| chosen(Ok(format!("{part}/{parts}")), 40))
                .collect();
            taken.sort_unstable();
            assert_eq!(taken, (0..40).collect::<Vec<_>>(), "{parts} shares");
        }
    }

    #[test]
    fn a_share_that_takes_no_item_is_refused() {
        for (share, items) in [("38/39", 38), ("1/2", 1), ("0/1", 0)] {
            let refused = catch_unwind(|| chosen(Ok(share.to_owned()), items));
            assert!(refused.is_err(), "{share} of {items} items passed");
        }
        assert!(catch_unwind(|| chosen(Err(VarError::NotPresent), 0)).is_err());
    }

    #[test]
    fn a_malformed_share_is_refused() {
        let malformed = [
            "", "1", "1/", "/2", "a/2", "1/b", "2/2", "3/2", "0/0", "-1/2", " 1/2", "1/2 ", "1/2/3",
        ];
        for share in malformed {
            let refused = catch_unwind(|| parsed(Ok(share.to_owned())));
            assert!(refused.is_err(), "{share:?} was read as a share");
        }
    }

    #[test]
    fn a_share_that_is_not_unicode_is_refused() {
        let refused = catch_unwind(|| parsed(Err(VarError::NotUnicode(not_unicode()))));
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

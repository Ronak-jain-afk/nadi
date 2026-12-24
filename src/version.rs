/// Parsed Arch package version components (`[epoch:]pkgver[-pkgrel]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Evr<'a> {
    pub(crate) epoch: &'a str,
    pub(crate) pkgver: &'a str,
    pub(crate) pkgrel: Option<&'a str>,
}

impl Evr<'_> {
    /// Return the pkgrel or the implicit `0` used by package delta classifiers.
    pub(crate) fn pkgrel_or_zero(&self) -> &str {
        self.pkgrel.unwrap_or("0")
    }
}

/// Split `[epoch:]pkgver[-pkgrel]` without allocating.
pub(crate) fn split_evr(ver: &str) -> Evr<'_> {
    let (epoch, rest) = match ver.split_once(':') {
        Some((e, r)) => (e, r),
        None => ("0", ver),
    };
    let (pkgver, pkgrel) = match rest.rsplit_once('-') {
        Some((v, r)) => (v, Some(r)),
        None => (rest, None),
    };
    Evr {
        epoch,
        pkgver,
        pkgrel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_evr_handles_epochs_hyphens_and_missing_pkgrel() {
        assert_eq!(
            split_evr("1:1.6.12-1"),
            Evr {
                epoch: "1",
                pkgver: "1.6.12",
                pkgrel: Some("1"),
            }
        );
        assert_eq!(
            split_evr("20250101"),
            Evr {
                epoch: "0",
                pkgver: "20250101",
                pkgrel: None,
            }
        );
        assert_eq!(split_evr("20250101").pkgrel_or_zero(), "0");
        assert_eq!(
            split_evr("2:1.0-1-2"),
            Evr {
                epoch: "2",
                pkgver: "1.0-1",
                pkgrel: Some("2"),
            }
        );
    }
}

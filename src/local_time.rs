//! Dates and times of the user's clock, without a calendar crate.

/// "2026-12-28 14:05" in local time. `at` is in Unix seconds.
pub fn date_and_minute(at: i64) -> String {
    let local = at + local_offset_secs(at);
    let (year, month, day) = unix_to_ymd(local);
    let of_day = local.rem_euclid(86_400);
    let (hour, minute) = (of_day / 3600, of_day % 3600 / 60);
    format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}")
}

/// Seconds the local clock is ahead of UTC at Unix time `ts`. Zero when the
/// system cannot tell.
#[cfg(unix)]
pub fn local_offset_secs(ts: i64) -> i64 {
    let time = ts as libc::time_t;
    // SAFETY: `tm` is plain data, so all zeroes is a valid value, and both
    // pointers are valid for the whole call.
    let mut local: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&time, &mut local) }.is_null() {
        return 0;
    }
    local.tm_gmtoff as i64
}

/// Seconds the local clock is ahead of UTC. Windows answers with the offset
/// in force today, also for a `ts` on the other side of a clock change.
#[cfg(windows)]
pub fn local_offset_secs(ts: i64) -> i64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::Storage::FileSystem::FileTimeToLocalFileTime;

    // FILETIME counts 100 ns ticks from the year 1601.
    const TICKS_PER_SEC: i64 = 10_000_000;
    const SECS_1601_TO_1970: i64 = 11_644_473_600;

    let ticks = (ts + SECS_1601_TO_1970) * TICKS_PER_SEC;
    let utc = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut local = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    // SAFETY: both pointers are valid for the whole call.
    if unsafe { FileTimeToLocalFileTime(&utc, &mut local) }.is_err() {
        return 0;
    }
    let local_ticks = (i64::from(local.dwHighDateTime) << 32) | i64::from(local.dwLowDateTime);
    (local_ticks - ticks) / TICKS_PER_SEC
}

/// Year, month (1 to 12) and day of a Unix time, in the proleptic Gregorian
/// calendar.
pub fn unix_to_ymd(ts: i64) -> (i64, i64, i64) {
    let z = ts.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    // The count above starts its years in March.
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// The start of that day; undoes [`unix_to_ymd`].
pub fn ymd_to_unix(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86_400
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_time_splits_into_year_month_and_day() {
        assert_eq!(unix_to_ymd(0), (1970, 1, 1));
        assert_eq!(unix_to_ymd(-1), (1969, 12, 31));
        assert_eq!(unix_to_ymd(1_551_744_000), (2019, 3, 5));
        assert_eq!(unix_to_ymd(1_709_164_800), (2024, 2, 29));
        assert_eq!(unix_to_ymd(1_709_251_199), (2024, 2, 29));
        assert_eq!(unix_to_ymd(1_709_251_200), (2024, 3, 1));
    }

    #[test]
    fn a_date_goes_back_to_its_unix_time() {
        for day in (-200_000..200_000).map(|day| day * 86_400) {
            let (year, month, of_month) = unix_to_ymd(day);
            assert_eq!(ymd_to_unix(year, month, of_month), day);
        }
    }

    #[test]
    fn a_date_with_its_minute_is_local() {
        // 2025-10-09 08:53:20 UTC
        let at = 1_760_000_000;
        let shown = date_and_minute(at - local_offset_secs(at));
        assert_eq!(shown, "2025-10-09 08:53");
    }
}

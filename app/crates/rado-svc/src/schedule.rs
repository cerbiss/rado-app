//! When scheduled scans are due. Pure date arithmetic, in local time.

use chrono::{Datelike, Duration, NaiveDateTime, NaiveTime};
use rado_ipc::Weekday;

fn day_number(day: Weekday) -> u32 {
    day as u32
}

/// The most recent scheduled moment that is not after `now`. `day` is `None` for daily.
pub fn latest(now: NaiveDateTime, at: (u32, u32), day: Option<Weekday>) -> NaiveDateTime {
    let time = NaiveTime::from_hms_opt(at.0, at.1, 0).unwrap_or(NaiveTime::MIN);
    let mut date = now.date();
    if let Some(day) = day {
        let behind = (date.weekday().num_days_from_monday() + 7 - day_number(day)) % 7;
        date -= Duration::days(behind.into());
    }
    let mut moment = date.and_time(time);
    if moment > now {
        moment -= Duration::days(if day.is_some() { 7 } else { 1 });
    }
    moment
}

/// The next scheduled moment after `now`.
pub fn next(now: NaiveDateTime, at: (u32, u32), day: Option<Weekday>) -> NaiveDateTime {
    latest(now, at, day) + Duration::days(if day.is_some() { 7 } else { 1 })
}

/// Due when a scheduled moment has passed since `since`: the last run, or the first time
/// the schedule was seen, so a missed scan is made up but installing starts nothing.
pub fn is_due(since: NaiveDateTime, now: NaiveDateTime, at: (u32, u32), day: Option<Weekday>) -> bool {
    latest(now, at, day) > since
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(text: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M").unwrap()
    }

    #[test]
    fn daily_scans_fall_due_once_and_catch_up() {
        let at = (12, 0);
        // 2026-12-10 is a Thursday.
        assert_eq!(latest(t("2026-12-10 11:59"), at, None), t("2026-12-09 12:00"));
        assert_eq!(latest(t("2026-12-10 12:00"), at, None), t("2026-12-10 12:00"));
        assert_eq!(next(t("2026-12-10 12:00"), at, None), t("2026-12-11 12:00"));
        assert!(!is_due(t("2026-12-10 11:00"), t("2026-12-10 11:30"), at, None));
        assert!(is_due(t("2026-12-10 11:00"), t("2026-12-10 12:01"), at, None));
        assert!(!is_due(t("2026-12-10 12:01"), t("2026-12-10 23:00"), at, None));
        // The PC was off for three days: one catch-up.
        assert!(is_due(t("2026-12-07 13:00"), t("2026-12-10 08:00"), at, None));
    }

    #[test]
    fn weekly_scans_use_the_chosen_day() {
        let sunday = Some(Weekday::Sunday);
        assert_eq!(latest(t("2026-12-10 09:00"), (13, 0), sunday), t("2026-12-06 13:00"));
        assert_eq!(next(t("2026-12-10 09:00"), (13, 0), sunday), t("2026-12-13 13:00"));
        assert_eq!(latest(t("2026-12-13 13:00"), (13, 0), sunday), t("2026-12-13 13:00"));
        let monday = Some(Weekday::Monday);
        assert_eq!(latest(t("2026-12-10 09:00"), (13, 0), monday), t("2026-12-07 13:00"));
    }
}

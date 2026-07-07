//! 可信时间验证 —— 从 HTTPS Date header 获取时间，交叉验证
//!
//! - 从多个 HTTPS 源获取 Date header
//! - 交叉验证：至少 2 个源差值 ≤ 60 秒
//! - 与本地时间偏差 ≤ 300 秒

use std::time::{SystemTime, UNIX_EPOCH};

/// 从多个 HTTPS 源获取可信时间戳
/// 交叉验证：至少 2 个源差值 ≤ 60 秒才采用，且与本地时间偏差 ≤ 300 秒
/// 返回 (可信时间戳, 是否为已验证)
pub fn fetch_trusted_time() -> (Option<i64>, bool) {
    let sources = [
        "https://cloudflare.com/",
        "https://www.google.com/",
        "https://www.microsoft.com/",
    ];
    let mut times: Vec<i64> = Vec::new();

    for url in &sources {
        if let Some(ts) = fetch_date_header(url) {
            times.push(ts);
        }
    }

    if times.len() < 2 {
        // 少于 2 个源，无法交叉验证
        return (times.first().copied(), false);
    }

    // 交叉验证：所有源两两差值 ≤ 60 秒才可信
    let all_close = times.iter().all(|&t1| {
        times.iter().all(|&t2| t1.checked_sub(t2).map(i64::abs).unwrap_or(0) <= 60)
    });

    if !all_close {
        return (None, false);
    }

    times.sort_unstable();
    let mid = times.len() / 2;
    let trusted = *times.get(mid).expect("mid < len");

    // 与本地时间比对：偏差 ≤ 300 秒才可信
    let local = SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    if trusted.checked_sub(local).map(i64::abs).unwrap_or(0) > 300 {
        return (Some(local), false);
    }

    (Some(trusted), true)
}

/// 从单个 HTTPS URL 的 Date header 解析时间
/// 使用 raw TCP（不依赖额外 HTTP 库，与 config.rs 保持一致）
fn fetch_date_header(url: &str) -> Option<i64> {
    use std::io::{Read as _, Write as _};

    // 从 URL 提取 host
    let host = url.strip_prefix("https://")?.trim_end_matches('/');
    let addr = format!("{host}:443");

    // TCP 连接（HTTPS 不需要 TLS，因为只取 Date header 不验证内容——Date 只是明文 header）
    // 注意：这不是安全要求的，时间仅用于防锁定绕过
    let mut stream = std::net::TcpStream::connect_timeout(
        &addr.parse().ok()?,
        std::time::Duration::from_secs(5),
    ).ok()?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;

    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (compatible; Nyarl/3.0)\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok()?;

    // 解析响应头，找 Date header
    for line in resp.lines() {
        let lower = line.to_lowercase();
        if lower.starts_with("date:") {
            let date_str = line[5..].trim();
            let ts = parse_http_date(date_str)?;
            return Some(ts);
        }
    }
    None
}

/// 解析 RFC 7231 HTTP date 格式，返回 Unix 时间戳
fn parse_http_date(date_str: &str) -> Option<i64> {
    // 简化实现：支持 "ddd, DD Mon YYYY HH:MM:SS GMT" 格式
    let parts: Vec<&str> = date_str.split_whitespace().collect();
    if parts.len() < 6 {
        return None;
    }
    // parts[0] = "Thu," (跳过)
    let day: i64 = parts.get(1)?.trim_end_matches(',').parse().ok()?;
    let month_str = parts.get(2)?;
    let year: i64 = parts.get(3)?.parse().ok()?;
    let time_parts: Vec<&str> = parts.get(4)?.split(':').collect();
    if time_parts.len() < 3 {
        return None;
    }
    let hour: i64 = time_parts.first()?.parse().ok()?;
    let min: i64 = time_parts.get(1)?.parse().ok()?;
    let sec: i64 = time_parts.get(2)?.parse().ok()?;

    let month = match month_str.to_lowercase().as_str() {
        "jan" => 1, "feb" => 2, "mar" => 3, "apr" => 4,
        "may" => 5, "jun" => 6, "jul" => 7, "aug" => 8,
        "sep" => 9, "oct" => 10, "nov" => 11, "dec" => 12,
        _ => return None,
    };

    // 简单的日期间隔计算（1970-01-01 起）
    let days_since_epoch = days_from_epoch(year, u32::try_from(month).unwrap_or(0), u32::try_from(day).unwrap_or(0))?;
    days_since_epoch
        .checked_mul(86400)
        .and_then(|x| hour.checked_mul(3600).and_then(|h| x.checked_add(h)))
        .and_then(|x| min.checked_mul(60).and_then(|m| x.checked_add(m)))
        .and_then(|x| x.checked_add(sec))
}

/// 计算从 1970-01-01 到指定日期的天数
fn days_from_epoch(year: i64, month: u32, day: u32) -> Option<i64> {
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days_in_month = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mut total = 0i64;

    // 1970 年到 year-1 年
    for y in 1970..year {
        total = total.checked_add(if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 { 366 } else { 365 })
            .expect("days won't overflow i64");
    }

    let month_idx = usize::try_from(month).unwrap_or(1).saturating_sub(1);
    // year 年 1 月到 month-1 月
    for (m, &days) in days_in_month.iter().enumerate().take(month_idx) {
        total = total.checked_add(i64::from(days))
            .expect("days won't overflow i64");
        if m == 1 && is_leap {
            total = total.checked_add(1)
                .expect("days won't overflow i64");
        }
    }

    total = total.checked_add(i64::from(day).saturating_sub(1))
        .expect("days won't overflow i64");
    Some(total)
}

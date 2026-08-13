//! 测试结果输出 — 文本 + 结构化

use crate::scenarios::TestResult;
use serde::Serialize;
use std::fs;

#[derive(Debug, Serialize)]
struct GroupSummary {
    group: String,
    total: usize,
    passed: usize,
    failed: usize,
}

#[derive(Debug, Serialize)]
struct TestSuite {
    timestamp: String,
    total: usize,
    passed: usize,
    failed: usize,
    groups: Vec<GroupSummary>,
    results: Vec<TestResult>,
}

/// 写入文本和 JSON 结果文件
pub(crate) fn write_all(results: &[TestResult]) -> Result<(), String> {
    let total = results.len();
    let passed = results.iter().filter(|r| r.passed).count();
    let failed = total - passed;
    let groups = summarize_groups(results);

    // 文本输出
    let mut log = format!(
        "Nyarl 后端测试报告\n\
         ==================\n\
         时间: {}\n\
         总计: {} | 通过: {} | 失败: {}\n\n",
        chrono_now(),
        total,
        passed,
        failed,
    );

    for r in results {
        let icon = if r.passed { "✓" } else { "✗" };
        log.push_str(&format!("{} {} — {}\n", icon, r.name, r.detail));
    }

    log.push_str(&format!(
        "\n汇总: {} 通过 / {} 失败 / {} 总计\n",
        passed, failed, total
    ));

    fs::write("test-results.log", &log)
        .map_err(|error| format!("write test-results.log: {error}"))?;
    println!("\n{}", log);

    // JSON 输出
    let suite = TestSuite {
        timestamp: chrono_now(),
        total,
        passed,
        failed,
        groups,
        results: results.to_vec(),
    };
    let json = serde_json::to_string_pretty(&suite)
        .map_err(|error| format!("serialize test-results.json: {error}"))?;
    fs::write("test-results.json", &json)
        .map_err(|error| format!("write test-results.json: {error}"))?;
    Ok(())
}

fn summarize_groups(results: &[TestResult]) -> Vec<GroupSummary> {
    use std::collections::BTreeMap;

    let mut map: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for result in results {
        let group = result
            .name
            .split_whitespace()
            .next()
            .unwrap_or("?")
            .chars()
            .take_while(|ch| ch.is_ascii_alphabetic())
            .collect::<String>();
        let entry = map.entry(group).or_insert((0, 0));
        entry.0 += 1;
        if result.passed {
            entry.1 += 1;
        }
    }

    map.into_iter()
        .map(|(group, (total, passed))| GroupSummary {
            group,
            total,
            passed,
            failed: total.saturating_sub(passed),
        })
        .collect()
}

fn chrono_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = d.as_secs();
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX);
    let time = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let h = time / 3600;
    let m = (time % 3600) / 60;
    let s = time % 60;
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02}Z",)
}

fn civil_from_days(days_since_unix_epoch: i64) -> (i32, u32, u32) {
    // Howard Hinnant's Gregorian conversion, with day 0 = 1970-01-01.
    let z = days_since_unix_epoch.saturating_add(719_468);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    (
        i32::try_from(year).unwrap_or(i32::MAX),
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

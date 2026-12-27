use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn gen_file(lang_idx: usize, file_idx: usize, modified: bool) -> (&'static str, String) {
    let mut s = String::with_capacity(8192);
    let delta = if modified { 100 } else { 0 };
    match lang_idx {
        0 => {
            s.push_str("export interface Item { id: number; value: number; }\n");
            for i in 0..100 {
                let v = if modified { i + 1000 } else { i };
                s.push_str(&format!(
                    "export function ts_{file_idx}_{i}(x: number): number {{ return x + {v} + {delta}; }}\n"
                ));
            }
            ("ts", s)
        }
        1 => {
            s.push_str("import React from 'react';\n");
            for i in 0..100 {
                let label = if modified { "updated" } else { "initial" };
                s.push_str(&format!(
                    "export const C_{file_idx}_{i} = () => <div data-i=\"{i}\">{label} {i}</div>;\n"
                ));
            }
            ("tsx", s)
        }
        2 => {
            s.push_str("from typing import Final\n\n");
            for i in 0..100 {
                let v = if modified { i + 1000 } else { i };
                s.push_str(&format!(
                    "def py_{file_idx}_{i}(x: int) -> int:\n    return x + {v}\n"
                ));
            }
            ("py", s)
        }
        3 => {
            s.push_str("package bench\n\n");
            for i in 0..100 {
                let v = if modified { i + 1000 } else { i };
                s.push_str(&format!(
                    "func Go{file_idx}_{i}(x int) int {{ return x + {v} }}\n"
                ));
            }
            ("go", s)
        }
        _ => {
            s.push_str("// rust bench module\n");
            for i in 0..100 {
                let v = if modified { i + 1000 } else { i };
                s.push_str(&format!(
                    "pub fn rs_{file_idx}_{i}(x: i64) -> i64 {{ x + {v} }}\n"
                ));
            }
            ("rs", s)
        }
    }
}

#[cfg(windows)]
#[repr(C)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

#[cfg(windows)]
unsafe extern "system" {
    fn K32GetProcessMemoryInfo(
        process: *mut core::ffi::c_void,
        ppsmem_counters: *mut ProcessMemoryCounters,
        cb: u32,
    ) -> i32;
}

fn run_timed(exe: &Path, cwd: &Path, args: &[&str]) -> (f64, String, f64) {
    use std::process::Stdio;
    let start = Instant::now();
    let mut child = Command::new(exe)
        .current_dir(cwd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn release binary");

    #[cfg(windows)]
    let raw_handle = {
        use std::os::windows::io::AsRawHandle;
        child.as_raw_handle()
    };

    let status = child.wait().expect("wait child");
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    assert!(status.success(), "binary failed: {status}");

    #[cfg(windows)]
    let peak_mb = {
        let mut pmc = ProcessMemoryCounters {
            cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
            page_fault_count: 0,
            peak_working_set_size: 0,
            working_set_size: 0,
            quota_peak_paged_pool_usage: 0,
            quota_paged_pool_usage: 0,
            quota_peak_non_paged_pool_usage: 0,
            quota_non_paged_pool_usage: 0,
            pagefile_usage: 0,
            peak_pagefile_usage: 0,
        };
        let ok = unsafe { K32GetProcessMemoryInfo(raw_handle, &mut pmc, pmc.cb) };
        if ok != 0 {
            pmc.peak_working_set_size as f64 / (1024.0 * 1024.0)
        } else {
            0.0
        }
    };
    #[cfg(not(windows))]
    let peak_mb = 0.0;

    let mut stdout = String::new();
    if let Some(mut out) = child.stdout.take() {
        use std::io::Read;
        let _ = out.read_to_string(&mut stdout);
    }

    (elapsed_ms, stdout, peak_mb)
}

fn median(vals: &mut [f64]) -> f64 {
    vals.sort_by(|a, b| a.total_cmp(b));
    vals[vals.len() / 2]
}

fn parse_metric(line: &str, key: &str) -> f64 {
    for tok in line.split_whitespace() {
        if let Some(rest) = tok.strip_prefix(&format!("{key}="))
            && let Ok(v) = rest.parse::<f64>()
        {
            return v;
        }
    }
    0.0
}

fn main() {
    let check_budgets = std::env::args().any(|a| a == "--check-budgets");
    let exe_name = if cfg!(windows) {
        "tovmek.exe"
    } else {
        "tovmek"
    };
    let exe = std::env::current_dir()
        .expect("cwd")
        .join("target")
        .join("release")
        .join(exe_name);
    assert!(exe.exists(), "missing release binary at {}", exe.display());

    let size_bytes = fs::metadata(&exe).expect("stat binary").len();
    let size_mb = size_bytes as f64 / (1024.0 * 1024.0);

    let repo = tempfile::tempdir().expect("tempdir");
    let root = repo.path();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "bench@example.com"]);
    git(root, &["config", "user.name", "Bench"]);
    git(root, &["config", "core.autocrlf", "false"]);

    for i in 0..50 {
        let (ext, content) = gen_file(i % 5, i, false);
        fs::write(root.join(format!("mod_{i:02}.{ext}")), content).unwrap();
    }
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "base"]);

    for i in 0..50 {
        let (ext, content) = gen_file(i % 5, i, true);
        fs::write(root.join(format!("mod_{i:02}.{ext}")), content).unwrap();
    }

    // Warm up OS loader / AV scan on fresh unsigned binaries before timing.
    let _ = run_timed(&exe, root, &["--help"]);

    let mut help_ms = Vec::new();
    for _ in 0..5 {
        let (ms, _, _) = run_timed(&exe, root, &["--help"]);
        help_ms.push(ms);
    }

    let mut wall_ms = Vec::new();
    let mut ingest_ms = Vec::new();
    let mut diff_ms = Vec::new();
    let mut parse_ms = Vec::new();
    let mut analyze_ms = Vec::new();
    let mut internal_total_ms = Vec::new();
    let mut peak_rss_mb = Vec::new();
    let mut last_summary = String::new();

    // Warm up git + filesystem caches before timing full runs.
    let _ = run_timed(&exe, root, &["--timings"]);

    for _ in 0..5 {
        let (ms, out, rss) = run_timed(&exe, root, &["--timings"]);
        wall_ms.push(ms);
        peak_rss_mb.push(rss);
        for line in out.lines() {
            if line.starts_with("timings:") {
                ingest_ms.push(parse_metric(line, "ingest_ms"));
                diff_ms.push(parse_metric(line, "diff_ms"));
                parse_ms.push(parse_metric(line, "parse_ms"));
                analyze_ms.push(parse_metric(line, "analyze_ms"));
                internal_total_ms.push(parse_metric(line, "total_ms"));
            } else if !line.trim().is_empty() {
                last_summary = line.trim().to_string();
            }
        }
    }

    let help_med = median(&mut help_ms);
    let wall_med = median(&mut wall_ms);
    let internal_med = median(&mut internal_total_ms);
    let ingest_med = median(&mut ingest_ms);
    let diff_med = median(&mut diff_ms);
    let parse_med = median(&mut parse_ms);
    let analyze_med = median(&mut analyze_ms);
    let rss_med = median(&mut peak_rss_mb);

    println!("summary: {last_summary}");
    println!("binary_size_mb: {size_mb:.2} ({size_bytes} bytes)");
    println!("cold_help_median_ms: {help_med:.2} (runs: {help_ms:?})");
    println!("full_wall_median_ms: {wall_med:.2} (runs: {wall_ms:?})");
    println!("internal_total_median_ms: {internal_med:.2}");
    println!("ingest_median_ms: {ingest_med:.2}");
    println!("diff_median_ms: {diff_med:.2}");
    println!("parse_median_ms: {parse_med:.2}");
    println!("analyze_median_ms: {analyze_med:.2}");
    println!("peak_rss_median_mb: {rss_med:.2} (runs: {peak_rss_mb:?})");

    if check_budgets {
        let wall_limit = if cfg!(windows) {
            400.0
        } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
            450.0
        } else if cfg!(target_os = "macos") {
            350.0
        } else {
            250.0
        };
        let help_limit = if cfg!(windows) { 40.0 } else { 25.0 };
        let mut breaches = Vec::new();
        if size_mb > 25.0 {
            breaches.push(format!("binary_size_mb {size_mb:.2} > 25.00"));
        }
        if rss_med > 80.0 {
            breaches.push(format!("peak_rss_median_mb {rss_med:.2} > 80.00"));
        }
        if wall_med > wall_limit {
            breaches.push(format!(
                "full_wall_median_ms {wall_med:.2} > {wall_limit:.2}"
            ));
        }
        if help_med > help_limit {
            breaches.push(format!(
                "cold_help_median_ms {help_med:.2} > {help_limit:.2}"
            ));
        }
        if !breaches.is_empty() {
            eprintln!("budget breach(es):");
            for b in breaches {
                eprintln!("  - {b}");
            }
            std::process::exit(1);
        }
        println!("budgets: PASS");
    }
}

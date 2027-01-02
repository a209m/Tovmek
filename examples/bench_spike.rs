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

#[cfg(unix)]
#[repr(C)]
struct Timeval {
    _tv_sec: core::ffi::c_long,
    #[cfg(target_os = "macos")]
    _tv_usec: core::ffi::c_int,
    #[cfg(not(target_os = "macos"))]
    _tv_usec: core::ffi::c_long,
}

#[cfg(unix)]
#[repr(C)]
struct Rusage {
    _ru_utime: Timeval,
    _ru_stime: Timeval,
    ru_maxrss: core::ffi::c_long,
    _ru_ixrss: core::ffi::c_long,
    _ru_idrss: core::ffi::c_long,
    _ru_isrss: core::ffi::c_long,
    _ru_minflt: core::ffi::c_long,
    _ru_majflt: core::ffi::c_long,
    _ru_nswap: core::ffi::c_long,
    _ru_inblock: core::ffi::c_long,
    _ru_oublock: core::ffi::c_long,
    _ru_msgsnd: core::ffi::c_long,
    _ru_msgrcv: core::ffi::c_long,
    _ru_nsignals: core::ffi::c_long,
    _ru_nvcsw: core::ffi::c_long,
    _ru_nivcsw: core::ffi::c_long,
}

#[cfg(windows)]
fn query_windows_peak_mb(raw_handle: *mut core::ffi::c_void) -> f64 {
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
}

#[cfg(unix)]
unsafe extern "C" {
    fn wait4(
        pid: core::ffi::c_int,
        status: *mut core::ffi::c_int,
        options: core::ffi::c_int,
        rusage: *mut Rusage,
    ) -> core::ffi::c_int;
}

#[cfg(unix)]
fn wait_child_rusage(child: &std::process::Child) -> (std::process::ExitStatus, f64) {
    use std::os::unix::process::ExitStatusExt;
    let pid = core::ffi::c_int::try_from(child.id()).expect("child pid fits in pid_t");
    let mut raw_status: core::ffi::c_int = 0;
    let mut usage: Rusage = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe { wait4(pid, &mut raw_status, 0, &mut usage) };
        if rc == pid {
            break;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            panic!("wait4({pid}) failed: {err}");
        }
        panic!("wait4({pid}) returned unexpected pid {rc}");
    }
    let peak_mb = if cfg!(target_os = "macos") {
        usage.ru_maxrss as f64 / (1024.0 * 1024.0)
    } else {
        usage.ru_maxrss as f64 / 1024.0
    };
    (std::process::ExitStatus::from_raw(raw_status), peak_mb)
}

fn run_timed(exe: &Path, cwd: &Path, args: &[&str]) -> (f64, String, f64) {
    use std::io::Read;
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

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (status, stdout, stderr, peak_mb) = std::thread::scope(|s| {
        let out_handle = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                out.read_to_end(&mut buf).expect("read child stdout");
            }
            String::from_utf8_lossy(&buf).into_owned()
        });
        let err_handle = s.spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                err.read_to_end(&mut buf).expect("read child stderr");
            }
            String::from_utf8_lossy(&buf).into_owned()
        });
        #[cfg(unix)]
        let (status, peak_mb) = wait_child_rusage(&child);
        #[cfg(windows)]
        let (status, peak_mb) = {
            let status = child.wait().expect("wait child");
            (status, query_windows_peak_mb(raw_handle))
        };
        #[cfg(not(any(unix, windows)))]
        let (status, peak_mb) = (child.wait().expect("wait child"), 0.0);
        let stdout = out_handle.join().expect("join stdout reader");
        let stderr = err_handle.join().expect("join stderr reader");
        (status, stdout, stderr, peak_mb)
    });

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    assert!(status.success(), "binary failed: {status}\n{stderr}");

    (elapsed_ms, stdout, peak_mb)
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["config", "user.email", "bench@example.com"]);
    git(dir, &["config", "user.name", "Bench"]);
    git(dir, &["config", "core.autocrlf", "false"]);
}

fn movable_fn(lang_idx: usize, idx: usize) -> String {
    match lang_idx {
        0 => format!(
            "export function moved_ts_{idx}(v: number): number {{ \
             if (v < 0) {{ return 0; }} return v + 42; }}\n"
        ),
        1 => format!(
            "export const MovedC_{idx} = (p: {{ n: number }}) => <span>{{p.n + 42}}</span>;\n"
        ),
        2 => format!(
            "def moved_py_{idx}(v: int) -> int:\n    if v < 0:\n        return 0\n    return v + 42\n"
        ),
        3 => {
            format!("func MovedGo_{idx}(v int) int {{ if v < 0 {{ return 0 }}; return v + 42 }}\n")
        }
        _ => {
            format!("pub fn moved_rs_{idx}(v: i64) -> i64 {{ if v < 0 {{ return 0; }} v + 42 }}\n")
        }
    }
}

fn gen_minified_json(min_bytes: usize, modified: bool) -> String {
    let mut s = String::with_capacity(min_bytes + 128);
    s.push_str("{\"items\":[");
    let mut i = 0usize;
    let tag = if modified { "b" } else { "a" };
    while s.len() < min_bytes {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"id\":{i},\"tag\":\"{tag}\",\"val\":{}}}",
            i * 7
        ));
        i += 1;
    }
    s.push_str("]}");
    s
}

fn gen_nested_ast(depth: usize, modified: bool) -> String {
    let mut s = String::with_capacity(depth * 24 + 128);
    s.push_str("export function deep(x: number): number {\n");
    for i in 0..depth {
        let cmp = if modified && i == depth - 1 {
            ">="
        } else {
            ">"
        };
        s.push_str(&format!("if (x {cmp} {i}) {{\n"));
    }
    s.push_str("return x;\n");
    for _ in 0..depth {
        s.push_str("}\n");
    }
    s.push_str("return 0;\n}\n");
    s
}

fn run_scenario(exe: &Path, name: &str, dir: &Path) {
    let (ms, out, rss) = run_timed(exe, dir, &["--timings"]);
    let internal = out
        .lines()
        .find(|l| l.starts_with("timings:"))
        .map(|l| parse_metric(l, "total_ms"))
        .unwrap_or(0.0);
    println!(
        "scenario {name}: wall_ms={ms:.2} internal_total_ms={internal:.2} peak_rss_mb={rss:.2}"
    );
}

fn run_extra_scenarios(exe: &Path) {
    // 1. 200-file refactor with 20 cross-file moves.
    let s1 = tempfile::tempdir().expect("tempdir refactor");
    let r1 = s1.path();
    init_repo(r1);
    for i in 0..200 {
        let (ext, mut content) = gen_file(i % 5, i, false);
        if i < 20 {
            content.push_str(&movable_fn(i % 5, i));
        }
        fs::write(r1.join(format!("mod_{i:03}.{ext}")), content).unwrap();
    }
    git(r1, &["add", "."]);
    git(r1, &["commit", "-q", "-m", "base"]);
    for i in 0..200 {
        let (ext, mut content) = gen_file(i % 5, i, true);
        if (100..120).contains(&i) {
            content.push_str(&movable_fn(i % 5, i - 100));
        }
        fs::write(r1.join(format!("mod_{i:03}.{ext}")), content).unwrap();
    }
    run_scenario(exe, "refactor_200_files", r1);

    // 2. 500 KB minified JSON.
    let s2 = tempfile::tempdir().expect("tempdir json");
    let r2 = s2.path();
    init_repo(r2);
    let target_bytes = 500 * 1024;
    fs::write(r2.join("data.json"), gen_minified_json(target_bytes, false)).unwrap();
    git(r2, &["add", "."]);
    git(r2, &["commit", "-q", "-m", "base"]);
    fs::write(r2.join("data.json"), gen_minified_json(target_bytes, true)).unwrap();
    run_scenario(exe, "minified_json_500kb", r2);

    // 3. 200-deep nested AST.
    let s3 = tempfile::tempdir().expect("tempdir nested");
    let r3 = s3.path();
    init_repo(r3);
    fs::write(r3.join("deep.ts"), gen_nested_ast(200, false)).unwrap();
    git(r3, &["add", "."]);
    git(r3, &["commit", "-q", "-m", "base"]);
    fs::write(r3.join("deep.ts"), gen_nested_ast(200, true)).unwrap();
    run_scenario(exe, "nested_ast_200_deep", r3);

    // 4. CRLF repo.
    let s4 = tempfile::tempdir().expect("tempdir crlf");
    let r4 = s4.path();
    init_repo(r4);
    for i in 0..50 {
        let (ext, content) = gen_file(i % 5, i, false);
        fs::write(
            r4.join(format!("mod_{i:02}.{ext}")),
            content.replace('\n', "\r\n"),
        )
        .unwrap();
    }
    git(r4, &["add", "."]);
    git(r4, &["commit", "-q", "-m", "base"]);
    for i in 0..50 {
        let (ext, content) = gen_file(i % 5, i, true);
        fs::write(
            r4.join(format!("mod_{i:02}.{ext}")),
            content.replace('\n', "\r\n"),
        )
        .unwrap();
    }
    run_scenario(exe, "crlf_repo", r4);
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
    let run_scenarios = std::env::args().any(|a| a == "--scenarios");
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
    init_repo(root);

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

    if run_scenarios {
        run_extra_scenarios(&exe);
    }
}

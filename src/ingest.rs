use std::collections::HashMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;

const ZERO_OID_HEX: &str = "0000000000000000000000000000000000000000";
const MAX_READ_BYTES: usize = 8 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffTarget {
    WorkingTree,
    Staged,
    Range(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Blob,
    Submodule,
    Symlink,
    Unmerged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Modified,
    Deleted,
    Renamed { old_path: String },
    Copied { old_path: String },
    TypeChange,
    Unmerged,
}

#[derive(Debug, Clone)]
pub struct ChangedFile {
    pub path: String,
    pub old_path: Option<String>,
    pub kind: ChangeKind,
    pub entry_kind: EntryKind,
    pub old_bytes: Option<Vec<u8>>,
    pub new_bytes: Option<Vec<u8>>,
}

#[derive(Debug)]
pub struct IngestError(pub String);

impl fmt::Display for IngestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IngestError {}

struct RawEntry {
    old_mode: String,
    new_mode: String,
    old_oid: String,
    new_oid: String,
    status: char,
    old_path: String,
    new_path: String,
}

fn git_err(label: &str, out: &std::process::Output) -> IngestError {
    let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if msg.is_empty() {
        IngestError(format!("{label} exited {}", out.status))
    } else {
        IngestError(msg)
    }
}

/// Resolve the git repository root for `start` without spawning git when `.git` is visible.
pub fn resolve_repo_root(start: &Path) -> Result<PathBuf, IngestError> {
    let has_git_env =
        std::env::var_os("GIT_DIR").is_some() || std::env::var_os("GIT_WORK_TREE").is_some();
    if !has_git_env && !start.as_os_str().is_empty() {
        let resolved = if start.is_absolute() {
            Some(start.to_path_buf())
        } else {
            std::env::current_dir().ok().map(|cwd| cwd.join(start))
        };
        if let Some(base) = resolved
            && !base.components().any(|c| matches!(c, Component::ParentDir))
        {
            let mut clean = PathBuf::new();
            for comp in base.components() {
                if !matches!(comp, Component::CurDir) {
                    clean.push(comp.as_os_str());
                }
            }
            if clean.is_absolute() && clean.is_dir() {
                for dir in clean.ancestors() {
                    if !dir.as_os_str().is_empty() && dir.join(".git").exists() {
                        return Ok(dir.to_path_buf());
                    }
                }
            }
        }
    }
    let out = git_cmd(start)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .map_err(|e| IngestError(format!("failed to run git rev-parse: {e}")))?;
    if !out.status.success() {
        return Err(git_err("git rev-parse", &out));
    }
    let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(PathBuf::from(root))
}

/// Convert a path to Windows extended-length (`\\?\`) form when it exceeds 240 chars.
pub fn to_long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if s.len() <= 240 || s.starts_with(r"\\?\") {
            return path.to_path_buf();
        }
        let abs = path.canonicalize().unwrap_or_else(|_| {
            let base = if path.is_absolute() {
                path.to_path_buf()
            } else {
                std::env::current_dir()
                    .map(|cwd| cwd.join(path))
                    .unwrap_or_else(|_| path.to_path_buf())
            };
            // Extended-length `\\?\` paths reject `/` separators on Windows.
            PathBuf::from(base.to_string_lossy().replace('/', r"\"))
        });
        let abs_s = abs.to_string_lossy();
        if abs_s.starts_with(r"\\?\") {
            return abs;
        }
        let win_s = abs_s.replace('/', r"\");
        if let Some(rest) = win_s.strip_prefix(r"\\") {
            return PathBuf::from(format!(r"\\?\UNC\{rest}"));
        }
        PathBuf::from(format!(r"\\?\{win_s}"))
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn build_diff_cmd(
    repo_root: &Path,
    target: &DiffTarget,
    head_ref: &str,
) -> Result<Command, IngestError> {
    let mut cmd = git_cmd(repo_root);
    cmd.args(["diff", "--raw", "--no-abbrev", "-z", "-M"]);
    match target {
        DiffTarget::WorkingTree => {
            cmd.args([head_ref, "--"]);
        }
        DiffTarget::Staged => {
            cmd.args(["--cached", head_ref, "--"]);
        }
        DiffTarget::Range(range) => {
            if range.trim().is_empty() {
                return Err(IngestError(
                    "invalid diff range: range cannot be empty".to_string(),
                ));
            }
            if range.starts_with('-') {
                return Err(IngestError(format!("invalid diff range: {range}")));
            }
            cmd.arg(range).arg("--");
        }
    }
    Ok(cmd)
}

fn is_unborn_head_err(stderr: &[u8]) -> bool {
    let msg = String::from_utf8_lossy(stderr);
    msg.contains("ambiguous argument 'HEAD'")
        || msg.contains("bad revision 'HEAD'")
        || msg.contains("unknown revision")
}

fn empty_tree_oid(repo_root: &Path) -> Result<String, IngestError> {
    let child = git_cmd(repo_root)
        .args(["hash-object", "-t", "tree", "--stdin"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| IngestError(format!("failed to run git hash-object: {e}")))?;
    let out = child
        .wait_with_output()
        .map_err(|e| IngestError(format!("failed waiting for git hash-object: {e}")))?;
    if !out.status.success() {
        return Err(git_err("git hash-object", &out));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn ingest(repo_root: &Path, target: &DiffTarget) -> Result<Vec<ChangedFile>, IngestError> {
    let mut cmd = build_diff_cmd(repo_root, target, "HEAD")?;

    let (mut diff_out, untracked) = if matches!(target, DiffTarget::WorkingTree) {
        thread::scope(|s| -> Result<_, IngestError> {
            let ls_handle = s.spawn(|| {
                git_cmd(repo_root)
                    .args(["ls-files", "--others", "--exclude-standard", "-z"])
                    .output()
            });
            let diff_out = cmd
                .output()
                .map_err(|e| IngestError(format!("failed to run git diff: {e}")))?;
            let ls_out = ls_handle
                .join()
                .map_err(|_| IngestError("ls-files thread panicked".to_string()))?
                .map_err(|e| IngestError(format!("failed to run git ls-files: {e}")))?;
            if !ls_out.status.success() {
                return Err(git_err("git ls-files", &ls_out));
            }
            Ok((diff_out, parse_nul_paths(&ls_out.stdout)))
        })?
    } else {
        let diff_out = cmd
            .output()
            .map_err(|e| IngestError(format!("failed to run git diff: {e}")))?;
        (diff_out, Vec::new())
    };
    // Retry against empty tree when HEAD is unborn (0 commits) — zero overhead on normal repos.
    if !diff_out.status.success()
        && matches!(target, DiffTarget::WorkingTree | DiffTarget::Staged)
        && is_unborn_head_err(&diff_out.stderr)
    {
        let empty_tree = empty_tree_oid(repo_root)?;
        diff_out = build_diff_cmd(repo_root, target, &empty_tree)?
            .output()
            .map_err(|e| IngestError(format!("failed to run git diff against empty tree: {e}")))?;
    }
    if !diff_out.status.success() {
        return Err(git_err("git diff", &diff_out));
    }

    let raw_entries = parse_raw_z(&diff_out.stdout)?;

    // Collect unique blob OIDs to fetch in ONE `git cat-file --batch -Z` call.
    // Note: on Windows git 2.54, `--batch --filters -Z` rejects `<rev>:<path>` and
    // bare `<oid>` with "missing path", and for `<oid> <path>` reports the unfiltered
    // byte length in the header while emitting filtered CRLF bytes. Fetching raw
    // blobs by OID and normalizing CRLF->LF avoids both bugs and skips filter overhead.
    let mut oid_demand: HashMap<String, usize> = HashMap::new();
    let mut oids = Vec::new();
    let mut queue_oid = |oid: &str| {
        if is_zero_oid(oid) {
            return;
        }
        if let Some(count) = oid_demand.get_mut(oid) {
            *count += 1;
        } else {
            oid_demand.insert(oid.to_string(), 1);
            oids.push(oid.to_string());
        }
    };

    for entry in &raw_entries {
        let old_is_blob = is_blob_mode(&entry.old_mode);
        let new_is_blob = is_blob_mode(&entry.new_mode);
        if entry.status == 'T' {
            if old_is_blob {
                queue_oid(&entry.old_oid);
            }
            if new_is_blob && !matches!(target, DiffTarget::WorkingTree) {
                queue_oid(&entry.new_oid);
            }
        } else if entry.status == 'U'
            && is_zero_oid(&entry.old_oid)
            && matches!(target, DiffTarget::WorkingTree)
        {
            // Resolve HEAD:<path> so untouched HEAD lines in unmerged files are not re-flagged as added.
            queue_oid(&format!("HEAD:{}", entry.new_path));
        } else if matches!(
            classify_entry_kind(entry),
            EntryKind::Blob | EntryKind::Unmerged
        ) {
            queue_oid(&entry.old_oid);
            if entry.status != 'D' && !matches!(target, DiffTarget::WorkingTree) {
                queue_oid(&entry.new_oid);
            }
        }
    }

    let mut blobs = if oids.is_empty() {
        HashMap::new()
    } else {
        batch_read_blobs(repo_root, &oids)?
    };

    let mut take_blob = |oid: &str| -> Option<Vec<u8>> {
        let count = oid_demand.get_mut(oid)?;
        if *count <= 1 {
            oid_demand.remove(oid);
            blobs.remove(oid).map(normalize_text_eol_owned)
        } else {
            *count -= 1;
            blobs.get(oid).map(|b| normalize_text_eol(b))
        }
    };

    let mut files = Vec::with_capacity(raw_entries.len() + untracked.len());

    for entry in raw_entries {
        let mut entry_kind = classify_entry_kind(&entry);
        let old_is_blob = is_blob_mode(&entry.old_mode);
        let new_is_blob = is_blob_mode(&entry.new_mode);
        if entry.status == 'T' && (old_is_blob || new_is_blob) {
            entry_kind = EntryKind::Blob;
        }
        let kind = match entry.status {
            'A' => ChangeKind::Added,
            'D' => ChangeKind::Deleted,
            'R' => ChangeKind::Renamed {
                old_path: entry.old_path.clone(),
            },
            'C' => ChangeKind::Copied {
                old_path: entry.old_path.clone(),
            },
            'T' => ChangeKind::TypeChange,
            'U' => ChangeKind::Unmerged,
            _ => ChangeKind::Modified,
        };
        let old_path = match &kind {
            ChangeKind::Renamed { old_path } | ChangeKind::Copied { old_path } => {
                Some(old_path.clone())
            }
            _ => None,
        };

        let (old_bytes, new_bytes) = if !matches!(entry_kind, EntryKind::Blob | EntryKind::Unmerged)
        {
            (None, None)
        } else {
            let old = if entry.status == 'T' && !old_is_blob {
                None
            } else if !is_zero_oid(&entry.old_oid) {
                take_blob(&entry.old_oid)
            } else if entry.status == 'U' && matches!(target, DiffTarget::WorkingTree) {
                take_blob(&format!("HEAD:{}", entry.new_path))
            } else {
                None
            };
            let new = if entry.status == 'D' || (entry.status == 'T' && !new_is_blob) {
                None
            } else if matches!(target, DiffTarget::WorkingTree) {
                read_worktree_file(repo_root, &entry.new_path).map(normalize_text_eol_owned)
            } else if !is_zero_oid(&entry.new_oid) {
                take_blob(&entry.new_oid)
            } else if !matches!(target, DiffTarget::Staged) {
                read_worktree_file(repo_root, &entry.new_path).map(normalize_text_eol_owned)
            } else {
                None
            };
            (old, new)
        };

        files.push(ChangedFile {
            path: entry.new_path,
            old_path,
            kind,
            entry_kind,
            old_bytes,
            new_bytes,
        });
    }

    for path in untracked {
        let full = to_long_path(&repo_root.join(&path));
        let Ok(meta) = std::fs::symlink_metadata(&full) else {
            continue;
        };
        let (entry_kind, new_bytes) = if meta.file_type().is_symlink() {
            (EntryKind::Symlink, None)
        } else if meta.is_file() {
            let bytes = read_worktree_file(repo_root, &path).map(normalize_text_eol_owned);
            (EntryKind::Blob, bytes)
        } else {
            continue;
        };

        files.push(ChangedFile {
            path,
            old_path: None,
            kind: ChangeKind::Added,
            entry_kind,
            old_bytes: None,
            new_bytes,
        });
    }

    Ok(files)
}

fn git_cmd(repo_root: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo_root)
        .args(["-c", "core.quotepath=false"])
        .env("LC_ALL", "C")
        .env("GIT_OPTIONAL_LOCKS", "0");
    #[cfg(windows)]
    cmd.args(["-c", "core.longpaths=true"]);
    cmd
}

fn is_blob_mode(mode: &str) -> bool {
    matches!(mode, "100644" | "100755")
}

fn is_zero_oid(oid: &str) -> bool {
    oid == ZERO_OID_HEX || oid.bytes().all(|b| b == b'0')
}

fn classify_entry_kind(entry: &RawEntry) -> EntryKind {
    if entry.status == 'U' {
        return EntryKind::Unmerged;
    }
    if entry.new_mode == "160000" || (entry.new_mode == "000000" && entry.old_mode == "160000") {
        return EntryKind::Submodule;
    }
    if entry.new_mode == "120000" || (entry.new_mode == "000000" && entry.old_mode == "120000") {
        return EntryKind::Symlink;
    }
    EntryKind::Blob
}

fn parse_raw_z(bytes: &[u8]) -> Result<Vec<RawEntry>, IngestError> {
    let mut entries = Vec::new();
    let mut iter = bytes.split(|&b| b == 0).filter(|s| !s.is_empty());

    while let Some(header_bytes) = iter.next() {
        let header = String::from_utf8_lossy(header_bytes);
        let Some(rest) = header.strip_prefix(':') else {
            return Err(IngestError(format!("unexpected raw diff header: {header}")));
        };
        let mut parts = rest.split_whitespace();
        let (Some(old_mode), Some(new_mode), Some(old_oid), Some(new_oid), Some(status_str)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(IngestError(format!("malformed raw diff header: {header}")));
        };
        let status = status_str.chars().next().unwrap_or('M');
        let Some(first_path) = iter.next() else {
            return Err(IngestError(format!(
                "missing path for diff entry: {header}"
            )));
        };
        let first_path_str = String::from_utf8_lossy(first_path).into_owned();
        let (old_path, new_path) = if matches!(status, 'R' | 'C') {
            let Some(second_path) = iter.next() else {
                return Err(IngestError(format!(
                    "missing destination path for rename/copy: {first_path_str}"
                )));
            };
            (
                first_path_str,
                String::from_utf8_lossy(second_path).into_owned(),
            )
        } else {
            (first_path_str.clone(), first_path_str)
        };

        entries.push(RawEntry {
            old_mode: old_mode.to_string(),
            new_mode: new_mode.to_string(),
            old_oid: old_oid.to_string(),
            new_oid: new_oid.to_string(),
            status,
            old_path,
            new_path,
        });
    }

    Ok(entries)
}

fn parse_nul_paths(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect()
}

fn batch_read_blobs(
    repo_root: &Path,
    oids: &[String],
) -> Result<HashMap<String, Vec<u8>>, IngestError> {
    let mut child = git_cmd(repo_root)
        .args(["cat-file", "--batch", "-Z"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| IngestError(format!("failed to spawn git cat-file: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| IngestError("failed to open cat-file stdin".to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| IngestError("failed to open cat-file stdout".to_string()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| IngestError("failed to open cat-file stderr".to_string()))?;

    let (out, read_err, write_res, stderr_buf, completed_all) = thread::scope(|s| {
        // Dedicated writer thread prevents pipe deadlock on >64KB query batches.
        let writer = s.spawn(move || -> std::io::Result<()> {
            for oid in oids {
                stdin.write_all(oid.as_bytes())?;
                stdin.write_all(&[0])?;
            }
            stdin.flush()?;
            drop(stdin);
            Ok(())
        });

        // Drain stderr concurrently (cap retained bytes) so child never blocks on a full stderr pipe.
        let err_reader = s.spawn(move || -> Vec<u8> {
            let mut buf = Vec::new();
            if let Err(e) =
                std::io::copy(&mut (&mut stderr).take(MAX_STDERR_BYTES as u64), &mut buf)
            {
                buf.extend_from_slice(format!("\n[stderr read error: {e}]").as_bytes());
            } else if let Err(e) = std::io::copy(&mut stderr, &mut std::io::sink()) {
                buf.extend_from_slice(format!("\n[stderr drain error: {e}]").as_bytes());
            }
            buf
        });

        let mut reader = BufReader::with_capacity(64 * 1024, stdout);
        let mut out = HashMap::with_capacity(oids.len());
        let mut header = Vec::new();
        let mut read_err = None;
        let mut completed_all = true;

        for req_oid in oids {
            header.clear();
            let n = match reader.read_until(0, &mut header) {
                Ok(n) => n,
                Err(e) => {
                    read_err = Some(IngestError(format!("cat-file header read failed: {e}")));
                    completed_all = false;
                    break;
                }
            };
            if n == 0 {
                completed_all = false;
                break;
            }
            if header.last() == Some(&0) {
                header.pop();
            }
            let line = String::from_utf8_lossy(&header);
            if line.ends_with(" missing") {
                continue;
            }
            let mut parts = line.split(' ');
            let oid = parts.next().unwrap_or("");
            let obj_type = parts.next().unwrap_or("");
            let Some(size_str) = parts.next() else {
                read_err = Some(IngestError(format!("malformed cat-file header: {line}")));
                completed_all = false;
                break;
            };
            let Ok(size) = size_str.parse::<usize>() else {
                read_err = Some(IngestError(format!("invalid cat-file size: {size_str}")));
                completed_all = false;
                break;
            };

            let read_len = size.min(MAX_READ_BYTES);
            let mut data = vec![0u8; read_len];
            if let Err(e) = reader.read_exact(&mut data) {
                read_err = Some(IngestError(format!("cat-file body read failed: {e}")));
                completed_all = false;
                break;
            }
            if size > read_len {
                let rem = (size - read_len) as u64;
                if let Err(e) = std::io::copy(&mut (&mut reader).take(rem), &mut std::io::sink()) {
                    read_err = Some(IngestError(format!("cat-file drain failed: {e}")));
                    completed_all = false;
                    break;
                }
            }
            let mut term = [0u8; 1];
            if let Err(e) = reader.read_exact(&mut term) {
                read_err = Some(IngestError(format!("cat-file terminator read failed: {e}")));
                completed_all = false;
                break;
            }
            if obj_type == "blob" {
                let key = if req_oid.starts_with("HEAD:") {
                    req_oid.clone()
                } else {
                    oid.to_string()
                };
                out.insert(key, data);
            }
        }

        if read_err.is_some() || !completed_all {
            // tovmek-ignore: empty-error-swallow
            let _ = child.kill(); // best-effort abort after primary read_err or early EOF; child.wait() reaps status
        }

        let write_res = writer
            .join()
            .map_err(|_| IngestError("cat-file writer thread panicked".to_string()));
        let stderr_buf = err_reader.join().unwrap_or_default();
        (out, read_err, write_res, stderr_buf, completed_all)
    });

    let status = child
        .wait()
        .map_err(|e| IngestError(format!("failed waiting for git cat-file: {e}")))?;

    if let Some(err) = read_err {
        return Err(err);
    }
    let write_res = write_res?;
    if !status.success() {
        let stderr_msg = String::from_utf8_lossy(&stderr_buf);
        return Err(IngestError(format!(
            "git cat-file exited {status}: {}",
            stderr_msg.trim()
        )));
    }
    if let Err(e) = write_res {
        return Err(IngestError(format!("cat-file stdin write failed: {e}")));
    }
    if !completed_all {
        return Err(IngestError(
            "git cat-file stdout ended prematurely".to_string(),
        ));
    }

    Ok(out)
}

fn read_worktree_file(repo_root: &Path, rel_path: &str) -> Option<Vec<u8>> {
    let full = to_long_path(&repo_root.join(rel_path));
    let f = std::fs::File::open(full).ok()?;
    let mut buf = Vec::new();
    f.take(MAX_READ_BYTES as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Normalize CRLF to LF for text blobs (leaves binary and oversized blobs untouched).
fn normalize_text_eol(bytes: &[u8]) -> Vec<u8> {
    if bytes.len() > crate::classify::MAX_AST_BYTES || crate::classify::is_binary(bytes) {
        return bytes.to_vec();
    }
    let Some(first) = bytes.windows(2).position(|w| w == b"\r\n") else {
        return bytes.to_vec();
    };
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..first]);
    out.push(b'\n');
    let mut i = first + 2;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    out
}

fn normalize_text_eol_owned(mut bytes: Vec<u8>) -> Vec<u8> {
    if bytes.len() > crate::classify::MAX_AST_BYTES || crate::classify::is_binary(&bytes) {
        return bytes;
    }
    let Some(first) = bytes.windows(2).position(|w| w == b"\r\n") else {
        return bytes;
    };
    let len = bytes.len();
    bytes[first] = b'\n';
    let mut write = first + 1;
    let mut read = first + 2;
    while read < len {
        if bytes[read] == b'\r' && read + 1 < len && bytes[read + 1] == b'\n' {
            bytes[write] = b'\n';
            read += 2;
        } else {
            bytes[write] = bytes[read];
            read += 1;
        }
        write += 1;
    }
    bytes.truncate(write);
    bytes
}

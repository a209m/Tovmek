use imara_diff::{Algorithm, Diff, InternedInput};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LineHunk {
    pub old_start: u32,
    pub old_count: u32,
    pub new_start: u32,
    pub new_count: u32,
    pub is_whitespace_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LineDiffSummary {
    pub hunks: Vec<LineHunk>,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub meaningful_lines: usize,
    pub mechanical_lines: usize,
}

pub fn diff_lines(old_bytes: &[u8], new_bytes: &[u8]) -> LineDiffSummary {
    diff_lines_inner(old_bytes, new_bytes, false)
}

pub fn diff_lines_for_path(path: &str, old_bytes: &[u8], new_bytes: &[u8]) -> LineDiffSummary {
    let lower = path.to_ascii_lowercase();
    let indent_sensitive = lower.ends_with(".py")
        || lower.ends_with(".pyw")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml");
    diff_lines_inner(old_bytes, new_bytes, indent_sensitive)
}

fn diff_lines_inner(old_bytes: &[u8], new_bytes: &[u8], indent_sensitive: bool) -> LineDiffSummary {
    if old_bytes == new_bytes {
        return LineDiffSummary::default();
    }

    let old_text = String::from_utf8_lossy(old_bytes);
    let new_text = String::from_utf8_lossy(new_bytes);

    let input = InternedInput::new(old_text.as_ref(), new_text.as_ref());
    let mut diff = Diff::compute(Algorithm::Histogram, &input);
    diff.postprocess_lines(&input);

    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    let mut hunks = Vec::new();
    let mut added_lines = 0usize;
    let mut removed_lines = 0usize;
    let mut meaningful_lines = 0usize;
    let mut mechanical_lines = 0usize;

    for hunk in diff.hunks() {
        let old_start = hunk.before.start;
        let old_end = hunk.before.end;
        let new_start = hunk.after.start;
        let new_end = hunk.after.end;

        let old_count = old_end.saturating_sub(old_start);
        let new_count = new_end.saturating_sub(new_start);

        let before_slice = slice_lines(&old_lines, old_start, old_end);
        let after_slice = slice_lines(&new_lines, new_start, new_end);
        let is_whitespace_only = is_ws_only_change(before_slice, after_slice, indent_sensitive);

        let changed = (old_count + new_count) as usize;
        removed_lines += old_count as usize;
        added_lines += new_count as usize;
        if is_whitespace_only {
            mechanical_lines += changed;
        } else {
            meaningful_lines += changed;
        }

        hunks.push(LineHunk {
            old_start: old_start + 1,
            old_count,
            new_start: new_start + 1,
            new_count,
            is_whitespace_only,
        });
    }

    LineDiffSummary {
        hunks,
        added_lines,
        removed_lines,
        meaningful_lines,
        mechanical_lines,
    }
}

fn slice_lines<'a>(lines: &'a [&'a str], start: u32, end: u32) -> &'a [&'a str] {
    let s = (start as usize).min(lines.len());
    let e = (end as usize).min(lines.len()).max(s);
    &lines[s..e]
}

fn leading_ws(line: &str) -> &str {
    let len = line
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    &line[..len]
}

fn is_ws_only_change(before: &[&str], after: &[&str], indent_sensitive: bool) -> bool {
    if indent_sensitive {
        let b_lines: Vec<&str> = before
            .iter()
            .copied()
            .filter(|l| !l.trim().is_empty())
            .collect();
        let a_lines: Vec<&str> = after
            .iter()
            .copied()
            .filter(|l| !l.trim().is_empty())
            .collect();
        if b_lines.len() != a_lines.len() {
            return false;
        }
        if b_lines
            .iter()
            .zip(a_lines.iter())
            .any(|(b, a)| leading_ws(b) != leading_ws(a))
        {
            return false;
        }
    }
    let mut b_bytes = before
        .iter()
        .flat_map(|l| l.bytes())
        .filter(|b| !b.is_ascii_whitespace());
    let mut a_bytes = after
        .iter()
        .flat_map(|l| l.bytes())
        .filter(|b| !b.is_ascii_whitespace());

    loop {
        match (b_bytes.next(), a_bytes.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => continue,
            _ => return false,
        }
    }
}

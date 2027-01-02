use imara_diff::{Algorithm, Diff, InternedInput, Interner, Token};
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

fn count_lines(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newlines = bytes.iter().filter(|&&b| b == b'\n').count();
    if bytes.ends_with(b"\n") {
        newlines
    } else {
        newlines + 1
    }
}

fn diff_lines_inner(old_bytes: &[u8], new_bytes: &[u8], indent_sensitive: bool) -> LineDiffSummary {
    if old_bytes == new_bytes {
        return LineDiffSummary::default();
    }
    if old_bytes.is_empty() {
        let added_lines = count_lines(new_bytes);
        let is_whitespace_only = new_bytes.iter().all(|b| b.is_ascii_whitespace());
        return LineDiffSummary {
            hunks: vec![LineHunk {
                old_start: 1,
                old_count: 0,
                new_start: 1,
                new_count: u32::try_from(added_lines).unwrap_or(u32::MAX),
                is_whitespace_only,
            }],
            added_lines,
            removed_lines: 0,
            meaningful_lines: if is_whitespace_only { 0 } else { added_lines },
            mechanical_lines: if is_whitespace_only { added_lines } else { 0 },
        };
    }
    if new_bytes.is_empty() {
        let removed_lines = count_lines(old_bytes);
        let is_whitespace_only = old_bytes.iter().all(|b| b.is_ascii_whitespace());
        return LineDiffSummary {
            hunks: vec![LineHunk {
                old_start: 1,
                old_count: u32::try_from(removed_lines).unwrap_or(u32::MAX),
                new_start: 1,
                new_count: 0,
                is_whitespace_only,
            }],
            added_lines: 0,
            removed_lines,
            meaningful_lines: if is_whitespace_only { 0 } else { removed_lines },
            mechanical_lines: if is_whitespace_only { removed_lines } else { 0 },
        };
    }

    let input = InternedInput::new(old_bytes, new_bytes);
    let mut diff = Diff::compute(Algorithm::Histogram, &input);
    diff.postprocess_lines(&input);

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

        let before_slice = slice_tokens(&input.before, old_start, old_end);
        let after_slice = slice_tokens(&input.after, new_start, new_end);
        let is_whitespace_only =
            is_ws_only_change(&input.interner, before_slice, after_slice, indent_sensitive);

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

fn slice_tokens(tokens: &[Token], start: u32, end: u32) -> &[Token] {
    let s = (start as usize).min(tokens.len());
    let e = (end as usize).min(tokens.len()).max(s);
    &tokens[s..e]
}

fn leading_ws(line: &[u8]) -> &[u8] {
    let len = line
        .iter()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    &line[..len]
}

fn is_ws_only_change(
    interner: &Interner<&[u8]>,
    before: &[Token],
    after: &[Token],
    indent_sensitive: bool,
) -> bool {
    if indent_sensitive {
        let b_lines: Vec<&[u8]> = before
            .iter()
            .map(|&t| interner[t])
            .filter(|l| l.iter().any(|b| !b.is_ascii_whitespace()))
            .collect();
        let a_lines: Vec<&[u8]> = after
            .iter()
            .map(|&t| interner[t])
            .filter(|l| l.iter().any(|b| !b.is_ascii_whitespace()))
            .collect();
        if b_lines.len() != a_lines.len() {
            return false;
        }
        if b_lines
            .iter()
            .zip(a_lines.iter())
            .any(|(&b, &a)| leading_ws(b) != leading_ws(a))
        {
            return false;
        }
    }
    let mut b_bytes = before
        .iter()
        .flat_map(|&t| interner[t].iter().copied())
        .filter(|b| !b.is_ascii_whitespace());
    let mut a_bytes = after
        .iter()
        .flat_map(|&t| interner[t].iter().copied())
        .filter(|b| !b.is_ascii_whitespace());

    loop {
        match (b_bytes.next(), a_bytes.next()) {
            (None, None) => return true,
            (Some(x), Some(y)) if x == y => continue,
            _ => return false,
        }
    }
}

const UNIFIED_DIFF_CONTEXT_LINES: usize = 3;
const FILE_HEADER_FIXED_BYTES: usize = "diff --git a/ b/\n--- a/\n+++ b/\n".len();
const HUNK_HEADER_FIXED_BYTES: usize =
    "@@ -".len() + ",".len() + " +".len() + ",".len() + " @@\n".len();

#[derive(Clone, Copy)]
struct HunkRange {
    old_s: usize,
    old_e: usize,
    new_s: usize,
    new_e: usize,
}

fn line_lengths(bytes: Option<&[u8]>) -> Vec<usize> {
    let Some(data) = bytes else {
        return Vec::new();
    };
    if data.is_empty() {
        return Vec::new();
    }
    data.split_inclusive(|&b| b == b'\n')
        .map(|segment| {
            if segment.ends_with(b"\n") {
                segment.len()
            } else {
                segment.len().saturating_add(1)
            }
        })
        .collect()
}

fn sum_prefixed_lines(lens: &[usize], start: usize, end: usize) -> usize {
    let s = start.min(lens.len());
    let e = end.min(lens.len());
    if s >= e {
        return 0;
    }
    lens[s..e].iter().fold(0usize, |acc, &len| {
        acc.saturating_add(len.saturating_add(1))
    })
}

fn decimal_digits(n: usize) -> usize {
    let mut val = n;
    let mut digits = 1usize;
    while val >= 10 {
        val /= 10;
        digits += 1;
    }
    digits
}

fn hunk_header_bytes(
    old_start: usize,
    old_count: usize,
    new_start: usize,
    new_count: usize,
) -> usize {
    HUNK_HEADER_FIXED_BYTES
        .saturating_add(decimal_digits(old_start))
        .saturating_add(decimal_digits(old_count))
        .saturating_add(decimal_digits(new_start))
        .saturating_add(decimal_digits(new_count))
}

fn flushed_group_bytes(group: &[HunkRange], old_lens: &[usize], new_lens: &[usize]) -> usize {
    let first = group[0];
    let last = group[group.len() - 1];
    let old_ctx_s = first.old_s.saturating_sub(UNIFIED_DIFF_CONTEXT_LINES);
    let old_ctx_e = last
        .old_e
        .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
        .min(old_lens.len());
    let new_ctx_s = first.new_s.saturating_sub(UNIFIED_DIFF_CONTEXT_LINES);
    let new_ctx_e = last
        .new_e
        .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
        .min(new_lens.len());

    let old_hdr_count = old_ctx_e.saturating_sub(old_ctx_s);
    let old_hdr_start = if old_hdr_count == 0 {
        old_ctx_s
    } else {
        old_ctx_s.saturating_add(1)
    };
    let new_hdr_count = new_ctx_e.saturating_sub(new_ctx_s);
    let new_hdr_start = if new_hdr_count == 0 {
        new_ctx_s
    } else {
        new_ctx_s.saturating_add(1)
    };

    let mut total = hunk_header_bytes(old_hdr_start, old_hdr_count, new_hdr_start, new_hdr_count);
    let mut old_cursor = old_ctx_s;
    for h in group {
        if h.old_s > old_cursor {
            total = total.saturating_add(sum_prefixed_lines(old_lens, old_cursor, h.old_s));
        }
        total = total.saturating_add(sum_prefixed_lines(old_lens, h.old_s, h.old_e));
        total = total.saturating_add(sum_prefixed_lines(new_lens, h.new_s, h.new_e));
        old_cursor = old_cursor.max(h.old_e);
    }
    if old_ctx_e > old_cursor {
        total = total.saturating_add(sum_prefixed_lines(old_lens, old_cursor, old_ctx_e));
    }
    total
}

/// Estimates the byte size of a `git diff -U3` unified diff for a file using
/// zero-copy line length tables and merged `±3` context hunks.
pub fn estimate_unified_diff_bytes(
    path: &str,
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
    hunks: &[LineHunk],
) -> usize {
    if hunks.is_empty() {
        return 0;
    }

    let old_lens = line_lengths(old_bytes);
    let new_lens = line_lengths(new_bytes);

    let mut ranges: Vec<HunkRange> = hunks
        .iter()
        .map(|h| {
            let old_s = (h.old_start.saturating_sub(1) as usize).min(old_lens.len());
            let old_e = old_s
                .saturating_add(h.old_count as usize)
                .min(old_lens.len());
            let new_s = (h.new_start.saturating_sub(1) as usize).min(new_lens.len());
            let new_e = new_s
                .saturating_add(h.new_count as usize)
                .min(new_lens.len());
            HunkRange {
                old_s,
                old_e,
                new_s,
                new_e,
            }
        })
        .collect();
    ranges.sort_by_key(|r| (r.old_s, r.old_e, r.new_s, r.new_e));

    let mut total = FILE_HEADER_FIXED_BYTES.saturating_add(path.len().saturating_mul(4));
    let mut group_start = 0usize;
    let mut cur_old_ctx_e = ranges[0]
        .old_e
        .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
        .min(old_lens.len());
    let mut cur_new_ctx_e = ranges[0]
        .new_e
        .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
        .min(new_lens.len());

    for idx in 1..ranges.len() {
        let next = ranges[idx];
        let next_old_ctx_s = next.old_s.saturating_sub(UNIFIED_DIFF_CONTEXT_LINES);
        let next_new_ctx_s = next.new_s.saturating_sub(UNIFIED_DIFF_CONTEXT_LINES);
        if next_old_ctx_s <= cur_old_ctx_e || next_new_ctx_s <= cur_new_ctx_e {
            cur_old_ctx_e = cur_old_ctx_e.max(
                next.old_e
                    .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
                    .min(old_lens.len()),
            );
            cur_new_ctx_e = cur_new_ctx_e.max(
                next.new_e
                    .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
                    .min(new_lens.len()),
            );
        } else {
            total = total.saturating_add(flushed_group_bytes(
                &ranges[group_start..idx],
                &old_lens,
                &new_lens,
            ));
            group_start = idx;
            cur_old_ctx_e = next
                .old_e
                .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
                .min(old_lens.len());
            cur_new_ctx_e = next
                .new_e
                .saturating_add(UNIFIED_DIFF_CONTEXT_LINES)
                .min(new_lens.len());
        }
    }
    total.saturating_add(flushed_group_bytes(
        &ranges[group_start..],
        &old_lens,
        &new_lens,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_numbered_lines(count: usize) -> Vec<u8> {
        let mut buf = String::new();
        for i in 1..=count {
            buf.push_str(&format!("line{i:02}\n"));
        }
        buf.into_bytes()
    }

    #[test]
    fn estimate_unified_diff_bytes_empty_hunks_is_zero() {
        let data = b"alpha\nbeta\n";
        assert_eq!(
            estimate_unified_diff_bytes("src/lib.rs", Some(data), Some(data), &[]),
            0
        );
    }

    #[test]
    fn estimate_unified_diff_bytes_single_hunk_with_context() {
        let old = make_numbered_lines(12);
        let mut new = String::from_utf8(old.clone()).expect("utf8");
        new = new.replace("line06\n", "changed\n");
        let new_bytes = new.into_bytes();

        let summary = diff_lines(&old, &new_bytes);
        assert_eq!(summary.hunks.len(), 1);

        let expected = concat!(
            "diff --git a/a.rs b/a.rs\n",
            "--- a/a.rs\n",
            "+++ b/a.rs\n",
            "@@ -3,7 +3,7 @@\n",
            " line03\n",
            " line04\n",
            " line05\n",
            "-line06\n",
            "+changed\n",
            " line07\n",
            " line08\n",
            " line09\n",
        )
        .len();

        assert_eq!(
            estimate_unified_diff_bytes("a.rs", Some(&old), Some(&new_bytes), &summary.hunks),
            expected
        );
    }

    #[test]
    fn estimate_unified_diff_bytes_merges_gap_six_and_splits_gap_seven() {
        // Gap == 6 unchanged lines (lines 2..=7) -> merged into one hunk.
        let old_merge = make_numbered_lines(12);
        let new_merge = String::from_utf8(old_merge.clone())
            .expect("utf8")
            .replace("line01\n", "mod001\n")
            .replace("line08\n", "mod008\n")
            .into_bytes();
        let merge_summary = diff_lines(&old_merge, &new_merge);
        assert_eq!(merge_summary.hunks.len(), 2);

        let expected_merged = concat!(
            "diff --git a/m.rs b/m.rs\n",
            "--- a/m.rs\n",
            "+++ b/m.rs\n",
            "@@ -1,11 +1,11 @@\n",
            "-line01\n",
            "+mod001\n",
            " line02\n",
            " line03\n",
            " line04\n",
            " line05\n",
            " line06\n",
            " line07\n",
            "-line08\n",
            "+mod008\n",
            " line09\n",
            " line10\n",
            " line11\n",
        )
        .len();
        assert_eq!(
            estimate_unified_diff_bytes(
                "m.rs",
                Some(&old_merge),
                Some(&new_merge),
                &merge_summary.hunks
            ),
            expected_merged
        );

        // Gap == 7 unchanged lines (lines 2..=8) -> kept as two separate hunks.
        let old_split = make_numbered_lines(13);
        let new_split = String::from_utf8(old_split.clone())
            .expect("utf8")
            .replace("line01\n", "mod001\n")
            .replace("line09\n", "mod009\n")
            .into_bytes();
        let split_summary = diff_lines(&old_split, &new_split);
        assert_eq!(split_summary.hunks.len(), 2);

        let expected_split = concat!(
            "diff --git a/s.rs b/s.rs\n",
            "--- a/s.rs\n",
            "+++ b/s.rs\n",
            "@@ -1,4 +1,4 @@\n",
            "-line01\n",
            "+mod001\n",
            " line02\n",
            " line03\n",
            " line04\n",
            "@@ -6,7 +6,7 @@\n",
            " line06\n",
            " line07\n",
            " line08\n",
            "-line09\n",
            "+mod009\n",
            " line10\n",
            " line11\n",
            " line12\n",
        )
        .len();
        assert_eq!(
            estimate_unified_diff_bytes(
                "s.rs",
                Some(&old_split),
                Some(&new_split),
                &split_summary.hunks
            ),
            expected_split
        );
    }

    #[test]
    fn estimate_unified_diff_bytes_added_and_deleted_without_trailing_newline() {
        let added = b"first\nsecond";
        let add_summary = diff_lines(&[], added);
        assert_eq!(add_summary.hunks.len(), 1);
        let expected_add = concat!(
            "diff --git a/new.rs b/new.rs\n",
            "--- a/new.rs\n",
            "+++ b/new.rs\n",
            "@@ -0,0 +1,2 @@\n",
            "+first\n",
            "+second\n",
        )
        .len();
        assert_eq!(
            estimate_unified_diff_bytes("new.rs", None, Some(added), &add_summary.hunks),
            expected_add
        );
        assert_eq!(
            estimate_unified_diff_bytes("new.rs", Some(b""), Some(added), &add_summary.hunks),
            expected_add
        );

        let deleted = b"gone1\ngone2";
        let del_summary = diff_lines(deleted, &[]);
        assert_eq!(del_summary.hunks.len(), 1);
        let expected_del = concat!(
            "diff --git a/old.rs b/old.rs\n",
            "--- a/old.rs\n",
            "+++ b/old.rs\n",
            "@@ -1,2 +0,0 @@\n",
            "-gone1\n",
            "-gone2\n",
        )
        .len();
        assert_eq!(
            estimate_unified_diff_bytes("old.rs", Some(deleted), None, &del_summary.hunks),
            expected_del
        );
        assert_eq!(
            estimate_unified_diff_bytes("old.rs", Some(deleted), Some(b""), &del_summary.hunks),
            expected_del
        );
    }

    #[test]
    fn empty_side_fast_path_matches_imara_diff() {
        let reference = |old_bytes: &[u8], new_bytes: &[u8], indent_sensitive: bool| {
            let input = InternedInput::new(old_bytes, new_bytes);
            let mut diff = Diff::compute(Algorithm::Histogram, &input);
            diff.postprocess_lines(&input);
            let mut hunks = Vec::new();
            let mut added_lines = 0usize;
            let mut removed_lines = 0usize;
            let mut meaningful_lines = 0usize;
            let mut mechanical_lines = 0usize;
            for hunk in diff.hunks() {
                let old_count = hunk.before.end.saturating_sub(hunk.before.start);
                let new_count = hunk.after.end.saturating_sub(hunk.after.start);
                let is_whitespace_only = is_ws_only_change(
                    &input.interner,
                    slice_tokens(&input.before, hunk.before.start, hunk.before.end),
                    slice_tokens(&input.after, hunk.after.start, hunk.after.end),
                    indent_sensitive,
                );
                let changed = (old_count + new_count) as usize;
                removed_lines += old_count as usize;
                added_lines += new_count as usize;
                if is_whitespace_only {
                    mechanical_lines += changed;
                } else {
                    meaningful_lines += changed;
                }
                hunks.push(LineHunk {
                    old_start: hunk.before.start + 1,
                    old_count,
                    new_start: hunk.after.start + 1,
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
        };

        let samples: &[&[u8]] = &[
            b"alpha\nbeta\n",
            b"first\nsecond",
            b"single",
            b"\n",
            b"   \n\t\n",
            b"    def f():\n        return 1\n",
            b"  \n  ",
        ];
        for &sample in samples {
            for &indent_sensitive in &[false, true] {
                assert_eq!(
                    diff_lines_inner(b"", sample, indent_sensitive),
                    reference(b"", sample, indent_sensitive),
                    "pure add mismatch for {sample:?} indent_sensitive={indent_sensitive}"
                );
                assert_eq!(
                    diff_lines_inner(sample, b"", indent_sensitive),
                    reference(sample, b"", indent_sensitive),
                    "pure delete mismatch for {sample:?} indent_sensitive={indent_sensitive}"
                );
            }
        }
    }
}

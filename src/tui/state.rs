use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::AnalysisBundle;
use crate::FileSource;
use crate::group::ReviewBucket;
use crate::ingest::DiffTarget;
use crate::report::{FileReport, ReviewReport};
use crate::rules::{Finding, FindingKind, Severity};
use crate::tui::diff_view::{FileDiffView, SyntaxCache, build_file_diff};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    All,
    FindingsOnly,
    UnreviewedOnly,
}

impl FilterMode {
    pub fn next(self) -> Self {
        match self {
            Self::All => Self::FindingsOnly,
            Self::FindingsOnly => Self::UnreviewedOnly,
            Self::UnreviewedOnly => Self::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::FindingsOnly => "Findings Only",
            Self::UnreviewedOnly => "Unreviewed Only",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    None,
    Help,
    ConfirmDiscard { path: String, hunk_index: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListItem {
    Group {
        group_idx: usize,
        id: String,
        title: String,
        bucket: ReviewBucket,
        collapsed: bool,
        file_count: usize,
    },
    File {
        path: String,
        change: &'static str,
        reviewed: bool,
        alerts_high: usize,
        signals_other: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionRequest {
    None,
    Quit,
    Reload,
    Edit { path: String, line: usize },
    StageFile { path: String },
    StageHunk { path: String, hunk_index: usize },
    DiscardHunk { path: String, hunk_index: usize },
    CopyPrompt,
}

pub struct AppState {
    pub report: ReviewReport,
    pub sources: HashMap<String, FileSource>,
    pub target: DiffTarget,
    pub active_pane: Pane,
    pub filter: FilterMode,
    pub modal: Modal,
    pub cursor: usize,
    pub list_scroll: usize,
    pub diff_scroll: usize,
    pub collapsed_groups: BTreeMap<String, bool>,
    pub reviewed: BTreeSet<String>,
    pub staged_paths: HashSet<String>,
    pub status_toast: Option<String>,
    pub items: Vec<ListItem>,
    pub active_file_path: Option<String>,
    pub active_diff: FileDiffView,
    pub syntax_cache: SyntaxCache,
    pub should_quit: bool,
    file_index: HashMap<String, usize>,
    file_findings: HashMap<String, Vec<usize>>,
}

impl AppState {
    pub fn new(bundle: AnalysisBundle, target: DiffTarget) -> Self {
        let mut collapsed_groups = BTreeMap::new();
        for g in &bundle.report.groups {
            collapsed_groups.insert(
                g.id.clone(),
                g.collapsed_by_default || g.bucket == ReviewBucket::MechanicalNoise,
            );
        }

        let mut state = Self {
            report: bundle.report,
            sources: bundle.sources,
            target,
            active_pane: Pane::Left,
            filter: FilterMode::All,
            modal: Modal::None,
            cursor: 0,
            list_scroll: 0,
            diff_scroll: 0,
            collapsed_groups,
            reviewed: BTreeSet::new(),
            staged_paths: HashSet::new(),
            status_toast: None,
            items: Vec::new(),
            active_file_path: None,
            active_diff: FileDiffView::default(),
            syntax_cache: SyntaxCache::default(),
            should_quit: false,
            file_index: HashMap::new(),
            file_findings: HashMap::new(),
        };
        state.reindex();
        state.rebuild_items();
        state.select_first_file_if_needed();
        state.sync_active_file();
        state
    }

    /// Replace report and source data after reload/stage/discard/edit while preserving
    /// user review checkboxes and group collapse states.
    pub fn apply_bundle(&mut self, bundle: AnalysisBundle) {
        let prev_path = self.active_file_path.clone();
        self.report = bundle.report;
        self.sources = bundle.sources;
        self.syntax_cache.clear();

        for g in &self.report.groups {
            self.collapsed_groups
                .entry(g.id.clone())
                .or_insert(g.collapsed_by_default || g.bucket == ReviewBucket::MechanicalNoise);
        }

        self.reindex();
        self.rebuild_items();

        if let Some(p) = prev_path
            && let Some(pos) = self
                .items
                .iter()
                .position(|it| matches!(it, ListItem::File { path, .. } if path == &p))
        {
            self.cursor = pos;
        } else if self.cursor >= self.items.len() {
            self.cursor = self.items.len().saturating_sub(1);
        }
        self.sync_active_file();
        if self.active_file_path.is_some() {
            self.rebuild_active_diff();
        }
    }

    fn reindex(&mut self) {
        self.file_index.clear();
        for (idx, f) in self.report.files.iter().enumerate() {
            self.file_index.insert(f.path.clone(), idx);
        }
        self.file_findings.clear();
        for (idx, f) in self.report.findings.iter().enumerate() {
            self.file_findings
                .entry(f.path.clone())
                .or_default()
                .push(idx);
        }
    }

    pub fn file_report(&self, path: &str) -> Option<&FileReport> {
        self.file_index
            .get(path)
            .and_then(|&idx| self.report.files.get(idx))
    }

    pub fn findings_for_file(&self, path: &str) -> Vec<&Finding> {
        self.file_findings
            .get(path)
            .map(|idxs| {
                idxs.iter()
                    .filter_map(|&i| self.report.findings.get(i))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn file_alert_counts(&self, path: &str) -> (usize, usize) {
        let mut high = 0usize;
        let mut other = 0usize;
        if let Some(idxs) = self.file_findings.get(path) {
            for &i in idxs {
                let f = &self.report.findings[i];
                if f.severity == Severity::High && f.kind == FindingKind::Alert {
                    high += 1;
                } else {
                    other += 1;
                }
            }
        }
        (high, other)
    }

    pub fn is_staged(&self, path: &str) -> bool {
        self.staged_paths.contains(path)
            || self
                .file_report(path)
                .and_then(|f| f.old_path.as_deref())
                .is_some_and(|op| self.staged_paths.contains(op))
    }

    pub fn reviewed_count(&self) -> usize {
        self.report
            .files
            .iter()
            .filter(|f| self.reviewed.contains(&f.path))
            .count()
    }

    pub fn rebuild_items(&mut self) {
        let mut items = Vec::new();
        for (group_idx, g) in self.report.groups.iter().enumerate() {
            let visible_files: Vec<&str> = g
                .file_paths
                .iter()
                .map(String::as_str)
                .filter(|p| self.passes_filter(p))
                .collect();
            if visible_files.is_empty() {
                continue;
            }
            let collapsed = *self
                .collapsed_groups
                .get(&g.id)
                .unwrap_or(&g.collapsed_by_default);
            items.push(ListItem::Group {
                group_idx,
                id: g.id.clone(),
                title: g.title.clone(),
                bucket: g.bucket,
                collapsed,
                file_count: visible_files.len(),
            });
            if !collapsed {
                for p in visible_files {
                    let change = self.file_report(p).map(|f| f.change).unwrap_or("M");
                    let (alerts_high, signals_other) = self.file_alert_counts(p);
                    items.push(ListItem::File {
                        path: p.to_string(),
                        change,
                        reviewed: self.reviewed.contains(p),
                        alerts_high,
                        signals_other,
                    });
                }
            }
        }
        self.items = items;
        if self.items.is_empty() {
            self.cursor = 0;
        } else if self.cursor >= self.items.len() {
            self.cursor = self.items.len() - 1;
        }
    }

    fn passes_filter(&self, path: &str) -> bool {
        match self.filter {
            FilterMode::All => true,
            FilterMode::FindingsOnly => self.file_findings.contains_key(path),
            FilterMode::UnreviewedOnly => !self.reviewed.contains(path),
        }
    }

    fn select_first_file_if_needed(&mut self) {
        if let Some(idx) = self
            .items
            .iter()
            .position(|it| matches!(it, ListItem::File { .. }))
        {
            self.cursor = idx;
        }
    }

    pub fn selected_file_path(&self) -> Option<&str> {
        match self.items.get(self.cursor) {
            Some(ListItem::File { path, .. }) => Some(path.as_str()),
            _ => None,
        }
    }

    pub fn sync_active_file(&mut self) {
        let next_path = self.selected_file_path().map(str::to_string);
        if let Some(path) = next_path {
            if self.active_file_path.as_deref() != Some(path.as_str()) {
                self.active_file_path = Some(path);
                self.diff_scroll = 0;
                self.rebuild_active_diff();
            } else if self.active_diff.rows.is_empty() {
                self.rebuild_active_diff();
            }
        } else {
            self.active_file_path = None;
            self.active_diff = FileDiffView::default();
        }
    }

    pub fn rebuild_active_diff(&mut self) {
        let Some(path) = self.active_file_path.clone() else {
            self.active_diff = FileDiffView::default();
            return;
        };
        let src = self.sources.get(&path);
        let old_bytes = src.and_then(|s| s.old_bytes.as_deref());
        let new_bytes = src.and_then(|s| s.new_bytes.as_deref());
        let findings = self.findings_for_file(&path);
        let is_binary = self
            .file_report(&path)
            .is_some_and(|f| f.ast_skipped == Some(crate::classify::SkipReason::Binary));

        let ast_skipped = self
            .file_report(&path)
            .is_some_and(|f| f.ast_skipped.is_some());

        self.active_diff = build_file_diff(old_bytes, new_bytes, &findings, is_binary);

        // Lazily parse ONLY the currently selected file for viewport highlighting.
        if !is_binary
            && !ast_skipped
            && let Some(lang) = self.file_report(&path).and_then(|f| f.lang)
        {
            if let Some(nb) = new_bytes {
                let lossy = String::from_utf8_lossy(nb);
                let _ = self
                    .syntax_cache
                    .ensure(&path, lang, lossy.as_bytes(), false);
            }
            if let Some(ob) = old_bytes {
                let lossy = String::from_utf8_lossy(ob);
                let _ = self
                    .syntax_cache
                    .ensure(&path, lang, lossy.as_bytes(), true);
            }
        }
    }

    pub fn focused_hunk_index(&self) -> Option<usize> {
        if self.active_diff.hunks.is_empty() {
            return None;
        }
        if let Some(row) = self.active_diff.rows.get(self.diff_scroll)
            && let Some(hi) = row.hunk_index
        {
            return Some(hi);
        }
        let mut chosen = 0usize;
        for (idx, h) in self.active_diff.hunks.iter().enumerate() {
            if h.display_row <= self.diff_scroll {
                chosen = idx;
            }
        }
        Some(chosen)
    }

    pub fn focused_line(&self) -> usize {
        if let Some(row) = self.active_diff.rows.get(self.diff_scroll)
            && let Some(l) = row.new_line.or(row.old_line)
        {
            return l;
        }
        for row in self.active_diff.rows.iter().skip(self.diff_scroll) {
            if let Some(l) = row.new_line.or(row.old_line) {
                return l;
            }
        }
        1
    }

    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.status_toast = Some(msg.into());
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> ActionRequest {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return ActionRequest::Quit;
        }

        // Modal overlays capture keys first.
        match self.modal.clone() {
            Modal::Help => {
                if matches!(
                    key.code,
                    KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Enter
                ) {
                    self.modal = Modal::None;
                }
                return ActionRequest::None;
            }
            Modal::ConfirmDiscard { path, hunk_index } => {
                self.modal = Modal::None;
                return match key.code {
                    KeyCode::Char('y') | KeyCode::Char('Y') => {
                        ActionRequest::DiscardHunk { path, hunk_index }
                    }
                    _ => {
                        self.set_toast("Discard cancelled");
                        ActionRequest::None
                    }
                };
            }
            Modal::None => {}
        }

        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                ActionRequest::Quit
            }
            KeyCode::Char('?') => {
                self.modal = Modal::Help;
                ActionRequest::None
            }
            KeyCode::Tab => {
                self.active_pane = match self.active_pane {
                    Pane::Left => Pane::Right,
                    Pane::Right => Pane::Left,
                };
                ActionRequest::None
            }
            KeyCode::Char('h') | KeyCode::Left => {
                self.active_pane = Pane::Left;
                ActionRequest::None
            }
            KeyCode::Char('l') | KeyCode::Right => {
                self.active_pane = Pane::Right;
                ActionRequest::None
            }
            KeyCode::Char('j') | KeyCode::Down => {
                self.move_down(1);
                ActionRequest::None
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.move_up(1);
                ActionRequest::None
            }
            KeyCode::PageDown => {
                self.move_down(15);
                ActionRequest::None
            }
            KeyCode::PageUp => {
                self.move_up(15);
                ActionRequest::None
            }
            KeyCode::Char('g') | KeyCode::Home => {
                match self.active_pane {
                    Pane::Left => {
                        self.cursor = 0;
                        self.list_scroll = 0;
                        self.sync_active_file();
                    }
                    Pane::Right => self.diff_scroll = 0,
                }
                ActionRequest::None
            }
            KeyCode::Char('G') | KeyCode::End => {
                match self.active_pane {
                    Pane::Left => {
                        self.cursor = self.items.len().saturating_sub(1);
                        self.sync_active_file();
                    }
                    Pane::Right => {
                        self.diff_scroll = self.active_diff.rows.len().saturating_sub(1);
                    }
                }
                ActionRequest::None
            }
            KeyCode::Enter => {
                if self.active_pane == Pane::Left {
                    match self.items.get(self.cursor) {
                        Some(ListItem::Group { .. }) => self.toggle_selected_group(),
                        Some(ListItem::File { .. }) => self.active_pane = Pane::Right,
                        None => {}
                    }
                }
                ActionRequest::None
            }
            KeyCode::Char('c') => {
                self.toggle_selected_group();
                ActionRequest::None
            }
            KeyCode::Char(' ') => {
                self.toggle_reviewed_and_advance();
                ActionRequest::None
            }
            KeyCode::Char('f') => {
                self.filter = self.filter.next();
                self.rebuild_items();
                self.select_first_file_if_needed();
                self.sync_active_file();
                self.set_toast(format!("Filter: {}", self.filter.label()));
                ActionRequest::None
            }
            KeyCode::Char('n') => {
                self.jump_finding(true);
                ActionRequest::None
            }
            KeyCode::Char('N') => {
                self.jump_finding(false);
                ActionRequest::None
            }
            KeyCode::Char(']') => {
                if self.active_pane == Pane::Right && !self.active_diff.hunks.is_empty() {
                    self.jump_hunk(true);
                } else {
                    self.jump_finding(true);
                }
                ActionRequest::None
            }
            KeyCode::Char('[') => {
                if self.active_pane == Pane::Right && !self.active_diff.hunks.is_empty() {
                    self.jump_hunk(false);
                } else {
                    self.jump_finding(false);
                }
                ActionRequest::None
            }
            KeyCode::Char('e') => {
                if let Some(path) = self.active_file_path.clone() {
                    ActionRequest::Edit {
                        path,
                        line: self.focused_line(),
                    }
                } else {
                    ActionRequest::None
                }
            }
            KeyCode::Char('s') => {
                if !matches!(self.target, DiffTarget::WorkingTree) {
                    self.set_toast("Staging only supported in working-tree diff mode");
                    return ActionRequest::None;
                }
                let Some(path) = self.active_file_path.clone() else {
                    return ActionRequest::None;
                };
                if self.active_pane == Pane::Right
                    && let Some(hunk_index) = self.focused_hunk_index()
                {
                    ActionRequest::StageHunk { path, hunk_index }
                } else {
                    ActionRequest::StageFile { path }
                }
            }
            KeyCode::Char('x') => {
                let Some(path) = self.active_file_path.clone() else {
                    return ActionRequest::None;
                };
                if !matches!(self.target, DiffTarget::WorkingTree) {
                    self.set_toast("Discard only supported in working-tree diff mode");
                    return ActionRequest::None;
                }
                if self.active_diff.is_new_file {
                    self.set_toast("Cannot reverse-patch new/untracked file");
                    return ActionRequest::None;
                }
                if let Some(hunk_index) = self.focused_hunk_index() {
                    if self.is_staged(&path) {
                        self.set_toast(format!(
                            "Warning: {path} has staged changes — confirm discard?"
                        ));
                    }
                    self.modal = Modal::ConfirmDiscard { path, hunk_index };
                } else {
                    self.set_toast("No hunk to discard");
                }
                ActionRequest::None
            }
            KeyCode::Char('y') => ActionRequest::CopyPrompt,
            KeyCode::Char('r') => ActionRequest::Reload,
            _ => ActionRequest::None,
        }
    }

    fn move_down(&mut self, delta: usize) {
        match self.active_pane {
            Pane::Left => {
                if !self.items.is_empty() {
                    self.cursor = (self.cursor + delta).min(self.items.len() - 1);
                    self.sync_active_file();
                }
            }
            Pane::Right => {
                if !self.active_diff.rows.is_empty() {
                    self.diff_scroll =
                        (self.diff_scroll + delta).min(self.active_diff.rows.len() - 1);
                }
            }
        }
    }

    fn move_up(&mut self, delta: usize) {
        match self.active_pane {
            Pane::Left => {
                self.cursor = self.cursor.saturating_sub(delta);
                self.sync_active_file();
            }
            Pane::Right => {
                self.diff_scroll = self.diff_scroll.saturating_sub(delta);
            }
        }
    }

    fn toggle_selected_group(&mut self) {
        let target_id = match self.items.get(self.cursor) {
            Some(ListItem::Group { id, .. }) => Some(id.clone()),
            Some(ListItem::File { path, .. }) => self
                .report
                .groups
                .iter()
                .find(|g| g.file_paths.contains(path))
                .map(|g| g.id.clone()),
            None => None,
        };
        if let Some(id) = target_id {
            let cur = self.collapsed_groups.get(&id).copied().unwrap_or(false);
            self.collapsed_groups.insert(id.clone(), !cur);
            self.rebuild_items();
            if let Some(pos) = self
                .items
                .iter()
                .position(|it| matches!(it, ListItem::Group { id: gid, .. } if gid == &id))
            {
                self.cursor = pos;
            }
            self.sync_active_file();
        }
    }

    fn toggle_reviewed_and_advance(&mut self) {
        let Some(path) = self.selected_file_path().map(str::to_string) else {
            return;
        };
        let now_reviewed = if self.reviewed.contains(&path) {
            self.reviewed.remove(&path);
            false
        } else {
            self.reviewed.insert(path.clone());
            true
        };
        self.rebuild_items();

        if now_reviewed {
            if self.filter == FilterMode::UnreviewedOnly {
                // Keep cursor at current index (or clamp) since current file dropped out.
                if let Some(pos) = self
                    .items
                    .iter()
                    .skip(self.cursor)
                    .position(|it| matches!(it, ListItem::File { .. }))
                {
                    self.cursor += pos;
                } else {
                    self.select_first_file_if_needed();
                }
            } else if let Some(pos) = self.items.iter().skip(self.cursor + 1).position(|it| {
                matches!(
                    it,
                    ListItem::File {
                        reviewed: false,
                        ..
                    }
                )
            }) {
                self.cursor += 1 + pos;
            }
            self.set_toast(format!("Reviewed {path}"));
        } else {
            self.set_toast(format!("Unreviewed {path}"));
        }
        self.sync_active_file();
        if self.active_file_path.is_some() {
            self.rebuild_active_diff();
        }
    }

    fn jump_hunk(&mut self, forward: bool) {
        if self.active_diff.hunks.is_empty() {
            return;
        }
        if forward {
            if let Some(h) = self
                .active_diff
                .hunks
                .iter()
                .find(|h| h.display_row > self.diff_scroll)
            {
                self.diff_scroll = h.display_row;
            } else {
                self.diff_scroll = self.active_diff.hunks[0].display_row;
            }
        } else if let Some(h) = self
            .active_diff
            .hunks
            .iter()
            .rev()
            .find(|h| h.display_row < self.diff_scroll)
        {
            self.diff_scroll = h.display_row;
        } else if let Some(last) = self.active_diff.hunks.last() {
            self.diff_scroll = last.display_row;
        }
    }

    pub fn jump_finding(&mut self, forward: bool) {
        let mut finding_paths: Vec<String> = Vec::new();
        for g in &self.report.groups {
            for p in &g.file_paths {
                if self.file_findings.contains_key(p) && self.passes_filter(p) {
                    finding_paths.push(p.clone());
                }
            }
        }
        if finding_paths.is_empty() {
            self.set_toast("No findings in current filter");
            return;
        }

        let current_idx = self
            .active_file_path
            .as_deref()
            .and_then(|cur| finding_paths.iter().position(|p| p == cur));

        let next_path = match current_idx {
            Some(i) if forward => finding_paths[(i + 1) % finding_paths.len()].clone(),
            Some(i) => finding_paths[(i + finding_paths.len() - 1) % finding_paths.len()].clone(),
            None if forward => finding_paths[0].clone(),
            None => finding_paths[finding_paths.len() - 1].clone(),
        };

        // Ensure containing group is expanded.
        for g in &self.report.groups {
            if g.file_paths.contains(&next_path) {
                self.collapsed_groups.insert(g.id.clone(), false);
            }
        }
        self.rebuild_items();
        if let Some(pos) = self
            .items
            .iter()
            .position(|it| matches!(it, ListItem::File { path, .. } if path == &next_path))
        {
            self.cursor = pos;
        }
        self.active_file_path = Some(next_path.clone());
        self.rebuild_active_diff();

        // Scroll right pane to the first finding banner in that file.
        if let Some(banner_row) = self
            .active_diff
            .rows
            .iter()
            .position(|r| r.finding_index.is_some())
        {
            self.diff_scroll = banner_row;
        } else {
            self.diff_scroll = 0;
        }
        self.set_toast(format!("Jumped to finding in {next_path}"));
    }

    pub fn build_prompt_for_active(&self) -> Option<String> {
        let path = self.active_file_path.as_deref()?;
        let findings = self.findings_for_file(path);
        let src = self.sources.get(path);
        let old_bytes = src.and_then(|s| s.old_bytes.as_deref());
        let new_bytes = src.and_then(|s| s.new_bytes.as_deref());
        let change = self.file_report(path).map(|f| f.change).unwrap_or("M");
        let focus_line = Some(self.focused_line());
        Some(crate::tui::actions::format_agent_prompt_with_sources(
            path, &findings, old_bytes, new_bytes, focus_line, change,
        ))
    }
}

use std::fmt;
use std::fs;
use std::path::Path;

use serde::Deserialize;

pub const DEFAULT_CONFIG_FILE: &str = ".tovmek.toml";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigFailOn {
    None,
    High,
    Medium,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct RulesConfig {
    pub disable: Vec<String>,
    pub fail_on: Option<ConfigFailOn>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct PathsConfig {
    pub ignore: Vec<String>,
    pub sensitive: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct BoundaryRule {
    pub name: Option<String>,
    pub from: Vec<String>,
    pub deny: Vec<String>,
    pub allow: Vec<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Config {
    pub rules: RulesConfig,
    pub paths: PathsConfig,
    pub boundaries: Vec<BoundaryRule>,
}

#[derive(Debug)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Load `.tovmek.toml` from `repo_root`, or an explicit `--config` path.
    /// A missing default `.tovmek.toml` returns `Config::default()`; a missing
    /// explicit path or invalid TOML returns an error.
    pub fn load(repo_root: &Path, explicit_path: Option<&Path>) -> Result<Self, ConfigError> {
        let (path, required) = match explicit_path {
            Some(p) => (p.to_path_buf(), true),
            None => (repo_root.join(DEFAULT_CONFIG_FILE), false),
        };

        let content = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => {
                return Ok(Self::default());
            }
            Err(e) => {
                return Err(ConfigError(format!(
                    "failed to read config {}: {e}",
                    path.display()
                )));
            }
        };

        Self::parse_toml(&content)
            .map_err(|e| ConfigError(format!("failed to parse config {}: {e}", path.display())))
    }

    pub fn parse_toml(content: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(content)
    }

    pub fn is_rule_disabled(&self, rule_id: &str) -> bool {
        self.rules.disable.iter().any(|r| r == rule_id)
    }

    pub fn is_ignored_path(&self, path: &str) -> bool {
        self.paths.ignore.iter().any(|pat| glob_match(pat, path))
    }

    pub fn matching_sensitive_pattern(&self, path: &str) -> Option<&str> {
        self.paths
            .sensitive
            .iter()
            .map(String::as_str)
            .find(|pat| glob_match(pat, path))
    }
}

/// Match a slash-normalized relative path against a glob supporting `*`, `**`, and `?`.
/// `**` as a full path segment matches zero or more directories; `*` matches zero or more
/// non-`/` characters; `?` matches any single non-`/` character.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let raw_pat = pattern.replace('\\', "/");
    let mut norm_pat = raw_pat.as_str();
    while let Some(rest) = norm_pat.strip_prefix("./") {
        norm_pat = rest;
    }
    let raw_path = path.replace('\\', "/");
    let mut norm_path = raw_path.as_str();
    while let Some(rest) = norm_path.strip_prefix("./") {
        norm_path = rest;
    }

    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();

    if pat_segs.is_empty() {
        return path_segs.is_empty();
    }

    let m = pat_segs.len();
    let n = path_segs.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[0][0] = true;

    for i in 1..=m {
        if pat_segs[i - 1] == "**" {
            let require_one = i == m && m >= 2;
            if require_one {
                dp[i][0] = false;
                for j in 1..=n {
                    dp[i][j] = dp[i - 1][j - 1] || dp[i][j - 1];
                }
            } else {
                dp[i][0] = dp[i - 1][0];
                for j in 1..=n {
                    dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
                }
            }
        } else {
            for j in 1..=n {
                dp[i][j] = dp[i - 1][j - 1] && seg_match(pat_segs[i - 1], path_segs[j - 1]);
            }
        }
    }

    dp[m][n]
}

fn chars_match(pat_ch: char, text_ch: char) -> bool {
    #[cfg(windows)]
    {
        pat_ch.eq_ignore_ascii_case(&text_ch)
    }
    #[cfg(not(windows))]
    {
        pat_ch == text_ch
    }
}

fn seg_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || chars_match(p[pi], t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

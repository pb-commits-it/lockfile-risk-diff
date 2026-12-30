use crate::corpus::builtin_corpus;
use crate::model::{normalize_pep503, Ecosystem, RegistryFamily};
use std::collections::{HashMap, HashSet};

/// Classification of how a candidate package name resembles a protected target.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum TyposquatKind {
    DamerauLevenshtein { distance: usize },
    DelimiterConfusion,
    HomoglyphConfusable,
    AffixComboSquat,
    ScopeConfusion,
    GoNamespaceSquat,
}

impl TyposquatKind {
    pub fn describe(&self) -> String {
        match self {
            Self::DamerauLevenshtein { distance } => {
                format!("Damerau-Levenshtein edit distance {distance}")
            }
            Self::DelimiterConfusion => "delimiter removal/swap confusion".to_string(),
            Self::HomoglyphConfusable => "visual homoglyph/confusable skeleton match".to_string(),
            Self::AffixComboSquat => "ecosystem affix/combo-squat".to_string(),
            Self::ScopeConfusion => "npm scope/unscoped confusion".to_string(),
            Self::GoNamespaceSquat => "Go module org/repo namespace squat".to_string(),
        }
    }
}

/// Detected typosquat match against a corpus package or existing repository sibling.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TyposquatMatch {
    pub target: String,
    pub from_repo_sibling: bool,
    pub kind: TyposquatKind,
}

#[derive(Debug, Clone)]
struct TargetEntry {
    raw: String,
    lower: String,
    char_len: usize,
    from_sibling: bool,
    // For npm scoped (`@scope/pkg`) or Go (`host/org/repo`)
    scope_or_org: Option<String>,
    leaf_name: String,
    /// Character histogram of `leaf_name` for the edit-distance lower bound.
    hist: CharHist,
}

/// Coarse character histogram (`a-z`, `0-9`, everything else in one bucket).
type CharHist = [u8; 37];

fn char_hist(s: &str) -> CharHist {
    let mut h = [0u8; 37];
    for c in s.chars() {
        let idx = match c {
            'a'..='z' => c as usize - 'a' as usize,
            '0'..='9' => 26 + (c as usize - '0' as usize),
            _ => 36,
        };
        h[idx] = h[idx].saturating_add(1);
    }
    h
}

/// Lower bound on the edit distance: a substitution changes the histogram L1 distance by at
/// most 2, an insertion or deletion by 1, a transposition by 0, so `L1 > 2 * d` rules out `d`.
fn hist_l1(a: &CharHist, b: &CharHist) -> usize {
    a.iter()
        .zip(b.iter())
        .map(|(x, y)| usize::from(x.abs_diff(*y)))
        .sum()
}

/// Fast indexed typosquat matcher backed by HashSet exact lookup, collapsed/skeleton maps,
/// length-bucketed Damerau-Levenshtein scanning, and reusable scratch buffers.
pub struct TyposquatIndex {
    ecosystem: Ecosystem,
    exact: HashSet<String>,
    by_collapsed: HashMap<String, usize>,
    by_skeleton: HashMap<String, usize>,
    by_leaf: HashMap<String, Vec<usize>>,
    by_len: HashMap<usize, Vec<usize>>,
    targets: Vec<TargetEntry>,
}

/// Reusable scratch buffer for zero-allocation Damerau-Levenshtein scanning, carrying the
/// aggregate work budget of one screening run.
pub struct DlScratch {
    a: Vec<char>,
    b: Vec<char>,
    /// Three rolling DP rows of `len(b) + 1` cells each.
    rows: Vec<usize>,
    /// Remaining work units: one per candidate comparison plus one per DP cell.
    remaining: u64,
    exhausted: bool,
}

impl Default for DlScratch {
    /// Unlimited work budget.
    fn default() -> Self {
        Self::with_budget(u64::MAX)
    }
}

impl DlScratch {
    /// Scratch space whose screening stops after `units` work units (candidate comparisons
    /// plus Damerau-Levenshtein DP cells) in total.
    pub fn with_budget(units: u64) -> Self {
        Self {
            a: Vec::new(),
            b: Vec::new(),
            rows: Vec::new(),
            remaining: units,
            exhausted: false,
        }
    }

    /// Whether the budget ran out; screening results after that point are incomplete.
    pub fn budget_exhausted(&self) -> bool {
        self.exhausted
    }

    /// Charge `units` of work; `false` (and the budget marked exhausted) if not affordable.
    fn charge(&mut self, units: u64) -> bool {
        if self.exhausted {
            return false;
        }
        match self.remaining.checked_sub(units) {
            Some(rest) => {
                self.remaining = rest;
                true
            }
            None => {
                self.remaining = 0;
                self.exhausted = true;
                false
            }
        }
    }
}

const AFFIX_PREFIXES: &[&str] = &[
    "py-",
    "python-",
    "python3-",
    "node-",
    "nodejs-",
    "js-",
    "go-",
    "rust-",
    "cargo-",
    "flat",
    "fast-",
    "real-",
    "official-",
    "secure-",
];

const AFFIX_SUFFIXES: &[&str] = &[
    "-js",
    "-ts",
    "-py",
    "-python",
    "-rs",
    "-rust",
    "-go",
    "-golang",
    "-official",
    "-pkg",
    "-lib",
    "-utils",
    "-helper",
    "-cli",
    "-dev",
    "-next",
    "-pro",
];

const BENIGN_COMPANION_SUFFIXES: &[&str] = &[
    "_derive",
    "-derive",
    "_macros",
    "-macros",
    "_macro",
    "-macro",
    "_core",
    "-core",
    "_sys",
    "-sys",
    "_types",
    "-types",
    "_json",
    "-json",
    "_util",
    "-util",
    "-runtime",
    "-client",
    "-server",
    "-common",
    "-api",
    "-sdk",
    "-binary",
    "-settings",
];

impl TyposquatIndex {
    pub fn build(ecosystem: Ecosystem, repo_siblings: &[String], extra_corpus: &[String]) -> Self {
        let mut index = Self {
            ecosystem,
            exact: HashSet::new(),
            by_collapsed: HashMap::new(),
            by_skeleton: HashMap::new(),
            by_leaf: HashMap::new(),
            by_len: HashMap::new(),
            targets: Vec::new(),
        };

        for &pkg in builtin_corpus(ecosystem) {
            index.insert_target(pkg, false);
        }
        for pkg in extra_corpus {
            let trimmed = pkg.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                index.insert_target(trimmed, false);
            }
        }
        for sib in repo_siblings {
            index.insert_target(sib, true);
        }
        index
    }

    fn insert_target(&mut self, raw: &str, from_sibling: bool) {
        let lower = canonical_for_match(self.ecosystem, raw);
        if lower.is_empty() || !self.exact.insert(lower.clone()) {
            return;
        }
        let (scope_or_org, leaf_name) = split_namespace(self.ecosystem, &lower);
        let collapsed = collapse_delimiters(&leaf_name);
        let skeleton = confusable_skeleton(&collapsed);
        let char_len = leaf_name.chars().count();
        let idx = self.targets.len();

        if collapsed.len() >= 4 {
            self.by_collapsed.entry(collapsed.clone()).or_insert(idx);
        }
        if skeleton.len() >= 4 {
            self.by_skeleton.entry(skeleton.clone()).or_insert(idx);
        }
        self.by_leaf.entry(leaf_name.clone()).or_default().push(idx);
        self.by_len.entry(char_len).or_default().push(idx);

        self.targets.push(TargetEntry {
            raw: raw.to_string(),
            lower,
            char_len,
            from_sibling,
            scope_or_org,
            hist: char_hist(&leaf_name),
            leaf_name,
        });
    }

    /// Screen a newly added package name against the corpus and repository siblings.
    ///
    /// Returns `None` without screening once `scratch`'s work budget is exhausted.
    pub fn check(&self, candidate: &str, scratch: &mut DlScratch) -> Option<TyposquatMatch> {
        if !scratch.charge(1) {
            return None;
        }
        let lower = canonical_for_match(self.ecosystem, candidate);
        if lower.is_empty() || self.exact.contains(&lower) {
            return None;
        }

        let (cand_ns, cand_leaf) = split_namespace(self.ecosystem, &lower);

        // Go module special handling: compare both org and repo segments cleanly.
        if self.ecosystem.registry_family() == RegistryFamily::Go {
            return self.check_go_module(&lower, cand_ns.as_deref(), &cand_leaf, scratch);
        }

        // npm scope confusion: `@evil/lodash` vs `lodash`, or `babel-core` vs `@babel/core`
        if self.ecosystem.registry_family() == RegistryFamily::Npm {
            if let Some(ref ns) = cand_ns {
                // Allow well-known `@types/*` declarations.
                if ns == "@types" {
                    return None;
                }
                if let Some(indices) = self.by_leaf.get(&cand_leaf) {
                    for &idx in indices {
                        let t = &self.targets[idx];
                        if t.scope_or_org.as_deref() != Some(ns.as_str()) && cand_leaf.len() >= 4 {
                            // Different scope wrapping a popular unscoped or differently-scoped pkg
                            if !t.from_sibling && t.scope_or_org.is_none() {
                                return Some(TyposquatMatch {
                                    target: t.raw.clone(),
                                    from_repo_sibling: false,
                                    kind: TyposquatKind::ScopeConfusion,
                                });
                            }
                        }
                    }
                }
            }
        }

        let cand_collapsed = collapse_delimiters(&cand_leaf);
        let cand_skeleton = confusable_skeleton(&cand_collapsed);
        let cand_len = cand_leaf.chars().count();

        // 1. Delimiter collapse exact match (`crossenv` -> `cross-env`, `rustdecimal` -> `rust_decimal`)
        if cand_collapsed.len() >= 4 {
            if let Some(&idx) = self.by_collapsed.get(&cand_collapsed) {
                let t = &self.targets[idx];
                if t.leaf_name != cand_leaf && !is_same_namespace(&cand_ns, &t.scope_or_org) {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::DelimiterConfusion,
                    });
                }
            }
        }

        // 2. Visual homoglyph / confusable skeleton match (`l0dash` -> `lodash`, Cyrillic `а` -> `a`)
        if cand_skeleton.len() >= 4 {
            if let Some(&idx) = self.by_skeleton.get(&cand_skeleton) {
                let t = &self.targets[idx];
                if t.leaf_name != cand_leaf && !is_same_namespace(&cand_ns, &t.scope_or_org) {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::HomoglyphConfusable,
                    });
                }
            }
        }

        // 3. Affix / combo-squat (`python-requests` -> `requests`, `flatmap-stream` -> `map-stream`)
        if let Some(m) = self.check_affix_combo(&cand_leaf, &cand_ns) {
            return Some(m);
        }

        // 4. Length-aware Damerau-Levenshtein (optimal string alignment) scan (`dist <= 1` for len 4..=6,
        // `dist <= 2` + similarity >= 0.72 for len >= 7).
        if cand_len < 4 {
            return None;
        }
        let max_dist: usize = if cand_len <= 6 { 1 } else { 2 };
        let min_len = cand_len.saturating_sub(max_dist);
        let max_len = cand_len + max_dist;

        let cand_hist = char_hist(&cand_leaf);
        let mut best: Option<(usize, usize)> = None; // (dist, target_idx)
        for target_len in min_len..=max_len {
            let Some(bucket) = self.by_len.get(&target_len) else {
                continue;
            };
            for &idx in bucket {
                if !scratch.charge(1) {
                    return None;
                }
                let t = &self.targets[idx];
                if t.char_len < 4 {
                    continue;
                }
                if is_same_namespace(&cand_ns, &t.scope_or_org) && cand_ns.is_some() {
                    continue;
                }
                if is_benign_companion(&cand_leaf, &t.leaf_name) {
                    continue;
                }
                let allowed = if cand_len.min(t.char_len) <= 6 { 1 } else { 2 };
                if hist_l1(&cand_hist, &t.hist) > 2 * allowed {
                    continue;
                }
                let dist = damerau_levenshtein(&cand_leaf, &t.leaf_name, allowed, scratch);
                if dist > 0 && dist <= allowed {
                    let max_l = cand_len.max(t.char_len) as f64;
                    let sim = 1.0 - (dist as f64) / max_l;
                    if dist == 1 || sim >= 0.72 {
                        let better = match best {
                            None => true,
                            Some((bd, _)) => dist < bd,
                        };
                        if better {
                            best = Some((dist, idx));
                            if dist == 1 {
                                break;
                            }
                        }
                    }
                }
            }
            if matches!(best, Some((1, _))) {
                break;
            }
        }

        best.map(|(distance, idx)| {
            let t = &self.targets[idx];
            TyposquatMatch {
                target: t.raw.clone(),
                from_repo_sibling: t.from_sibling,
                kind: TyposquatKind::DamerauLevenshtein { distance },
            }
        })
    }

    fn check_affix_combo(
        &self,
        cand_leaf: &str,
        cand_ns: &Option<String>,
    ) -> Option<TyposquatMatch> {
        // Never flag standard companion suffixes like `serde_json` or `serde_derive`.
        for suf in BENIGN_COMPANION_SUFFIXES {
            if let Some(stem) = cand_leaf.strip_suffix(suf) {
                if self.by_leaf.contains_key(stem) {
                    return None;
                }
            }
        }

        for pre in AFFIX_PREFIXES {
            if let Some(stem) = cand_leaf.strip_prefix(pre) {
                if stem.len() >= 5 {
                    if let Some(indices) = self.by_leaf.get(stem) {
                        for &idx in indices {
                            let t = &self.targets[idx];
                            if !is_same_namespace(cand_ns, &t.scope_or_org) {
                                return Some(TyposquatMatch {
                                    target: t.raw.clone(),
                                    from_repo_sibling: t.from_sibling,
                                    kind: TyposquatKind::AffixComboSquat,
                                });
                            }
                        }
                    }
                }
            }
        }
        for suf in AFFIX_SUFFIXES {
            if let Some(stem) = cand_leaf.strip_suffix(suf) {
                if stem.len() >= 5 {
                    if let Some(indices) = self.by_leaf.get(stem) {
                        for &idx in indices {
                            let t = &self.targets[idx];
                            if !is_same_namespace(cand_ns, &t.scope_or_org) {
                                return Some(TyposquatMatch {
                                    target: t.raw.clone(),
                                    from_repo_sibling: t.from_sibling,
                                    kind: TyposquatKind::AffixComboSquat,
                                });
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn check_go_module(
        &self,
        cand_lower: &str,
        cand_ns: Option<&str>,
        cand_leaf: &str,
        scratch: &mut DlScratch,
    ) -> Option<TyposquatMatch> {
        // Split Go module path as `host/org` + `repo` (stripping trailing `/v2`, `/v3`, etc.).
        let (cand_host, cand_org) = split_go_host_org(cand_ns.unwrap_or(""));

        for t in &self.targets {
            if !scratch.charge(1) {
                return None;
            }
            if t.lower == cand_lower {
                return None;
            }
            let (t_host, t_org) = split_go_host_org(t.scope_or_org.as_deref().unwrap_or(""));
            if cand_host != t_host || cand_org.is_empty() || t_org.is_empty() {
                continue;
            }
            // Same org -> legitimate sibling module in the same organization (e.g. golang.org/x/sync vs golang.org/x/crypto).
            if cand_org == t_org {
                if cand_leaf != t.leaf_name && cand_leaf.len() >= 4 && t.leaf_name.len() >= 4 {
                    let dist = damerau_levenshtein(cand_leaf, &t.leaf_name, 1, scratch);
                    if dist == 1 {
                        return Some(TyposquatMatch {
                            target: t.raw.clone(),
                            from_repo_sibling: t.from_sibling,
                            kind: TyposquatKind::DamerauLevenshtein { distance: 1 },
                        });
                    }
                }
                continue;
            }

            // Different org with same repo name: check if org is a typosquat/combo-squat/homoglyph!
            if cand_leaf == t.leaf_name {
                let org_combo = cand_org.strip_prefix(t_org).is_some_and(|rest| {
                    matches!(
                        rest,
                        "-go" | "-golang" | "-dev" | "-io" | "-org" | "-hq" | "go"
                    )
                }) || cand_org
                    .strip_suffix(t_org)
                    .is_some_and(|rest| matches!(rest, "go-" | "golang-" | "the-"));
                let org_skel = confusable_skeleton(&collapse_delimiters(cand_org))
                    == confusable_skeleton(&collapse_delimiters(t_org));
                let org_allowed = if cand_org.len().min(t_org.len()) <= 6 {
                    1
                } else {
                    2
                };
                let org_dl = damerau_levenshtein(cand_org, t_org, org_allowed, scratch);

                if org_combo || org_skel || (org_dl > 0 && org_dl <= org_allowed) {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::GoNamespaceSquat,
                    });
                }
            }
        }
        None
    }
}

/// Damerau-Levenshtein distance in its optimal-string-alignment form (adjacent transpositions,
/// no edits inside a transposed pair), with early exit once every cell in a row exceeds `max_dist`.
pub fn damerau_levenshtein(a: &str, b: &str, max_dist: usize, scratch: &mut DlScratch) -> usize {
    scratch.a.clear();
    scratch.a.extend(a.chars());
    scratch.b.clear();
    scratch.b.extend(b.chars());

    let n = scratch.a.len();
    let m = scratch.b.len();
    if n.abs_diff(m) > max_dist {
        return max_dist + 1;
    }
    // Charge the full matrix up front (an upper bound of the cells computed).
    let cells = u64::try_from((n + 1).saturating_mul(m + 1)).unwrap_or(u64::MAX);
    if !scratch.charge(cells) {
        return max_dist + 1;
    }
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }

    // Only three rows are live at once (i-2 for transpositions, i-1, and i), so memory is
    // O(m) instead of a full (n+1) x (m+1) matrix. Row `i` lives at offset `(i % 3) * cols`.
    let cols = m + 1;
    let needed = 3 * cols;
    if scratch.rows.len() < needed {
        scratch.rows.resize(needed, 0);
    }
    let row = |i: usize| (i % 3) * cols;

    for (j, cell) in scratch.rows[..cols].iter_mut().enumerate() {
        *cell = j;
    }

    for i in 1..=n {
        let cur = row(i);
        let prev = row(i - 1);
        let prev2 = row(i + 1); // == row(i - 2) for i >= 2
        scratch.rows[cur] = i;
        let mut row_min = usize::MAX;
        for j in 1..=m {
            let cost = usize::from(scratch.a[i - 1] != scratch.b[j - 1]);
            let del = scratch.rows[prev + j] + 1;
            let ins = scratch.rows[cur + j - 1] + 1;
            let sub = scratch.rows[prev + j - 1] + cost;
            let mut val = del.min(ins).min(sub);

            if i > 1
                && j > 1
                && scratch.a[i - 1] == scratch.b[j - 2]
                && scratch.a[i - 2] == scratch.b[j - 1]
            {
                let trans = scratch.rows[prev2 + j - 2] + 1;
                if trans < val {
                    val = trans;
                }
            }
            scratch.rows[cur + j] = val;
            if val < row_min {
                row_min = val;
            }
        }
        // Note: transposition can lower the next row by at most 1 compared to current row_min.
        if row_min > max_dist + 1 {
            return max_dist + 1;
        }
    }

    scratch.rows[row(n) + m]
}

fn canonical_for_match(eco: Ecosystem, name: &str) -> String {
    match eco.registry_family() {
        RegistryFamily::Pypi => normalize_pep503(name),
        RegistryFamily::Cargo | RegistryFamily::Npm | RegistryFamily::Go => {
            name.trim().to_ascii_lowercase()
        }
    }
}

fn split_namespace(eco: Ecosystem, lower: &str) -> (Option<String>, String) {
    match eco.registry_family() {
        RegistryFamily::Npm => {
            if lower.starts_with('@') {
                if let Some((scope, pkg)) = lower.split_once('/') {
                    return (Some(scope.to_string()), pkg.to_string());
                }
            }
            (None, lower.to_string())
        }
        RegistryFamily::Go => {
            // Strip Go major-version suffix (`/v2`, `/v3`, ...).
            let parts: Vec<&str> = lower.split('/').collect();
            let effective = if parts.len() >= 4
                && parts.last().is_some_and(|p| {
                    p.starts_with('v') && p[1..].bytes().all(|b| b.is_ascii_digit())
                }) {
                &parts[..parts.len() - 1]
            } else {
                &parts[..]
            };
            if effective.len() >= 3 {
                let ns = effective[..2].join("/");
                let leaf = effective[2..].join("/");
                (Some(ns), leaf)
            } else {
                (None, lower.to_string())
            }
        }
        RegistryFamily::Cargo | RegistryFamily::Pypi => (None, lower.to_string()),
    }
}

fn split_go_host_org(ns: &str) -> (&str, &str) {
    ns.split_once('/').unwrap_or(("", ""))
}

fn is_same_namespace(a: &Option<String>, b: &Option<String>) -> bool {
    a.is_some() && a == b
}

fn is_benign_companion(cand: &str, target: &str) -> bool {
    for suf in BENIGN_COMPANION_SUFFIXES {
        if cand.strip_suffix(suf) == Some(target) || target.strip_suffix(suf) == Some(cand) {
            return true;
        }
    }
    false
}

fn collapse_delimiters(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '-' | '_' | '.'))
        .collect()
}

/// Map common visual homoglyphs (ASCII digits/pairs + Cyrillic/Greek lookalikes) to a skeleton.
fn confusable_skeleton(s: &str) -> String {
    let mut mapped = String::with_capacity(s.len());
    for ch in s.chars() {
        let m = match ch {
            '0' | 'О' | 'о' | 'Ο' | 'ο' => 'o',
            '1' | 'l' | 'I' | 'i' | '|' | 'І' | 'і' | 'Ι' | 'ι' => 'l',
            '3' => 'e',
            '5' => 's',
            'А' | 'а' | 'Α' | 'α' => 'a',
            'В' | 'в' | 'Β' => 'b',
            'С' | 'с' | 'Ϲ' | 'ϲ' => 'c',
            'Е' | 'е' | 'Ε' | 'ε' => 'e',
            'Н' | 'н' | 'Η' => 'h',
            'К' | 'к' | 'Κ' | 'κ' => 'k',
            'М' | 'м' | 'Μ' => 'm',
            'Р' | 'р' | 'Ρ' | 'ρ' => 'p',
            'Т' | 'т' | 'Τ' => 't',
            'Х' | 'х' | 'Χ' | 'χ' => 'x',
            'У' | 'у' | 'Υ' | 'υ' => 'y',
            other => other.to_ascii_lowercase(),
        };
        mapped.push(m);
    }
    mapped.replace("rn", "m").replace("vv", "w")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn histogram_bound_never_exceeds_twice_the_edit_distance() {
        let mut sc = DlScratch::default();
        let names = [
            "requests",
            "reqeusts",
            "colorama",
            "colourama",
            "lodash",
            "l0dash",
            "cross-env",
            "crossenv",
            "serde",
            "serde_json",
            "abc",
            "ca",
            "rust_decimal",
            "rustdecimal",
        ];
        for a in names {
            for b in names {
                let d = damerau_levenshtein(a, b, 64, &mut sc);
                assert!(hist_l1(&char_hist(a), &char_hist(b)) <= 2 * d, "{a} vs {b}");
            }
        }
    }

    #[test]
    fn damerau_levenshtein_handles_transposition() {
        let mut sc = DlScratch::default();
        assert_eq!(damerau_levenshtein("reqeusts", "requests", 2, &mut sc), 1);
        assert_eq!(damerau_levenshtein("colourama", "colorama", 2, &mut sc), 1);
        assert_eq!(damerau_levenshtein("lodash", "lodash", 2, &mut sc), 0);
    }

    /// Full-matrix optimal-string-alignment distance used as a reference.
    fn osa_reference(a: &str, b: &str) -> usize {
        let a: Vec<char> = a.chars().collect();
        let b: Vec<char> = b.chars().collect();
        let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
        for (i, row) in d.iter_mut().enumerate() {
            row[0] = i;
        }
        for (j, cell) in d[0].iter_mut().enumerate() {
            *cell = j;
        }
        for i in 1..=a.len() {
            for j in 1..=b.len() {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                let mut v = (d[i - 1][j] + 1)
                    .min(d[i][j - 1] + 1)
                    .min(d[i - 1][j - 1] + cost);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    v = v.min(d[i - 2][j - 2] + 1);
                }
                d[i][j] = v;
            }
        }
        d[a.len()][b.len()]
    }

    #[test]
    fn rolling_rows_match_full_matrix_reference() {
        let mut sc = DlScratch::default();
        let mut seed = 0x2545_f491_u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for _ in 0..2000 {
            let la = next() % 12;
            let lb = next() % 12;
            let mut make = |len: u32| -> String {
                (0..len)
                    .map(|_| char::from(b'a' + (next() % 4) as u8))
                    .collect()
            };
            let (a, b) = (make(la), make(lb));
            assert_eq!(
                damerau_levenshtein(&a, &b, 32, &mut sc),
                osa_reference(&a, &b),
                "{a} vs {b}"
            );
        }
    }

    #[test]
    fn detects_homoglyph_delimiter_affix_and_go_org_squats() {
        let mut sc = DlScratch::default();

        let npm = TyposquatIndex::build(Ecosystem::Pnpm, &[], &[]);
        assert_eq!(npm.check("crossenv", &mut sc).unwrap().target, "cross-env");
        assert_eq!(
            npm.check("flatmap-stream", &mut sc).unwrap().target,
            "map-stream"
        );
        assert_eq!(npm.check("l0dash", &mut sc).unwrap().target, "lodash");
        // Cyrillic 'а' (U+0430) in "reаct"
        assert_eq!(npm.check("re\u{0430}ct", &mut sc).unwrap().target, "react");
        assert!(npm.check("@types/node", &mut sc).is_none());

        let pypi = TyposquatIndex::build(Ecosystem::Uv, &[], &[]);
        assert_eq!(pypi.check("reqeusts", &mut sc).unwrap().target, "requests");
        assert_eq!(pypi.check("colourama", &mut sc).unwrap().target, "colorama");
        assert_eq!(
            pypi.check("python-requests", &mut sc).unwrap().target,
            "requests"
        );

        let cargo = TyposquatIndex::build(Ecosystem::Cargo, &[], &[]);
        assert_eq!(
            cargo.check("rustdecimal", &mut sc).unwrap().target,
            "rust_decimal"
        );
        assert!(cargo.check("serde_json", &mut sc).is_none());

        let go = TyposquatIndex::build(Ecosystem::GoSum, &[], &[]);
        assert_eq!(
            go.check("github.com/boltdb-go/bolt", &mut sc)
                .unwrap()
                .target,
            "github.com/boltdb/bolt"
        );
        assert!(go.check("golang.org/x/sync", &mut sc).is_none());
    }

    #[test]
    fn protected_corpus_lists_targets_not_known_squats() {
        // A name in the protected corpus is treated as legitimate and never screened, so the
        // corpus must hold the impersonated crate (`fast_log`), not the reported squat.
        let mut sc = DlScratch::default();
        let cargo = TyposquatIndex::build(Ecosystem::Cargo, &[], &[]);
        let hit = cargo
            .check("faster_log", &mut sc)
            .expect("faster_log must be screened");
        assert_eq!(hit.target, "fast_log");
        assert!(cargo.check("fast_log", &mut sc).is_none());
        assert!(!builtin_corpus(Ecosystem::Cargo)
            .iter()
            .any(|n| n.starts_with("faster")));
    }

    #[test]
    fn screens_1000_packages_fast() {
        let index = TyposquatIndex::build(Ecosystem::Pnpm, &[], &[]);
        let mut sc = DlScratch::default();
        let names: Vec<String> = (0..1000)
            .map(|i| format!("internal-service-pkg-{i:04}"))
            .collect();
        let start = Instant::now();
        let mut hits = 0usize;
        for n in &names {
            if index.check(n, &mut sc).is_some() {
                hits += 1;
            }
        }
        let elapsed = start.elapsed();
        assert_eq!(hits, 0);
        // Generous debug-mode cap; release mode is < 5 ms (measured with the benchmark harness).
        assert!(elapsed.as_millis() < 500, "1000-name scan took {elapsed:?}");
    }

    #[test]
    fn work_budget_counts_comparisons_and_stops_screening() {
        // Realistic screening of 1000 new names (short and long, all ecosystems) uses a small
        // fraction of the per-audit budget.
        for eco in [
            Ecosystem::Pnpm,
            Ecosystem::Uv,
            Ecosystem::Cargo,
            Ecosystem::GoSum,
        ] {
            let index = TyposquatIndex::build(eco, &[], &[]);
            let budget = crate::rules::TYPOSQUAT_WORK_BUDGET;
            let mut sc = DlScratch::with_budget(budget);
            for i in 0..1000 {
                let name = match (eco, i % 3) {
                    (Ecosystem::GoSum, _) => format!("example.com/acme{i}/servic{i}"),
                    (_, 0) => format!("pkg{i}"),
                    (_, 1) => format!("reqests{i}"),
                    _ => format!("internal-service-pkg-{i:04}"),
                };
                index.check(&name, &mut sc);
            }
            assert!(!sc.budget_exhausted(), "{eco:?}");
            let used = budget - sc.remaining;
            assert!(used < budget / 2, "{eco:?} used {used}");
        }

        // A tiny budget stops screening: the squat is no longer reported.
        let index = TyposquatIndex::build(Ecosystem::Uv, &[], &[]);
        let mut sc = DlScratch::with_budget(3);
        assert!(index.check("reqeusts", &mut sc).is_none());
        assert!(sc.budget_exhausted());
        assert!(index.check("python-requests", &mut sc).is_none());
    }
}

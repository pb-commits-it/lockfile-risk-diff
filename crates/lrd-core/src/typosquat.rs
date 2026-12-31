use crate::corpus::builtin_corpus;
use crate::model::{normalize_pep503, Ecosystem, RegistryFamily};
use std::collections::{HashMap, HashSet};

/// Classification of how a candidate package name resembles a protected target or violates
/// registry identifier grammar.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum TyposquatKind {
    DamerauLevenshtein { distance: usize },
    DelimiterConfusion,
    HomoglyphConfusable,
    AffixComboSquat,
    ScopeConfusion,
    TokenPermutation,
    NonAsciiOrInvalidName,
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
            Self::ScopeConfusion => "npm scope confusion / scope typosquat".to_string(),
            Self::TokenPermutation => "delimiter token-permutation squat".to_string(),
            Self::NonAsciiOrInvalidName => {
                "non-ASCII or invalid registry package identifier".to_string()
            }
            Self::GoNamespaceSquat => "Go module org/repo namespace squat".to_string(),
        }
    }
}

/// Detected typosquat match against a corpus package, repository sibling, or registry name grammar.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TyposquatMatch {
    pub target: String,
    pub from_repo_sibling: bool,
    pub kind: TyposquatKind,
    pub witness: Option<String>,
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

/// Maximum accepted npm package name length in typosquat grammar & scope screening.
const MAX_NPM_NAME_BYTES: usize = 214;
/// Maximum accepted package name length across non-npm ecosystems in typosquat screening.
const MAX_GENERAL_NAME_BYTES: usize = 512;
/// Hard ceiling on hyphen-split probes per candidate in `check_unscoped_impersonating_scoped`.
const MAX_UNSCOPED_SCOPE_SPLITS: usize = 32;

/// Fast indexed typosquat matcher backed by HashSet exact lookup, collapsed/skeleton/token maps,
/// length-bucketed scope and Damerau-Levenshtein scanning, and reusable scratch buffers.
pub struct TyposquatIndex {
    ecosystem: Ecosystem,
    exact: HashSet<String>,
    by_collapsed: HashMap<String, usize>,
    by_skeleton: HashMap<String, usize>,
    by_sorted_tokens: HashMap<String, usize>,
    by_leaf: HashMap<String, Vec<usize>>,
    by_len: HashMap<usize, Vec<usize>>,
    /// Scoped npm targets indexed by scope-body character length (excluding leading `@`) so
    /// out-of-budget scope similarity stays strictly length-pruned and linear.
    by_scope_len: HashMap<usize, Vec<usize>>,
    /// Known npm scope bodies (without leading `@`) for O(1) prefix filtering in
    /// `check_unscoped_impersonating_scoped`.
    scoped_scopes: HashSet<String>,
    max_scope_len: usize,
    max_scoped_len: usize,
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

    /// Whether the budget ran out; DL screening results after that point are incomplete.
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
            by_sorted_tokens: HashMap::new(),
            by_leaf: HashMap::new(),
            by_len: HashMap::new(),
            by_scope_len: HashMap::new(),
            scoped_scopes: HashSet::new(),
            max_scope_len: 0,
            max_scoped_len: 0,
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
        if let Some(tok_key) = sorted_delimiter_tokens(&leaf_name) {
            self.by_sorted_tokens.entry(tok_key).or_insert(idx);
        }
        self.by_leaf.entry(leaf_name.clone()).or_default().push(idx);
        self.by_len.entry(char_len).or_default().push(idx);
        if self.ecosystem.registry_family() == RegistryFamily::Npm {
            if let Some(ref scope) = scope_or_org {
                let body = scope.trim_start_matches('@');
                let body_len = body.chars().count();
                self.by_scope_len.entry(body_len).or_default().push(idx);
                if body.len() <= MAX_NPM_NAME_BYTES && lower.len() <= MAX_NPM_NAME_BYTES {
                    self.scoped_scopes.insert(body.to_string());
                    self.max_scope_len = self.max_scope_len.max(body.len());
                    let unscoped_len = body.len().saturating_add(1).saturating_add(leaf_name.len());
                    self.max_scoped_len = self.max_scoped_len.max(unscoped_len);
                }
            }
        }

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

    /// Screen a newly added package name using both linear O(len) checks and budgeted
    /// Damerau-Levenshtein scanning.
    pub fn check(&self, candidate: &str, scratch: &mut DlScratch) -> Option<TyposquatMatch> {
        if let Some(fast) = self.check_fast_o_len_with_budget(candidate, true, scratch) {
            return Some(fast);
        }
        self.check_dl_with_budget(candidate, scratch)
    }

    /// Linear-time O(name length) screening without charging a `DlScratch` budget.
    pub fn check_fast_o_len(
        &self,
        candidate: &str,
        is_registry_sourced: bool,
    ) -> Option<TyposquatMatch> {
        self.check_fast_o_len_inner(candidate, is_registry_sourced, None)
    }

    /// Linear-time O(name length) screening that charges unscoped->scoped hyphen split probes
    /// against `scratch`'s work budget while running all other O(len) checks unconditionally.
    pub fn check_fast_o_len_with_budget(
        &self,
        candidate: &str,
        is_registry_sourced: bool,
        scratch: &mut DlScratch,
    ) -> Option<TyposquatMatch> {
        self.check_fast_o_len_inner(candidate, is_registry_sourced, Some(scratch))
    }

    /// Core linear-time O(name length) screening:
    /// 1. Categorical non-ASCII / control / registry-grammar rejection with `U+XXXX` witnesses;
    /// 2. Exact protected-corpus short-circuit;
    /// 3. Bidirectional npm scope confusion & length-pruned scope-name similarity;
    /// 4. Delimiter collapse lookup;
    /// 5. Confusable skeleton lookup;
    /// 6. Delimiter token-permutation lookup;
    /// 7. Affix / combo-squat lookup (and Go org combo/skeleton lookup).
    fn check_fast_o_len_inner(
        &self,
        candidate: &str,
        is_registry_sourced: bool,
        scratch: Option<&mut DlScratch>,
    ) -> Option<TyposquatMatch> {
        // 1. Categorical ASCII & registry name-grammar rejection for registry-sourced names.
        if is_registry_sourced {
            if let Some(hit) = self.check_non_ascii_or_invalid_name(candidate) {
                return Some(hit);
            }
        }
        if candidate.len() > MAX_GENERAL_NAME_BYTES {
            return None;
        }

        let lower = canonical_for_match(self.ecosystem, candidate);
        if lower.is_empty() || self.exact.contains(&lower) {
            return None;
        }

        let (cand_ns, cand_leaf) = split_namespace(self.ecosystem, &lower);

        // Go O(len) fast checks: org combo-squat & org confusable skeleton for matching repo leaf.
        if self.ecosystem.registry_family() == RegistryFamily::Go {
            return self.check_go_fast(&lower, cand_ns.as_deref(), &cand_leaf);
        }

        // 3. Bidirectional npm scope confusion & length-pruned scope-name similarity
        //    (checked BEFORE leaf-only checks so `@babe1/core` maps to `@babel/core`, never `cors`).
        if self.ecosystem.registry_family() == RegistryFamily::Npm {
            if let Some(ref ns) = cand_ns {
                if ns == "@types" {
                    return None;
                }
                if let Some(m) = self.check_npm_scope_confusion(ns, &cand_leaf) {
                    return Some(m);
                }
            } else if let Some(m) = self.check_unscoped_impersonating_scoped(&lower, scratch) {
                return Some(m);
            }
        }

        let cand_collapsed = collapse_delimiters(&cand_leaf);
        let cand_skeleton = confusable_skeleton(&cand_collapsed);

        // 4. Delimiter collapse exact match (`crossenv` -> `cross-env`, `rustdecimal` -> `rust_decimal`).
        if cand_collapsed.len() >= 4 {
            if let Some(&idx) = self.by_collapsed.get(&cand_collapsed) {
                let t = &self.targets[idx];
                if t.leaf_name != cand_leaf && !is_same_namespace(&cand_ns, &t.scope_or_org) {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::DelimiterConfusion,
                        witness: None,
                    });
                }
            }
        }

        // 5. Visual homoglyph / confusable skeleton match (`l0dash` -> `lodash`).
        if cand_skeleton.len() >= 4 {
            if let Some(&idx) = self.by_skeleton.get(&cand_skeleton) {
                let t = &self.targets[idx];
                if t.leaf_name != cand_leaf && !is_same_namespace(&cand_ns, &t.scope_or_org) {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::HomoglyphConfusable,
                        witness: Some(format!("confusable skeleton '{cand_skeleton}'")),
                    });
                }
            }
        }

        // 6. Delimiter token-permutation match (`env-cross` -> `cross-env`, `stream-map` -> `map-stream`).
        if let Some(tok_key) = sorted_delimiter_tokens(&cand_leaf) {
            if let Some(&idx) = self.by_sorted_tokens.get(&tok_key) {
                let t = &self.targets[idx];
                if t.leaf_name != cand_leaf && !is_same_namespace(&cand_ns, &t.scope_or_org) {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::TokenPermutation,
                        witness: Some(format!("reordered tokens match '{}'", t.raw)),
                    });
                }
            }
        }

        // 7. Affix / combo-squat (`python-requests` -> `requests`, `flatmap-stream` -> `map-stream`).
        self.check_affix_combo(&cand_leaf, &cand_ns)
    }

    /// Budgeted Damerau-Levenshtein scan over length-bucketed targets. Returns `None` once
    /// `scratch`'s work budget is exhausted.
    pub fn check_dl_with_budget(
        &self,
        candidate: &str,
        scratch: &mut DlScratch,
    ) -> Option<TyposquatMatch> {
        if !scratch.charge(1) {
            return None;
        }
        let lower = canonical_for_match(self.ecosystem, candidate);
        if lower.is_empty() || self.exact.contains(&lower) {
            return None;
        }

        let (cand_ns, cand_leaf) = split_namespace(self.ecosystem, &lower);
        if self.ecosystem.registry_family() == RegistryFamily::Go {
            return self.check_go_dl(&lower, cand_ns.as_deref(), &cand_leaf, scratch);
        }
        if self.ecosystem.registry_family() == RegistryFamily::Npm
            && cand_ns.as_deref() == Some("@types")
        {
            return None;
        }

        let cand_len = cand_leaf.chars().count();
        if cand_len < 4 {
            return None;
        }
        let max_dist: usize = if cand_len <= 6 { 1 } else { 2 };
        let min_len = cand_len.saturating_sub(max_dist);
        let max_len = cand_len + max_dist;

        let cand_hist = char_hist(&cand_leaf);
        let mut best: Option<(usize, usize)> = None;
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
                witness: None,
            }
        })
    }

    fn check_non_ascii_or_invalid_name(&self, candidate: &str) -> Option<TyposquatMatch> {
        let mut bad_codes: Vec<String> = Vec::new();
        for ch in candidate.chars() {
            if !ch.is_ascii() || ch.is_ascii_control() || ch.is_ascii_whitespace() {
                let code = format!("U+{:04X}", ch as u32);
                if !bad_codes.contains(&code) && bad_codes.len() < 6 {
                    bad_codes.push(code);
                }
            }
        }
        if !bad_codes.is_empty() {
            // Defense-in-depth: also identify the impersonated corpus package when the
            // confusable skeleton (after stripping format/control/invisible chars) matches,
            // skipping skeleton allocation for oversized inputs.
            let (target, from_sibling) = if candidate.len() <= MAX_GENERAL_NAME_BYTES {
                let stripped: String = candidate
                    .chars()
                    .filter(|c| !is_invisible_or_control(*c))
                    .collect();
                let (_, stripped_leaf) = split_namespace(
                    self.ecosystem,
                    &canonical_for_match(self.ecosystem, &stripped),
                );
                let skel = confusable_skeleton(&collapse_delimiters(&stripped_leaf));
                if skel.len() >= 4 {
                    if let Some(&idx) = self.by_skeleton.get(&skel) {
                        let t = &self.targets[idx];
                        (t.raw.clone(), t.from_sibling)
                    } else {
                        ("ASCII registry identifier".to_string(), false)
                    }
                } else {
                    ("ASCII registry identifier".to_string(), false)
                }
            } else {
                ("ASCII registry identifier".to_string(), false)
            };
            return Some(TyposquatMatch {
                target,
                from_repo_sibling: from_sibling,
                kind: TyposquatKind::NonAsciiOrInvalidName,
                witness: Some(format!(
                    "non-ASCII/control codepoints: {}",
                    bad_codes.join(", ")
                )),
            });
        }

        if let Some(reason) =
            validate_ascii_registry_grammar(self.ecosystem.registry_family(), candidate)
        {
            return Some(TyposquatMatch {
                target: "ASCII registry identifier".to_string(),
                from_repo_sibling: false,
                kind: TyposquatKind::NonAsciiOrInvalidName,
                witness: Some(reason),
            });
        }

        None
    }

    fn check_npm_scope_confusion(&self, cand_ns: &str, cand_leaf: &str) -> Option<TyposquatMatch> {
        let cand_scope = cand_ns.trim_start_matches('@');
        let cand_scope_len = cand_scope.chars().count();
        let cand_scope_skel = confusable_skeleton(&collapse_delimiters(cand_scope));

        // 1. Check targets sharing the exact leaf name (e.g. `@babe1/core` -> `@babel/core`,
        //    `@evil/lodash` -> `lodash`). Scoped scope-similarity checks are length-pruned.
        if let Some(indices) = self.by_leaf.get(cand_leaf) {
            // Prefer scoped scope-typosquat matches before generic unscoped wrapping.
            for &idx in indices {
                let t = &self.targets[idx];
                if let Some(ref t_ns) = t.scope_or_org {
                    if t_ns == cand_ns {
                        continue;
                    }
                    let t_scope = t_ns.trim_start_matches('@');
                    let t_scope_len = t_scope.chars().count();
                    let allowed = if cand_scope_len.min(t_scope_len) <= 6 {
                        1
                    } else {
                        2
                    };
                    if cand_scope_len.abs_diff(t_scope_len) > allowed {
                        continue;
                    }
                    let skel_match = !cand_scope_skel.is_empty()
                        && cand_scope_skel == confusable_skeleton(&collapse_delimiters(t_scope));
                    let dist = bounded_small_osa(cand_scope, t_scope, allowed);
                    if skel_match || (dist > 0 && dist <= allowed) {
                        return Some(TyposquatMatch {
                            target: t.raw.clone(),
                            from_repo_sibling: t.from_sibling,
                            kind: TyposquatKind::ScopeConfusion,
                            witness: Some(format!("scope '{cand_ns}' closely resembles '{t_ns}'")),
                        });
                    }
                }
            }
            for &idx in indices {
                let t = &self.targets[idx];
                if !t.from_sibling && t.scope_or_org.is_none() && cand_leaf.len() >= 4 {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: false,
                        kind: TyposquatKind::ScopeConfusion,
                        witness: Some(format!(
                            "scoped package wraps unscoped corpus package '{}'",
                            t.raw
                        )),
                    });
                }
            }
        }

        // 2. Length-pruned scan of `by_scope_len` for near-identical scope + identical collapsed leaf.
        let max_scope_dist = if cand_scope_len <= 6 { 1 } else { 2 };
        let min_sl = cand_scope_len.saturating_sub(max_scope_dist);
        let max_sl = cand_scope_len + max_scope_dist;
        let cand_leaf_collapsed = collapse_delimiters(cand_leaf);
        for sl in min_sl..=max_sl {
            let Some(bucket) = self.by_scope_len.get(&sl) else {
                continue;
            };
            for &idx in bucket {
                let t = &self.targets[idx];
                let Some(ref t_ns) = t.scope_or_org else {
                    continue;
                };
                if t_ns == cand_ns {
                    continue;
                }
                if collapse_delimiters(&t.leaf_name) != cand_leaf_collapsed {
                    continue;
                }
                let t_scope = t_ns.trim_start_matches('@');
                let allowed = if cand_scope_len.min(sl) <= 6 { 1 } else { 2 };
                if cand_scope_len.abs_diff(sl) > allowed {
                    continue;
                }
                let dist = bounded_small_osa(cand_scope, t_scope, allowed);
                if (dist > 0 && dist <= allowed)
                    || (!cand_scope_skel.is_empty()
                        && cand_scope_skel == confusable_skeleton(&collapse_delimiters(t_scope)))
                {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::ScopeConfusion,
                        witness: Some(format!("scope '{cand_ns}' closely resembles '{t_ns}'")),
                    });
                }
            }
        }
        None
    }

    /// Bidirectional npm scope confusion: flag an unscoped package `scope-pkg` when `@scope/pkg`
    /// is a protected corpus package (exact unscoped names already in corpus short-circuited
    /// before this step). Strictly bounded: O(1) length reject, zero `format!` allocations,
    /// capped at `max_scope_len` and `MAX_UNSCOPED_SCOPE_SPLITS`, and charged to `scratch`.
    fn check_unscoped_impersonating_scoped(
        &self,
        lower: &str,
        mut scratch: Option<&mut DlScratch>,
    ) -> Option<TyposquatMatch> {
        if self.scoped_scopes.is_empty()
            || lower.len() > self.max_scoped_len
            || lower.len() > MAX_NPM_NAME_BYTES
        {
            return None;
        }
        let mut splits_checked = 0usize;
        for (pos, ch) in lower.char_indices() {
            if pos > self.max_scope_len {
                break;
            }
            if ch != '-' || pos == 0 || pos + 1 >= lower.len() {
                continue;
            }
            splits_checked += 1;
            if splits_checked > MAX_UNSCOPED_SCOPE_SPLITS {
                break;
            }
            if let Some(sc) = scratch.as_deref_mut() {
                if !sc.charge(1) {
                    return None;
                }
            }
            let scope = &lower[..pos];
            if !self.scoped_scopes.contains(scope) {
                continue;
            }
            let pkg = &lower[pos + 1..];
            if let Some(indices) = self.by_leaf.get(pkg) {
                for &idx in indices {
                    let t = &self.targets[idx];
                    if t.scope_or_org.as_deref().and_then(|s| s.strip_prefix('@')) == Some(scope) {
                        return Some(TyposquatMatch {
                            target: t.raw.clone(),
                            from_repo_sibling: t.from_sibling,
                            kind: TyposquatKind::ScopeConfusion,
                            witness: Some(format!(
                                "unscoped name resembles scoped package '{}'",
                                t.raw
                            )),
                        });
                    }
                }
            }
        }
        None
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
                                    witness: None,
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
                                    witness: None,
                                });
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn check_go_fast(
        &self,
        cand_lower: &str,
        cand_ns: Option<&str>,
        cand_leaf: &str,
    ) -> Option<TyposquatMatch> {
        let (cand_host, cand_org) = split_go_host_org(cand_ns.unwrap_or(""));
        if cand_org.is_empty() {
            return None;
        }
        let indices = self.by_leaf.get(cand_leaf)?;
        let cand_org_skel = confusable_skeleton(&collapse_delimiters(cand_org));
        for &idx in indices {
            let t = &self.targets[idx];
            if t.lower == cand_lower {
                return None;
            }
            let (t_host, t_org) = split_go_host_org(t.scope_or_org.as_deref().unwrap_or(""));
            if cand_host != t_host || t_org.is_empty() || cand_org == t_org {
                continue;
            }
            let org_combo = cand_org.strip_prefix(t_org).is_some_and(|rest| {
                matches!(
                    rest,
                    "-go" | "-golang" | "-dev" | "-io" | "-org" | "-hq" | "go"
                )
            }) || cand_org
                .strip_suffix(t_org)
                .is_some_and(|rest| matches!(rest, "go-" | "golang-" | "the-"));
            let org_skel = cand_org_skel == confusable_skeleton(&collapse_delimiters(t_org));
            if org_combo || org_skel {
                return Some(TyposquatMatch {
                    target: t.raw.clone(),
                    from_repo_sibling: t.from_sibling,
                    kind: TyposquatKind::GoNamespaceSquat,
                    witness: None,
                });
            }
        }
        None
    }

    fn check_go_dl(
        &self,
        cand_lower: &str,
        cand_ns: Option<&str>,
        cand_leaf: &str,
        scratch: &mut DlScratch,
    ) -> Option<TyposquatMatch> {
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
            if cand_org == t_org {
                if cand_leaf != t.leaf_name && cand_leaf.len() >= 4 && t.leaf_name.len() >= 4 {
                    let dist = damerau_levenshtein(cand_leaf, &t.leaf_name, 1, scratch);
                    if dist == 1 {
                        return Some(TyposquatMatch {
                            target: t.raw.clone(),
                            from_repo_sibling: t.from_sibling,
                            kind: TyposquatKind::DamerauLevenshtein { distance: 1 },
                            witness: None,
                        });
                    }
                }
                continue;
            }

            if cand_leaf == t.leaf_name {
                let org_allowed = if cand_org.len().min(t_org.len()) <= 6 {
                    1
                } else {
                    2
                };
                let org_dl = damerau_levenshtein(cand_org, t_org, org_allowed, scratch);
                if org_dl > 0 && org_dl <= org_allowed {
                    return Some(TyposquatMatch {
                        target: t.raw.clone(),
                        from_repo_sibling: t.from_sibling,
                        kind: TyposquatKind::GoNamespaceSquat,
                        witness: None,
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
        let prev2 = row(i + 1);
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
        if row_min > max_dist + 1 {
            return max_dist + 1;
        }
    }

    scratch.rows[row(n) + m]
}

/// Bounded optimal-string-alignment distance for short scope strings (capped at 64 chars) without
/// allocating into `DlScratch`.
fn bounded_small_osa(a: &str, b: &str, max_dist: usize) -> usize {
    let ac: Vec<char> = a.chars().take(65).collect();
    let bc: Vec<char> = b.chars().take(65).collect();
    let n = ac.len();
    let m = bc.len();
    if n > 64 || m > 64 || n.abs_diff(m) > max_dist {
        return max_dist + 1;
    }
    let mut prev2 = vec![0usize; m + 1];
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut cur = vec![0usize; m + 1];
    for i in 1..=n {
        cur[0] = i;
        let mut row_min = i;
        for j in 1..=m {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let mut v = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                v = v.min(prev2[j - 2] + 1);
            }
            cur[j] = v;
            row_min = row_min.min(v);
        }
        if row_min > max_dist + 1 {
            return max_dist + 1;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[m]
}

fn is_invisible_or_control(ch: char) -> bool {
    ch.is_control()
        || ch.is_whitespace()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
                | '\u{E0100}'..='\u{E01EF}'
        )
}

fn validate_ascii_registry_grammar(family: RegistryFamily, name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("empty package name".to_string());
    }
    let max_len = match family {
        RegistryFamily::Npm => MAX_NPM_NAME_BYTES,
        RegistryFamily::Cargo | RegistryFamily::Pypi | RegistryFamily::Go => MAX_GENERAL_NAME_BYTES,
    };
    if name.len() > max_len {
        return Some(format!(
            "package name length ({} bytes) exceeds {max_len}-byte registry limit",
            name.len()
        ));
    }
    match family {
        RegistryFamily::Cargo => {
            if !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return Some(
                    "Cargo crate name contains characters outside [A-Za-z0-9_-]".to_string(),
                );
            }
        }
        RegistryFamily::Pypi => {
            let bytes = name.as_bytes();
            let ends_ok = bytes.first().is_some_and(|b| b.is_ascii_alphanumeric())
                && bytes.last().is_some_and(|b| b.is_ascii_alphanumeric());
            if !ends_ok
                || !bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Some("PyPI package name violates PEP 508 ASCII grammar".to_string());
            }
        }
        RegistryFamily::Npm => {
            let is_seg = |seg: &str| {
                !seg.is_empty()
                    && seg != "."
                    && seg != ".."
                    && seg.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-')
                    })
            };
            if let Some(rest) = name.strip_prefix('@') {
                let Some((scope, pkg)) = rest.split_once('/') else {
                    return Some("scoped npm name missing '/<pkg>'".to_string());
                };
                if !is_seg(scope) || !is_seg(pkg) {
                    return Some("scoped npm name violates npm URL-safe ASCII grammar".to_string());
                }
            } else if !is_seg(name) {
                return Some("npm package name violates URL-safe ASCII grammar".to_string());
            }
        }
        RegistryFamily::Go => {
            if name.starts_with('/')
                || name.ends_with('/')
                || name.contains("//")
                || name.split('/').any(|seg| seg == "." || seg == "..")
                || !name.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'_' | b'~' | b'-' | b'/' | b'+')
                })
            {
                return Some("Go module path violates ASCII module path grammar".to_string());
            }
        }
    }
    None
}

fn sorted_delimiter_tokens(leaf: &str) -> Option<String> {
    let mut tokens: Vec<&str> = leaf
        .split(['-', '_', '.'])
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.len() < 2 {
        return None;
    }
    let alnum_len: usize = tokens
        .iter()
        .map(|t| t.chars().filter(|c| c.is_ascii_alphanumeric()).count())
        .sum();
    if alnum_len < 6 {
        return None;
    }
    tokens.sort_unstable();
    Some(tokens.join("\0"))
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

/// Map visual homoglyphs (ASCII digits/pairs + fullwidth ASCII + Cyrillic/Greek/Latin-Extended/
/// Armenian lookalikes) to a skeleton for defence-in-depth impersonation targeting.
fn confusable_skeleton(s: &str) -> String {
    let mut mapped = String::with_capacity(s.len());
    for ch in s.chars() {
        let folded = if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
            char::from((ch as u32 - 0xFEE0) as u8)
        } else {
            ch
        };
        let m = match folded {
            '0' | 'О' | 'о' | 'Ο' | 'ο' | 'օ' => 'o',
            '1' | 'l' | 'I' | 'i' | '|' | 'І' | 'і' | 'Ι' | 'ι' | 'ı' | 'ℓ' => 'l',
            '3' => 'e',
            '5' | 'ſ' | 'ѕ' => 's',
            'А' | 'а' | 'Α' | 'α' | 'ɑ' | 'ա' => 'a',
            'В' | 'в' | 'Β' => 'b',
            'С' | 'с' | 'Ϲ' | 'ϲ' => 'c',
            'ԁ' => 'd',
            'Е' | 'е' | 'Ε' | 'ε' => 'e',
            'ɡ' | 'ց' => 'g',
            'Н' | 'н' | 'Η' | 'һ' => 'h',
            'ј' => 'j',
            'К' | 'к' | 'Κ' | 'κ' => 'k',
            'М' | 'м' | 'Μ' => 'm',
            'ո' => 'n',
            'Р' | 'р' | 'Ρ' | 'ρ' => 'p',
            'ԛ' => 'q',
            'Т' | 'т' | 'Τ' => 't',
            'ѵ' => 'v',
            'ԝ' => 'w',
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
        // Cyrillic 'а' (U+0430) in "reаct" is caught with U+0430 witness targeting "react".
        let cyr = npm.check("re\u{0430}ct", &mut sc).unwrap();
        assert_eq!(cyr.target, "react");
        assert_eq!(cyr.kind, TyposquatKind::NonAsciiOrInvalidName);
        assert!(cyr.witness.as_deref().unwrap().contains("U+0430"));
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
    fn detects_token_permutation_non_ascii_witnesses_and_scope_confusion_even_with_zero_dl_budget()
    {
        let npm = TyposquatIndex::build(Ecosystem::Pnpm, &[], &[]);
        let mut zero_sc = DlScratch::with_budget(0);

        let perm = npm
            .check("env-cross", &mut zero_sc)
            .expect("env-cross must match cross-env outside DL budget");
        assert_eq!(perm.kind, TyposquatKind::TokenPermutation);
        assert_eq!(perm.target, "cross-env");

        let bidi = npm
            .check("acme\u{202E}utils", &mut zero_sc)
            .expect("bidi spoof must be rejected categorically");
        assert_eq!(bidi.kind, TyposquatKind::NonAsciiOrInvalidName);
        assert!(bidi.witness.as_deref().unwrap().contains("U+202E"));

        let zw = npm
            .check("a\u{200B}b\u{200B}c\u{200B}d", &mut zero_sc)
            .expect("zero-width spoof must be rejected categorically");
        assert_eq!(zw.kind, TyposquatKind::NonAsciiOrInvalidName);
        assert!(zw.witness.as_deref().unwrap().contains("U+200B"));

        let scope = npm
            .check("@babe1/core", &mut zero_sc)
            .expect("@babe1/core must match @babel/core");
        assert_eq!(scope.kind, TyposquatKind::ScopeConfusion);
        assert_eq!(scope.target, "@babel/core");
    }

    #[test]
    fn no_benign_false_positives_on_corpus_and_digit_names() {
        let mut sc = DlScratch::default();
        let npm = TyposquatIndex::build(Ecosystem::Pnpm, &[], &[]);
        for name in [
            "base64", "utf8", "urllib3", "sqlite3", "http2", "lz4", "sha256", "log4js",
        ] {
            assert!(
                npm.check(name, &mut sc).is_none(),
                "false positive on benign npm name '{name}'"
            );
        }
        // Every exact corpus name across all ecosystems must remain clean.
        for eco in [
            Ecosystem::Pnpm,
            Ecosystem::Npm,
            Ecosystem::Uv,
            Ecosystem::Poetry,
            Ecosystem::Cargo,
            Ecosystem::GoSum,
        ] {
            let idx = TyposquatIndex::build(eco, &[], &[]);
            for &pkg in builtin_corpus(eco) {
                assert!(
                    idx.check(pkg, &mut sc).is_none(),
                    "corpus entry '{pkg}' false-positived in {eco:?}"
                );
            }
        }
    }

    #[test]
    fn protected_corpus_lists_targets_not_known_squats() {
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
        assert!(elapsed.as_millis() < 500, "1000-name scan took {elapsed:?}");
    }

    #[test]
    fn work_budget_counts_comparisons_and_stops_dl_while_fast_checks_continue() {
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

        // A tiny budget stops DL screening, while O(len) fast checks continue unconditionally.
        let index = TyposquatIndex::build(Ecosystem::Uv, &[], &[]);
        let mut sc = DlScratch::with_budget(3);
        assert!(index.check("reqeusts", &mut sc).is_none());
        assert!(sc.budget_exhausted());
        assert!(index.check_dl_with_budget("reqeusts", &mut sc).is_none());
        assert!(index.check_fast_o_len("python-requests", true).is_some());
    }
}

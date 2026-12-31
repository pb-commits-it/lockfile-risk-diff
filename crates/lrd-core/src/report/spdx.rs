//! Deterministic SPDX 2.3 JSON SBOM delta exporter with collision-checked `SPDXID`s,
//! required SPDX 2.3 fields, removed-package exclusion, and strict referential integrity.

use crate::model::{
    ArtifactChecksum, AuditReport, ChecksumKind, DeltaChangeKind, PackageDelta, PackageSource,
};
use crate::report::purl::{build_purl, is_valid_sbom_url};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Render one or more `AuditReport`s as a deterministic SPDX 2.3 JSON SBOM delta document.
///
/// - Removed packages are excluded from active `packages[]` and recorded solely in
///   document-level `annotations[]`.
/// - Every `SPDXID` strictly matches `[A-Za-z0-9.-]+`, embeds 128-bit SHA-256 uniqueness
///   over the canonical 6-tuple, and fails closed on collision.
/// - Every `documentDescribes` and `relationships[]` ID exists in the emitted document.
pub fn render_spdx(reports: &[AuditReport]) -> Result<String, String> {
    let mut all_deltas: Vec<&PackageDelta> = reports
        .iter()
        .filter_map(|r| r.sbom_delta.as_ref())
        .flat_map(|d| d.packages.iter())
        .collect();
    all_deltas.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));

    let created = reports
        .iter()
        .map(|r| r.evaluated_at.as_str())
        .max()
        .unwrap_or("1970-01-01T00:00:00Z");

    let mut ns_hasher = Sha256::new();
    ns_hasher.update(b"lrd-spdx-2.3\0");
    ns_hasher.update(created.as_bytes());
    ns_hasher.update(b"\0");
    let mut lockfile_paths: Vec<&str> = reports.iter().map(|r| r.lockfile_path.as_str()).collect();
    lockfile_paths.sort_unstable();
    for path in lockfile_paths {
        ns_hasher.update(path.as_bytes());
        ns_hasher.update(b"\0");
    }

    let creator = format!("Tool: lockfile-risk-diff-{}", crate::VERSION);
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut emitted_ids: BTreeSet<String> = BTreeSet::new();
    let mut id_by_pkg: HashMap<(&str, &str, &str), String> = HashMap::new();
    let mut packages: Vec<Value> = Vec::new();
    let mut active_entries: Vec<(&PackageDelta, String)> = Vec::new();
    let mut document_describes: Vec<String> = Vec::new();
    let mut annotations: Vec<Value> = Vec::new();

    for delta in &all_deltas {
        let tuple_bytes = canonical_tuple_bytes(delta);
        ns_hasher.update(&tuple_bytes);
        ns_hasher.update(b"\n");

        let sbom_name = delta.sbom_name();
        if delta.change == DeltaChangeKind::Removed {
            annotations.push(json!({
                "annotationType": "OTHER",
                "annotator": creator,
                "annotationDate": created,
                "comment": format!(
                    "removed: {}:{}@{} ({})",
                    delta.lockfile_path, sbom_name, delta.version, delta.registry_family
                ),
            }));
            continue;
        }

        let spdx_id = compute_spdx_id(sbom_name, &tuple_bytes);
        if !seen_ids.insert(spdx_id.clone()) {
            return Err(format!(
                "SPDXID collision detected for '{}@{}' ({spdx_id})",
                sbom_name, delta.version
            ));
        }
        emitted_ids.insert(spdx_id.clone());
        document_describes.push(spdx_id.clone());
        id_by_pkg
            .entry((
                delta.lockfile_path.as_str(),
                delta.name.as_str(),
                delta.version.as_str(),
            ))
            .or_insert_with(|| spdx_id.clone());
        if sbom_name != delta.name.as_str() {
            id_by_pkg
                .entry((
                    delta.lockfile_path.as_str(),
                    sbom_name,
                    delta.version.as_str(),
                ))
                .or_insert_with(|| spdx_id.clone());
        }

        let (checksums, go_h1_notes) = map_spdx_checksums(&delta.checksums);
        let download_location = spdx_download_location(delta);

        let mut pkg = json!({
            "SPDXID": spdx_id,
            "name": sbom_name,
            "versionInfo": delta.version,
            "downloadLocation": download_location,
            "filesAnalyzed": false,
        });
        if !checksums.is_empty() {
            pkg["checksums"] = json!(checksums);
        }
        if let Some(purl) = build_purl(delta.ecosystem, sbom_name, &delta.version, &delta.source) {
            pkg["externalRefs"] = json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }]);
        }
        let mut comment_parts = vec![
            format!("change={}", delta.change.as_str()),
            format!("lockfile={}", delta.lockfile_path),
            format!("ecosystem={}", delta.ecosystem.as_str()),
        ];
        if let Some(ref br) = delta.blast_radius {
            comment_parts.push(format!("blast_score={}", br.blast_score));
        }
        for h1 in go_h1_notes {
            comment_parts.push(format!("lrd:go_h1={h1}"));
        }
        pkg["comment"] = json!(comment_parts.join("; "));

        packages.push(pkg);
        active_entries.push((delta, spdx_id));
    }

    // Build DESCRIBES + DEPENDS_ON relationships strictly referencing emitted IDs.
    // Per SPDX 2.3, empty or removal-only documents emit `DESCRIBES -> NONE`.
    let mut relationships: Vec<Value> = Vec::new();
    if document_describes.is_empty() {
        relationships.push(json!({
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "NONE",
        }));
    } else {
        for id in &document_describes {
            relationships.push(json!({
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relationshipType": "DESCRIBES",
                "relatedSpdxElement": id,
            }));
        }
    }

    let mut depends_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (delta, child_id) in &active_entries {
        if delta.intro_path.len() >= 2 {
            for win in delta.intro_path.windows(2) {
                if let (Some((pn, pv)), Some((cn, cv))) = (split_hop(&win[0]), split_hop(&win[1])) {
                    if let (Some(p_id), Some(c_id)) = (
                        id_by_pkg.get(&(delta.lockfile_path.as_str(), pn, pv)),
                        id_by_pkg.get(&(delta.lockfile_path.as_str(), cn, cv)),
                    ) {
                        if p_id != c_id && emitted_ids.contains(p_id) && emitted_ids.contains(c_id)
                        {
                            depends_edges
                                .entry(p_id.clone())
                                .or_default()
                                .insert(c_id.clone());
                        }
                    }
                }
            }
            if let Some((pn, pv)) = split_hop(&delta.intro_path[delta.intro_path.len() - 2]) {
                if let Some(p_id) = id_by_pkg.get(&(delta.lockfile_path.as_str(), pn, pv)) {
                    if p_id != child_id
                        && emitted_ids.contains(p_id)
                        && emitted_ids.contains(child_id)
                    {
                        depends_edges
                            .entry(p_id.clone())
                            .or_default()
                            .insert(child_id.clone());
                    }
                }
            }
        }
    }
    for (src, targets) in depends_edges {
        for dst in targets {
            relationships.push(json!({
                "spdxElementId": src,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": dst,
            }));
        }
    }

    let ns_hex = hex::encode(&ns_hasher.finalize()[..16]);
    let doc_namespace = format!(
        "https://spdx.org/spdxdocs/lockfile-risk-diff-{}-{ns_hex}",
        crate::VERSION
    );

    let mut doc = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "lockfile-risk-diff-delta",
        "documentNamespace": doc_namespace,
        "creationInfo": {
            "created": created,
            "creators": [creator],
        },
        "documentDescribes": document_describes,
        "packages": packages,
        "relationships": relationships,
    });
    if !annotations.is_empty() {
        doc["annotations"] = json!(annotations);
    }

    validate_spdx_referential_integrity(&doc)?;
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
}

/// Verify strict SPDX 2.3 referential integrity and `SPDXID` character grammar (`[A-Za-z0-9.-]+`).
pub fn validate_spdx_referential_integrity(doc: &Value) -> Result<(), String> {
    let valid_id = |s: &str| {
        s.starts_with("SPDXRef-")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    };

    let mut known_ids: HashSet<String> = HashSet::new();
    let doc_id = doc
        .get("SPDXID")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing document SPDXID".to_string())?;
    if !valid_id(doc_id) {
        return Err(format!("invalid document SPDXID '{doc_id}'"));
    }
    known_ids.insert(doc_id.to_string());

    let mut pkg_ids: HashSet<String> = HashSet::new();
    if let Some(pkgs) = doc.get("packages").and_then(Value::as_array) {
        for p in pkgs {
            let id = p
                .get("SPDXID")
                .and_then(Value::as_str)
                .ok_or_else(|| "package missing SPDXID".to_string())?;
            if !valid_id(id) {
                return Err(format!("invalid package SPDXID '{id}'"));
            }
            if !pkg_ids.insert(id.to_string()) {
                return Err(format!("duplicate package SPDXID '{id}'"));
            }
            known_ids.insert(id.to_string());
        }
    }

    if let Some(desc) = doc.get("documentDescribes").and_then(Value::as_array) {
        for d in desc {
            let id = d
                .as_str()
                .ok_or_else(|| "documentDescribes entry is not a string".to_string())?;
            if !pkg_ids.contains(id) {
                return Err(format!("dangling documentDescribes SPDXID '{id}'"));
            }
        }
    }

    let mut has_describes = false;
    if let Some(rels) = doc.get("relationships").and_then(Value::as_array) {
        for r in rels {
            let src = r
                .get("spdxElementId")
                .and_then(Value::as_str)
                .ok_or_else(|| "relationship missing spdxElementId".to_string())?;
            let dst = r
                .get("relatedSpdxElement")
                .and_then(Value::as_str)
                .ok_or_else(|| "relationship missing relatedSpdxElement".to_string())?;
            if r.get("relationshipType").and_then(Value::as_str) == Some("DESCRIBES")
                && src == "SPDXRef-DOCUMENT"
            {
                has_describes = true;
            }
            if !known_ids.contains(src) {
                return Err(format!("dangling relationship spdxElementId '{src}'"));
            }
            if !matches!(dst, "NONE" | "NOASSERTION") && !known_ids.contains(dst) {
                return Err(format!("dangling relationship relatedSpdxElement '{dst}'"));
            }
        }
    }
    if !has_describes {
        return Err("SPDX document missing required DESCRIBES relationship".to_string());
    }

    Ok(())
}

fn sort_key(
    d: &PackageDelta,
) -> (
    &str,
    crate::model::RegistryFamily,
    &str,
    &str,
    &str,
    DeltaChangeKind,
) {
    (
        d.lockfile_path.as_str(),
        d.registry_family,
        d.name.as_str(),
        d.version.as_str(),
        d.source_key.as_str(),
        d.change,
    )
}

fn canonical_tuple_bytes(d: &PackageDelta) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [
        d.lockfile_path.as_str(),
        d.registry_family.as_str(),
        d.name.as_str(),
        d.version.as_str(),
        d.source_key.as_str(),
        d.change.as_str(),
    ] {
        out.extend_from_slice(part.as_bytes());
        out.push(0);
    }
    out
}

fn compute_spdx_id(name: &str, tuple_bytes: &[u8]) -> String {
    let mut prefix: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(24)
        .collect();
    prefix = prefix.trim_matches('-').to_string();
    if prefix.is_empty() {
        prefix = "pkg".to_string();
    }
    let digest = Sha256::digest(tuple_bytes);
    format!("SPDXRef-Pkg-{prefix}-{}", hex::encode(&digest[..16]))
}

fn spdx_download_location(delta: &PackageDelta) -> String {
    if let Some(url) = delta.checksums.iter().find_map(|c| c.url.as_deref()) {
        if is_valid_sbom_url(url) {
            return url.trim().to_string();
        }
    }
    match &delta.source {
        PackageSource::TarballUrl { url }
        | PackageSource::CustomRegistry { url }
        | PackageSource::OfficialRegistry { url }
        | PackageSource::Git { url, .. }
            if is_valid_sbom_url(url) =>
        {
            url.trim().to_string()
        }
        _ => "NOASSERTION".to_string(),
    }
}

fn split_hop(label: &str) -> Option<(&str, &str)> {
    let search_start = usize::from(label.starts_with('@'));
    let rel = label[search_start..].rfind('@')?;
    let idx = search_start + rel;
    let name = &label[..idx];
    let ver = &label[idx + 1..];
    if name.is_empty() || ver.is_empty() {
        None
    } else {
        Some((name, ver))
    }
}

fn map_spdx_checksums(checksums: &[ArtifactChecksum]) -> (Vec<Value>, Vec<String>) {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut go_h1 = Vec::new();

    for ck in checksums {
        match ck.kind {
            ChecksumKind::Sha256Hex => {
                let hex_val = ck.value.to_ascii_lowercase();
                if hex_val.len() == 64
                    && hex_val.bytes().all(|b| b.is_ascii_hexdigit())
                    && seen.insert(("SHA256".to_string(), hex_val.clone()))
                {
                    out.push(json!({ "algorithm": "SHA256", "checksumValue": hex_val }));
                }
            }
            ChecksumKind::Sha1Hex => {
                let hex_val = ck.value.to_ascii_lowercase();
                if hex_val.len() == 40
                    && hex_val.bytes().all(|b| b.is_ascii_hexdigit())
                    && seen.insert(("SHA1".to_string(), hex_val.clone()))
                {
                    out.push(json!({ "algorithm": "SHA1", "checksumValue": hex_val }));
                }
            }
            ChecksumKind::Sha512Sri => {
                for tok in ck.value.split_ascii_whitespace() {
                    if let Some(b64) = tok.strip_prefix("sha512-") {
                        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                            if bytes.len() == 64 {
                                let hex_val = hex::encode(bytes);
                                if seen.insert(("SHA512".to_string(), hex_val.clone())) {
                                    out.push(
                                        json!({ "algorithm": "SHA512", "checksumValue": hex_val }),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            ChecksumKind::Sha256Sri => {
                for tok in ck.value.split_ascii_whitespace() {
                    if let Some(b64) = tok.strip_prefix("sha256-") {
                        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                            if bytes.len() == 32 {
                                let hex_val = hex::encode(bytes);
                                if seen.insert(("SHA256".to_string(), hex_val.clone())) {
                                    out.push(
                                        json!({ "algorithm": "SHA256", "checksumValue": hex_val }),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            ChecksumKind::GoH1 => {
                go_h1.push(format!("{}={}", ck.artifact_key, ck.value));
            }
            ChecksumKind::Opaque => {}
        }
    }
    (out, go_h1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_lockfile_diff;
    use crate::model::Ecosystem;
    use crate::rules::AuditOptions;

    #[test]
    fn spdx_empty_report_is_valid_and_deterministic() {
        let s1 = render_spdx(&[]).unwrap();
        let s2 = render_spdx(&[]).unwrap();
        assert_eq!(s1, s2);
        let v: Value = serde_json::from_str(&s1).unwrap();
        assert_eq!(v["spdxVersion"], "SPDX-2.3");
        assert_eq!(v["dataLicense"], "CC0-1.0");
        assert_eq!(v["SPDXID"], "SPDXRef-DOCUMENT");
        assert_eq!(v["packages"].as_array().unwrap().len(), 0);
        validate_spdx_referential_integrity(&v).unwrap();
    }

    #[test]
    fn spdx_emits_required_fields_excludes_removed_and_maintains_referential_integrity() {
        let base = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"dropped\"]\n\n[[package]]\nname = \"dropped\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n";
        let head = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"parent\"]\n\n[[package]]\nname = \"parent\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"2222222222222222222222222222222222222222222222222222222222222222\"\ndependencies = [\"child\"]\n\n[[package]]\nname = \"child\"\nversion = \"0.5.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"3333333333333333333333333333333333333333333333333333333333333333\"\n";

        let r1 = audit_lockfile_diff(
            Ecosystem::Cargo,
            base,
            head,
            None,
            None,
            &AuditOptions::new("a/Cargo.lock", 1_798_632_000),
        )
        .unwrap();
        let r2 = audit_lockfile_diff(
            Ecosystem::Cargo,
            base,
            head,
            None,
            None,
            &AuditOptions::new("b/Cargo.lock", 1_798_632_000),
        )
        .unwrap();

        let rendered1 = render_spdx(&[r1.clone(), r2.clone()]).unwrap();
        let rendered2 = render_spdx(&[r2, r1]).unwrap();
        assert_eq!(rendered1, rendered2);

        let v: Value = serde_json::from_str(&rendered1).unwrap();
        validate_spdx_referential_integrity(&v).unwrap();
        assert_eq!(v["creationInfo"]["created"], "2026-12-30T12:00:00Z");

        let pkgs = v["packages"].as_array().unwrap();
        assert_eq!(pkgs.len(), 4);
        for p in pkgs {
            assert_ne!(p["name"], "dropped");
            assert_eq!(p["filesAnalyzed"], false);
            assert!(p["downloadLocation"].as_str().is_some());
            assert!(p["externalRefs"][0]["referenceLocator"]
                .as_str()
                .unwrap()
                .starts_with("pkg:cargo/"));
        }
        let rels = v["relationships"].as_array().unwrap();
        assert!(rels.iter().any(|r| r["relationshipType"] == "DESCRIBES"));
        assert!(rels.iter().any(|r| r["relationshipType"] == "DEPENDS_ON"));
        let anns = v["annotations"].as_array().unwrap();
        assert_eq!(anns.len(), 2);
        assert!(anns
            .iter()
            .all(|a| a["comment"].as_str().unwrap().starts_with("removed:")));
    }
}

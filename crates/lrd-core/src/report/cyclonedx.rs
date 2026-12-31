//! Deterministic CycloneDX 1.5 JSON SBOM delta exporter with RFC 4122-format version-5
//! `serialNumber`, collision-checked `bom-ref` identifiers, and strict referential integrity.

use crate::model::{ArtifactChecksum, AuditReport, ChecksumKind, DeltaChangeKind, PackageDelta};
use crate::report::purl::build_purl;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Render one or more `AuditReport`s as a deterministic CycloneDX 1.5 JSON SBOM delta document.
///
/// - Removed packages are excluded from active `components[]` and recorded only in
///   document-level `annotations[]` and `metadata.properties[]`.
/// - Every `bom-ref` is derived from SHA-256 over the canonical 6-tuple and verified
///   collision-free (fail-closed).
/// - Every `dependencies[]` reference is strictly constrained to the emitted `components[]` set.
pub fn render_cyclonedx(reports: &[AuditReport]) -> Result<String, String> {
    let mut all_deltas: Vec<&PackageDelta> = reports
        .iter()
        .filter_map(|r| r.sbom_delta.as_ref())
        .flat_map(|d| d.packages.iter())
        .collect();
    all_deltas.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));

    let timestamp = reports
        .iter()
        .map(|r| r.evaluated_at.as_str())
        .max()
        .unwrap_or("1970-01-01T00:00:00Z");

    let mut serial_hasher = Sha256::new();
    serial_hasher.update(b"lrd-cyclonedx-1.5\0");
    serial_hasher.update(timestamp.as_bytes());
    serial_hasher.update(b"\0");
    let mut lockfile_paths: Vec<&str> = reports.iter().map(|r| r.lockfile_path.as_str()).collect();
    lockfile_paths.sort_unstable();
    for path in lockfile_paths {
        serial_hasher.update(path.as_bytes());
        serial_hasher.update(b"\0");
    }

    let mut seen_refs: HashSet<String> = HashSet::new();
    let mut emitted_refs: BTreeSet<String> = BTreeSet::new();
    let mut ref_by_pkg: HashMap<(&str, &str, &str), String> = HashMap::new();
    let mut components: Vec<Value> = Vec::new();
    let mut active_entries: Vec<(&PackageDelta, String)> = Vec::new();
    let mut removed_notes: Vec<String> = Vec::new();

    for delta in &all_deltas {
        let tuple_bytes = canonical_tuple_bytes(delta);
        serial_hasher.update(&tuple_bytes);
        serial_hasher.update(b"\n");

        let sbom_name = delta.sbom_name();
        if delta.change == DeltaChangeKind::Removed {
            removed_notes.push(format!(
                "removed: {}:{}@{} ({})",
                delta.lockfile_path, sbom_name, delta.version, delta.registry_family
            ));
            continue;
        }

        let bom_ref = compute_bom_ref(&tuple_bytes);
        if !seen_refs.insert(bom_ref.clone()) {
            return Err(format!(
                "CycloneDX bom-ref collision detected for '{}@{}' ({bom_ref})",
                sbom_name, delta.version
            ));
        }
        emitted_refs.insert(bom_ref.clone());
        ref_by_pkg
            .entry((
                delta.lockfile_path.as_str(),
                delta.name.as_str(),
                delta.version.as_str(),
            ))
            .or_insert_with(|| bom_ref.clone());
        if sbom_name != delta.name.as_str() {
            ref_by_pkg
                .entry((
                    delta.lockfile_path.as_str(),
                    sbom_name,
                    delta.version.as_str(),
                ))
                .or_insert_with(|| bom_ref.clone());
        }

        let (hashes, go_h1_props) = map_cyclonedx_hashes(&delta.checksums);
        let mut properties: Vec<Value> = vec![
            json!({ "name": "lrd:change", "value": delta.change.as_str() }),
            json!({ "name": "lrd:ecosystem", "value": delta.ecosystem.as_str() }),
            json!({ "name": "lrd:registry_family", "value": delta.registry_family.as_str() }),
            json!({ "name": "lrd:lockfile_path", "value": delta.lockfile_path }),
            json!({ "name": "lrd:direct", "value": delta.direct.to_string() }),
        ];
        if let Some(ref old_v) = delta.old_version {
            properties.push(json!({ "name": "lrd:old_version", "value": old_v }));
        }
        if let Some(ref br) = delta.blast_radius {
            properties
                .push(json!({ "name": "lrd:blast_score", "value": br.blast_score.to_string() }));
        }
        if !delta.rule_ids.is_empty() {
            let codes: Vec<&str> = delta.rule_ids.iter().map(|r| r.code()).collect();
            properties.push(json!({ "name": "lrd:rules", "value": codes.join(",") }));
        }
        for h1 in go_h1_props {
            properties.push(json!({ "name": "lrd:go_h1", "value": h1 }));
        }

        let mut comp = json!({
            "type": "library",
            "bom-ref": bom_ref,
            "name": sbom_name,
            "version": delta.version,
            "properties": properties,
        });
        if let Some(purl) = build_purl(delta.ecosystem, sbom_name, &delta.version, &delta.source) {
            comp["purl"] = json!(purl);
        }
        if !hashes.is_empty() {
            comp["hashes"] = json!(hashes);
        }

        components.push(comp);
        active_entries.push((delta, bom_ref));
    }

    // Build dependency edges strictly within `emitted_refs`.
    let mut dep_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in &emitted_refs {
        dep_edges.insert(r.clone(), BTreeSet::new());
    }
    for (delta, child_ref) in &active_entries {
        if delta.intro_path.len() >= 2 {
            for win in delta.intro_path.windows(2) {
                if let (Some((pn, pv)), Some((cn, cv))) = (split_hop(&win[0]), split_hop(&win[1])) {
                    if let (Some(p_ref), Some(c_ref)) = (
                        ref_by_pkg.get(&(delta.lockfile_path.as_str(), pn, pv)),
                        ref_by_pkg.get(&(delta.lockfile_path.as_str(), cn, cv)),
                    ) {
                        if p_ref != c_ref
                            && emitted_refs.contains(p_ref)
                            && emitted_refs.contains(c_ref)
                        {
                            dep_edges
                                .entry(p_ref.clone())
                                .or_default()
                                .insert(c_ref.clone());
                        }
                    }
                }
            }
            // Also connect immediate predecessor hop to this component when resolved.
            if let Some((pn, pv)) = split_hop(&delta.intro_path[delta.intro_path.len() - 2]) {
                if let Some(p_ref) = ref_by_pkg.get(&(delta.lockfile_path.as_str(), pn, pv)) {
                    if p_ref != child_ref
                        && emitted_refs.contains(p_ref)
                        && emitted_refs.contains(child_ref)
                    {
                        dep_edges
                            .entry(p_ref.clone())
                            .or_default()
                            .insert(child_ref.clone());
                    }
                }
            }
        }
    }

    // Emit only observed delta dependency edges (omit empty `dependsOn: []` so a delta SBOM
    // never falsely claims unchanged/unlisted dependencies do not exist).
    let dependencies: Vec<Value> = dep_edges
        .into_iter()
        .filter(|(_, targets)| !targets.is_empty())
        .map(|(bom_ref, targets)| {
            let deps: Vec<String> = targets.into_iter().collect();
            json!({
                "ref": bom_ref,
                "dependsOn": deps,
            })
        })
        .collect();

    let mut meta_properties: Vec<Value> = vec![
        json!({ "name": "lrd:delta_scope", "value": "lockfile-diff" }),
        json!({ "name": "lrd:lockfile_count", "value": reports.len().to_string() }),
    ];
    let mut annotations: Vec<Value> = Vec::new();
    for (idx, note) in removed_notes.iter().enumerate() {
        meta_properties.push(json!({ "name": "lrd:removed", "value": note }));
        annotations.push(json!({
            "bom-ref": format!("lrd:annotation:removed:{idx}"),
            "subjects": [],
            "annotator": {
                "component": {
                    "type": "application",
                    "name": "lockfile-risk-diff",
                    "version": crate::VERSION,
                }
            },
            "timestamp": timestamp,
            "text": note,
        }));
    }

    let serial_number = format_rfc4122_v5_uuid(&serial_hasher.finalize());

    let mut doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "lockfile-risk-diff",
                    "version": crate::VERSION,
                }]
            },
            "properties": meta_properties,
        },
        "components": components,
        "dependencies": dependencies,
    });
    if !emitted_refs.is_empty() {
        let assemblies: Vec<String> = emitted_refs.iter().cloned().collect();
        doc["compositions"] = json!([{
            "aggregate": "incomplete",
            "assemblies": assemblies,
        }]);
    }
    if !annotations.is_empty() {
        doc["annotations"] = json!(annotations);
    }

    validate_cyclonedx_referential_integrity(&doc)?;
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
}

/// Construct an RFC 4122-format name-based deterministic UUID (version-5 bits `0x50`, variant `10`)
/// over the first 16 bytes of a SHA-256 digest, matching the CycloneDX 1.5 `serialNumber` pattern:
/// `^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`.
pub(crate) fn format_rfc4122_v5_uuid(digest: &[u8]) -> String {
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let p1 = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    let p2 = u16::from_be_bytes([b[4], b[5]]);
    let p3 = u16::from_be_bytes([b[6], b[7]]);
    let p4 = u16::from_be_bytes([b[8], b[9]]);
    let p5 = (u64::from(b[10]) << 40)
        | (u64::from(b[11]) << 32)
        | (u64::from(b[12]) << 24)
        | (u64::from(b[13]) << 16)
        | (u64::from(b[14]) << 8)
        | u64::from(b[15]);
    format!("urn:uuid:{p1:08x}-{p2:04x}-{p3:04x}-{p4:04x}-{p5:012x}")
}

/// Verify strict CycloneDX 1.5 referential integrity across `components[]` and `dependencies[]`.
pub fn validate_cyclonedx_referential_integrity(doc: &Value) -> Result<(), String> {
    let mut refs = HashSet::new();
    if let Some(comps) = doc.get("components").and_then(Value::as_array) {
        for c in comps {
            let r = c
                .get("bom-ref")
                .and_then(Value::as_str)
                .ok_or_else(|| "component missing bom-ref".to_string())?;
            if !refs.insert(r.to_string()) {
                return Err(format!("duplicate component bom-ref '{r}'"));
            }
        }
    }
    if let Some(deps) = doc.get("dependencies").and_then(Value::as_array) {
        for d in deps {
            let r = d
                .get("ref")
                .and_then(Value::as_str)
                .ok_or_else(|| "dependency entry missing ref".to_string())?;
            if !refs.contains(r) {
                return Err(format!("dangling dependency ref '{r}'"));
            }
            if let Some(targets) = d.get("dependsOn").and_then(Value::as_array) {
                for t in targets {
                    let tr = t
                        .as_str()
                        .ok_or_else(|| "dependsOn entry is not a string".to_string())?;
                    if !refs.contains(tr) {
                        return Err(format!("dangling dependsOn target '{tr}'"));
                    }
                }
            }
        }
    }
    if let Some(comps) = doc.get("compositions").and_then(Value::as_array) {
        for comp in comps {
            if let Some(assemblies) = comp.get("assemblies").and_then(Value::as_array) {
                for a in assemblies {
                    let ar = a
                        .as_str()
                        .ok_or_else(|| "composition assembly is not a string".to_string())?;
                    if !refs.contains(ar) {
                        return Err(format!("dangling composition assembly ref '{ar}'"));
                    }
                }
            }
        }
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

fn compute_bom_ref(tuple_bytes: &[u8]) -> String {
    let digest = Sha256::digest(tuple_bytes);
    format!("lrd:{}", hex::encode(&digest[..16]))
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

fn map_cyclonedx_hashes(checksums: &[ArtifactChecksum]) -> (Vec<Value>, Vec<String>) {
    let mut hashes = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut go_h1 = Vec::new();

    for ck in checksums {
        match ck.kind {
            ChecksumKind::Sha256Hex => {
                let hex_val = ck.value.to_ascii_lowercase();
                if hex_val.len() == 64
                    && hex_val.bytes().all(|b| b.is_ascii_hexdigit())
                    && seen.insert(("SHA-256".to_string(), hex_val.clone()))
                {
                    hashes.push(json!({ "alg": "SHA-256", "content": hex_val }));
                }
            }
            ChecksumKind::Sha1Hex => {
                let hex_val = ck.value.to_ascii_lowercase();
                if hex_val.len() == 40
                    && hex_val.bytes().all(|b| b.is_ascii_hexdigit())
                    && seen.insert(("SHA-1".to_string(), hex_val.clone()))
                {
                    hashes.push(json!({ "alg": "SHA-1", "content": hex_val }));
                }
            }
            ChecksumKind::Sha512Sri => {
                for tok in ck.value.split_ascii_whitespace() {
                    if let Some(b64) = tok.strip_prefix("sha512-") {
                        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
                            if bytes.len() == 64 {
                                let hex_val = hex::encode(bytes);
                                if seen.insert(("SHA-512".to_string(), hex_val.clone())) {
                                    hashes.push(json!({ "alg": "SHA-512", "content": hex_val }));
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
                                if seen.insert(("SHA-256".to_string(), hex_val.clone())) {
                                    hashes.push(json!({ "alg": "SHA-256", "content": hex_val }));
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
    (hashes, go_h1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_lockfile_diff;
    use crate::model::Ecosystem;
    use crate::rules::AuditOptions;

    /// Exact matcher for the CycloneDX 1.5 JSON Schema `serialNumber` pattern:
    /// `^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
    fn matches_cyclonedx_15_serial_pattern(s: &str) -> bool {
        let Some(rest) = s.strip_prefix("urn:uuid:") else {
            return false;
        };
        let bytes = rest.as_bytes();
        if bytes.len() != 36 {
            return false;
        }
        let is_lower_hex = |b: u8| matches!(b, b'0'..=b'9' | b'a'..=b'f');
        for (i, &b) in bytes.iter().enumerate() {
            match i {
                8 | 13 | 18 | 23 => {
                    if b != b'-' {
                        return false;
                    }
                }
                14 => {
                    if !matches!(b, b'1'..=b'5') {
                        return false;
                    }
                }
                19 => {
                    if !matches!(b, b'8' | b'9' | b'a' | b'b') {
                        return false;
                    }
                }
                _ => {
                    if !is_lower_hex(b) {
                        return false;
                    }
                }
            }
        }
        true
    }

    #[test]
    fn cyclonedx_serial_number_matches_rfc4122_v15_schema_pattern_and_is_deterministic() {
        let empty = render_cyclonedx(&[]).unwrap();
        let v: Value = serde_json::from_str(&empty).unwrap();
        assert_eq!(v["bomFormat"], "CycloneDX");
        assert_eq!(v["specVersion"], "1.5");
        let serial = v["serialNumber"].as_str().unwrap();
        assert!(
            matches_cyclonedx_15_serial_pattern(serial),
            "serialNumber '{serial}' must match CycloneDX 1.5 RFC 4122 pattern"
        );
        assert_eq!(v["components"].as_array().unwrap().len(), 0);
        assert_eq!(empty, render_cyclonedx(&[]).unwrap());

        // Stress check across 1,000 SHA-256 digests.
        for i in 0u32..1000 {
            let d = Sha256::digest(i.to_le_bytes());
            let s = format_rfc4122_v5_uuid(&d);
            assert!(matches_cyclonedx_15_serial_pattern(&s), "bad serial: {s}");
        }
    }

    #[test]
    fn cyclonedx_excludes_removed_from_components_preserves_referential_integrity_and_handles_multi_lockfile_duplicates(
    ) {
        let base = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"old-pkg\"]\n\n[[package]]\nname = \"old-pkg\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n";
        let head = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"mid-pkg\"]\n\n[[package]]\nname = \"mid-pkg\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"2222222222222222222222222222222222222222222222222222222222222222\"\ndependencies = [\"leaf-pkg\"]\n\n[[package]]\nname = \"leaf-pkg\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"3333333333333333333333333333333333333333333333333333333333333333\"\n";

        let r1 = audit_lockfile_diff(
            Ecosystem::Cargo,
            base,
            head,
            None,
            None,
            &AuditOptions::new("svc-a/Cargo.lock", 1_798_632_000),
        )
        .unwrap();
        let r2 = audit_lockfile_diff(
            Ecosystem::Cargo,
            base,
            head,
            None,
            None,
            &AuditOptions::new("svc-b/Cargo.lock", 1_798_632_000),
        )
        .unwrap();

        let rendered1 = render_cyclonedx(&[r1.clone(), r2.clone()]).unwrap();
        let rendered2 = render_cyclonedx(&[r2, r1]).unwrap();
        // Byte-identical regardless of report input order.
        assert_eq!(rendered1, rendered2);

        let v: Value = serde_json::from_str(&rendered1).unwrap();
        assert!(matches_cyclonedx_15_serial_pattern(
            v["serialNumber"].as_str().unwrap()
        ));
        validate_cyclonedx_referential_integrity(&v).unwrap();

        let comps = v["components"].as_array().unwrap();
        assert_eq!(comps.len(), 4, "2 active packages x 2 lockfiles");
        assert!(
            comps.iter().all(|c| c["name"] != "old-pkg"),
            "removed packages must never appear in active components[]"
        );
        let annotations = v["annotations"].as_array().unwrap();
        assert_eq!(annotations.len(), 2);
        assert!(annotations
            .iter()
            .all(|a| a["text"].as_str().unwrap().starts_with("removed:")));
    }
}

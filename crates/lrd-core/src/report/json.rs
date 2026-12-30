use crate::model::AuditReport;

/// Render an `AuditReport` as pretty-printed versioned JSON (`schema_version = "1.0"`).
pub fn render_json(report: &AuditReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

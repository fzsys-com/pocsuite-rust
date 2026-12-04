
//! Output formatting for POC results.

use crate::poc_engine::PocResult;
use serde::Serialize;

#[derive(Serialize)]
pub struct OutputResult {
    pub poc_name: String,
    pub target: String,
    pub success: bool,
    pub severity: String,
    pub detail: String,
    pub response_status: Option<u16>,
}

pub fn format_plain(r: &PocResult) -> String {
    let status = if r.success { "VULNERABLE" } else { "Not vulnerable" };
    format!(
        "[{}] [{}] {} on {} — {}",
        r.severity,
        status,
        r.poc_name,
        r.target,
        r.detail
    )
}

pub fn format_json(r: &PocResult) -> String {
    let out = OutputResult {
        poc_name: r.poc_name.clone(),
        target: r.target.clone(),
        success: r.success,
        severity: r.severity.clone(),
        detail: r.detail.clone(),
        response_status: r.response_status,
    };
    serde_json::to_string(&out).unwrap_or_default()
}

pub fn format_summary(results: &[PocResult]) -> String {
    let vulns: Vec<_> = results.iter().filter(|r| r.success).collect();
    let mut lines = vec!["=== Pocsuite-rust Scan Summary ===".to_string()];
    lines.push(format!("Total POCs executed: {}", results.len()));
    lines.push(format!("Vulnerabilities found: {}", vulns.len()));
    for v in vulns {
        lines.push(format!("  [{}] {} on {}", v.severity, v.poc_name, v.target));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_format_plain() {
        let r = PocResult {
            poc_name: "test".into(),
            target: "http://example.com".into(),
            success: true,
            severity: "High".into(),
            detail: "Test".into(),
            response_status: Some(200),
        };
        let s = format_plain(&r);
        assert!(s.contains("VULNERABLE"));
    }
}

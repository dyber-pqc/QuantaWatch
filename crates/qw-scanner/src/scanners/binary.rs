//! Placeholder.
use crate::registry::{Scanner, ScannerError};
use crate::types::*;
use async_trait::async_trait;

pub struct BinaryScanner {
    #[allow(dead_code)]
    config: BinaryScannerConfig,
}

impl BinaryScanner {
    pub fn new(config: BinaryScannerConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Scanner for BinaryScanner {
    fn id(&self) -> &str {
        "binary"
    }
    fn display_name(&self) -> &str {
        "BinaryScanner"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::BinaryPath)
    }
    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let now = chrono::Utc::now();
        Ok(ScanResult {
            scanner_id: "binary".to_string(),
            target_id: target.id.clone(),
            started_at: now,
            completed_at: now,
            findings: vec![],
            status: ScanStatus::Completed,
            error: None,
        })
    }
}

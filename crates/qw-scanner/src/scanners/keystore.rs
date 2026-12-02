//! Placeholder.
use crate::registry::{Scanner, ScannerError};
use crate::types::*;
use async_trait::async_trait;

pub struct KeystoreScanner {
    #[allow(dead_code)]
    config: KeystoreScannerConfig,
}

impl KeystoreScanner {
    pub fn new(config: KeystoreScannerConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Scanner for KeystoreScanner {
    fn id(&self) -> &str {
        "keystore"
    }
    fn display_name(&self) -> &str {
        "KeystoreScanner"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::KeystorePath)
    }
    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let now = chrono::Utc::now();
        Ok(ScanResult {
            scanner_id: "keystore".to_string(),
            target_id: target.id.clone(),
            started_at: now,
            completed_at: now,
            findings: vec![],
            status: ScanStatus::Completed,
            error: None,
        })
    }
}

//! Placeholder.
use crate::registry::{Scanner, ScannerError};
use crate::types::*;
use async_trait::async_trait;

pub struct ImageScanner {
    #[allow(dead_code)]
    config: ImageScannerConfig,
}

impl ImageScanner {
    pub fn new(config: ImageScannerConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Scanner for ImageScanner {
    fn id(&self) -> &str {
        "image"
    }
    fn display_name(&self) -> &str {
        "ImageScanner"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::ContainerImage)
    }
    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let now = chrono::Utc::now();
        Ok(ScanResult {
            scanner_id: "image".to_string(),
            target_id: target.id.clone(),
            started_at: now,
            completed_at: now,
            findings: vec![],
            status: ScanStatus::Completed,
            error: None,
        })
    }
}

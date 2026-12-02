use axum::{
    extract::State,
    http::{header, StatusCode},
    response::IntoResponse,
    Json,
};
use qw_cbom::{Attestation, CbomBuilder, CryptoBom, Measurement, PostureEngine};
use qw_crypto::sha3_256_hex;
use serde_json::json;

use crate::state::AppState;

/// Build a full CBOM document from the current provider crypto + cached posture,
/// then sign an attestation quote over it with the gateway's ML-DSA-65 identity.
pub fn build_cbom(state: &AppState) -> CryptoBom {
    let mut builder = CbomBuilder::new();
    let providers: Vec<_> = state
        .provider_crypto
        .iter()
        .map(|e| e.value().clone())
        .collect();
    builder.ingest_provider_info(&providers);
    let posture = PostureEngine::summarize(&[], &providers);
    let mut bom = builder.build_with_posture(&state.gateway_identity.fingerprint, posture);
    bom.attestation = Some(attest(state, &bom));
    bom
}

/// Produce a signed attestation quote binding the CBOM digest + platform
/// measurements to the configured attestation key. The signing key and trust
/// material (self-signed for `software`, an AK→CA chain for hardware-rooted
/// providers) come from `state.attestor`.
fn attest(state: &AppState, bom: &CryptoBom) -> Attestation {
    let attestor = &state.attestor;

    // Digest the CBOM payload *without* an attestation (it's None here), over a
    // CANONICAL (sorted-key) serialization so an external verifier — which parses
    // the JSON into a value — can reproduce exactly the same bytes.
    let canonical = serde_json::to_value(bom).unwrap_or_default();
    let payload = serde_json::to_vec(&canonical).unwrap_or_default();
    let bom_digest = sha3_256_hex(&payload);
    let nonce = uuid::Uuid::new_v4().to_string();

    let signer_pubkey = attestor.signer_public_key();
    // Base measurements common to every provider, plus any platform-specific
    // ones (PCRs, AK fingerprint) the attestor contributes.
    let mut measurements = vec![
        Measurement {
            name: "gateway-identity".into(),
            value: state.gateway_identity.fingerprint.clone(),
        },
        Measurement {
            name: "signing-key".into(),
            value: sha3_256_hex(&signer_pubkey),
        },
        Measurement {
            name: "tool".into(),
            value: format!("quantawatch-{}", env!("CARGO_PKG_VERSION")),
        },
    ];
    measurements.extend(attestor.platform_measurements());

    // Quote payload = digest | nonce | name=value;... (deterministic ordering)
    let measure_str = measurements
        .iter()
        .map(|m| format!("{}={}", m.name, m.value))
        .collect::<Vec<_>>()
        .join(";");
    let quote_payload = format!("{bom_digest}|{nonce}|{measure_str}");
    let signature = hex::encode(attestor.sign(quote_payload.as_bytes()));
    // Hardware providers bind a TPM quote to this exact payload.
    let tpm_quote = attestor.hardware_quote(&qw_tpm::sha256(quote_payload.as_bytes()));
    // TEE providers (nitro, sev-snp) bind their evidence the same way.
    let tee_evidence = attestor.tee_evidence(&qw_tpm::sha256(quote_payload.as_bytes()));

    Attestation {
        attestation_type: attestor.kind().into(),
        algorithm: attestor.algorithm().into(),
        signer_fingerprint: attestor.signer_fingerprint(),
        bom_digest,
        nonce,
        measurements,
        signature,
        public_key: hex::encode(&signer_pubkey),
        signed_at: chrono::Utc::now(),
        note: attestor.note(),
        cert_chain: attestor.cert_chain(),
        tpm_quote,
        tee_evidence,
    }
}

const NOT_TPM2: &str = "TPM enrollment needs attestation.provider: tpm2";

/// The TPM's AK, endorsement keys and EK certificates (provider `tpm2`), the
/// first step of `qw tpm-enroll`.
pub async fn get_tpm_endorsement(State(state): State<AppState>) -> axum::response::Response {
    let attestor = state.attestor.clone();
    match tokio::task::spawn_blocking(move || attestor.tpm_endorsement()).await {
        Ok(Some(Ok(info))) => Json(json!(info)).into_response(),
        Ok(Some(Err(e))) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": NOT_TPM2 }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Answer a credential-activation challenge with the TPM: the TPM returns the
/// secret only if the challenge was made for its EK *and* this gateway's AK.
pub async fn activate_tpm_credential(
    State(state): State<AppState>,
    Json(challenge): Json<qw_tpm::ActivationChallenge>,
) -> axum::response::Response {
    let attestor = state.attestor.clone();
    match tokio::task::spawn_blocking(move || attestor.tpm_activate(&challenge)).await {
        Ok(Some(Ok(secret))) => Json(json!(qw_tpm::ActivationResponse {
            secret: hex::encode(secret)
        }))
        .into_response(),
        Ok(Some(Err(e))) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": NOT_TPM2 }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Request body of `POST /api/cbom/tpm/quote`.
#[derive(serde::Deserialize)]
pub struct TpmQuoteRequest {
    /// Hex nonce chosen by the verifier (1-64 bytes), the quote's
    /// qualifyingData.
    pub nonce: String,
}

/// A fresh TPM quote of PCRs 0-7 over the verifier's nonce: `qw tpm-enroll`
/// records it as the enrollment's PCR baseline.
pub async fn tpm_quote(
    State(state): State<AppState>,
    Json(req): Json<TpmQuoteRequest>,
) -> axum::response::Response {
    let nonce = match hex::decode(req.nonce.trim()) {
        Ok(n) if !n.is_empty() && n.len() <= 64 => n,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "nonce must be 1-64 bytes of hex" })),
            )
                .into_response()
        }
    };
    let attestor = state.attestor.clone();
    match tokio::task::spawn_blocking(move || attestor.tpm_quote(&nonce)).await {
        Ok(Some(Ok(q))) => Json(json!(q)).into_response(),
        Ok(Some(Err(e))) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": NOT_TPM2 }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn get_cbom(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!(build_cbom(&state)))
}

/// Return just the signed attestation quote over the current CBOM.
pub async fn get_attestation(State(state): State<AppState>) -> impl IntoResponse {
    let bom = build_cbom(&state);
    Json(json!(bom.attestation))
}

/// CBOM download with Content-Disposition so browsers save it as a file.
pub async fn download_cbom(State(state): State<AppState>) -> impl IntoResponse {
    let cbom = build_cbom(&state);
    match serde_json::to_string_pretty(&cbom) {
        Ok(body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"quantawatch-cbom.json\"".to_string(),
                ),
            ],
            body,
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_components(State(state): State<AppState>) -> impl IntoResponse {
    let cbom = build_cbom(&state);
    Json(json!({
        "components": cbom.components,
        "total": cbom.components.len(),
    }))
}

pub async fn list_services(State(state): State<AppState>) -> impl IntoResponse {
    let cbom = build_cbom(&state);
    Json(json!({
        "services": cbom.services,
        "total": cbom.services.len(),
    }))
}

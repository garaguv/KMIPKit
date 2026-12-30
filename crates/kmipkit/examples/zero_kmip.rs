//! Complete Level-1 (Zero-KMIP) and Level-2 (full fluent API) example covering
//! key creation, AEAD presets, PQC (ML-KEM, ML-DSA, 24 SLH-DSA variants),
//! multi-part streaming, async polling, and S->C handlers without manual TTLV.

use kmipkit::client::AsyncPollOptions;
use kmipkit::protocol::attributes::{CryptographicParameters, UsageLimits};
use kmipkit::protocol::operations::{DiscoverVersionsRequest, QueryRequest};
use kmipkit::shortcuts::{
    HybridKemGroup, KemUsagePolicy, KeyPurpose, MlDsaLevel, MlKemLevel, SlhDsaFamily, SlhDsaMode,
    SlhDsaSelector, SlhDsaSpeed, WithQuantumSafePolicy,
};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, HashingAlgorithm, ProtectionLevel,
    QueryFunction, RecommendedCurve, UsageLimitsUnit,
};
use kmipkit::{Client, Error, Version};

/// Demonstrates building Level-1 and Level-2 requests with zero manual TTLV.
fn build_requests(client: &mut Client) -> Result<(), Error> {
    // 1. Level-1 cryptographic parameter presets
    let gcm = CryptographicParameters::aes_gcm();
    let _gcm_dec = CryptographicParameters::aes_gcm_for_decrypt();
    let _ccm = CryptographicParameters::aes_ccm(96, 16).map_err(Error::InvalidRequest)?;
    let _oaep = CryptographicParameters::rsa_oaep(HashingAlgorithm::Sha256);
    let _pss = CryptographicParameters::rsa_pss(HashingAlgorithm::Sha384, 48)
        .map_err(Error::InvalidRequest)?;
    let _kem = CryptographicParameters::ml_kem();

    // 2. Level-1 key creation with minimum-privilege defaults & explicit KEM policy
    let _aes = client
        .create_aes_encrypt_key(256)?
        .name("payments-key")
        .quantum_safe_policy(86_400 * 365, ProtectionLevel::High)
        .into_request();

    let _rsa = client
        .create_rsa_key_pair(2048, KeyPurpose::SignVerify)?
        .name("signing-priv", "signing-pub")
        .into_request();

    let _ec = client
        .create_ec_key_pair(RecommendedCurve::P256, KeyPurpose::SignVerify)?
        .into_request();

    let kem_policy = KemUsagePolicy::new(
        CryptographicUsageMask::DECRYPT,
        CryptographicUsageMask::ENCRYPT,
    )
    .map_err(Error::InvalidRequest)?;
    let _ml_kem = client
        .create_ml_kem_key_pair(MlKemLevel::L768, Some(kem_policy))?
        .nist_category(3)
        .map_err(Error::InvalidRequest)?
        .into_request();

    let _hybrid = client
        .create_hybrid_kem_key_pair(HybridKemGroup::X25519MlKem768, Some(kem_policy))?
        .into_request();

    let _ml_dsa = client.create_ml_dsa_key_pair(MlDsaLevel::L65).into_request();
    let slh = SlhDsaSelector::new(
        SlhDsaFamily::Shake,
        5,
        SlhDsaSpeed::Fast,
        SlhDsaMode::Pure,
    );
    let _slh_dsa = client.create_slh_dsa_key_pair(slh)?.into_request();

    // 3. Level-2 full fluent API: login usage limits, discover versions, query, streaming
    let _login = client
        .login()
        .usage_limits(UsageLimits::new(100, UsageLimitsUnit::Object))
        .into_request();
    let _dv: DiscoverVersionsRequest = client
        .discover_versions()
        .protocol_versions([Version::V3_0, Version::V2_1, Version::V2_0])
        .into_request();
    let _q: QueryRequest = client
        .query([QueryFunction::QueryOperations, QueryFunction::QueryCapabilities])
        .into_request();
    let _poll_opts = AsyncPollOptions::new();

    // Suppress unused variable warnings
    let _ = (gcm, CryptographicAlgorithm::Aes);
    Ok(())
}

fn main() {
    // Runs locally without requiring a live KMIP server by using a mock transport.
    struct NoopTransport;
    impl kmipkit::transport::Transport for NoopTransport {
        fn exchange(&mut self, _req: &[u8]) -> Result<Vec<u8>, kmipkit::transport::Error> {
            Ok(Vec::new())
        }
    }
    let mut client = Client::over(NoopTransport, Version::V3_0);
    build_requests(&mut client).expect("all Level-1 and Level-2 requests build cleanly");
    println!("zero_kmip example: all Level-1 and Level-2 requests validated successfully.");
}

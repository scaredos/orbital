//! Key material: KEK sealing, internal X.509 CAs, Orbital SSH CAs, grant-signing key, TLS configs.
//!
//! Two X.509 CAs:
//! - the agent CA (`ca_*`): agent channel only, ML-DSA-65 by default (we control both ends);
//! - the public CA: ECDSA P-256, only for the self-issued portal cert, because browsers don't accept ML-DSA yet.
//!   An install whose agent CA is already ECDSA keeps using it for both, so existing ca.pem files stay valid.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
    PKCS_ECDSA_P256_SHA256, PKCS_ML_DSA_65,
};
use russh::keys::ssh_key::{certificate, Algorithm, Certificate, LineEnding, PrivateKey, PublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sqlx::PgPool;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

pub struct Kek(Aes256Gcm);

impl Kek {
    /// KEK from a file (Docker secret) or env; 32 bytes as 64 hex chars (raw 32 bytes also accepted from file).
    pub fn load(file: Option<&str>, env: Option<&str>) -> Result<Self> {
        let raw = match (file, env) {
            (Some(f), _) => std::fs::read(f).with_context(|| format!("reading KEK file {f}"))?,
            (None, Some(e)) => e.as_bytes().to_vec(),
            _ => bail!("no KEK: set ORBITAL_KEK_FILE (Docker secret) or ORBITAL_KEK"),
        };
        let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
        let key = match hex::decode(&trimmed) {
            Ok(k) if k.len() == 32 => k,
            _ if raw.len() == 32 => raw,
            _ => bail!("KEK must be 32 bytes (64 hex chars)"),
        };
        Ok(Kek(Aes256Gcm::new_from_slice(&key)?))
    }
    pub fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let nonce: [u8; 12] = rand::random();
        let mut out = nonce.to_vec();
        out.extend(self.0.encrypt(Nonce::from_slice(&nonce), plain).expect("aes-gcm encrypt"));
        out
    }
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 12 {
            bail!("sealed blob too short");
        }
        self.0
            .decrypt(Nonce::from_slice(&sealed[..12]), &sealed[12..])
            .map_err(|_| anyhow!("cannot unseal secret (wrong KEK?)"))
    }
}

// ---------------------------------------------------------------- X.509 CAs

/// X.509 algorithm of the agent CA, applied when that CA is first created (`ORBITAL_CA_ALGORITHM`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum CaAlgorithm {
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "ecdsa-p256")]
    EcdsaP256,
}

impl CaAlgorithm {
    pub fn rcgen(self) -> &'static SignatureAlgorithm {
        match self {
            CaAlgorithm::MlDsa65 => &PKCS_ML_DSA_65,
            CaAlgorithm::EcdsaP256 => &PKCS_ECDSA_P256_SHA256,
        }
    }
    /// Name carried in the agent trailer so agents generate matching keys.
    pub fn name(self) -> &'static str {
        match self {
            CaAlgorithm::MlDsa65 => "ml-dsa-65",
            CaAlgorithm::EcdsaP256 => "ecdsa-p256",
        }
    }
}

/// rcgen generates ML-DSA keys but cannot reload them from PKCS#8, so a stored ML-DSA CA key signs
/// through aws-lc-rs directly.
enum CaKey {
    Rcgen(KeyPair),
    MlDsa65 { key: PqdsaKeyPair, public: Vec<u8> },
}

impl CaKey {
    fn from_pem(pem: &str) -> Result<Self> {
        let der = rustls_pemfile::private_key(&mut pem.as_bytes())?.context("CA key pem")?;
        if let Ok(key) = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der.secret_der()) {
            let public = key.public_key().as_ref().to_vec();
            return Ok(CaKey::MlDsa65 { key, public });
        }
        Ok(CaKey::Rcgen(KeyPair::from_pem(pem)?))
    }
    fn kind(&self) -> CaAlgorithm {
        match self {
            CaKey::MlDsa65 { .. } => CaAlgorithm::MlDsa65,
            CaKey::Rcgen(_) => CaAlgorithm::EcdsaP256,
        }
    }
}

impl PublicKeyData for CaKey {
    fn der_bytes(&self) -> &[u8] {
        match self {
            CaKey::Rcgen(k) => k.der_bytes(),
            CaKey::MlDsa65 { public, .. } => public,
        }
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            CaKey::Rcgen(k) => k.algorithm(),
            CaKey::MlDsa65 { .. } => &PKCS_ML_DSA_65,
        }
    }
}

impl SigningKey for CaKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        match self {
            CaKey::Rcgen(k) => k.sign(msg),
            CaKey::MlDsa65 { key, .. } => {
                let mut sig = vec![0; key.algorithm().signature_len()];
                let n = key.sign(msg, &mut sig).map_err(|_| rcgen::Error::RemoteKeyError)?;
                sig.truncate(n);
                Ok(sig)
            }
        }
    }
}

pub struct Ca {
    pub pem: String,
    pub der: CertificateDer<'static>,
    key: CaKey,
}

impl Ca {
    fn generate(cn: &str, alg: CaAlgorithm) -> Result<(String, Vec<u8>)> {
        let key = KeyPair::generate_for(alg.rcgen())?;
        let mut p = CertificateParams::new(Vec::<String>::new())?;
        p.distinguished_name = dn(cn);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
        p.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
        Ok((p.self_signed(&key)?.pem(), key.serialize_pem().into_bytes()))
    }

    fn from_pems(pem: String, key_pem: &str) -> Result<Self> {
        let der = rustls_pemfile::certs(&mut pem.as_bytes()).next().context("CA pem")??;
        Ok(Ca { pem, der, key: CaKey::from_pem(key_pem)? })
    }

    async fn load(db: &PgPool, kek: &Kek, name: &str, cn: &str, alg: CaAlgorithm) -> Result<Self> {
        let (pem, key_pem) = load_or_create(db, kek, name, || Ca::generate(cn, alg)).await?;
        Ca::from_pems(pem, std::str::from_utf8(&key_pem)?)
    }

    pub fn algorithm(&self) -> CaAlgorithm {
        self.key.kind()
    }

    fn issuer(&self) -> Result<Issuer<'_, &CaKey>> {
        Ok(Issuer::from_ca_cert_der(&self.der, &self.key)?)
    }

    /// Fresh server leaf chained to this CA; the leaf key uses the CA's algorithm.
    fn server_leaf(&self, sans: &[String]) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let key = KeyPair::generate_for(self.algorithm().rcgen())?;
        let mut p = CertificateParams::new(sans.to_vec())?;
        p.distinguished_name = dn("orbital-orchestrator");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.not_before = OffsetDateTime::now_utc() - Duration::hours(1);
        p.not_after = OffsetDateTime::now_utc() + Duration::days(365);
        let cert = p.signed_by(&key, &self.issuer()?)?;
        Ok((
            vec![cert.der().clone(), self.der.clone()],
            PrivateKeyDer::try_from(key.serialize_der()).map_err(|e| anyhow!(e))?,
        ))
    }

    /// Signs an agent CSR. CN = node id. Returns (pem, serial hex, not_after unix).
    fn sign_agent_csr(&self, csr_pem: &str, node_id: &str) -> Result<(String, String, u64)> {
        let spki = verify_csr(csr_pem)?;
        let mut serial: [u8; 16] = rand::random();
        serial[0] = (serial[0] & 0x7f) | 0x01; // positive, no leading zero: DER bytes == our bytes
        let not_after = OffsetDateTime::now_utc() + Duration::days(30);
        let mut p = CertificateParams::new(Vec::<String>::new())?;
        p.distinguished_name = dn(node_id);
        p.is_ca = IsCa::NoCa;
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
        p.not_after = not_after;
        p.serial_number = Some(SerialNumber::from_slice(&serial));
        let cert = p.signed_by(&spki, &self.issuer()?)?;
        Ok((cert.pem(), hex::encode(serial), not_after.unix_timestamp() as u64))
    }
}

const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";

/// An agent's public key taken from its CSR (rcgen's own SPKI parser doesn't know ML-DSA keys).
struct AgentKey {
    raw: Vec<u8>,
    alg: &'static SignatureAlgorithm,
}

impl PublicKeyData for AgentKey {
    fn der_bytes(&self) -> &[u8] {
        &self.raw
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.alg
    }
}

/// Checks the CSR's proof of possession and returns its public key. Only the key is taken from the CSR;
/// the orchestrator sets every certificate field. (x509-parser can't verify ML-DSA, so aws-lc-rs does.)
fn verify_csr(csr_pem: &str) -> Result<AgentKey> {
    use x509_parser::{certification_request::X509CertificationRequest, oid_registry, prelude::FromDer};
    let der = rustls_pemfile::csr(&mut csr_pem.as_bytes())?.context("no CSR in PEM")?;
    let (_, csr) = X509CertificationRequest::from_der(der.as_ref()).map_err(|e| anyhow!("bad CSR: {e}"))?;
    let info = &csr.certification_request_info;
    let alg = &csr.signature_algorithm.algorithm;
    let key_oid = info.subject_pki.algorithm.algorithm.to_id_string();
    let (verifier, key_alg): (&'static dyn aws_lc_rs::signature::VerificationAlgorithm, _) =
        if *alg == oid_registry::OID_SIG_ECDSA_WITH_SHA256 && info.subject_pki.algorithm.algorithm == oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY {
            (&aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1, &PKCS_ECDSA_P256_SHA256)
        } else if alg.to_id_string() == OID_ML_DSA_65 && key_oid == OID_ML_DSA_65 {
            (&ML_DSA_65, &PKCS_ML_DSA_65)
        } else {
            bail!("unsupported CSR algorithm {alg} / key {key_oid}");
        };
    let raw = info.subject_pki.subject_public_key.data.to_vec();
    UnparsedPublicKey::new(verifier, &raw)
        .verify(info.raw, &csr.signature_value.data)
        .map_err(|_| anyhow!("CSR signature is invalid"))?;
    Ok(AgentKey { raw, alg: key_alg })
}

// ---------------------------------------------------------------- all keys

pub struct Keys {
    pub kek: Kek,
    /// agent CA: enrollment hands out the PEM, the trailer pins the DER hash
    pub ca_pem: String,
    pub ca_der: CertificateDer<'static>,
    agent_ca: Ca,
    /// None = the agent CA is ECDSA and doubles as the public CA
    public_ca: Option<Ca>,
    /// signs user certs presented to the orchestrator's SSH front door
    pub ssh_user_ca: PrivateKey,
    /// signs 5-minute upstream certs; trusted by sshd on nodes (TrustedUserCAKeys)
    pub ssh_node_ca: PrivateKey,
    /// the MITM's host key (shared by all replicas)
    pub ssh_host_key: PrivateKey,
    pub grant_key: ed25519_dalek::SigningKey,
    /// signs the X-Orbital-JWT identity tokens handed to HTTPS apps (published at /.well-known/jwks.json)
    pub app_jwt_key: ed25519_dalek::SigningKey,
}

/// Insert-if-absent then read back, so concurrently starting replicas converge on one key.
async fn load_or_create(
    db: &PgPool,
    kek: &Kek,
    name: &str,
    gen: impl FnOnce() -> Result<(String, Vec<u8>)>,
) -> Result<(String, Vec<u8>)> {
    if sqlx::query("SELECT 1 FROM secrets WHERE name = $1").bind(name).fetch_optional(db).await?.is_none() {
        let (public, private) = gen()?;
        sqlx::query("INSERT INTO secrets (name, public, sealed) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING")
            .bind(name)
            .bind(public)
            .bind(kek.seal(&private))
            .execute(db)
            .await?;
    }
    let (public, sealed): (String, Vec<u8>) =
        sqlx::query_as("SELECT public, sealed FROM secrets WHERE name = $1").bind(name).fetch_one(db).await?;
    Ok((public, kek.open(&sealed)?))
}

fn gen_ssh() -> Result<(String, Vec<u8>)> {
    let k = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)?;
    Ok((k.public_key().to_openssh()?, k.to_openssh(LineEnding::LF)?.as_bytes().to_vec()))
}

async fn ed25519_key(db: &PgPool, kek: &Kek, name: &str) -> Result<ed25519_dalek::SigningKey> {
    let (_, seed) = load_or_create(db, kek, name, || {
        let seed: [u8; 32] = rand::random();
        Ok((hex::encode(ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().as_bytes()), seed.to_vec()))
    })
    .await?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&seed.try_into().map_err(|_| anyhow!("{name}: bad length"))?))
}

async fn ssh_key(db: &PgPool, kek: &Kek, name: &str) -> Result<PrivateKey> {
    let (_, private) = load_or_create(db, kek, name, gen_ssh).await?;
    Ok(PrivateKey::from_openssh(&private)?)
}

impl Keys {
    /// `ca_alg` only applies when the agent CA is first created; an existing CA keeps its algorithm.
    pub async fn load(db: &PgPool, kek: Kek, ca_alg: CaAlgorithm) -> Result<Self> {
        let agent_ca = Ca::load(db, &kek, "internal_ca", "Orbital Internal CA", ca_alg).await?;
        let public_ca = match agent_ca.algorithm() {
            CaAlgorithm::EcdsaP256 => None,
            CaAlgorithm::MlDsa65 => Some(Ca::load(db, &kek, "public_ca", "Orbital Portal CA", CaAlgorithm::EcdsaP256).await?),
        };
        tracing::info!("agent CA: {}", agent_ca.algorithm().name());
        if agent_ca.algorithm() != ca_alg {
            tracing::warn!(
                "ORBITAL_CA_ALGORITHM={} ignored: the agent CA already exists as {}",
                ca_alg.name(),
                agent_ca.algorithm().name()
            );
        }
        Ok(Keys {
            grant_key: ed25519_key(db, &kek, "grant_key").await?,
            app_jwt_key: ed25519_key(db, &kek, "app_jwt_key").await?,
            ssh_user_ca: ssh_key(db, &kek, "ssh_user_ca").await?,
            ssh_node_ca: ssh_key(db, &kek, "ssh_node_ca").await?,
            ssh_host_key: ssh_key(db, &kek, "ssh_host_key").await?,
            kek,
            ca_pem: agent_ca.pem.clone(),
            ca_der: agent_ca.der.clone(),
            agent_ca,
            public_ca,
        })
    }

    pub fn ca_fingerprint(&self) -> String {
        orbital_proto::sha256_hex(&self.ca_der)
    }

    pub fn ca_algorithm(&self) -> CaAlgorithm {
        self.agent_ca.algorithm()
    }

    fn public_ca(&self) -> &Ca {
        self.public_ca.as_ref().unwrap_or(&self.agent_ca)
    }

    /// PEM that CLIs pin (`orbital login --ca`) when the portal uses its self-issued cert.
    pub fn public_ca_pem(&self) -> &str {
        &self.public_ca().pem
    }

    pub fn sign_agent_csr(&self, csr_pem: &str, node_id: &str) -> Result<(String, String, u64)> {
        self.agent_ca.sign_agent_csr(csr_pem, node_id)
    }
}

fn dn(cn: &str) -> DistinguishedName {
    let mut d = DistinguishedName::new();
    d.push(DnType::CommonName, cn);
    d
}

/// Mints an OpenSSH user certificate.
pub fn mint_ssh_cert(
    ca: &PrivateKey,
    key: &PublicKey,
    key_id: &str,
    principal: &str,
    ttl_secs: u64,
) -> Result<Certificate> {
    let now = orbital_proto::now();
    let mut b = certificate::Builder::new_with_random_nonce(&mut rand::rng(), key.key_data().clone(), now - 60, now + ttl_secs)?;
    b.serial(rand::random())?;
    b.cert_type(certificate::CertType::User)?;
    b.key_id(key_id)?;
    b.valid_principal(principal)?;
    b.extension("permit-pty", "")?;
    Ok(b.sign(ca)?)
}

// ---------------------------------------------------------------- TLS

fn agent_server_config(ca: &Ca, sans: &[String]) -> Result<Arc<rustls::ServerConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der.clone())?;
    let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
        .allow_unauthenticated() // enrollment arrives without a client cert
        .build()?;
    let (chain, key) = ca.server_leaf(sans)?;
    Ok(Arc::new(rustls::ServerConfig::builder().with_client_cert_verifier(verifier).with_single_cert(chain, key)?))
}

pub fn agent_tls(keys: &Keys, sans: &[String]) -> Result<Arc<rustls::ServerConfig>> {
    agent_server_config(&keys.agent_ca, sans)
}

pub fn public_tls(keys: &Keys, sans: &[String], cert: Option<&str>, key: Option<&str>) -> Result<rustls::ServerConfig> {
    let (chain, key) = match (cert, key) {
        (Some(c), Some(k)) => (
            rustls_pemfile::certs(&mut std::fs::read(c)?.as_slice()).collect::<Result<Vec<_>, _>>()?,
            rustls_pemfile::private_key(&mut std::fs::read(k)?.as_slice())?.context("no private key in file")?,
        ),
        // no BYO cert: self-issue from the ECDSA public CA (clients trust ca.pem)
        _ => keys.public_ca().server_leaf(sans)?,
    };
    let mut cfg = rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_cert_minting() {
        let ca = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let user = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        let cert = mint_ssh_cert(&ca, user.public_key(), "user:alice", "deploy", 300).unwrap();
        assert_eq!(cert.valid_principals(), ["deploy".to_string()]);
        assert_eq!(cert.key_id(), "user:alice");
        assert_eq!(cert.cert_type(), certificate::CertType::User);
        let ttl = cert.valid_before() - cert.valid_after();
        assert_eq!(ttl, 360, "ttl + 60s clock-skew backdate");
        let fp = ca.public_key().fingerprint(Default::default());
        cert.validate([&fp]).unwrap();
        // expired / wrong CA are rejected
        assert!(cert.validate_at(orbital_proto::now() + 301, [&fp]).is_err());
        let other = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        assert!(cert.validate([&other.public_key().fingerprint(Default::default())]).is_err());
    }

    #[test]
    fn kek_round_trip() {
        let kek = Kek::load(None, Some(&"11".repeat(32))).unwrap();
        let s = kek.seal(b"secret");
        assert_eq!(kek.open(&s).unwrap(), b"secret");
        let other = Kek::load(None, Some(&"22".repeat(32))).unwrap();
        assert!(other.open(&s).is_err());
    }

    fn agent_csr(alg: CaAlgorithm) -> (String, String) {
        let key = KeyPair::generate_for(alg.rcgen()).unwrap();
        let csr = CertificateParams::new(Vec::<String>::new()).unwrap().serialize_request(&key).unwrap();
        (key.serialize_pem(), csr.pem().unwrap())
    }

    /// Full agent-channel handshake for each CA algorithm: CA reloaded from its stored PEMs (as on
    /// every orchestrator start), agent cert from a CSR, then mutual TLS 1.3 over an in-memory pipe.
    #[tokio::test]
    async fn agent_channel_mtls_per_algorithm() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        for alg in [CaAlgorithm::MlDsa65, CaAlgorithm::EcdsaP256] {
            let (pem, key_pem) = Ca::generate("test CA", alg).unwrap();
            let ca = Ca::from_pems(pem, std::str::from_utf8(&key_pem).unwrap()).unwrap();
            assert_eq!(ca.algorithm(), alg);

            let (agent_key, csr) = agent_csr(alg);
            let (cert_pem, serial, _) = ca.sign_agent_csr(&csr, "node-1").unwrap();
            let cert_der = rustls_pemfile::certs(&mut cert_pem.as_bytes()).next().unwrap().unwrap();
            let (_, parsed) = x509_parser::parse_x509_certificate(cert_der.as_ref()).unwrap();
            assert_eq!(hex::encode(parsed.raw_serial()), serial);
            assert_eq!(parsed.subject().iter_common_name().next().unwrap().as_str().unwrap(), "node-1");

            // tampered CSR: proof of possession fails
            let (_, other_csr) = agent_csr(alg);
            let mut der = rustls_pemfile::csr(&mut other_csr.as_bytes()).unwrap().unwrap().as_ref().to_vec();
            let n = der.len();
            der[n - 5] ^= 0xff;
            let bad = format!("-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----\n",
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &der));
            assert!(ca.sign_agent_csr(&bad, "node-1").is_err(), "{alg:?} tampered CSR accepted");

            let server = agent_server_config(&ca, &["orchestrator".into()]).unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.der.clone()).unwrap();
            let client_cfg = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_client_auth_cert(
                    rustls_pemfile::certs(&mut cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>().unwrap(),
                    rustls_pemfile::private_key(&mut agent_key.as_bytes()).unwrap().unwrap(),
                )
                .unwrap();
            let (a, b) = tokio::io::duplex(64 * 1024);
            let accept = tokio::spawn(async move { tokio_rustls::TlsAcceptor::from(server).accept(b).await });
            let client = tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
                .connect(rustls::pki_types::ServerName::try_from("orchestrator").unwrap(), a)
                .await
                .unwrap_or_else(|e| panic!("{alg:?} client handshake: {e}"));
            let server_side = accept.await.unwrap().unwrap_or_else(|e| panic!("{alg:?} server handshake: {e}"));
            assert!(server_side.get_ref().1.peer_certificates().is_some(), "client cert presented");
            let scheme = client.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
            assert_eq!(scheme.as_deref(), Some("X25519MLKEM768"), "hybrid PQ key exchange");
            if alg == CaAlgorithm::MlDsa65 {
                let sig = format!("{:?}", parsed.signature_algorithm.algorithm);
                assert!(sig.contains("2.16.840.1.101.3.4.3.18"), "agent cert signed with ML-DSA-65, got {sig}");
            }
        }
    }
}

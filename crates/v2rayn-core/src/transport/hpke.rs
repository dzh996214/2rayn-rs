use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeOpener, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use rustls::internal::msgs::enums::{HpkeAead, HpkeKdf, HpkeKem};
use rustls::internal::msgs::handshake::HpkeSymmetricCipherSuite;
use rustls::Error as RustlsError;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

type HmacSha256 = Hmac<Sha256>;

const KEM_ID: u16 = 0x0020;
const KDF_ID: u16 = 0x0001;

fn hpke_err(message: &str) -> RustlsError {
    RustlsError::General(message.to_string())
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt).expect("hmac accepts any key");
    mac.update(ikm);
    let out = mac.finalize().into_bytes();
    let mut prk = [0u8; 32];
    prk.copy_from_slice(&out);
    prk
}

fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut prev: Vec<u8> = Vec::new();
    let mut written = 0usize;
    let mut counter = 1u8;
    while written < out.len() {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("hmac accepts any key");
        mac.update(&prev);
        mac.update(info);
        mac.update(&[counter]);
        prev = mac.finalize().into_bytes().to_vec();
        let take = (out.len() - written).min(prev.len());
        out[written..written + take].copy_from_slice(&prev[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    hkdf_extract(salt, &labeled)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut labeled = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled.extend_from_slice(&(len as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    let mut out = vec![0u8; len];
    hkdf_expand(prk, &labeled, &mut out);
    out
}

fn kem_suite_id() -> [u8; 5] {
    let mut id = [0u8; 5];
    id[..3].copy_from_slice(b"KEM");
    id[3..].copy_from_slice(&KEM_ID.to_be_bytes());
    id
}

fn hpke_suite_id(aead_id: u16) -> [u8; 10] {
    let mut id = [0u8; 10];
    id[..4].copy_from_slice(b"HPKE");
    id[4..6].copy_from_slice(&KEM_ID.to_be_bytes());
    id[6..8].copy_from_slice(&KDF_ID.to_be_bytes());
    id[8..10].copy_from_slice(&aead_id.to_be_bytes());
    id
}

fn extract_and_expand(dh: &[u8], kem_context: &[u8]) -> [u8; 32] {
    let suite_id = kem_suite_id();
    let eae_prk = labeled_extract(&suite_id, &[], b"eae_prk", dh);
    let out = labeled_expand(&suite_id, &eae_prk, b"shared_secret", kem_context, 32);
    let mut shared = [0u8; 32];
    shared.copy_from_slice(&out);
    shared
}

fn x25519_dh(secret: &X25519StaticSecret, peer_public: &[u8]) -> Result<[u8; 32], RustlsError> {
    if peer_public.len() != 32 {
        return Err(hpke_err("invalid hpke x25519 public key length"));
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(peer_public);
    let shared = secret.diffie_hellman(&X25519PublicKey::from(pk));
    if shared.as_bytes().iter().all(|b| *b == 0) {
        return Err(hpke_err("hpke x25519 shared secret is all zeros"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(shared.as_bytes());
    Ok(out)
}

fn encap_with_secret(
    secret: &X25519StaticSecret,
    pk_r: &[u8],
) -> Result<([u8; 32], [u8; 32]), RustlsError> {
    let enc = X25519PublicKey::from(secret).to_bytes();
    let dh = x25519_dh(secret, pk_r)?;
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(&enc);
    kem_context.extend_from_slice(pk_r);
    let shared = extract_and_expand(&dh, &kem_context);
    Ok((enc, shared))
}

fn encap(pk_r: &[u8]) -> Result<([u8; 32], [u8; 32]), RustlsError> {
    if pk_r.len() != 32 {
        return Err(hpke_err("invalid hpke recipient public key length"));
    }
    let mut sk_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sk_bytes);
    let secret = X25519StaticSecret::from(sk_bytes);
    encap_with_secret(&secret, pk_r)
}

fn decap(enc: &[u8], sk_r: &[u8]) -> Result<[u8; 32], RustlsError> {
    if enc.len() != 32 || sk_r.len() != 32 {
        return Err(hpke_err("invalid hpke encapsulated key or private key length"));
    }
    let mut sk_bytes = [0u8; 32];
    sk_bytes.copy_from_slice(sk_r);
    let secret = X25519StaticSecret::from(sk_bytes);
    let pk_r = X25519PublicKey::from(&secret);
    let dh = x25519_dh(&secret, enc)?;
    let mut kem_context = Vec::with_capacity(64);
    kem_context.extend_from_slice(enc);
    kem_context.extend_from_slice(pk_r.as_bytes());
    Ok(extract_and_expand(&dh, &kem_context))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AeadKind {
    Aes128,
    Aes256,
}

impl AeadKind {
    fn id(self) -> u16 {
        match self {
            Self::Aes128 => 0x0001,
            Self::Aes256 => 0x0002,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes256 => 32,
        }
    }

    fn rustls_aead(self) -> HpkeAead {
        match self {
            Self::Aes128 => HpkeAead::AES_128_GCM,
            Self::Aes256 => HpkeAead::AES_256_GCM,
        }
    }

    fn seal(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RustlsError> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        match self {
            Self::Aes128 => {
                let cipher = Aes128Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("invalid hpke aes-128-gcm key"))?;
                Aead::encrypt(&cipher, Nonce::from_slice(nonce), payload)
                    .map_err(|_| hpke_err("hpke aes-128-gcm seal failed"))
            }
            Self::Aes256 => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("invalid hpke aes-256-gcm key"))?;
                Aead::encrypt(&cipher, Nonce::from_slice(nonce), payload)
                    .map_err(|_| hpke_err("hpke aes-256-gcm seal failed"))
            }
        }
    }

    fn open(
        self,
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, RustlsError> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        match self {
            Self::Aes128 => {
                let cipher = Aes128Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("invalid hpke aes-128-gcm key"))?;
                Aead::decrypt(&cipher, Nonce::from_slice(nonce), payload)
                    .map_err(|_| hpke_err("hpke aes-128-gcm open failed"))
            }
            Self::Aes256 => {
                let cipher = Aes256Gcm::new_from_slice(key)
                    .map_err(|_| hpke_err("invalid hpke aes-256-gcm key"))?;
                Aead::decrypt(&cipher, Nonce::from_slice(nonce), payload)
                    .map_err(|_| hpke_err("hpke aes-256-gcm open failed"))
            }
        }
    }
}

fn key_schedule(aead: AeadKind, shared_secret: &[u8; 32], info: &[u8]) -> (Vec<u8>, [u8; 12]) {
    let suite_id = hpke_suite_id(aead.id());
    let psk_id_hash = labeled_extract(&suite_id, &[], b"psk_id_hash", &[]);
    let info_hash = labeled_extract(&suite_id, &[], b"info_hash", info);
    let mut context = Vec::with_capacity(65);
    context.push(0);
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(&suite_id, shared_secret, b"secret", &[]);
    let key = labeled_expand(&suite_id, &secret, b"key", &context, aead.key_len());
    let nonce_bytes = labeled_expand(&suite_id, &secret, b"base_nonce", &context, 12);
    let mut base_nonce = [0u8; 12];
    base_nonce.copy_from_slice(&nonce_bytes);
    (key, base_nonce)
}

fn sequence_nonce(base_nonce: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *base_nonce;
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

#[derive(Debug)]
struct SealerCtx {
    aead: AeadKind,
    key: Vec<u8>,
    base_nonce: [u8; 12],
    seq: u64,
}

impl HpkeSealer for SealerCtx {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let nonce = sequence_nonce(&self.base_nonce, self.seq);
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| hpke_err("hpke sequence overflow"))?;
        self.aead.seal(&self.key, &nonce, aad, plaintext)
    }
}

#[derive(Debug)]
struct OpenerCtx {
    aead: AeadKind,
    key: Vec<u8>,
    base_nonce: [u8; 12],
    seq: u64,
}

impl HpkeOpener for OpenerCtx {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, RustlsError> {
        let nonce = sequence_nonce(&self.base_nonce, self.seq);
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| hpke_err("hpke sequence overflow"))?;
        self.aead.open(&self.key, &nonce, aad, ciphertext)
    }
}

#[derive(Debug)]
struct HpkeX25519 {
    aead: AeadKind,
}

impl Hpke for HpkeX25519 {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Vec<u8>), RustlsError> {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        let ciphertext = sealer.seal(aad, plaintext)?;
        Ok((enc, ciphertext))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), RustlsError> {
        let (enc, shared_secret) = encap(&pub_key.0)?;
        let (key, base_nonce) = key_schedule(self.aead, &shared_secret, info);
        Ok((
            EncapsulatedSecret(enc.to_vec()),
            Box::new(SealerCtx {
                aead: self.aead,
                key,
                base_nonce,
                seq: 0,
            }),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Vec<u8>, RustlsError> {
        let mut opener = self.setup_opener(enc, info, secret_key)?;
        opener.open(aad, ciphertext)
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> Result<Box<dyn HpkeOpener + 'static>, RustlsError> {
        let shared_secret = decap(&enc.0, secret_key.secret_bytes())?;
        let (key, base_nonce) = key_schedule(self.aead, &shared_secret, info);
        Ok(Box::new(OpenerCtx {
            aead: self.aead,
            key,
            base_nonce,
            seq: 0,
        }))
    }

    fn generate_key_pair(&self) -> Result<(HpkePublicKey, HpkePrivateKey), RustlsError> {
        let mut sk = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk);
        let secret = X25519StaticSecret::from(sk);
        let public = X25519PublicKey::from(&secret);
        Ok((
            HpkePublicKey(public.as_bytes().to_vec()),
            HpkePrivateKey::from(secret.to_bytes().to_vec()),
        ))
    }

    fn suite(&self) -> HpkeSuite {
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: self.aead.rustls_aead(),
            },
        }
    }
}

static HPKE_X25519_AES128: HpkeX25519 = HpkeX25519 {
    aead: AeadKind::Aes128,
};
static HPKE_X25519_AES256: HpkeX25519 = HpkeX25519 {
    aead: AeadKind::Aes256,
};

pub static HPKE_SUITES: &[&'static dyn Hpke] = &[&HPKE_X25519_AES128, &HPKE_X25519_AES256];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9180_a1_1_seal_vector() {
        let pk_r = hex::decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
            .unwrap();
        let sk_e_bytes: [u8; 32] = hex::decode(
            "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let sk_e = X25519StaticSecret::from(sk_e_bytes);
        let (enc, shared) = encap_with_secret(&sk_e, &pk_r).unwrap();
        assert_eq!(
            hex::encode(enc),
            "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431"
        );
        assert_eq!(
            hex::encode(shared),
            "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc"
        );
        let info =
            hex::decode("4f6465206f6e2061204772656369616e2055726e").unwrap();
        let (key, base_nonce) = key_schedule(AeadKind::Aes128, &shared, &info);
        assert_eq!(hex::encode(&key), "4531685d41d65f03dc48f6b8302c05b0");
        assert_eq!(hex::encode(base_nonce), "56d890e5accaaf011cff4b7d");

        let pt = hex::decode(
            "4265617574792069732074727574682c20747275746820626561757479",
        )
        .unwrap();
        let mut sealer = SealerCtx {
            aead: AeadKind::Aes128,
            key: key.clone(),
            base_nonce,
            seq: 0,
        };
        let ct0 = sealer.seal(b"Count-0", &pt).unwrap();
        assert_eq!(
            hex::encode(&ct0),
            "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"
        );
        let ct1 = sealer.seal(b"Count-1", &pt).unwrap();
        assert_eq!(
            hex::encode(&ct1),
            "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84"
        );

        let mut sealer256 = SealerCtx {
            aead: AeadKind::Aes128,
            key,
            base_nonce,
            seq: 256,
        };
        let ct256 = sealer256.seal(b"Count-256", &pt).unwrap();
        assert_eq!(
            hex::encode(&ct256),
            "957f9800542b0b8891badb026d79cc54597cb2d225b54c00c5238c25d05c30e3fbeda97d2e0e1aba483a2df9f2"
        );
    }

    #[test]
    fn hpke_seal_open_roundtrip() {
        for suite in HPKE_SUITES {
            let (pk, sk) = suite.generate_key_pair().unwrap();
            let (enc, ct) = suite
                .seal(b"ech info", b"outer hello", b"inner client hello", &pk)
                .unwrap();
            let pt = suite
                .open(&enc, b"ech info", b"outer hello", &ct, &sk)
                .unwrap();
            assert_eq!(pt, b"inner client hello");
            assert!(suite
                .open(&enc, b"wrong info", b"outer hello", &ct, &sk)
                .is_err());
        }
    }
}

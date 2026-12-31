use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit, Nonce};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use rand::RngCore;
use sha1::Sha1;

use super::{Transport, TransportRead, TransportWrite};
use crate::error::{Error, Result};

pub const SS_MAX_CHUNK: usize = 0x3fff;
pub const SS_TAG_LEN: usize = 16;
pub const SS_NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
}

impl SsMethod {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
        }
    }

    pub fn salt_len(&self) -> usize {
        self.key_len()
    }
}

/// EVP_BytesToKey with MD5 (OpenSSL), matching the Worker's `SS派生主密钥`.
pub fn evp_bytes_to_key_md5(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut result = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while result.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password);
        prev = hasher.finalize().to_vec();
        result.extend_from_slice(&prev);
    }
    result.truncate(key_len);
    result
}

/// HKDF-SHA1 with salt and IKM = master key, info = "ss-subkey".
pub fn derive_session_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    type HmacSha1 = Hmac<Sha1>;
    let mut extract = <HmacSha1 as Mac>::new_from_slice(salt).expect("hmac accepts any key");
    extract.update(master_key);
    let prk = extract.finalize().into_bytes();
    let mut out = Vec::with_capacity(key_len + 20);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < key_len {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&prk).expect("hmac accepts any key");
        mac.update(&prev);
        mac.update(b"ss-subkey");
        mac.update(&[counter]);
        prev = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&prev);
        counter = counter.wrapping_add(1);
    }
    out.truncate(key_len);
    out
}

enum SsCipher {
    A128(Aes128Gcm),
    A256(Aes256Gcm),
}

impl SsCipher {
    fn new(method: SsMethod, key: &[u8]) -> Result<Self> {
        match method {
            SsMethod::Aes128Gcm => Ok(Self::A128(
                Aes128Gcm::new_from_slice(key)
                    .map_err(|_| Error::Protocol("invalid aes-128-gcm key".into()))?,
            )),
            SsMethod::Aes256Gcm => Ok(Self::A256(
                Aes256Gcm::new_from_slice(key)
                    .map_err(|_| Error::Protocol("invalid aes-256-gcm key".into()))?,
            )),
        }
    }

    fn encrypt(&self, nonce: &[u8; SS_NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Nonce::from_slice(nonce);
        match self {
            Self::A128(c) => Aead::encrypt(c, nonce, plaintext),
            Self::A256(c) => Aead::encrypt(c, nonce, plaintext),
        }
        .map_err(|_| Error::Protocol("ss encrypt failed".into()))
    }

    fn decrypt(&self, nonce: &[u8; SS_NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let nonce = Nonce::from_slice(nonce);
        match self {
            Self::A128(c) => Aead::decrypt(c, nonce, ciphertext),
            Self::A256(c) => Aead::decrypt(c, nonce, ciphertext),
        }
        .map_err(|_| Error::Protocol("ss decrypt failed".into()))
    }
}

fn increment_nonce(nonce: &mut [u8; SS_NONCE_LEN]) {
    for byte in nonce.iter_mut() {
        *byte = byte.wrapping_add(1);
        if *byte != 0 {
            return;
        }
    }
}

pub fn derive_master_key(password: &str, method: SsMethod) -> Vec<u8> {
    evp_bytes_to_key_md5(password.as_bytes(), method.key_len())
}

pub struct SsReader<R> {
    inner: R,
    method: SsMethod,
    master_key: Vec<u8>,
    buf: BytesMut,
    cipher: Option<SsCipher>,
    nonce: [u8; SS_NONCE_LEN],
    pending_len: Option<usize>,
}

impl<R: TransportRead> SsReader<R> {
    pub fn new(inner: R, method: SsMethod, master_key: Vec<u8>) -> Self {
        Self {
            inner,
            method,
            master_key,
            buf: BytesMut::new(),
            cipher: None,
            nonce: [0u8; SS_NONCE_LEN],
            pending_len: None,
        }
    }
}

#[async_trait]
impl<R: TransportRead> TransportRead for SsReader<R> {
    async fn recv(&mut self) -> Result<Option<Bytes>> {
        loop {
            if self.cipher.is_none() {
                if self.buf.len() < self.method.salt_len() {
                    match self.inner.recv().await? {
                        Some(chunk) => {
                            self.buf.extend_from_slice(&chunk);
                            continue;
                        }
                        None => return Ok(None),
                    }
                }
                let salt = self.buf.split_to(self.method.salt_len());
                let subkey =
                    derive_session_subkey(&self.master_key, &salt, self.method.key_len());
                self.cipher = Some(SsCipher::new(self.method, &subkey)?);
                self.nonce = [0u8; SS_NONCE_LEN];
            }
            loop {
                if let Some(payload_len) = self.pending_len {
                    if self.buf.len() < payload_len + SS_TAG_LEN {
                        break;
                    }
                    let ciphertext = self.buf.split_to(payload_len + SS_TAG_LEN);
                    let plaintext = {
                        let cipher = self.cipher.as_ref().expect("cipher");
                        cipher.decrypt(&self.nonce, &ciphertext)?
                    };
                    increment_nonce(&mut self.nonce);
                    self.pending_len = None;
                    if !plaintext.is_empty() {
                        return Ok(Some(Bytes::from(plaintext)));
                    }
                } else {
                    if self.buf.len() < 2 + SS_TAG_LEN {
                        break;
                    }
                    let ciphertext = self.buf.split_to(2 + SS_TAG_LEN);
                    let plaintext = {
                        let cipher = self.cipher.as_ref().expect("cipher");
                        cipher.decrypt(&self.nonce, &ciphertext)?
                    };
                    increment_nonce(&mut self.nonce);
                    if plaintext.len() != 2 {
                        return Err(Error::Protocol("ss invalid length frame".into()));
                    }
                    let payload_len = u16::from_be_bytes([plaintext[0], plaintext[1]]) as usize;
                    if payload_len > SS_MAX_CHUNK {
                        return Err(Error::Protocol(format!(
                            "ss payload too large: {payload_len}"
                        )));
                    }
                    self.pending_len = Some(payload_len);
                }
            }
            match self.inner.recv().await? {
                Some(chunk) => self.buf.extend_from_slice(&chunk),
                None => {
                    if self.buf.is_empty() && self.pending_len.is_none() {
                        return Ok(None);
                    }
                    return Err(Error::Protocol("ss stream truncated".into()));
                }
            }
        }
    }
}

pub struct SsWriter<W> {
    inner: W,
    method: SsMethod,
    master_key: Vec<u8>,
    cipher: Option<SsCipher>,
    nonce: [u8; SS_NONCE_LEN],
}

impl<W: TransportWrite> SsWriter<W> {
    pub fn new(inner: W, method: SsMethod, master_key: Vec<u8>) -> Self {
        Self {
            inner,
            method,
            master_key,
            cipher: None,
            nonce: [0u8; SS_NONCE_LEN],
        }
    }

    async fn ensure_started(&mut self) -> Result<()> {
        if self.cipher.is_none() {
            let mut salt = vec![0u8; self.method.salt_len()];
            rand::thread_rng().fill_bytes(&mut salt);
            let subkey = derive_session_subkey(&self.master_key, &salt, self.method.key_len());
            self.cipher = Some(SsCipher::new(self.method, &subkey)?);
            self.nonce = [0u8; SS_NONCE_LEN];
            self.inner.send(Bytes::from(salt)).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl<W: TransportWrite> TransportWrite for SsWriter<W> {
    async fn send(&mut self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.ensure_started().await?;
        let mut out = Vec::with_capacity(data.len() + 64);
        for chunk in data.chunks(SS_MAX_CHUNK) {
            let len_plain = (chunk.len() as u16).to_be_bytes();
            let len_cipher = {
                let cipher = self.cipher.as_ref().expect("cipher");
                cipher.encrypt(&self.nonce, &len_plain)?
            };
            increment_nonce(&mut self.nonce);
            let payload_cipher = {
                let cipher = self.cipher.as_ref().expect("cipher");
                cipher.encrypt(&self.nonce, chunk)?
            };
            increment_nonce(&mut self.nonce);
            out.extend_from_slice(&len_cipher);
            out.extend_from_slice(&payload_cipher);
        }
        self.inner.send(Bytes::from(out)).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

pub struct SsTransport {
    read: SsReader<Box<dyn TransportRead>>,
    write: SsWriter<Box<dyn TransportWrite>>,
}

impl SsTransport {
    pub fn new(inner: Box<dyn Transport>, method: SsMethod, password: &str) -> Self {
        let master_key = derive_master_key(password, method);
        let (reader, writer) = inner.split();
        Self {
            read: SsReader::new(reader, method, master_key.clone()),
            write: SsWriter::new(writer, method, master_key),
        }
    }
}

impl Transport for SsTransport {
    fn split(self: Box<Self>) -> (Box<dyn TransportRead>, Box<dyn TransportWrite>) {
        (Box::new(self.read), Box::new(self.write))
    }
}

//! The `x-amz-checksum-*` algorithms: computing, comparing and composing them.
//!
//! Checksums are kept in maps from header name to base64 value, the form in
//! which they arrive, are stored with an object, and are sent back.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use sha2::Digest as _;
use std::collections::HashMap;

/// Every checksum algorithm this server understands, as (header, algorithm
/// name, the element name used in XML).
///
/// One table rather than a list per call site: the header has to be validated
/// on the way in, stored, echoed on the PUT response, returned on GET and
/// HEAD, and rendered into XML. Those lists drifted apart before -- crc32,
/// crc32c, sha1 and sha256 were handled while md5, sha512 and crc64nvme were
/// silently dropped, so a client that sent one got an empty value back.
///
/// This is the complete set S3 defines.
pub const CHECKSUM_ALGORITHMS: &[(&str, &str, &str)] = &[
    ("x-amz-checksum-crc32", "crc32", "ChecksumCRC32"),
    ("x-amz-checksum-crc32c", "crc32c", "ChecksumCRC32C"),
    ("x-amz-checksum-crc64nvme", "crc64nvme", "ChecksumCRC64NVME"),
    ("x-amz-checksum-sha1", "sha1", "ChecksumSHA1"),
    ("x-amz-checksum-sha256", "sha256", "ChecksumSHA256"),
    ("x-amz-checksum-sha512", "sha512", "ChecksumSHA512"),
    ("x-amz-checksum-md5", "md5", "ChecksumMD5"),
    ("x-amz-checksum-xxhash64", "xxhash64", "ChecksumXXHASH64"),
    ("x-amz-checksum-xxhash3", "xxhash3", "ChecksumXXHASH3"),
    ("x-amz-checksum-xxhash128", "xxhash128", "ChecksumXXHASH128"),
];

/// Says whether a stored checksum is FULL_OBJECT or COMPOSITE.
pub const CHECKSUM_TYPE: &str = "x-amz-checksum-type";
/// Hash over the whole object.
pub const FULL_OBJECT: &str = "FULL_OBJECT";
/// Hash over the concatenated raw digests of the parts, written `<b64>-<n>`.
pub const COMPOSITE: &str = "COMPOSITE";

/// Checksums by header name.
pub type Checksums = HashMap<String, String>;

/// A checksum to compute, with the value the client claims it has, if any.
pub type Wanted = (&'static str, Option<String>);

/// The table's own name for an algorithm, matched case-insensitively.
pub fn find_algorithm(name: &str) -> Option<&'static str> {
    CHECKSUM_ALGORITHMS
        .iter()
        .find(|(_, algo, _)| algo.eq_ignore_ascii_case(name))
        .map(|(_, algo, _)| *algo)
}

/// The header that carries the checksum of a known algorithm.
pub fn header_of(algo: &str) -> &'static str {
    CHECKSUM_ALGORITHMS
        .iter()
        .find(|(_, name, _)| *name == algo)
        .map(|(hdr, _, _)| *hdr)
        .expect("algorithm names come from the table")
}

/// Renders the checksums and their type as XML elements, in table order.
pub fn to_xml(checksums: &Checksums) -> String {
    let mut xml = String::new();
    for (hdr, _, element) in CHECKSUM_ALGORITHMS {
        if let Some(v) = checksums.get(*hdr) {
            xml.push_str(&format!(
                "<{0}>{1}</{0}>",
                element,
                crate::handlers::xml_escape(v)
            ));
        }
    }
    // The type describes a checksum; on its own it means nothing.
    if !xml.is_empty() {
        if let Some(v) = checksums.get(CHECKSUM_TYPE) {
            xml.push_str(&format!(
                "<ChecksumType>{}</ChecksumType>",
                crate::handlers::xml_escape(v)
            ));
        }
    }
    xml
}

/// An incremental hash, so that a body can be checked while it is streamed.
pub enum Hasher {
    Crc32(crc32fast::Hasher),
    Crc32c(u32),
    Crc64Nvme(crc64fast_nvme::Digest),
    Sha1(sha1::Sha1),
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
    Md5(md5::Md5),
    XxHash64(twox_hash::XxHash64),
    /// The 64-bit variant of XXH3.
    XxHash3(twox_hash::XxHash3_64),
    /// The 128-bit variant of XXH3.
    XxHash128(twox_hash::XxHash3_128),
}

impl Hasher {
    /// None for an algorithm this server does not know.
    pub fn new(algo: &str) -> Option<Self> {
        Some(match algo {
            "crc32" => Self::Crc32(crc32fast::Hasher::new()),
            "crc32c" => Self::Crc32c(0),
            "crc64nvme" => Self::Crc64Nvme(crc64fast_nvme::Digest::new()),
            "sha1" => Self::Sha1(sha1::Sha1::new()),
            "sha256" => Self::Sha256(sha2::Sha256::new()),
            "sha512" => Self::Sha512(sha2::Sha512::new()),
            "md5" => Self::Md5(md5::Md5::new()),
            "xxhash64" => Self::XxHash64(twox_hash::XxHash64::with_seed(0)),
            "xxhash3" => Self::XxHash3(twox_hash::XxHash3_64::new()),
            "xxhash128" => Self::XxHash128(twox_hash::XxHash3_128::new()),
            _ => return None,
        })
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc32(h) => h.update(data),
            Self::Crc32c(crc) => *crc = crc32c::crc32c_append(*crc, data),
            Self::Crc64Nvme(h) => h.write(data),
            Self::Sha1(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
            Self::Md5(h) => h.update(data),
            Self::XxHash64(h) => std::hash::Hasher::write(h, data),
            Self::XxHash3(h) => std::hash::Hasher::write(h, data),
            Self::XxHash128(h) => h.write(data),
        }
    }

    pub fn finish_b64(self) -> String {
        match self {
            Self::Crc32(h) => BASE64.encode(h.finalize().to_be_bytes()),
            Self::Crc32c(crc) => BASE64.encode(crc.to_be_bytes()),
            Self::Crc64Nvme(h) => BASE64.encode(h.sum64().to_be_bytes()),
            Self::Sha1(h) => BASE64.encode(h.finalize()),
            Self::Sha256(h) => BASE64.encode(h.finalize()),
            Self::Sha512(h) => BASE64.encode(h.finalize()),
            Self::Md5(h) => BASE64.encode(h.finalize()),
            Self::XxHash64(h) => BASE64.encode(std::hash::Hasher::finish(&h).to_be_bytes()),
            Self::XxHash3(h) => BASE64.encode(std::hash::Hasher::finish(&h).to_be_bytes()),
            Self::XxHash128(h) => BASE64.encode(h.finish_128().to_be_bytes()),
        }
    }
}

/// The data does not have the checksum the client said it has.
#[derive(Debug, thiserror::Error)]
#[error("The {} you specified did not match what we received.", .0.to_uppercase())]
pub struct ChecksumMismatch(pub &'static str);

/// Computes several checksums over one pass of the data.
pub struct Digests(Vec<(&'static str, Hasher, Option<String>)>);

impl Digests {
    pub fn new(wanted: &[Wanted]) -> Self {
        Self(
            wanted
                .iter()
                .filter_map(|(algo, expected)| Some((*algo, Hasher::new(algo)?, expected.clone())))
                .collect(),
        )
    }

    pub fn update(&mut self, data: &[u8]) {
        for (_, hasher, _) in &mut self.0 {
            hasher.update(data);
        }
    }

    /// The computed values, or an error if one differs from what was expected.
    pub fn finish(self) -> Result<Checksums, ChecksumMismatch> {
        let mut result = Checksums::new();
        for (algo, hasher, expected) in self.0 {
            let value = hasher.finish_b64();
            if expected.is_some_and(|e| e != value) {
                return Err(ChecksumMismatch(algo));
            }
            result.insert(header_of(algo).to_string(), value);
        }
        Ok(result)
    }
}

/// Composes part checksums into the object's: the hash over their raw bytes,
/// with the number of parts appended. None if a part's value is not base64.
pub fn composite(algo: &str, parts: &[&str]) -> Option<String> {
    let mut hasher = Hasher::new(algo)?;
    for part in parts {
        hasher.update(&BASE64.decode(part).ok()?);
    }
    Some(format!("{}-{}", hasher.finish_b64(), parts.len()))
}

/// How the object checksum of a multipart upload is formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartChecksum {
    pub algo: &'static str,
    pub kind: &'static str,
}

impl MultipartChecksum {
    /// Resolves the type a client asked for, or the algorithm's default.
    ///
    /// Only a CRC can be a full-object checksum of a multipart upload, and
    /// CRC64NVME can be nothing else. S3 refuses the other combinations.
    pub fn new(algo: &'static str, kind: Option<&str>) -> Result<Self, String> {
        let kind = match (kind, algo) {
            (None, "crc64nvme") => FULL_OBJECT,
            (None, _) => COMPOSITE,
            (Some(COMPOSITE), "crc64nvme") => {
                return Err("The COMPOSITE checksum type cannot be used with CRC64NVME.".into())
            }
            (Some(COMPOSITE), _) => COMPOSITE,
            (Some(FULL_OBJECT), "crc32" | "crc32c" | "crc64nvme") => FULL_OBJECT,
            (Some(FULL_OBJECT), _) => {
                return Err(format!(
                    "The FULL_OBJECT checksum type cannot be used with {}.",
                    algo.to_uppercase()
                ))
            }
            (Some(other), _) => return Err(format!("Invalid checksum type: {other}")),
        };
        Ok(Self { algo, kind })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Computed with Python's hashlib and zlib, not with this module:
    //   d = [f(b"hello "), f(b"world")]; b64(f(d[0] + d[1])) + "-2"
    #[test]
    fn composite_matches_an_independent_reference_value() {
        for (algo, expected) in REFERENCE_COMPOSITES {
            let parts: Vec<String> = [&b"hello "[..], b"world"]
                .iter()
                .map(|data| {
                    let mut h = Hasher::new(algo).unwrap();
                    h.update(data);
                    h.finish_b64()
                })
                .collect();
            let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
            assert_eq!(
                composite(algo, &parts).as_deref(),
                Some(*expected),
                "{algo}"
            );
        }
    }

    const REFERENCE_COMPOSITES: &[(&str, &str)] = &[
        ("crc32", "1Fu2mQ==-2"),
        ("sha1", "9oeo+kMlG3hL6irRRMB+8GuSWwc=-2"),
        ("sha256", "Zhie15keHg/OBlOZxcoF/BXCgYZaeimRvdZnwUZqkaQ=-2"),
        ("sha512", "C/HEc13zUZH9s4kBUK4WaZuRLMHXDX5OxDMVhb1l/Wn7H5Wkuh8nvXIQhoWYRHTF988UAluGd2CRQk1bfZRsNQ==-2"),
        ("md5", "4J5P1iZbNhFf49sy35RdhA==-2"),
        ("crc32c", "vUZpoA==-2"),
        // From the Go packages cespare/xxhash and zeebo/xxh3.
        ("xxhash64", "xowRWwS+XBY=-2"),
        ("xxhash3", "mhT1UPoUOqw=-2"),
        ("xxhash128", "bSznqpX+v/X3mBJBSNfA6Q==-2"),
    ];

    // XXH3 takes a different path for each range of lengths, so agreeing on a
    // short input says nothing about a long one. Values from the same Go
    // packages, over bytes counting up to 250 and starting again.
    #[test]
    fn xxhash_of_a_long_input_matches_an_independent_reference_value() {
        let data: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();
        for (algo, expected) in [
            ("xxhash64", "poM9ZI/WozI="),
            ("xxhash3", "tBhQD8QjIO4="),
            ("xxhash128", "uS7ALDnTPOe0GFAPxCMg7g=="),
        ] {
            let mut h = Hasher::new(algo).unwrap();
            data.chunks(700).for_each(|c| h.update(c));
            assert_eq!(h.finish_b64(), expected, "{algo}");
        }
    }

    #[test]
    fn feeding_the_data_in_pieces_gives_the_same_value() {
        for (_, algo, _) in CHECKSUM_ALGORITHMS {
            let mut whole = Hasher::new(algo).unwrap();
            whole.update(b"hello world");
            let mut pieces = Hasher::new(algo).unwrap();
            for b in b"hello world" {
                pieces.update(&[*b]);
            }
            assert_eq!(whole.finish_b64(), pieces.finish_b64(), "{algo}");
        }
    }

    #[test]
    fn digests_reject_a_wrong_value_and_name_the_algorithm() {
        let mut d = Digests::new(&[("sha1", None), ("crc32", Some("AAAAAA==".into()))]);
        d.update(b"hello world");
        assert_eq!(d.finish().unwrap_err().0, "crc32");
    }

    #[test]
    fn composite_refuses_a_part_value_that_is_not_base64() {
        assert_eq!(composite("crc32", &["not base64!"]), None);
    }

    #[test]
    fn checksum_type_defaults_and_limits_follow_s3() {
        let kind = |algo, kind| MultipartChecksum::new(algo, kind).map(|c| c.kind);
        assert_eq!(kind("crc32", None), Ok(COMPOSITE));
        assert_eq!(kind("sha256", None), Ok(COMPOSITE));
        assert_eq!(kind("crc64nvme", None), Ok(FULL_OBJECT));
        assert_eq!(kind("crc32c", Some(FULL_OBJECT)), Ok(FULL_OBJECT));
        assert!(kind("crc64nvme", Some(COMPOSITE)).is_err());
        assert!(kind("sha256", Some(FULL_OBJECT)).is_err());
        assert_eq!(kind("xxhash3", None), Ok(COMPOSITE));
        assert!(kind("xxhash3", Some(FULL_OBJECT)).is_err());
        assert!(kind("crc32", Some("nonsense")).is_err());
    }

    #[test]
    fn a_type_without_a_checksum_renders_nothing() {
        let mut sums = Checksums::from([(CHECKSUM_TYPE.to_string(), COMPOSITE.to_string())]);
        assert_eq!(to_xml(&sums), "");
        sums.insert("x-amz-checksum-crc32".into(), "DUoRhQ==".into());
        assert_eq!(
            to_xml(&sums),
            "<ChecksumCRC32>DUoRhQ==</ChecksumCRC32><ChecksumType>COMPOSITE</ChecksumType>"
        );
    }
}

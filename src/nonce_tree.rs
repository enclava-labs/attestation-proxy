//! RFC 6962 Merkle tree over one quote batch's transcript hashes.
//!
//! One SNP quote covers every client nonce in the batch: the quote's
//! report_data binds the tree root, and each client proves membership with
//! its audit path. Leaf hash is `SHA-256(0x00 || transcript_hash)`, node
//! hash is `SHA-256(0x01 || left || right)`, split at the largest power of
//! two strictly below the level size (RFC 6962 §2.1).

use sha2::{Digest, Sha256};

use crate::receipts::ce_v1_hash;

pub const MAX_LEAVES: usize = 16_384;

/// RFC 6962 leaf hash of one transcript hash.
pub fn leaf_hash(transcript_hash: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([0])
        .chain_update(transcript_hash)
        .finalize()
        .into()
}

fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// A batch nonce tree. `levels[0]` holds the leaf hashes, `levels[1]` their
/// parents, and so on; the last level is the single root. An unpaired node
/// is promoted unchanged into the next level.
pub struct NonceTree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl NonceTree {
    /// `None` when `transcript_hashes` is empty or longer than MAX_LEAVES.
    pub fn build(transcript_hashes: &[[u8; 32]]) -> Option<Self> {
        if transcript_hashes.is_empty() || transcript_hashes.len() > MAX_LEAVES {
            return None;
        }
        let mut levels = vec![transcript_hashes.iter().map(leaf_hash).collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let level = levels.last().unwrap();
            let mut next = Vec::with_capacity(level.len() / 2 + 1);
            let mut i = 0;
            while i < level.len() {
                next.push(if i + 1 < level.len() {
                    node_hash(&level[i], &level[i + 1])
                } else {
                    level[i]
                });
                i += 2;
            }
            levels.push(next);
        }
        Some(Self { levels })
    }

    pub fn size(&self) -> usize {
        self.levels[0].len()
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    /// Wire value of `nonce_inclusion_path` for leaf `index` (< size):
    /// sibling hashes, deepest first.
    pub fn inclusion_path(&self, index: usize) -> Vec<u8> {
        assert!(index < self.size());
        let mut path = Vec::new();
        let mut node = index;
        for level in self.levels[..self.levels.len() - 1].iter() {
            let sibling = node ^ 1;
            // A promoted node has no sibling at this level.
            if sibling < level.len() {
                path.extend_from_slice(&level[sibling]);
            }
            node /= 2;
        }
        path
    }
}

/// The 64 ASCII bytes bound into one batch quote's SNP report_data.
pub fn report_data_v2(
    tree_size: usize,
    root: &[u8; 32],
    receipt_pubkey_sha256: &[u8; 32],
) -> [u8; 64] {
    let tree_size = tree_size.to_string();
    let binding_hash = ce_v1_hash(&[
        ("purpose", b"enclava-tee-report-data-v2"),
        ("nonce_tree_size", tree_size.as_bytes()),
        ("nonce_root", root),
        ("receipt_pubkey_sha256", receipt_pubkey_sha256),
    ]);
    hex_lower(&binding_hash)
        .as_bytes()
        .try_into()
        .expect("SHA-256 hex is 64 bytes")
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcripts(n: usize) -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| Sha256::digest(i.to_le_bytes()).into())
            .collect()
    }

    // RFC 6962 reference tree: split at the largest power of two strictly
    // below n; PATH emits sibling hashes deepest first.
    fn split(n: usize) -> usize {
        let mut k = 1;
        while k * 2 < n {
            k *= 2;
        }
        k
    }

    fn ref_mth(leaves: &[[u8; 32]], start: usize, end: usize) -> [u8; 32] {
        if end - start == 1 {
            return leaves[start];
        }
        let k = split(end - start);
        node_hash(
            &ref_mth(leaves, start, start + k),
            &ref_mth(leaves, start + k, end),
        )
    }

    fn ref_path(leaves: &[[u8; 32]], start: usize, end: usize, index: usize, path: &mut Vec<u8>) {
        if end - start == 1 {
            return;
        }
        let k = split(end - start);
        if index < start + k {
            ref_path(leaves, start, start + k, index, path);
            path.extend_from_slice(&ref_mth(leaves, start + k, end));
        } else {
            ref_path(leaves, start + k, end, index, path);
            path.extend_from_slice(&ref_mth(leaves, start, start + k));
        }
    }

    // Port of cap's rfc6962_inclusion_root (sigstore.rs): walks a deepest-
    // first sibling list from a leaf hash to the claimed root.
    fn walk_inclusion_root(
        leaf: &[u8; 32],
        index: u64,
        tree_size: u64,
        sibling_hashes: &[[u8; 32]],
    ) -> Option<[u8; 32]> {
        if tree_size == 0 || index >= tree_size {
            return None;
        }
        let mut hash = *leaf;
        let inner = u64::BITS as usize - (index ^ (tree_size - 1)).leading_zeros() as usize;
        if inner >= u64::BITS as usize {
            return None;
        }
        let border = (index >> inner).count_ones() as usize;
        if sibling_hashes.len() != inner + border {
            return None;
        }
        for (level, sibling) in sibling_hashes.iter().enumerate() {
            hash = if level >= inner || ((index >> level) & 1) == 1 {
                Sha256::new()
                    .chain_update([1])
                    .chain_update(sibling)
                    .chain_update(hash)
                    .finalize()
                    .into()
            } else {
                Sha256::new()
                    .chain_update([1])
                    .chain_update(hash)
                    .chain_update(sibling)
                    .finalize()
                    .into()
            };
        }
        Some(hash)
    }

    fn tree_paths_walk_to_root(n: usize) {
        let ts = transcripts(n);
        let leaves: Vec<[u8; 32]> = ts.iter().map(leaf_hash).collect();
        let reference_root = ref_mth(&leaves, 0, n);
        let tree = NonceTree::build(&ts).unwrap();
        assert_eq!(tree.size(), n);
        assert_eq!(tree.root(), reference_root);
        for (index, transcript) in ts.iter().enumerate() {
            let mut path = Vec::new();
            ref_path(&leaves, 0, n, index, &mut path);
            assert_eq!(
                tree.inclusion_path(index),
                path,
                "tree {n} index {index}: path differs from RFC 6962 reference"
            );
            let chunks: Vec<[u8; 32]> = path
                .chunks_exact(32)
                .map(|c| c.try_into().unwrap())
                .collect();
            let walked =
                walk_inclusion_root(&leaf_hash(transcript), index as u64, n as u64, &chunks);
            assert_eq!(
                walked,
                Some(tree.root()),
                "tree {n} index {index}: path does not walk to the root"
            );
        }
    }

    #[test]
    fn golden_roots() {
        let cases: &[(usize, &str)] = &[
            (
                1,
                "aea833068048b82f42271c18e0076a5230cbc7d711c99de16a5917db14a3b044",
            ),
            (
                2,
                "eef1b9248be39f5f163068a40bec9d0c11835ec8dd5f59398b95147c22e8f74b",
            ),
            (
                3,
                "27058f4ae7a0ab5ea062e301665d2fd2e749c6a4ec31cf8deacb139f40cd3c07",
            ),
            (
                5,
                "af7d0a28aa91f5a51c1f9c80927c7f12a859f1228b78032d0e0833e7322bbaff",
            ),
            (
                17,
                "601d96081640a294a621785d0106dcd58a48d52d0567942c6dc5470b04e30f6b",
            ),
            (
                16384,
                "95f78386b09fd8c37dd3ac7f6ff5a739de79818a6dffbc82d7bbb7c4d3d0a7c9",
            ),
        ];
        for (n, expected) in cases {
            let tree = NonceTree::build(&transcripts(*n)).unwrap();
            assert_eq!(hex_lower(&tree.root()), *expected, "root for n={n}");
        }
    }

    #[test]
    fn golden_inclusion_paths() {
        let cases: &[(usize, usize, &str)] = &[
            (
                5,
                4,
                "95349a4ddf5a0e815ce7c2583cadb032d6d62cacec07f83e41857ca23a108b3b",
            ),
            (
                5,
                2,
                "2b13458d2cd97e6ea625f75bb41d4b672a24a2b5805c91b48b97fcfd4da4749f\
                 eef1b9248be39f5f163068a40bec9d0c11835ec8dd5f59398b95147c22e8f74b\
                 298fe535266cf8991e3d5172a3ec7128f2d3dd29e3f5a127895df6b104cc2148",
            ),
            (
                17,
                16,
                "47c039e3444c28cf6e076bd2d5fb8b401657e0922df5b2a992689aaae5f748a6",
            ),
            (
                17,
                3,
                "b2e365d78e853f6aec60914eba93a5e5e59b07127709fa175ea01b280cce0a91\
                 eef1b9248be39f5f163068a40bec9d0c11835ec8dd5f59398b95147c22e8f74b\
                 5dcb069fac4fdba31fe33e6bd03e504dbae9993f95fdee6ceece72fc346fb3b\
                 57715c2222bd8203967da1eb992b28796b79281aec265c13adbc80478a58d6\
                 ea753f2202f750222acaaa2403d07a9985636db2a19555990cd5d2772663a7\
                 dbd2b",
            ),
        ];
        for (n, index, expected) in cases {
            let compact: String = expected.chars().filter(|c| !c.is_whitespace()).collect();
            let tree = NonceTree::build(&transcripts(*n)).unwrap();
            assert_eq!(
                hex_lower(&tree.inclusion_path(*index)),
                compact,
                "path n={n} index={index}"
            );
        }
    }

    #[test]
    fn golden_report_data() {
        let expected: &[(usize, &str)] = &[
            (
                16384,
                "3e30b83ec168a2a7e584b811c06af7c8b2ddb7f990149b2839898f914e18b860",
            ),
            (
                1,
                "4ed711797502f85a873a95a4b95c18555fc47785219ba59ba5c3f6fd216bb875",
            ),
        ];
        for (n, expected_hex) in expected {
            let report_data = report_data_v2(*n, &[0x22; 32], &[0x33; 32]);
            assert_eq!(
                std::str::from_utf8(&report_data).unwrap(),
                *expected_hex,
                "report_data n={n}"
            );
        }
    }

    #[test]
    fn matches_reference_at_every_index() {
        for n in [1usize, 2, 3, 4, 5, 7, 8, 9, 12, 15, 16, 17, 33, 1000] {
            tree_paths_walk_to_root(n);
        }
    }

    #[test]
    fn max_size_paths_are_at_most_14_hashes() {
        let ts = transcripts(MAX_LEAVES);
        let tree = NonceTree::build(&ts).unwrap();
        for index in [0usize, 1, 100, 8191, 8192, 16383] {
            assert!(tree.inclusion_path(index).len() <= 14 * 32);
        }
        // The full 16384-leaf tree also matches the RFC 6962 reference root.
        let leaves: Vec<[u8; 32]> = ts.iter().map(leaf_hash).collect();
        assert_eq!(tree.root(), ref_mth(&leaves, 0, MAX_LEAVES));
    }

    #[test]
    fn build_rejects_out_of_range_sizes() {
        assert!(NonceTree::build(&[]).is_none());
        let too_many = vec![[0u8; 32]; MAX_LEAVES + 1];
        assert!(NonceTree::build(&too_many).is_none());
    }
}

//! Packed-slots archives (Navigator, Dec 15, 2026): header flag
//! `FLAG_PACKED_SLOTS` (0x0040, prompt 010) stores tiles back-to-back
//! at their smallest fitting slab size class instead of one 128 KiB
//! stride each. Readers walk slots via each tile header's
//! `payload_bytes`: slot = smallest class fitting 512 + payload.
//! The pinned engine predates the flag and rejects it as unknown, so
//! descriptors/records walk packed slots here.
//!
//! Seal verdicts (hardening, Dec 16, 2026): the seal is the pinned
//! engine's v1/v2 trailer — a hash/CRC chain, no key or signature
//! (s3a-engine `sealed.rs`). The pinned verifier assumes 128 KiB
//! stride, so the same chain is verified here against packed slot
//! offsets: v2 endcap CRC32C, index SHA-256, index `seal_hash`
//! recomputation, seal-chain root rule, and every entry's offset /
//! length / type / record count / payload SHA-256 against the
//! walked tiles; v1 endcap CRC, footer CRC, and directory entries
//! against the walked tiles (tile payloads covered by their header
//! + data CRCs; the v1 directory xxh3 is not recomputed — no xxh3
//! dependency — but the footer CRC covers the directory bytes).
//! `Sealed` only when the whole chain verifies, `SealFailed` on any
//! mismatch or tamper, `Unsealed` when no endcap magic exists.
//! `NotChecked` is not produced on this path: every trailer shape
//! the format defines is checked. Parity shards, when present, are
//! not used to repair: a tile that does not verify as stored is
//! `SealFailed`, never repaired into `Sealed`.

use std::collections::HashSet;

use s3a_core::{
    FileHeader, HyperTileHeader, SealedDirectoryEntry, SealedEndCap, SealedEndCapV2,
    SealedIndexHeaderV2, SealedTileIndexEntry, FILE_HEADER_SIZE, HYPER_TILE_HEADER_SIZE,
    SEALED_ENDCAP_MAGIC_V1, SEALED_ENDCAP_MAGIC_V2, SEALED_ENDCAP_SIZE,
    SEALED_INDEX_ENTRY_SIZE_V2, SEALED_INDEX_HEADER_SIZE_V2, SEALED_INDEX_MAGIC_V2,
};
use s3a_engine::{
    compute_endcap_crc32, compute_endcap_crc32_v2, compute_seal_hash_v2, verify_seal_chain,
};
use sha2::{Digest, Sha256};

use crate::consent::{evaluate_tiles, ConsentTile};
use crate::report::KiteVerificationReport;

use crate::types::{TileDescriptor, TileSealVerdict};

pub(crate) const FLAG_PACKED_SLOTS: u16 = 0x0040;
/// Header flag bits this reader defines (pinned engine known mask
/// 0x003f plus packed slots). Any other bit is a critical unknown.
const KNOWN_HEADER_FLAGS: u16 = 0x003f | FLAG_PACKED_SLOTS;
const FLAG_PROFILE_EDGE: u16 = 0x0001;
const SLAB_SIZE_CLASSES: [usize; 10] = [
    4 * 1024,
    8 * 1024,
    12 * 1024,
    16 * 1024,
    24 * 1024,
    32 * 1024,
    48 * 1024,
    64 * 1024,
    96 * 1024,
    128 * 1024,
];

pub(crate) fn is_packed(header: &FileHeader) -> bool {
    header.flags & FLAG_PACKED_SLOTS != 0 && header.flags & FLAG_PROFILE_EDGE == 0
}

pub(crate) fn has_unknown_flags(header: &FileHeader) -> bool {
    header.flags & !KNOWN_HEADER_FLAGS != 0
}

fn packed_slot_size(payload_bytes: usize) -> Option<usize> {
    let stored = HYPER_TILE_HEADER_SIZE.checked_add(payload_bytes)?;
    SLAB_SIZE_CLASSES.iter().copied().find(|c| stored <= *c)
}

/// One walked packed tile: header, payload slice bounds, slot size.
pub(crate) struct PackedTile<'a> {
    pub index: u32,
    pub header: HyperTileHeader,
    pub payload: &'a [u8],
    pub slot_size: usize,
    /// Byte offset of this slab in the archive (tape catalog).
    pub offset: usize,
}

impl PackedTile<'_> {
    pub fn descriptor(&self, seal: TileSealVerdict) -> TileDescriptor {
        TileDescriptor {
            index: self.index,
            type_id: self.header.tile_type,
            record_count: self.header.record_count,
            size_bytes: self.slot_size as u32,
            seal,
        }
    }
}

/// Walk valid packed tiles in order, stopping at the first truncated,
/// malformed, or CRC-failing tile (floors end at the break, matching
/// legacy derivation). At most the header's committed tile_count.
pub(crate) fn walk_packed<'a>(bytes: &'a [u8], header: &FileHeader) -> Vec<PackedTile<'a>> {
    let mut tiles = Vec::new();
    let mut offset = FILE_HEADER_SIZE;
    for index in 0..header.tile_count {
        let Some(header_bytes) = bytes.get(offset..offset + HYPER_TILE_HEADER_SIZE) else {
            break;
        };
        let hdr: HyperTileHeader = bytemuck::pod_read_unaligned(header_bytes);
        if s3a_engine::check_tile_header_crc(&hdr).is_err() {
            break;
        }
        let Some(slot_size) = packed_slot_size(hdr.payload_bytes as usize) else {
            break;
        };
        let Some(slot) = bytes.get(offset..offset + slot_size) else {
            break;
        };
        let payload =
            &slot[HYPER_TILE_HEADER_SIZE..HYPER_TILE_HEADER_SIZE + hdr.payload_bytes as usize];
        if !(s3a_engine::is_legacy_tile(&hdr) && hdr.data_crc32 == 0)
            && crc32c::crc32c(payload) != hdr.data_crc32
        {
            break;
        }
        tiles.push(PackedTile {
            index,
            header: hdr,
            payload,
            slot_size,
            offset,
        });
        offset += slot_size;
    }
    tiles
}

/// Seal verdict for a packed archive, verified against the walked
/// packed tiles. See module docs for the chain checked.
pub(crate) fn packed_seal_verdict(bytes: &[u8], header: &FileHeader) -> TileSealVerdict {
    if bytes.len() < FILE_HEADER_SIZE + SEALED_ENDCAP_SIZE {
        return TileSealVerdict::Unsealed;
    }
    let cap = &bytes[bytes.len() - SEALED_ENDCAP_SIZE..];
    let tiles = walk_packed(bytes, header);
    if cap[..8] == SEALED_ENDCAP_MAGIC_V2 {
        if verify_packed_seal_v2(bytes, header, &tiles) {
            TileSealVerdict::Sealed
        } else {
            TileSealVerdict::SealFailed
        }
    } else if cap[..8] == SEALED_ENDCAP_MAGIC_V1 {
        if verify_packed_seal_v1(bytes, header, &tiles) {
            TileSealVerdict::Sealed
        } else {
            TileSealVerdict::SealFailed
        }
    } else {
        TileSealVerdict::Unsealed
    }
}

fn verify_packed_seal_v2(bytes: &[u8], header: &FileHeader, tiles: &[PackedTile]) -> bool {
    let cap: SealedEndCapV2 =
        bytemuck::pod_read_unaligned(&bytes[bytes.len() - SEALED_ENDCAP_SIZE..]);
    if cap.endcap_crc32 != compute_endcap_crc32_v2(&cap) {
        return false;
    }
    let (Ok(index_offset), Ok(index_len)) = (
        usize::try_from(cap.index_offset),
        usize::try_from(cap.index_len),
    ) else {
        return false;
    };
    let Some(index_end) = index_offset.checked_add(index_len) else {
        return false;
    };
    if index_offset < FILE_HEADER_SIZE || index_end > bytes.len() - SEALED_ENDCAP_SIZE {
        return false;
    }
    let index = &bytes[index_offset..index_end];
    if <[u8; 32]>::from(Sha256::digest(index)) != cap.index_hash {
        return false;
    }
    if index.len() < SEALED_INDEX_HEADER_SIZE_V2 {
        return false;
    }
    let index_hdr: SealedIndexHeaderV2 =
        bytemuck::pod_read_unaligned(&index[..SEALED_INDEX_HEADER_SIZE_V2]);
    if index_hdr.magic != SEALED_INDEX_MAGIC_V2
        || index_hdr.tile_count != header.tile_count
        || index.len()
            != SEALED_INDEX_HEADER_SIZE_V2
                + index_hdr.tile_count as usize * SEALED_INDEX_ENTRY_SIZE_V2
    {
        return false;
    }
    let entries: Vec<SealedTileIndexEntry> = index[SEALED_INDEX_HEADER_SIZE_V2..]
        .chunks_exact(SEALED_INDEX_ENTRY_SIZE_V2)
        .map(bytemuck::pod_read_unaligned)
        .collect();
    if compute_seal_hash_v2(
        &index_hdr.prev_seal_hash,
        index_hdr.seal_generation,
        index_hdr.tile_count,
        index_hdr.file_uuid,
        &entries,
    ) != index_hdr.seal_hash
        || verify_seal_chain(&[index_hdr]).is_err()
    {
        return false;
    }
    // Every committed tile must walk cleanly and match its entry.
    // A walk that stops early (CRC failure, truncation) is a seal
    // failure, not a shorter sealed archive.
    if tiles.len() != entries.len() {
        return false;
    }
    tiles.iter().zip(&entries).all(|(tile, entry)| {
        entry.tile_index == tile.index
            && entry.offset == tile.offset as u64
            && entry.length == tile.slot_size as u64
            && entry.type_id == tile.header.tile_type
            && entry.record_count == tile.header.record_count
            && entry.payload_hash == <[u8; 32]>::from(Sha256::digest(tile.payload))
            && tile_uuid_matches(&tile.header, index_hdr.file_uuid)
    })
}

fn verify_packed_seal_v1(bytes: &[u8], header: &FileHeader, tiles: &[PackedTile]) -> bool {
    let cap: SealedEndCap =
        bytemuck::pod_read_unaligned(&bytes[bytes.len() - SEALED_ENDCAP_SIZE..]);
    if cap.endcap_crc32 != compute_endcap_crc32(&cap) || cap.tile_count != header.tile_count {
        return false;
    }
    let (Ok(footer_offset), Ok(footer_len)) = (
        usize::try_from(cap.footer_offset),
        usize::try_from(cap.footer_length),
    ) else {
        return false;
    };
    let Some(footer_end) = footer_offset.checked_add(footer_len) else {
        return false;
    };
    let dir_len = cap.tile_count as usize * std::mem::size_of::<SealedDirectoryEntry>();
    if footer_offset < FILE_HEADER_SIZE
        || footer_end > bytes.len() - SEALED_ENDCAP_SIZE
        || footer_len < dir_len
    {
        return false;
    }
    let footer = &bytes[footer_offset..footer_end];
    if crc32c::crc32c(footer) != cap.footer_crc32 || tiles.len() != cap.tile_count as usize {
        return false;
    }
    let entries: Vec<SealedDirectoryEntry> = footer[..dir_len]
        .chunks_exact(std::mem::size_of::<SealedDirectoryEntry>())
        .map(bytemuck::pod_read_unaligned)
        .collect();
    tiles.iter().zip(&entries).all(|(tile, entry)| {
        entry.tile_index == tile.index
            && entry.tile_type == tile.header.tile_type
            && entry.offset == tile.offset as u64
            && entry.length == tile.slot_size as u64
            && tile_uuid_matches(&tile.header, cap.file_uuid)
    })
}

/// Engine rule: a legacy tile (layout <= 1, zero UUID) is exempt;
/// otherwise the tile UUID must equal the seal's file UUID.
fn tile_uuid_matches(hdr: &HyperTileHeader, file_uuid: [u64; 2]) -> bool {
    if file_uuid == [0, 0] && hdr.file_uuid == [0, 0] {
        return true;
    }
    let is_legacy = hdr.record_layout_version <= 1 && hdr.file_uuid == [0, 0];
    is_legacy || hdr.file_uuid == file_uuid
}

/// Consent-withheld (tile, record) pairs on the packed path: the
/// same DD-147 evaluation as legacy, over the walked packed tiles.
/// A seal-failed archive is unauthenticated as a whole, matching
/// the legacy report derivation; marks still restrict.
pub(crate) fn packed_mark_withheld(
    bytes: &[u8],
    header: &FileHeader,
    tiles: &[PackedTile],
) -> HashSet<(u32, u32)> {
    let seal = packed_seal_verdict(bytes, header);
    let mut report = KiteVerificationReport::unsigned_unsealed();
    report.seal_status = match seal {
        TileSealVerdict::Sealed => "sealed",
        TileSealVerdict::SealFailed => "seal_failed",
        _ => "unsealed",
    }
    .into();
    if seal == TileSealVerdict::SealFailed {
        report.status = "quarantined".into();
        report.quarantine_reason = Some("seal_trailer".into());
    }
    report.invalid_tile_indices = (tiles.len() as u32..header.tile_count).collect();
    report.break_index = report.invalid_tile_indices.first().copied();
    let consent_tiles: Vec<ConsentTile> = tiles
        .iter()
        .map(|t| ConsentTile {
            index: t.index,
            type_id: t.header.tile_type,
            tile_id: t.header.tile_id,
            record_count: t.header.record_count,
            payload: t.payload,
        })
        .collect();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    evaluate_tiles(
        &consent_tiles,
        header.tile_count,
        false,
        &report,
        None,
        false,
        now,
    )
    .mark_withheld
}

pub(crate) fn packed_descriptors(bytes: &[u8], header: &FileHeader) -> Vec<TileDescriptor> {
    let seal = packed_seal_verdict(bytes, header);
    walk_packed(bytes, header)
        .iter()
        .map(|t| t.descriptor(seal))
        .collect()
}

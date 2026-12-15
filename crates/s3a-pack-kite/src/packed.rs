//! Packed-slots archives (Navigator, Dec 15, 2026): header flag
//! `FLAG_PACKED_SLOTS` (0x0040, prompt 010) stores tiles back-to-back
//! at their smallest fitting slab size class instead of one 128 KiB
//! stride each. Readers walk slots via each tile header's
//! `payload_bytes`: slot = smallest class fitting 512 + payload.
//! The pinned engine predates the flag and rejects it as unknown, so
//! descriptors/records walk packed slots here. Seal verdicts are
//! honest: `Sealed` only when the pinned verifier actually verifies,
//! `NotChecked` when a seal trailer is present but this reader cannot
//! verify the packed seal, `Unsealed` when no trailer exists.

use s3a_core::{FileHeader, HyperTileHeader, FILE_HEADER_SIZE, HYPER_TILE_HEADER_SIZE};
use s3a_engine::{probe_seal_footer, verify_sealed_bytes};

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

pub(crate) fn packed_seal_verdict(bytes: &[u8]) -> TileSealVerdict {
    if verify_sealed_bytes(bytes).is_ok() {
        TileSealVerdict::Sealed
    } else if probe_seal_footer(bytes).has_endcap_magic {
        // Trailer present but the pinned verifier cannot verify a
        // packed seal: not checked, never sealed and never failed.
        TileSealVerdict::NotChecked
    } else {
        TileSealVerdict::Unsealed
    }
}

pub(crate) fn packed_descriptors(bytes: &[u8], header: &FileHeader) -> Vec<TileDescriptor> {
    let seal = packed_seal_verdict(bytes);
    walk_packed(bytes, header)
        .iter()
        .map(|t| t.descriptor(seal))
        .collect()
}

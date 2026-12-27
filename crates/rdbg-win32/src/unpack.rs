//! Unpacking Assistant engine.
//!
//! The assistant is data driven: call [`UnpackAssistant::observe`] with the current
//! memory map, the loaded modules and a [`MemorySource`]. It keeps a bounded
//! baseline of regions, protections and bytes and reports new unpacking indicators
//! as [`UnpackEvent`] values (new executable regions, protection changes, writes
//! followed by execution, control transfers into fresh code, reconstructed PE
//! images and OEP candidates). [`UnpackAssistant::record_control_transfer`] adds
//! control-flow observations from the debugger stop path.
//!
//! [`UnpackAssistant::dump_image`] rebuilds a mapped image from memory section by
//! section, [`UnpackAssistant::reconstruct_imports`] resolves IAT slots against
//! live modules and [`UnpackAssistant::rebuild_image`] produces a normalized PE
//! with a fresh `.idata` section when imports can be rebuilt.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use rdbg_core::{Address, MemoryProtection, MemorySource, ModuleInfo, RdbgError, Result};
use rdbg_pe::PeImage;

use crate::memory_map::{protection_code, MemoryMapRow, MemoryParty};

pub const MAX_TRACKED_REGIONS: usize = 4096;
pub const MAX_REGION_SNAPSHOT_BYTES: usize = 0x4_0000;
pub const MAX_TOTAL_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DUMP_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_EVENTS: usize = 2000;
pub const MAX_IMAGES: usize = 128;
const MAX_HEADER_READ: usize = 0x1_0000;
const MAX_IMPORT_MODULES: usize = 256;
const MAX_IMPORT_FUNCTIONS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnpackEventKind {
    NewExecutableRegion,
    ProtectionChange,
    WriteThenExecute,
    ControlTransferToNewCode,
    RebuiltPeImage,
    OepFound,
}

impl UnpackEventKind {
    pub fn label(self) -> &'static str {
        match self {
            UnpackEventKind::NewExecutableRegion => "NEW_EXEC_REGION",
            UnpackEventKind::ProtectionChange => "PROTECTION_CHANGE",
            UnpackEventKind::WriteThenExecute => "WRITE_THEN_EXEC",
            UnpackEventKind::ControlTransferToNewCode => "CONTROL_TRANSFER_NEW_CODE",
            UnpackEventKind::RebuiltPeImage => "REBUILT_PE_IMAGE",
            UnpackEventKind::OepFound => "OEP_FOUND",
        }
    }

    pub fn risk(self) -> &'static str {
        match self {
            UnpackEventKind::NewExecutableRegion => "medium",
            UnpackEventKind::ProtectionChange => "medium",
            UnpackEventKind::WriteThenExecute => "high",
            UnpackEventKind::ControlTransferToNewCode => "high",
            UnpackEventKind::RebuiltPeImage => "high",
            UnpackEventKind::OepFound => "info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackEvent {
    pub id: u64,
    pub kind: UnpackEventKind,
    pub address: Address,
    pub size: u64,
    pub module: Option<String>,
    pub detail: String,
    pub evidence: Vec<String>,
    pub confidence: u8,
}

impl UnpackEvent {
    pub fn confidence_label(&self) -> &'static str {
        match self.confidence {
            80..=100 => "high",
            55..=79 => "medium",
            _ => "low",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DetectedImage {
    pub base: Address,
    pub region_size: u64,
    pub header_bytes: Vec<u8>,
    pub pe: PeImage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OepCandidate {
    pub address: Address,
    pub rva: u32,
    pub image_base: Address,
    pub section: String,
    pub reason: String,
    pub confidence: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportSlot {
    pub iat_rva: u32,
    pub iat_address: Address,
    pub module: String,
    pub symbol: String,
    pub target: Option<Address>,
    pub resolved: bool,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct RebuiltImage {
    pub base: Address,
    pub size_of_image: u32,
    pub oep: Option<OepCandidate>,
    pub dump: Vec<u8>,
    pub imports: Vec<ImportSlot>,
    pub rebuilt: Option<Vec<u8>>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RegionSnapshot {
    size: u64,
    protection: MemoryProtection,
    party: MemoryParty,
}

#[derive(Debug, Clone)]
struct ImageHeaderLayout {
    pe_offset: usize,
    opt_offset: usize,
    optional_size: usize,
    is_64bit: bool,
    data_dirs_offset: usize,
}

/// Stateful, bounded detector for unpacking indicators.
#[derive(Debug, Default)]
pub struct UnpackAssistant {
    baseline: HashMap<Address, RegionSnapshot>,
    bytes: HashMap<Address, Vec<u8>>,
    dirty: HashSet<Address>,
    events: Vec<UnpackEvent>,
    images: Vec<DetectedImage>,
    oeps: Vec<OepCandidate>,
    seen: HashSet<String>,
    next_id: u64,
}

impl UnpackAssistant {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> &[UnpackEvent] {
        &self.events
    }

    pub fn images(&self) -> &[DetectedImage] {
        &self.images
    }

    pub fn oep_candidates(&self) -> &[OepCandidate] {
        &self.oeps
    }

    pub fn clear(&mut self) {
        *self = Self::new();
    }

    pub fn image_at(&self, base: Address) -> Option<&DetectedImage> {
        self.images.iter().find(|image| image.base == base)
    }

    /// Observes the current regions and memory. Returns the events created by
    /// this observation; the complete list stays available through `events`.
    pub fn observe(
        &mut self,
        rows: &[MemoryMapRow],
        modules: &[ModuleInfo],
        memory: &dyn MemorySource,
    ) -> Vec<UnpackEvent> {
        let start = self.events.len();
        let mut current = HashMap::new();
        for row in rows.iter().take(MAX_TRACKED_REGIONS) {
            current.insert(
                row.base,
                RegionSnapshot {
                    size: row.size,
                    protection: row.protection,
                    party: row.party,
                },
            );
        }

        let mut previous_rows: Vec<MemoryMapRow> = Vec::new();
        for row in rows.iter().take(MAX_TRACKED_REGIONS) {
            match self.baseline.get(&row.base) {
                None => {
                    if row.protection.execute && row.party != MemoryParty::Image {
                        let mut evidence = vec![
                            format!("region 0x{:x}..0x{:x}", row.base, row.end()),
                            format!("protection={}", protection_code(row.protection)),
                            format!("type={}", row.party.type_name()),
                        ];
                        if row.flags.contains(&"MANUAL_PE") {
                            evidence.push(String::from("MZ/PE header in region"));
                        }
                        self.emit(
                            UnpackEventKind::NewExecutableRegion,
                            row.base,
                            row.size,
                            None,
                            format!("new executable region at 0x{:x}", row.base),
                            evidence,
                            70,
                            &format!("new-exec:{}", row.base),
                        );
                    }
                }
                Some(old)
                    if (row.protection.execute && !old.protection.execute)
                        || (row.protection.write && !old.protection.write) =>
                {
                    let exec_gained = !old.protection.execute && row.protection.execute;
                    let confidence = if exec_gained { 80 } else { 55 };
                    self.emit(
                        UnpackEventKind::ProtectionChange,
                        row.base,
                        row.size,
                        None,
                        format!(
                            "protection 0x{:x}: {} -> {}",
                            row.base,
                            protection_code(old.protection),
                            protection_code(row.protection)
                        ),
                        vec![
                            format!("old={}", protection_code(old.protection)),
                            format!("new={}", protection_code(row.protection)),
                            format!("size=0x{:x}", row.size),
                        ],
                        confidence,
                        &format!(
                            "prot:{}:{}:{}",
                            row.base,
                            protection_code(old.protection),
                            protection_code(row.protection)
                        ),
                    );
                    if exec_gained {
                        previous_rows.push(row.clone());
                    }
                }
                Some(_) => {}
            }
        }
        self.baseline = current;
        self.baseline
            .retain(|base, _| rows.iter().any(|row| row.base == *base));

        self.detect_manual_images(rows, memory);
        self.scan_region_bytes(rows, modules, memory);
        self.report_dirty_exec(rows, &previous_rows, modules);

        self.events[start..].to_vec()
    }

    fn emit(
        &mut self,
        kind: UnpackEventKind,
        address: Address,
        size: u64,
        module: Option<String>,
        detail: String,
        evidence: Vec<String>,
        confidence: u8,
        dedup_key: &str,
    ) -> bool {
        if !self.seen.insert(format!("{}:{dedup_key}", kind.label())) {
            return false;
        }
        self.next_id = self.next_id.saturating_add(1);
        self.events.push(UnpackEvent {
            id: self.next_id,
            kind,
            address,
            size,
            module,
            detail,
            evidence,
            confidence,
        });
        if self.events.len() > MAX_EVENTS {
            let excess = self.events.len() - MAX_EVENTS;
            self.events.drain(0..excess);
        }
        true
    }

    fn detect_manual_images(&mut self, rows: &[MemoryMapRow], memory: &dyn MemorySource) {
        for row in rows {
            if row.party == MemoryParty::Image || self.images.len() >= MAX_IMAGES {
                continue;
            }
            let size = row.size.min(MAX_DUMP_BYTES as u64);
            if size < 0x40 || self.images.iter().any(|image| image.base == row.base) {
                continue;
            }
            let Some(image) = read_memory_image(row.base, size, memory) else {
                continue;
            };
            let entry_rva = image.pe.info.entry_point_rva;
            let _entry_va = image.base.wrapping_add(entry_rva as u64);
            let section = image
                .pe
                .sections
                .iter()
                .find(|section| {
                    let span = section.virtual_size.max(section.raw_size);
                    entry_rva >= section.virtual_address
                        && entry_rva < section.virtual_address.saturating_add(span)
                })
                .map(|section| section.name.clone())
                .unwrap_or_else(|| String::from("?"));
            self.emit(
                UnpackEventKind::RebuiltPeImage,
                image.base,
                image.pe.info.size_of_image as u64,
                None,
                format!(
                    "reconstructed PE image at 0x{:x} ({} sections, entry RVA 0x{:x})",
                    image.base,
                    image.pe.sections.len(),
                    entry_rva
                ),
                vec![
                    String::from("MZ header"),
                    format!(
                        "PE offset=0x{:x}",
                        read_u32(&image.header_bytes, 0x3c).unwrap_or(0)
                    ),
                    format!("sections={}", image.pe.sections.len()),
                    format!("entry_rva=0x{entry_rva:x} section={section}"),
                    format!("size_of_image=0x{:x}", image.pe.info.size_of_image),
                ],
                85,
                &format!("pe:{}", image.base),
            );

            if let Some(candidate) = find_oep(&image, &self.events) {
                let key = format!("oep:{}", candidate.address);
                let inserted = self.emit(
                    UnpackEventKind::OepFound,
                    candidate.address,
                    candidate.rva as u64,
                    None,
                    format!(
                        "OEP candidate 0x{:x} (rva 0x{:x}, section {}): {}",
                        candidate.address, candidate.rva, candidate.section, candidate.reason
                    ),
                    vec![
                        format!("image_base=0x{:x}", candidate.image_base),
                        format!("rva=0x{:x}", candidate.rva),
                        format!("section={}", candidate.section),
                        candidate.reason.clone(),
                    ],
                    candidate.confidence,
                    &key,
                );
                if inserted {
                    self.oeps.push(candidate);
                    if self.oeps.len() > MAX_IMAGES {
                        let excess = self.oeps.len() - MAX_IMAGES;
                        self.oeps.drain(0..excess);
                    }
                }
            }
            self.images.push(image);
        }
    }

    fn scan_region_bytes(
        &mut self,
        rows: &[MemoryMapRow],
        modules: &[ModuleInfo],
        memory: &dyn MemorySource,
    ) {
        let mut total: usize = self.bytes.values().map(|bytes| bytes.len()).sum();
        for row in rows.iter().take(MAX_TRACKED_REGIONS) {
            let track = (row.protection.write || row.protection.execute)
                && (row.party != MemoryParty::Image || self.image_at(row.base).is_some());
            if !track {
                continue;
            }
            let len = row.size.min(MAX_REGION_SNAPSHOT_BYTES as u64) as usize;
            if len == 0 {
                continue;
            }
            let Ok(current) = memory.read_exact(row.base, len) else {
                continue;
            };
            if current.len() < len {
                continue;
            }
            let diff = self.bytes.get(&row.base).map(|previous| {
                (
                    count_changed_bytes(previous, &current),
                    first_changed_offset(previous, &current).unwrap_or(0),
                )
            });
            match diff {
                None => {
                    if total + len <= MAX_TOTAL_SNAPSHOT_BYTES {
                        total += len;
                        self.bytes.insert(row.base, current);
                    }
                }
                Some((changed, first_offset)) => {
                    if changed > 0 {
                        self.dirty.insert(row.base);
                        self.bytes.insert(row.base, current);
                        if row.protection.execute {
                            self.dirty.remove(&row.base);
                            let module = module_name_for(modules, row.base);
                            self.emit(
                                UnpackEventKind::WriteThenExecute,
                                row.base.wrapping_add(first_offset as u64),
                                changed as u64,
                                module,
                                format!(
                                    "{} byte(s) changed in executable region 0x{:x} (first at +0x{:x})",
                                    changed, row.base, first_offset
                                ),
                                vec![
                                    format!("changed_bytes={changed}"),
                                    format!("first_offset=0x{first_offset:x}"),
                                    format!("protection={}", protection_code(row.protection)),
                                    String::from("region is currently executable"),
                                ],
                                80,
                                &format!("w2x:{}:{changed}", row.base),
                            );
                        }
                    }
                }
            }
        }
    }

    fn report_dirty_exec(
        &mut self,
        rows: &[MemoryMapRow],
        transitioned: &[MemoryMapRow],
        modules: &[ModuleInfo],
    ) {
        let dirty: Vec<Address> = self.dirty.iter().copied().collect();
        for base in dirty {
            let Some(row) = rows
                .iter()
                .find(|row| base >= row.base && base < row.end() && row.protection.execute)
            else {
                continue;
            };
            let transitioned_row = transitioned
                .iter()
                .any(|candidate| candidate.base == row.base);
            if !transitioned_row && self.image_at(row.base).is_none() {
                continue;
            }
            self.dirty.remove(&base);
            let bytes = self.bytes.get(&base).map(Vec::len).unwrap_or(0);
            let module = module_name_for(modules, row.base);
            self.emit(
                UnpackEventKind::WriteThenExecute,
                row.base,
                bytes as u64,
                module,
                format!(
                    "written region 0x{:x} became executable ({})",
                    row.base,
                    protection_code(row.protection)
                ),
                vec![
                    format!("tracked_bytes=0x{bytes:x}"),
                    format!("new_protection={}", protection_code(row.protection)),
                    String::from("bytes changed while writable before execution"),
                ],
                85,
                &format!("w2x:{}:exec", row.base),
            );
        }
    }

    /// Records a control transfer (for example RIP after a stop) and flags
    /// transfers into private executable memory or a reconstructed image.
    pub fn record_control_transfer(
        &mut self,
        from: Address,
        to: Address,
        rows: &[MemoryMapRow],
        modules: &[ModuleInfo],
    ) -> Option<UnpackEvent> {
        if from == 0 || to == 0 || from == to {
            return None;
        }
        let row = rows
            .iter()
            .find(|row| to >= row.base && to < row.end() && row.protection.execute)?;
        let image = self.images.iter().find(|image| {
            to >= image.base && to < image.base.saturating_add(image.region_size as u64)
        });
        let fresh = row.party != MemoryParty::Image || image.is_some();
        if !fresh {
            return None;
        }
        let module = image
            .map(|image| format!("manual_pe@0x{:x}", image.base))
            .or_else(|| module_name_for(modules, to));
        let mut evidence = vec![
            format!("from=0x{from:x}"),
            format!("to=0x{to:x}"),
            format!("region=0x{:x}..0x{:x}", row.base, row.end()),
            format!("type={}", row.party.type_name()),
            format!("protection={}", protection_code(row.protection)),
        ];
        if let Some(image) = image {
            evidence.push(format!("manual_pe_base=0x{:x}", image.base));
        }
        if self
            .dirty
            .iter()
            .any(|base| *base >= row.base && *base < row.end())
        {
            evidence.push(String::from("region was recently written"));
        }
        let start = self.events.len();
        self.emit(
            UnpackEventKind::ControlTransferToNewCode,
            to,
            0,
            module,
            format!("control transfer 0x{from:x} -> 0x{to:x} into fresh executable code"),
            evidence,
            85,
            &format!("transfer:{to:x}"),
        );
        self.events.get(start).cloned()
    }

    pub fn resolve_image(
        &self,
        base: Address,
        modules: &[ModuleInfo],
        memory: &dyn MemorySource,
    ) -> Option<DetectedImage> {
        if let Some(img) = self.image_at(base) {
            return Some(img.clone());
        }
        let module = modules.iter().find(|m| m.base == base)?;
        read_memory_image(module.base, module.size, memory)
            .or_else(|| read_disk_image_fallback(module.base, module.size, &module.path))
    }

    /// Rebuilds a mapped image from memory using its section table.
    pub fn dump_image(&self, image: &DetectedImage, memory: &dyn MemorySource) -> Result<Vec<u8>> {
        dump_image(image, memory)
    }

    /// Resolves the IAT of a detected image against the loaded modules.
    pub fn reconstruct_imports(
        &self,
        image: &DetectedImage,
        memory: &dyn MemorySource,
        modules: &[ModuleInfo],
    ) -> Vec<ImportSlot> {
        reconstruct_imports(image, memory, modules)
    }

    /// Produces a dump plus a normalized rebuildable PE with an import section.
    pub fn rebuild_image(
        &self,
        image: &DetectedImage,
        memory: &dyn MemorySource,
        modules: &[ModuleInfo],
    ) -> Result<RebuiltImage> {
        rebuild_image(image, memory, modules, &self.events)
    }
}

fn module_name_for(modules: &[ModuleInfo], address: Address) -> Option<String> {
    modules
        .iter()
        .find(|module| address >= module.base && address < module.base.saturating_add(module.size))
        .map(|module| module.name.clone())
}

fn count_changed_bytes(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b.iter())
        .filter(|(left, right)| left != right)
        .count()
}

fn first_changed_offset(a: &[u8], b: &[u8]) -> Option<usize> {
    a.iter()
        .zip(b.iter())
        .position(|(left, right)| left != right)
}

fn read_memory_image(base: Address, size: u64, memory: &dyn MemorySource) -> Option<DetectedImage> {
    let read_len = size.min(MAX_HEADER_READ as u64) as usize;
    let raw = memory.read_exact(base, read_len).ok()?;
    parse_detected_image_headers(base, size, &raw)
}

fn read_disk_image_fallback(base: Address, size: u64, path: &str) -> Option<DetectedImage> {
    let bytes = std::fs::read(path).ok()?;
    let read_len = bytes.len().min(MAX_HEADER_READ);
    parse_detected_image_headers(base, size, &bytes[..read_len])
}

fn parse_detected_image_headers(base: Address, size: u64, raw: &[u8]) -> Option<DetectedImage> {
    if raw.len() < 0x40 || read_u16(raw, 0)? != 0x5A4D {
        return None;
    }
    let pe_offset = read_u32(raw, 0x3c)? as usize;
    if pe_offset.checked_add(24)?.checked_add(2)? > raw.len() {
        return None;
    }
    if read_u32(raw, pe_offset)? != 0x0000_4550 {
        return None;
    }
    let coff = pe_offset + 4;
    let num_sections = read_u16(raw, coff + 2)? as usize;
    if num_sections == 0 || num_sections > 96 {
        return None;
    }
    let size_opt = read_u16(raw, coff + 16)? as usize;
    let opt_offset = coff + 20;
    let header_end = opt_offset
        .checked_add(size_opt)?
        .checked_add(num_sections.checked_mul(40)?)?;
    if header_end > MAX_HEADER_READ || header_end > raw.len() {
        return None;
    }
    let header_bytes = raw[..header_end].to_vec();
    let pe = PeImage::parse(header_bytes.clone()).ok()?;
    let size_of_image = pe.info.size_of_image;
    if size_of_image == 0 || size_of_image as u64 > size.min(MAX_DUMP_BYTES as u64) {
        return None;
    }
    if pe.sections.is_empty() {
        return None;
    }
    for section in &pe.sections {
        let span = section.virtual_size.max(section.raw_size) as u64;
        if section.virtual_address as u64 >= size_of_image as u64
            || span > size_of_image as u64 + 0x1000
        {
            return None;
        }
    }
    Some(DetectedImage {
        base,
        region_size: size,
        header_bytes,
        pe,
    })
}

fn section_for_rva<'a>(image: &'a DetectedImage, rva: u32) -> Option<&'a rdbg_pe::PeSection> {
    image.pe.sections.iter().find(|section| {
        let span = section.virtual_size.max(section.raw_size);
        rva >= section.virtual_address && rva < section.virtual_address.saturating_add(span)
    })
}

fn executable_section_for_rva<'a>(
    image: &'a DetectedImage,
    rva: u32,
) -> Option<&'a rdbg_pe::PeSection> {
    section_for_rva(image, rva).filter(|section| section.protection.execute)
}

/// Chooses the best OEP: a control transfer into the image, then a
/// write-then-execute hit inside it, then the PE entry point if it lands in an
/// executable section.
pub fn find_oep(image: &DetectedImage, events: &[UnpackEvent]) -> Option<OepCandidate> {
    let base = image.base;
    let end = base.saturating_add(image.pe.info.size_of_image as u64);
    let in_image = |address: Address| address >= base && address < end;
    for event in events.iter().rev() {
        if event.kind != UnpackEventKind::ControlTransferToNewCode || !in_image(event.address) {
            continue;
        }
        let rva = (event.address - base) as u32;
        if let Some(section) = executable_section_for_rva(image, rva) {
            return Some(OepCandidate {
                address: event.address,
                rva,
                image_base: base,
                section: section.name.clone(),
                reason: format!(
                    "control transfer into reconstructed image (event #{})",
                    event.id
                ),
                confidence: 88,
            });
        }
    }
    for event in events.iter().rev() {
        if event.kind != UnpackEventKind::WriteThenExecute || !in_image(event.address) {
            continue;
        }
        let rva = (event.address - base) as u32;
        if let Some(section) = executable_section_for_rva(image, rva) {
            return Some(OepCandidate {
                address: event.address,
                rva,
                image_base: base,
                section: section.name.clone(),
                reason: format!("write followed by execution (event #{})", event.id),
                confidence: 80,
            });
        }
    }
    let entry_rva = image.pe.info.entry_point_rva;
    let section = executable_section_for_rva(image, entry_rva)?;
    Some(OepCandidate {
        address: base.wrapping_add(entry_rva as u64),
        rva: entry_rva,
        image_base: base,
        section: section.name.clone(),
        reason: String::from("PE AddressOfEntryPoint lands in an executable section"),
        confidence: 65,
    })
}

fn dump_image(image: &DetectedImage, memory: &dyn MemorySource) -> Result<Vec<u8>> {
    let size_of_image = image.pe.info.size_of_image as usize;
    if size_of_image == 0 || size_of_image > MAX_DUMP_BYTES {
        return Err(RdbgError::Unsupported(format!(
            "image dump size 0x{size_of_image:x} is outside the allowed range"
        )));
    }
    let mut output = vec![0u8; size_of_image];
    let header_len = (image.pe.info.size_of_headers as usize)
        .min(size_of_image)
        .min(image.header_bytes.len());
    output[..header_len].copy_from_slice(&image.header_bytes[..header_len]);
    for section in &image.pe.sections {
        let va = section.virtual_address as usize;
        if va >= size_of_image {
            continue;
        }
        let span = section.virtual_size.max(section.raw_size) as usize;
        let len = span.min(size_of_image - va);
        if len == 0 {
            continue;
        }
        let Ok(bytes) = memory.read_exact(image.base.wrapping_add(va as u64), len) else {
            continue;
        };
        let raw = if section.raw_address == 0 {
            va
        } else {
            section.raw_address as usize
        };
        if raw < output.len() {
            let copy_len = len.min(output.len() - raw);
            output[raw..raw + copy_len].copy_from_slice(&bytes[..copy_len]);
        }
    }
    Ok(output)
}

fn header_layout(header_bytes: &[u8]) -> Option<ImageHeaderLayout> {
    if read_u16(header_bytes, 0)? != 0x5A4D {
        return None;
    }
    let pe_offset = read_u32(header_bytes, 0x3c)? as usize;
    if read_u32(header_bytes, pe_offset)? != 0x0000_4550 {
        return None;
    }
    let coff = pe_offset + 4;
    let optional_size = read_u16(header_bytes, coff + 16)? as usize;
    let opt_offset = coff + 20;
    let magic = read_u16(header_bytes, opt_offset)?;
    let is_64bit = match magic {
        0x20B => true,
        0x10B => false,
        _ => return None,
    };
    let data_dirs_offset = opt_offset + if is_64bit { 112 } else { 96 };
    Some(ImageHeaderLayout {
        pe_offset,
        opt_offset,
        optional_size,
        is_64bit,
        data_dirs_offset,
    })
}

fn read_memory_u32(
    memory: &dyn MemorySource,
    address: Address,
) -> std::result::Result<u32, RdbgError> {
    let mut raw = [0u8; 4];
    memory.read_bytes(address, &mut raw)?;
    Ok(u32::from_le_bytes(raw))
}

fn read_memory_u64(
    memory: &dyn MemorySource,
    address: Address,
) -> std::result::Result<u64, RdbgError> {
    let mut raw = [0u8; 8];
    memory.read_bytes(address, &mut raw)?;
    Ok(u64::from_le_bytes(raw))
}

fn read_c_string(memory: &dyn MemorySource, address: Address, cap: usize) -> Option<String> {
    let mut bytes = Vec::new();
    let mut cursor = address;
    while bytes.len() < cap {
        let mut chunk = [0u8; 32];
        let Ok(read) = memory.read_bytes(cursor, &mut chunk) else {
            break;
        };
        if read == 0 {
            break;
        }
        for byte in &chunk[..read] {
            if *byte == 0 {
                return (!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).to_string());
            }
            bytes.push(*byte);
        }
        cursor = cursor.wrapping_add(read as u64);
    }
    None
}

fn import_directory_rva(image: &DetectedImage) -> Option<u32> {
    let layout = header_layout(&image.header_bytes)?;
    let off = layout.data_dirs_offset + 8;
    read_u32(&image.header_bytes, off).filter(|rva| *rva != 0)
}

fn live_module_symbol(modules: &[ModuleInfo], target: Address) -> (String, Option<String>) {
    for module in modules {
        if target < module.base || target >= module.base.saturating_add(module.size) {
            continue;
        }
        return (module.name.clone(), export_symbol_for(module, target));
    }
    (String::from("?"), None)
}

fn export_symbol_for(module: &ModuleInfo, target: Address) -> Option<String> {
    if module.path.is_empty() {
        return None;
    }
    let bytes = std::fs::read(&module.path).ok()?;
    let pe = PeImage::parse(bytes).ok()?;
    let rva = (target - module.base) as u32;
    pe.exports
        .iter()
        .find(|export| export.rva == rva)
        .map(|export| {
            export
                .name
                .clone()
                .unwrap_or_else(|| format!("#{}", export.ordinal))
        })
}

/// Reconstructs the import table from memory. Each slot records the resolved
/// target (`module!export` when the module file is readable, otherwise
/// `module+0xoffset`) and unresolved slots are kept with a note.
pub fn reconstruct_imports(
    image: &DetectedImage,
    memory: &dyn MemorySource,
    modules: &[ModuleInfo],
) -> Vec<ImportSlot> {
    let mut slots = Vec::new();
    let Some(layout) = header_layout(&image.header_bytes) else {
        return slots;
    };
    let Some(import_rva) = import_directory_rva(image) else {
        return scan_memory_iat_slots(image, memory, modules, layout.is_64bit);
    };
    let ptr_size: u64 = if layout.is_64bit { 8 } else { 4 };
    let base = image.base;
    for module_index in 0..MAX_IMPORT_MODULES {
        let desc = base.wrapping_add(import_rva as u64 + module_index as u64 * 20);
        let oft = match read_memory_u32(memory, desc) {
            Ok(value) => value,
            Err(_) => break,
        };
        let name_rva = read_memory_u32(memory, desc + 12).unwrap_or(0);
        let ft = read_memory_u32(memory, desc + 16).unwrap_or(0);
        if oft == 0 && name_rva == 0 && ft == 0 {
            break;
        }
        let module_name = read_c_string(memory, base.wrapping_add(name_rva as u64), 256)
            .unwrap_or_else(|| String::from("?"));
        let lookup_rva = if oft != 0 { oft } else { ft };
        for index in 0..MAX_IMPORT_FUNCTIONS {
            let thunk_addr = base.wrapping_add(lookup_rva as u64 + ptr_size * index as u64);
            let thunk = if layout.is_64bit {
                match read_memory_u64(memory, thunk_addr) {
                    Ok(value) => value,
                    Err(_) => break,
                }
            } else {
                match read_memory_u32(memory, thunk_addr) {
                    Ok(value) => value as u64,
                    Err(_) => break,
                }
            };
            if thunk == 0 {
                break;
            }
            let iat_rva = ft.wrapping_add((ptr_size * index as u64) as u32);
            let iat_addr = base.wrapping_add(iat_rva as u64);
            let target = if layout.is_64bit {
                read_memory_u64(memory, iat_addr).ok()
            } else {
                read_memory_u32(memory, iat_addr).ok().map(|v| v as u64)
            };
            let ordinal_bit = if layout.is_64bit {
                0x8000_0000_0000_0000u64
            } else {
                0x8000_0000u64
            };
            let (symbol, note) = if thunk & ordinal_bit != 0 {
                let ordinal = (thunk & 0xffff) as u16;
                (format!("#{ordinal}"), String::from("import by ordinal"))
            } else {
                let hint_name = base.wrapping_add((thunk & 0x7fff_ffff) as u64);
                let name =
                    read_c_string(memory, hint_name + 2, 256).unwrap_or_else(|| String::from("?"));
                (name, String::new())
            };
            let (live_module, live_symbol, resolved, resolve_note) = match target {
                Some(target_addr) if target_addr != 0 => {
                    let (live_module, exported) = live_module_symbol(modules, target_addr);
                    if live_module != "?" && exported.is_some() {
                        (
                            live_module.clone(),
                            exported.unwrap_or_else(|| String::from("?")),
                            true,
                            String::new(),
                        )
                    } else if live_module != "?" {
                        (
                            live_module.clone(),
                            String::from("?"),
                            false,
                            format!(
                                "target {target_addr:#x} is module+0x{:x}",
                                target_addr.saturating_sub(
                                    modules
                                        .iter()
                                        .find(|module| module.name == live_module)
                                        .map(|module| module.base)
                                        .unwrap_or(target_addr)
                                )
                            ),
                        )
                    } else {
                        (
                            String::from("?"),
                            String::from("?"),
                            false,
                            String::from("target is outside all loaded modules"),
                        )
                    }
                }
                _ => (
                    String::from("?"),
                    String::from("?"),
                    false,
                    String::from("IAT slot is unreadable or zero"),
                ),
            };
            slots.push(ImportSlot {
                iat_rva,
                iat_address: iat_addr,
                module: if live_module != "?" {
                    live_module
                } else {
                    module_name.clone()
                },
                symbol: if live_symbol != "?" {
                    live_symbol
                } else {
                    symbol
                },
                target,
                resolved,
                note: join_notes(&note, &resolve_note),
            });
            if slots.len() >= MAX_IMPORT_FUNCTIONS {
                break;
            }
        }
        if slots.len() >= MAX_IMPORT_FUNCTIONS {
            break;
        }
    }
    if slots.is_empty() {
        return scan_memory_iat_slots(image, memory, modules, layout.is_64bit);
    }
    slots
}

fn scan_memory_iat_slots(
    image: &DetectedImage,
    memory: &dyn MemorySource,
    modules: &[ModuleInfo],
    is_64bit: bool,
) -> Vec<ImportSlot> {
    let ptr_size: usize = if is_64bit { 8 } else { 4 };
    let arch = if is_64bit {
        rdbg_core::Arch::X64
    } else {
        rdbg_core::Arch::X86
    };
    let image_end = image
        .base
        .saturating_add(image.pe.info.size_of_image as u64);
    let mut best_slots = Vec::new();
    for section in &image.pe.sections {
        let len = (section.virtual_size as usize).min(512 * 1024);
        if len < ptr_size * 2 {
            continue;
        }
        let sec_va = image.base.wrapping_add(section.virtual_address as u64);
        let Ok(bytes) = memory.read_exact(sec_va, len) else {
            continue;
        };
        let mut current_run: Vec<ImportSlot> = Vec::new();
        let mut zeros = 0usize;
        for off in (0..bytes.len().saturating_sub(ptr_size - 1)).step_by(ptr_size) {
            let ptr = if is_64bit {
                u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap_or([0; 8]))
            } else {
                u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap_or([0; 4])) as u64
            };
            if ptr == 0 {
                zeros += 1;
                if zeros > 1 && !current_run.is_empty() {
                    if current_run.len() > best_slots.len() {
                        best_slots = std::mem::take(&mut current_run);
                    }
                    current_run.clear();
                }
                continue;
            }
            zeros = 0;
            let resolved_target = if ptr >= image.base && ptr < image_end {
                follow_iat_trampoline(ptr, image.base, image_end, memory, arch, modules, is_64bit)
            } else {
                Some((ptr, false))
            };
            let Some((target_addr, via_trampoline)) = resolved_target else {
                if current_run.len() > best_slots.len() {
                    best_slots = std::mem::take(&mut current_run);
                }
                current_run.clear();
                continue;
            };
            let (live_module, exported) = live_module_symbol(modules, target_addr);
            if live_module != "?" && exported.is_some() && !is_self_module(modules, image.base, target_addr) {
                let iat_rva = section.virtual_address.wrapping_add(off as u32);
                current_run.push(ImportSlot {
                    iat_rva,
                    iat_address: image.base.wrapping_add(iat_rva as u64),
                    module: live_module,
                    symbol: exported.unwrap_or_else(|| String::from("?")),
                    target: Some(target_addr),
                    resolved: true,
                    note: if via_trampoline {
                        String::from("scanned IAT (via trampoline)")
                    } else {
                        String::from("scanned IAT")
                    },
                });
            } else {
                if current_run.len() > best_slots.len() {
                    best_slots = std::mem::take(&mut current_run);
                }
                current_run.clear();
            }
        }
        if current_run.len() > best_slots.len() {
            best_slots = current_run;
        }
    }
    best_slots.truncate(MAX_IMPORT_FUNCTIONS);
    best_slots
}

fn is_self_module(modules: &[ModuleInfo], base: Address, addr: Address) -> bool {
    modules
        .iter()
        .find(|m| m.base == base)
        .map(|m| addr >= m.base && addr < m.base.saturating_add(m.size))
        .unwrap_or(false)
}

fn follow_iat_trampoline(
    stub_addr: Address,
    image_base: Address,
    image_end: Address,
    memory: &dyn MemorySource,
    arch: rdbg_core::Arch,
    modules: &[ModuleInfo],
    is_64bit: bool,
) -> Option<(Address, bool)> {
    let insns = rdbg_disasm::disassemble_from(memory, arch, stub_addr, 128, 24).ok()?;
    for insn in &insns {
        if let Some(target) = insn.branch_target {
            if (target < image_base || target >= image_end)
                && !is_self_module(modules, image_base, target)
            {
                let (m, exp) = live_module_symbol(modules, target);
                if m != "?" && exp.is_some() {
                    return Some((target, true));
                }
            }
        }
        for mem_ref in &insn.memory_refs {
            let ptr = if is_64bit {
                read_memory_u64(memory, *mem_ref).ok()
            } else {
                read_memory_u32(memory, *mem_ref).ok().map(|v| v as u64)
            };
            if let Some(val) = ptr {
                let (m, exp) = live_module_symbol(modules, val);
                if m != "?" && exp.is_some() && !is_self_module(modules, image_base, val) {
                    return Some((val, true));
                }
            }
        }
    }
    None
}

fn join_notes(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => String::new(),
        (true, false) => b.to_string(),
        (false, true) => a.to_string(),
        (false, false) => format!("{a}; {b}"),
    }
}

fn align_up(value: usize, alignment: usize) -> usize {
    if alignment <= 1 {
        return value;
    }
    value.div_ceil(alignment) * alignment
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    if let Some(slice) = bytes.get_mut(offset..offset + 2) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(slice) = bytes.get_mut(offset..offset + 4) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
    if let Some(slice) = bytes.get_mut(offset..offset + 8) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

fn build_import_section(
    slots: &[ImportSlot],
    new_va: u32,
    ptr_size: usize,
) -> (Vec<u8>, usize, usize) {
    let mut groups: Vec<(String, Vec<&ImportSlot>)> = Vec::new();
    let mut skipped = 0usize;
    for slot in slots {
        let usable = !slot.module.is_empty()
            && slot.module != "?"
            && !slot.symbol.is_empty()
            && slot.symbol != "?"
            && !slot.symbol.starts_with('+');
        if !usable {
            skipped += 1;
            continue;
        }
        if let Some((_, entries)) = groups
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(&slot.module))
        {
            entries.push(slot);
        } else {
            groups.push((slot.module.clone(), vec![slot]));
        }
    }
    if groups.is_empty() {
        return (Vec::new(), 0, skipped);
    }
    let desc_size = (groups.len() + 1) * 20;
    let mut data = vec![0u8; desc_size];
    let mut dll_name_rvas = Vec::with_capacity(groups.len());
    let mut name_rvas: Vec<Vec<Option<u32>>> = Vec::with_capacity(groups.len());

    for (name, entries) in &groups {
        let rva = new_va.wrapping_add(data.len() as u32);
        data.extend_from_slice(name.as_bytes());
        data.push(0);
        dll_name_rvas.push(rva);
        let mut per_entry = Vec::with_capacity(entries.len());
        for slot in entries {
            if let Some(ordinal) = parse_ordinal(&slot.symbol) {
                let _ = ordinal;
                per_entry.push(None);
                continue;
            }
            while data.len() % 2 != 0 {
                data.push(0);
            }
            let hint_name_rva = new_va.wrapping_add(data.len() as u32);
            data.extend_from_slice(&0u16.to_le_bytes());
            data.extend_from_slice(slot.symbol.as_bytes());
            data.push(0);
            per_entry.push(Some(hint_name_rva));
        }
        name_rvas.push(per_entry);
    }

    let thunk_align = ptr_size.max(2);
    while data.len() % thunk_align != 0 {
        data.push(0);
    }
    let mut int_offsets = Vec::with_capacity(groups.len());
    let mut iat_offsets = Vec::with_capacity(groups.len());
    for (_, entries) in &groups {
        int_offsets.push(data.len());
        data.resize(data.len() + (entries.len() + 1) * ptr_size, 0);
        iat_offsets.push(data.len());
        data.resize(data.len() + (entries.len() + 1) * ptr_size, 0);
    }

    let ordinal_flag: u64 = if ptr_size == 8 {
        0x8000_0000_0000_0000
    } else {
        0x8000_0000
    };
    for (group_index, (_, entries)) in groups.iter().enumerate() {
        let desc = group_index * 20;
        let int_rva = new_va.wrapping_add(int_offsets[group_index] as u32);
        let iat_rva = new_va.wrapping_add(iat_offsets[group_index] as u32);
        write_u32(&mut data, desc, int_rva);
        write_u32(&mut data, desc + 12, dll_name_rvas[group_index]);
        write_u32(&mut data, desc + 16, iat_rva);
        for (entry_index, slot) in entries.iter().enumerate() {
            let value = if let Some(ordinal) = parse_ordinal(&slot.symbol) {
                ordinal_flag | ordinal as u64
            } else {
                name_rvas[group_index][entry_index].unwrap_or(0) as u64
            };
            let int_slot = int_offsets[group_index] + entry_index * ptr_size;
            let iat_slot = iat_offsets[group_index] + entry_index * ptr_size;
            if ptr_size == 8 {
                write_u64(&mut data, int_slot, value);
                write_u64(&mut data, iat_slot, value);
            } else {
                write_u32(&mut data, int_slot, value as u32);
                write_u32(&mut data, iat_slot, value as u32);
            }
        }
    }
    (data, desc_size, skipped)
}

fn parse_ordinal(symbol: &str) -> Option<u16> {
    symbol
        .trim()
        .strip_prefix('#')
        .and_then(|value| value.parse::<u16>().ok())
}

/// Builds a normalized PE from a mapped image, fixing raw sizes/offsets, entry
/// point and appending a minimal `.idata` section for rebuilt imports.
pub fn rebuild_image(
    image: &DetectedImage,
    memory: &dyn MemorySource,
    modules: &[ModuleInfo],
    events: &[UnpackEvent],
) -> Result<RebuiltImage> {
    let dump = dump_image(image, memory)?;
    let imports = reconstruct_imports(image, memory, modules);
    let oep = find_oep(image, events);
    let Some(layout) = header_layout(&image.header_bytes) else {
        return Err(RdbgError::Unsupported(String::from(
            "cannot parse PE header layout",
        )));
    };
    let section_align = read_u32(&image.header_bytes, layout.opt_offset + 32)
        .filter(|value| *value >= 0x1000)
        .unwrap_or(0x1000) as usize;
    let file_align = read_u32(&image.header_bytes, layout.opt_offset + 36)
        .filter(|value| *value >= 0x200 && value.is_power_of_two())
        .unwrap_or(0x200) as usize;
    let mut notes = Vec::new();
    let sections = &image.pe.sections;
    let mut max_virtual_end = image.pe.info.size_of_headers;
    for section in sections {
        let end = section
            .virtual_address
            .saturating_add(section.virtual_size.max(section.raw_size));
        max_virtual_end = max_virtual_end.max(end);
    }
    let new_section_va = align_up(max_virtual_end as usize, section_align);
    let (idata, import_desc_size, skipped_imports) = build_import_section(
        &imports,
        new_section_va as u32,
        if layout.is_64bit { 8 } else { 4 },
    );
    let add_import_section = !idata.is_empty();
    if skipped_imports > 0 {
        notes.push(format!(
            "{skipped_imports} unresolved import(s) were not written to .idata"
        ));
    }
    if !add_import_section {
        notes.push(String::from(
            "no reconstructable imports; dump layout is normalized only",
        ));
    }

    let num_sections = sections.len() + usize::from(add_import_section);
    let table_end = layout.opt_offset + layout.optional_size + num_sections * 40;
    let header_size = align_up(table_end, file_align);
    let mut raw_offset = header_size;
    let mut section_plan: Vec<(usize, usize, usize)> = Vec::new();
    for section in sections {
        let va = section.virtual_address as usize;
        let span = section.virtual_size.max(section.raw_size).min(
            image
                .pe
                .info
                .size_of_image
                .saturating_sub(section.virtual_address),
        ) as usize;
        let len = span.min(MAX_DUMP_BYTES);
        let raw = if section.raw_address == 0 {
            va
        } else {
            section.raw_address as usize
        };
        let raw_aligned = align_up(len, file_align);
        section_plan.push((raw, len, raw_offset));
        raw_offset = raw_offset.saturating_add(raw_aligned);
    }
    let idata_raw = if add_import_section {
        let offset = raw_offset;
        raw_offset = raw_offset.saturating_add(align_up(idata.len(), file_align));
        Some(offset)
    } else {
        None
    };
    if raw_offset > MAX_DUMP_BYTES {
        return Err(RdbgError::Unsupported(format!(
            "rebuilt image would exceed the 64 MiB cap (0x{raw_offset:x})"
        )));
    }
    let mut output = vec![0u8; raw_offset];
    let header_copy = header_size.min(dump.len()).min(image.header_bytes.len());
    output[..header_copy].copy_from_slice(&image.header_bytes[..header_copy]);

    let section_table = layout.opt_offset + layout.optional_size;
    for (index, _section) in sections.iter().enumerate() {
        let (old_raw, len, new_raw) = section_plan[index];
        if old_raw < dump.len() && len > 0 {
            let copy_len = len.min(dump.len() - old_raw);
            output[new_raw..new_raw + copy_len].copy_from_slice(&dump[old_raw..old_raw + copy_len]);
        }
        let entry = section_table + index * 40;
        write_u32(&mut output, entry + 16, align_up(len, file_align) as u32);
        write_u32(&mut output, entry + 20, new_raw as u32);
    }
    let mut size_of_image = image.pe.info.size_of_image;
    if let (true, Some(raw)) = (add_import_section, idata_raw) {
        output[raw..raw + idata.len()].copy_from_slice(&idata);
        let entry = section_table + sections.len() * 40;
        let name = b".idata\0\0";
        if let Some(dest) = output.get_mut(entry..entry + 8) {
            dest.copy_from_slice(name);
        }
        write_u32(&mut output, entry + 8, idata.len() as u32);
        write_u32(&mut output, entry + 12, new_section_va as u32);
        write_u32(
            &mut output,
            entry + 16,
            align_up(idata.len(), file_align) as u32,
        );
        write_u32(&mut output, entry + 20, raw as u32);
        write_u32(&mut output, entry + 36, 0xC000_0040);
        let new_size = new_section_va.saturating_add(align_up(idata.len(), section_align));
        size_of_image = size_of_image.max(new_size as u32);
        let import_dir = layout.data_dirs_offset + 8;
        write_u32(&mut output, import_dir, new_section_va as u32);
        write_u32(&mut output, import_dir + 4, import_desc_size as u32);
    }
    write_u16(&mut output, layout.pe_offset + 4 + 2, num_sections as u16);
    write_u32(
        &mut output,
        layout.opt_offset + 16,
        oep.as_ref()
            .map(|c| c.rva)
            .unwrap_or(image.pe.info.entry_point_rva),
    );
    write_u32(&mut output, layout.opt_offset + 56, size_of_image);
    write_u32(&mut output, layout.opt_offset + 60, header_size as u32);
    write_u32(&mut output, layout.opt_offset + 64, 0);

    Ok(RebuiltImage {
        base: image.base,
        size_of_image,
        oep,
        dump,
        imports,
        rebuilt: Some(output),
        notes,
    })
}

/// Writes dump or rebuilt bytes to disk.
pub fn write_dump(path: &Path, bytes: &[u8]) -> std::result::Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

pub fn format_unpack_event(event: &UnpackEvent) -> String {
    let module = event
        .module
        .as_deref()
        .map(|name| format!(" [{name}]"))
        .unwrap_or_default();
    let mut line = format!(
        "#{} {} 0x{:x} size=0x{:x}{} risk={} confidence={} ({}){}",
        event.id,
        event.kind.label(),
        event.address,
        event.size,
        module,
        event.kind.risk(),
        event.confidence,
        event.confidence_label(),
        if event.detail.is_empty() {
            String::new()
        } else {
            format!("  {}", event.detail)
        }
    );
    if !event.evidence.is_empty() {
        line.push_str(&format!("  evidence=[{}]", event.evidence.join("; ")));
    }
    line
}

pub fn format_unpack_events(events: &[UnpackEvent]) -> Vec<String> {
    if events.is_empty() {
        return vec![String::from("(no unpacking events)")];
    }
    events.iter().map(format_unpack_event).collect()
}

pub fn format_unpack_report(assistant: &UnpackAssistant) -> Vec<String> {
    let mut lines = vec![format!(
        "unpack assistant: events={} images={} oep_candidates={}",
        assistant.events.len(),
        assistant.images.len(),
        assistant.oeps.len()
    )];
    for image in &assistant.images {
        lines.push(format!(
            "manual PE at 0x{:x}: {} sections, size_of_image=0x{:x}, entry_rva=0x{:x}",
            image.base,
            image.pe.sections.len(),
            image.pe.info.size_of_image,
            image.pe.info.entry_point_rva
        ));
    }
    for oep in &assistant.oeps {
        lines.push(format!(
            "OEP 0x{:x} image=0x{:x} rva=0x{:x} section={} confidence={} reason={}",
            oep.address, oep.image_base, oep.rva, oep.section, oep.confidence, oep.reason
        ));
    }
    lines.extend(format_unpack_events(&assistant.events));
    lines
}

pub fn format_rebuilt_image(rebuilt: &RebuiltImage) -> Vec<String> {
    let mut lines = vec![format!(
        "image base=0x{:x} size_of_image=0x{:x} dump={} bytes rebuilt={} bytes imports={}",
        rebuilt.base,
        rebuilt.size_of_image,
        rebuilt.dump.len(),
        rebuilt.rebuilt.as_ref().map(Vec::len).unwrap_or(0),
        rebuilt.imports.len()
    )];
    if let Some(oep) = &rebuilt.oep {
        lines.push(format!(
            "OEP 0x{:x} rva=0x{:x} section={} ({})",
            oep.address, oep.rva, oep.section, oep.reason
        ));
    }
    for slot in &rebuilt.imports {
        lines.push(format!(
            "IAT 0x{:x} rva=0x{:x} {}!{} target={} {}{}",
            slot.iat_address,
            slot.iat_rva,
            slot.module,
            slot.symbol,
            slot.target
                .map(|target| format!("0x{target:x}"))
                .unwrap_or_else(|| String::from("?")),
            if slot.resolved {
                "resolved"
            } else {
                "unresolved"
            },
            if slot.note.is_empty() {
                String::new()
            } else {
                format!(" ({})", slot.note)
            }
        ));
    }
    for note in &rebuilt.notes {
        lines.push(format!("note: {note}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct TestMemory {
        regions: RefCell<Vec<(Address, Vec<u8>)>>,
    }

    impl TestMemory {
        fn new() -> Self {
            Self {
                regions: RefCell::new(Vec::new()),
            }
        }

        fn map(&self, base: Address, bytes: Vec<u8>) {
            self.regions.borrow_mut().push((base, bytes));
        }

        fn write(&self, address: Address, data: &[u8]) {
            let mut regions = self.regions.borrow_mut();
            for (base, bytes) in regions.iter_mut() {
                if address >= *base && address < *base + bytes.len() as u64 {
                    let off = (address - *base) as usize;
                    let len = data.len().min(bytes.len() - off);
                    bytes[off..off + len].copy_from_slice(&data[..len]);
                    return;
                }
            }
        }
    }

    impl MemorySource for TestMemory {
        fn read_bytes(&self, address: Address, buf: &mut [u8]) -> Result<usize> {
            let regions = self.regions.borrow();
            for (base, bytes) in regions.iter() {
                if address >= *base && address < *base + bytes.len() as u64 {
                    let off = (address - *base) as usize;
                    let len = buf.len().min(bytes.len() - off);
                    buf[..len].copy_from_slice(&bytes[off..off + len]);
                    return Ok(len);
                }
            }
            Err(RdbgError::InvalidAddress(address))
        }

        fn regions(&self) -> Result<Vec<rdbg_core::MemoryRegion>> {
            Ok(Vec::new())
        }
    }

    fn prot(read: bool, write: bool, execute: bool) -> MemoryProtection {
        MemoryProtection {
            read,
            write,
            execute,
            guard: false,
        }
    }

    fn row(
        base: Address,
        size: u64,
        party: MemoryParty,
        protection: MemoryProtection,
    ) -> MemoryMapRow {
        MemoryMapRow {
            base,
            size,
            party,
            info: String::new(),
            protection,
            allocation_protection: protection,
            flags: Vec::new(),
        }
    }

    /// Builds a minimal mapped PE64 with `.text` at RVA 0x1000 and `.rdata`
    /// at RVA 0x2000 (imports + IAT). Raw addresses equal virtual addresses.
    fn mapped_pe64() -> Vec<u8> {
        let mut image = vec![0u8; 0x3000];
        image[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
        let pe_off = 0x80usize;
        image[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        image[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        let coff = pe_off + 4;
        image[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        image[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
        image[coff + 16..coff + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        image[coff + 18..coff + 20].copy_from_slice(&0x22u16.to_le_bytes());
        let opt = coff + 20;
        image[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        image[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        image[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        image[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        image[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
        image[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
        image[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
        image[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let dd = opt + 112;
        image[dd + 8..dd + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        image[dd + 12..dd + 16].copy_from_slice(&40u32.to_le_bytes());
        let sec = opt + 0xF0;
        let sections: [(&[u8; 8], u32, u32, u32, u32); 2] = [
            (b".text\0\0\0", 0x100, 0x1000, 0x1000, 0x6000_0020),
            (b".rdata\0\0", 0x200, 0x2000, 0x2000, 0x4000_0040),
        ];
        for (index, (name, size, va, raw, chars)) in sections.iter().enumerate() {
            let entry = sec + index * 40;
            image[entry..entry + 8].copy_from_slice(*name);
            image[entry + 8..entry + 12].copy_from_slice(&size.to_le_bytes());
            image[entry + 12..entry + 16].copy_from_slice(&va.to_le_bytes());
            image[entry + 16..entry + 20].copy_from_slice(&size.to_le_bytes());
            image[entry + 20..entry + 24].copy_from_slice(&raw.to_le_bytes());
            image[entry + 36..entry + 40].copy_from_slice(&chars.to_le_bytes());
        }
        // .text: ret
        image[0x1000] = 0xC3;
        // import descriptor at 0x2000: OFT=0x2060, name=0x2040, FT=0x2080
        image[0x2000..0x2004].copy_from_slice(&0x2060u32.to_le_bytes());
        image[0x200c..0x2010].copy_from_slice(&0x2040u32.to_le_bytes());
        image[0x2010..0x2014].copy_from_slice(&0x2080u32.to_le_bytes());
        image[0x2040..0x204d].copy_from_slice(b"KERNEL32.dll\0");
        image[0x2060..0x2068].copy_from_slice(&0x20a0u64.to_le_bytes());
        image[0x20a0..0x20a2].copy_from_slice(&0u16.to_le_bytes());
        image[0x20a2..0x20ac].copy_from_slice(b"HeapAlloc\0");
        image
    }

    fn modules() -> Vec<ModuleInfo> {
        vec![ModuleInfo {
            name: String::from("KERNEL32.dll"),
            path: String::new(),
            base: 0x7FF0_0000,
            size: 0x1_0000,
            entry_point: 0x7FF0_1000,
        }]
    }

    #[test]
    fn detects_protection_change_write_then_exec_and_oep() {
        let mem = TestMemory::new();
        mem.map(0x1_4000_0000, mapped_pe64());
        let mut rows = vec![row(
            0x1_4000_0000,
            0x3000,
            MemoryParty::Private,
            prot(true, true, false),
        )];
        let mut assistant = UnpackAssistant::new();
        let first = assistant.observe(&rows, &modules(), &mem);
        assert!(first
            .iter()
            .any(|event| event.kind == UnpackEventKind::RebuiltPeImage));
        assert!(first
            .iter()
            .any(|event| event.kind == UnpackEventKind::OepFound));
        assert!(assistant.dump_image(&assistant.images()[0], &mem).is_ok());

        mem.write(0x1_4000_1000, &[0x90, 0xC3]);
        rows[0].protection = prot(true, false, true);
        let second = assistant.observe(&rows, &modules(), &mem);
        assert!(second
            .iter()
            .any(|event| event.kind == UnpackEventKind::ProtectionChange));
        assert!(second
            .iter()
            .any(|event| event.kind == UnpackEventKind::WriteThenExecute));
        assert_eq!(assistant.images().len(), 1);
    }

    #[test]
    fn detects_new_exec_region_and_deduplicates() {
        let mem = TestMemory::new();
        mem.map(0x5000, vec![0x90; 0x100]);
        let mut assistant = UnpackAssistant::new();
        let empty: Vec<MemoryMapRow> = Vec::new();
        assistant.observe(&empty, &[], &mem);
        let rows = vec![row(
            0x5000,
            0x100,
            MemoryParty::Private,
            prot(true, false, true),
        )];
        let events = assistant.observe(&rows, &[], &mem);
        assert_eq!(
            events
                .iter()
                .filter(|event| event.kind == UnpackEventKind::NewExecutableRegion)
                .count(),
            1
        );
        let again = assistant.observe(&rows, &[], &mem);
        assert!(again.is_empty());
    }

    #[test]
    fn detects_control_transfer_into_private_exec_code() {
        let mem = TestMemory::new();
        mem.map(0x5000, vec![0x90; 0x100]);
        let rows = vec![row(
            0x5000,
            0x100,
            MemoryParty::Private,
            prot(true, false, true),
        )];
        let mut assistant = UnpackAssistant::new();
        assistant.observe(&rows, &[], &mem);
        let event = assistant
            .record_control_transfer(0x401000, 0x5000, &rows, &[])
            .expect("transfer event");
        assert_eq!(event.kind, UnpackEventKind::ControlTransferToNewCode);
        assert!(event.evidence.iter().any(|line| line.contains("0x401000")));
        assert!(assistant
            .record_control_transfer(0x401000, 0x5000, &rows, &[])
            .is_none());
    }

    #[test]
    fn reconstructs_imports_dump_and_rebuilt_pe() {
        let mem = TestMemory::new();
        let base = 0x1_4000_0000;
        let mut image_bytes = mapped_pe64();
        let _iat = base + 0x2080;
        let target = 0x7FF0_1000u64;
        image_bytes[0x2080..0x2088].copy_from_slice(&target.to_le_bytes());
        // Also patch the in-memory INT so the name remains HeapAlloc.
        mem.map(base, image_bytes);
        let modules = modules();
        let rows = vec![row(
            base,
            0x3000,
            MemoryParty::Private,
            prot(true, false, true),
        )];
        let mut assistant = UnpackAssistant::new();
        assistant.observe(&rows, &modules, &mem);
        let image = assistant.images().first().expect("image").clone();
        let imports = assistant.reconstruct_imports(&image, &mem, &modules);
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].module, "KERNEL32.dll");
        assert_eq!(imports[0].symbol, "HeapAlloc");
        assert_eq!(imports[0].target, Some(target));
        assert!(!imports[0].resolved, "no module file -> offset resolution");
        let dump = assistant.dump_image(&image, &mem).expect("dump");
        assert_eq!(&dump[0x1000..0x1001], &[0xC3]);
        assert_eq!(&dump[0x2080..0x2088], &target.to_le_bytes());
        let rebuilt = assistant
            .rebuild_image(&image, &mem, &modules)
            .expect("rebuild");
        let rebuilt_bytes = rebuilt.rebuilt.as_ref().expect("rebuilt bytes");
        let parsed = PeImage::parse(rebuilt_bytes.clone()).expect("rebuilt PE parses");
        assert!(parsed
            .sections
            .iter()
            .any(|section| section.name == ".idata"));
        assert_eq!(parsed.info.entry_point_rva, 0x1000);
    }

    #[test]
    fn formats_report_and_events() {
        let mem = TestMemory::new();
        mem.map(0x1_4000_0000, mapped_pe64());
        let rows = vec![row(
            0x1_4000_0000,
            0x3000,
            MemoryParty::Private,
            prot(true, false, true),
        )];
        let mut assistant = UnpackAssistant::new();
        assistant.observe(&rows, &modules(), &mem);
        let report = format_unpack_report(&assistant);
        assert!(report[0].contains("unpack assistant"));
        assert!(report
            .iter()
            .any(|line| line.contains("MANUAL") || line.contains("REBUILT_PE_IMAGE")));
        let rebuilt = assistant
            .rebuild_image(&assistant.images()[0], &mem, &modules())
            .expect("rebuilt");
        assert!(format_rebuilt_image(&rebuilt)[0].contains("imports=1"));
    }
}

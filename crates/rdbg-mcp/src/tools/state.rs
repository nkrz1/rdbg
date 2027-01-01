use super::*;

const MAX_NOTIFICATIONS: usize = 6;
const NOTIFICATION_TTL_MS: u64 = 4500;

#[derive(Debug, Clone)]
pub struct Notification {
    pub id: u64,
    pub message: String,
    pub level: String,
    pub created_ms: u64,
    pub expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FontConfig {
    pub ui_family: String,
    pub mono_family: String,
    pub ui_size: f32,
    pub mono_size: f32,
}

impl Default for FontConfig {
    fn default() -> Self {
        Self {
            ui_family: String::from("Default"),
            mono_family: String::from("Default"),
            ui_size: 14.0,
            mono_size: 13.0,
        }
    }
}

impl FontConfig {
    pub fn summary(&self) -> String {
        format!(
            "ui_family={} mono_family={} ui_size={} mono_size={}",
            self.ui_family, self.mono_family, self.ui_size, self.mono_size
        )
    }

    pub fn set_from(
        &mut self,
        ui_family: Option<&str>,
        mono_family: Option<&str>,
        ui_size: Option<f32>,
        mono_size: Option<f32>,
    ) -> std::result::Result<(), String> {
        let mut next = self.clone();
        if let Some(family) = ui_family {
            next.ui_family = normalize_font_family(family, "ui_family")?;
        }
        if let Some(family) = mono_family {
            next.mono_family = normalize_font_family(family, "mono_family")?;
        }
        if let Some(size) = ui_size {
            next.ui_size = normalize_font_size(size, "ui_size")?;
        }
        if let Some(size) = mono_size {
            next.mono_size = normalize_font_size(size, "mono_size")?;
        }
        *self = next;
        Ok(())
    }
}

fn normalize_font_family(text: &str, key: &str) -> std::result::Result<String, String> {
    let text = text.trim();
    let valid = !text.is_empty()
        && text.len() <= 64
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-' || c == '_');
    if !valid {
        return Err(format!("invalid font family for {key}: {text}"));
    }
    if text.eq_ignore_ascii_case("default") {
        Ok(String::from("Default"))
    } else {
        Ok(text.to_string())
    }
}

fn normalize_font_size(size: f32, key: &str) -> std::result::Result<f32, String> {
    if !(8.0..=32.0).contains(&size) {
        return Err(format!("{key} must be between 8 and 32"));
    }
    Ok(size.round())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutConfig {
    pub bindings: BTreeMap<String, String>,
}

impl Default for ShortcutConfig {
    fn default() -> Self {
        Self {
            bindings: rdbg_core::default_shortcut_bindings(),
        }
    }
}

impl ShortcutConfig {
    pub fn summary(&self) -> String {
        rdbg_core::SHORTCUT_ACTIONS
            .iter()
            .map(|action| {
                let spec = self
                    .bindings
                    .get(action.id)
                    .map(String::as_str)
                    .unwrap_or(action.default_binding);
                format!("{}={spec}", action.id)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn set_binding(
        &mut self,
        action_id: &str,
        spec: &str,
    ) -> std::result::Result<(), String> {
        let action = rdbg_core::SHORTCUT_ACTIONS
            .iter()
            .find(|action| action.id == action_id.trim())
            .ok_or_else(|| format!("unknown shortcut action: {action_id}"))?;
        let normalized = rdbg_core::normalize_shortcut_spec(spec)?;
        self.bindings.insert(action.id.to_string(), normalized);
        Ok(())
    }

    pub fn reset(&mut self) {
        self.bindings = rdbg_core::default_shortcut_bindings();
    }
}

#[derive(Default)]
pub struct McpEngineState {
    pub pe: Option<PeImage>,
    pub pe_path: Option<String>,
    pub session: Option<DebugSession>,
    pub activity: ActivityFeed,
    pub applied_guards: Vec<AppliedGuard>,
    pub threat_patches: Vec<AppliedThreatPatch>,
    pub pdb_symbols: Vec<rdbg_decompiler::pdb::PdbSymbol>,
    pub pdb_loaded: Option<String>,
    pub annotations: TargetAnnotations,
    pub annotations_target: Option<String>,
    pub notifications: Vec<Notification>,
    pub next_notification_id: u64,
    pub fonts: FontConfig,
    pub fonts_revision: u64,
    pub bookmarks: rdbg_core::Bookmarks,
    pub bookmarks_target: Option<String>,
    pub shortcuts: ShortcutConfig,
    pub shortcuts_revision: u64,
    pub project: Option<rdbg_core::project::Project>,
    pub project_path: Option<String>,
    pub project_autosave: bool,
    pub emulation: Option<rdbg_emu::EmulationResult>,
    pub emulation_error: Option<String>,
    pub emulation_state: Option<rdbg_emu::EmulationState>,
}

impl McpEngineState {
    pub fn push_notification(&mut self, message: impl Into<String>, level: &str) {
        let now = crate::activity::now_epoch_ms();
        self.notifications.retain(|n| n.expires_ms > now);
        self.next_notification_id = self.next_notification_id.saturating_add(1);
        self.notifications.push(Notification {
            id: self.next_notification_id,
            message: message.into(),
            level: level.to_ascii_lowercase(),
            created_ms: now,
            expires_ms: now.saturating_add(NOTIFICATION_TTL_MS),
        });
        if self.notifications.len() > MAX_NOTIFICATIONS {
            let excess = self.notifications.len() - MAX_NOTIFICATIONS;
            self.notifications.drain(0..excess);
        }
    }

    pub fn clear_notifications(&mut self) {
        self.notifications.clear();
    }

    pub fn expire_notifications(&mut self) {
        let now = crate::activity::now_epoch_ms();
        self.notifications.retain(|n| n.expires_ms > now);
    }

    pub fn sync_annotations(&mut self) {
        let target = self
            .session
            .as_ref()
            .and_then(|sess| sess.executable_path().map(str::to_string))
            .or_else(|| self.pe_path.clone());
        if self.annotations_target == target {
            return;
        }
        self.annotations_target = target.clone();
        self.annotations = target
            .map(|path| TargetAnnotations::load(&path))
            .unwrap_or_default();
    }

    pub fn save_annotations(&self) -> std::result::Result<(), String> {
        let Some(target) = self.annotations_target.as_deref() else {
            return Err(String::from("no PE target loaded"));
        };
        self.annotations
            .save(target)
            .map_err(|e| format!("annotations save failed: {e}"))
    }

    pub fn sync_bookmarks(&mut self) {
        let target = self
            .session
            .as_ref()
            .and_then(|sess| sess.executable_path().map(str::to_string))
            .or_else(|| self.pe_path.clone());
        if self.bookmarks_target == target {
            return;
        }
        self.bookmarks_target = target.clone();
        self.bookmarks = target
            .map(|path| rdbg_core::Bookmarks::load(&path))
            .unwrap_or_default();
    }

    pub fn save_bookmarks(&self) -> std::result::Result<(), String> {
        let Some(target) = self.bookmarks_target.as_deref() else {
            return Err(String::from("no PE target loaded"));
        };
        self.bookmarks
            .save(target)
            .map_err(|e| format!("bookmarks save failed: {e}"))
    }
}

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub address: Address,
    pub name: String,
    pub size: u64,
    pub kind: &'static str,
}

pub fn discover_pe_functions(pe: &PeImage) -> Vec<FunctionInfo> {
    let mut discovered: BTreeMap<Address, (String, &'static str)> = BTreeMap::new();
    let mut exec_ranges: Vec<(Address, Address)> = Vec::new();
    let base = pe.info.image_base;
    let entry = base + pe.info.entry_point_rva as u64;
    discovered.insert(entry, (format!("entry_0x{entry:x}"), "entry"));
    for exp in &pe.exports {
        let addr = base + exp.rva as u64;
        let name = exp
            .name
            .clone()
            .unwrap_or_else(|| format!("sub_{addr:x}"));
        discovered.insert(addr, (name, "export"));
    }
    for sec in &pe.sections {
        if sec.protection.execute {
            let start = base + sec.virtual_address as u64;
            let end = start + sec.virtual_size.max(sec.raw_size) as u64;
            exec_ranges.push((start, end));
        }
    }
    for rf in &pe.runtime_functions {
        if rf.begin_rva == 0 || rf.end_rva <= rf.begin_rva {
            continue;
        }
        let addr = base + rf.begin_rva as u64;
        if exec_ranges
            .iter()
            .any(|(start, end)| addr >= *start && addr < *end)
        {
            discovered
                .entry(addr)
                .or_insert((format!("sub_{addr:x}"), "pdata"));
        }
    }
    let arch = pe.info.arch;
    for sec in &pe.sections {
        if !sec.protection.execute || sec.raw_size == 0 {
            continue;
        }
        let va = base + sec.virtual_address as u64;
        let len = (sec.raw_size as usize).min(2_000_000);
        let Ok(insns) = disassemble_from(pe, arch, va, len, 200_000) else {
            continue;
        };
        for insn in insns {
            if insn.flow != InsnFlow::Call {
                continue;
            }
            let Some(target) = insn.branch_target else {
                continue;
            };
            if exec_ranges
                .iter()
                .any(|(start, end)| target >= *start && target < *end)
            {
                discovered
                    .entry(target)
                    .or_insert((format!("sub_{target:x}"), "call"));
            }
        }
    }
    let addrs: Vec<Address> = discovered.keys().copied().collect();
    let mut entries = Vec::with_capacity(addrs.len());
    for (i, addr) in addrs.iter().enumerate() {
        let (name, kind) = discovered[addr].clone();
        let end = addrs
            .get(i + 1)
            .copied()
            .or_else(|| {
                exec_ranges
                    .iter()
                    .find(|(start, finish)| *addr >= *start && *addr < *finish)
                    .map(|(_, finish)| *finish)
            })
            .unwrap_or(*addr);
        entries.push(FunctionInfo {
            address: *addr,
            name,
            size: end.saturating_sub(*addr),
            kind,
        });
    }
    entries
}

pub fn resolve_function_name(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
    addr: Address,
) -> Option<String> {
    let rva = address_to_rva(pe, modules, pe_path, addr)?;
    pe.exports
        .iter()
        .find(|e| e.rva as u64 == rva && e.forwarder.is_none())
        .and_then(|e| e.name.clone())
}

pub fn pe_static_address(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
    addr: Address,
) -> Option<Address> {
    address_to_rva(pe, modules, pe_path, addr).map(|rva| pe.info.image_base + rva)
}

pub(crate) fn main_module<'a>(modules: &'a [ModuleInfo], pe_path: Option<&str>) -> Option<&'a ModuleInfo> {
    let name = pe_path.and_then(|p| p.rsplit(['\\', '/']).next())?;
    modules.iter().find(|m| m.name.eq_ignore_ascii_case(name))
}

pub(crate) fn image_span(pe: &PeImage) -> u64 {
    pe.sections
        .iter()
        .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
        .max()
        .unwrap_or(0)
}

pub fn address_translation(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
) -> Option<(Address, Address, u64)> {
    let module = main_module(modules, pe_path)?;
    Some((pe.info.image_base, module.base, image_span(pe)))
}

pub fn apply_address_translation(
    translation: Option<(Address, Address, u64)>,
    addr: Address,
) -> Address {
    let Some((pe_base, module_base, span)) = translation else {
        return addr;
    };
    if addr >= pe_base && addr < pe_base.saturating_add(span) {
        module_base + (addr - pe_base)
    } else {
        addr
    }
}

pub(crate) fn state_address_translation(state: &McpEngineState) -> Option<(Address, Address, u64)> {
    let pe = state.pe.as_ref()?;
    let modules = state
        .session
        .as_ref()
        .map(|s| s.modules.as_slice())
        .unwrap_or(&[]);
    address_translation(pe, modules, state.pe_path.as_deref())
}

pub(crate) fn address_to_rva(
    pe: &PeImage,
    modules: &[ModuleInfo],
    pe_path: Option<&str>,
    addr: Address,
) -> Option<u64> {
    let pe_name = pe_path.and_then(|p| p.rsplit(['\\', '/']).next());
    if let Some(module) = pe_name.and_then(|name| {
        modules.iter().find(|m| {
            m.name.eq_ignore_ascii_case(name)
                && addr >= m.base
                && addr < m.base.saturating_add(m.size)
        })
    }) {
        return Some(addr - module.base);
    }
    let rva = addr.checked_sub(pe.info.image_base)?;
    (rva < image_span(pe)).then_some(rva)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rdbg_pe::PeExport;

    fn build_minimal_pe64() -> PeImage {
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        buf[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        let opt = 0x98;
        buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x14000_0000u64.to_le_bytes());
        buf[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
        buf[opt + 70..opt + 72].copy_from_slice(&0x0140u16.to_le_bytes());
        buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 0xF0;
        buf[sec..sec + 5].copy_from_slice(b".text");
        buf[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        buf[0x200..0x205].copy_from_slice(&[0xE8, 0x05, 0x00, 0x00, 0x00]);
        buf[0x20A] = 0xC3;
        PeImage::parse(buf).expect("valid PE64")
    }

    fn sample_module() -> ModuleInfo {
        ModuleInfo {
            name: "sample.exe".into(),
            path: r"C:\tmp\sample.exe".into(),
            base: 0x7FF6_0000_0000,
            size: 0x2000,
            entry_point: 0x7FF6_0000_1000,
        }
    }

    #[test]
    fn apply_translation_without_mapping_returns_address() {
        assert_eq!(apply_address_translation(None, 0x1234), 0x1234);
    }

    #[test]
    fn apply_translation_maps_address_inside_span() {
        let translation = Some((0x14000_0000, 0x7FF6_0000_0000, 0x2000));
        assert_eq!(
            apply_address_translation(translation, 0x14000_1010),
            0x7FF6_0000_1010
        );
    }

    #[test]
    fn apply_translation_keeps_address_outside_span() {
        let translation = Some((0x14000_0000, 0x7FF6_0000_0000, 0x2000));
        assert_eq!(apply_address_translation(translation, 0x14000_2000), 0x14000_2000);
        assert_eq!(apply_address_translation(translation, 0x13FFF_FFFF), 0x13FFF_FFFF);
    }

    #[test]
    fn address_translation_matches_module_name_case_insensitively() {
        let pe = build_minimal_pe64();
        let module = sample_module();
        let translation = address_translation(&pe, &[module.clone()], Some(r"C:\dir\SAMPLE.EXE"));
        assert_eq!(translation, Some((pe.info.image_base, module.base, 0x1200)));
    }

    #[test]
    fn address_translation_without_matching_module_is_none() {
        let pe = build_minimal_pe64();
        let module = sample_module();
        assert!(address_translation(&pe, &[module], Some(r"C:\dir\other.exe")).is_none());
        assert!(address_translation(&pe, &[], Some(r"C:\dir\sample.exe")).is_none());
    }

    #[test]
    fn image_span_uses_furthest_section_end() {
        let pe = build_minimal_pe64();
        assert_eq!(image_span(&pe), 0x1200);
        let mut empty = pe;
        empty.sections.clear();
        assert_eq!(image_span(&empty), 0);
    }

    #[test]
    fn pe_static_address_maps_live_module_address() {
        let pe = build_minimal_pe64();
        let module = sample_module();
        let live = module.base + 0x1010;
        assert_eq!(
            pe_static_address(&pe, &[module.clone()], Some(r"C:\tmp\sample.exe"), live),
            Some(pe.info.image_base + 0x1010)
        );
    }

    #[test]
    fn pe_static_address_accepts_static_address_without_module() {
        let pe = build_minimal_pe64();
        assert_eq!(
            pe_static_address(&pe, &[], None, pe.info.image_base + 0x1010),
            Some(pe.info.image_base + 0x1010)
        );
        assert_eq!(pe_static_address(&pe, &[], None, pe.info.image_base + 0x5000), None);
    }

    #[test]
    fn resolve_function_name_finds_export() {
        let mut pe = build_minimal_pe64();
        pe.exports.push(PeExport {
            name: Some("called_fn".into()),
            ordinal: 1,
            rva: 0x1010,
            forwarder: None,
        });
        let module = sample_module();
        assert_eq!(
            resolve_function_name(&pe, &[], None, pe.info.image_base + 0x1010),
            Some("called_fn".into())
        );
        assert_eq!(
            resolve_function_name(&pe, &[module.clone()], Some(r"C:\tmp\sample.exe"), module.base + 0x1010),
            Some("called_fn".into())
        );
        assert_eq!(resolve_function_name(&pe, &[], None, pe.info.image_base + 0x1000), None);
    }

    #[test]
    fn resolve_function_name_ignores_forwarded_export() {
        let mut pe = build_minimal_pe64();
        pe.exports.push(PeExport {
            name: Some("fwd".into()),
            ordinal: 1,
            rva: 0x1010,
            forwarder: Some("other.fn".into()),
        });
        assert_eq!(
            resolve_function_name(&pe, &[], None, pe.info.image_base + 0x1010),
            None
        );
    }

    #[test]
    fn discover_functions_lists_entry_export_and_call_target() {
        let mut pe = build_minimal_pe64();
        pe.exports.push(PeExport {
            name: Some("exported".into()),
            ordinal: 1,
            rva: 0x1010,
            forwarder: None,
        });
        let funcs = discover_pe_functions(&pe);
        let addrs: Vec<Address> = funcs.iter().map(|f| f.address).collect();
        let base = pe.info.image_base;
        assert_eq!(addrs, vec![base + 0x1000, base + 0x100A, base + 0x1010]);
        assert_eq!(funcs[0].kind, "entry");
        assert_eq!(funcs[1].kind, "call");
        assert_eq!(funcs[1].name, format!("sub_{:x}", base + 0x100A));
        assert_eq!(funcs[2].kind, "export");
        assert_eq!(funcs[2].name, "exported");
    }

    #[test]
    fn discover_functions_computes_sizes_from_next_symbol() {
        let pe = build_minimal_pe64();
        let funcs = discover_pe_functions(&pe);
        assert_eq!(funcs.len(), 2);
        assert_eq!(funcs[0].size, 0x0A);
        assert_eq!(funcs[1].size, 0x1200 - 0x100A);
    }
}

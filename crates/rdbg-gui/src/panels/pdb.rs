use super::*;

pub(crate) fn pdb_prompt_for(pe_path: &str, declared: &str) -> Option<PdbPrompt> {
    let declared_path = std::path::Path::new(declared);
    let display_name = declared_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(declared)
        .to_string();
    let candidate = if declared_path.is_absolute() && declared_path.is_file() {
        declared_path.to_path_buf()
    } else {
        let dir = std::path::Path::new(pe_path).parent()?;
        dir.join(declared_path.file_name()?)
    };
    if !candidate.is_file() {
        return None;
    }
    Some(PdbPrompt {
        display_name,
        pdb_path: candidate.to_string_lossy().to_string(),
        load_types: true,
        load_names: true,
    })
}

pub(crate) struct PdbDownloadRequest {
    pub display_name: String,
    pub guid: String,
    pub age: u32,
}

pub(crate) fn pdb_download_for(pe: &rdbg_pe::PeImage, pe_path: &str) -> Option<PdbDownloadRequest> {
    let declared = pe.info.pdb_path.as_deref()?;
    if pdb_prompt_for(pe_path, declared).is_some() {
        return None;
    }
    let guid = pe.info.pdb_guid.clone()?;
    let age = pe.info.pdb_age?;
    let display_name = std::path::Path::new(declared)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(declared)
        .to_string();
    Some(PdbDownloadRequest {
        display_name,
        guid,
        age,
    })
}

pub(crate) fn start_pdb_download(state: &mut GuiState, request: PdbDownloadRequest) {
    let (image_base, section_rvas) = pdb_image_layout(state);
    let (tx, rx) = std::sync::mpsc::channel();
    state.pdb_rx = Some(rx);
    state.pdb_loading = true;
    state.pdb_request_types = true;
    state.pdb_request_names = true;
    state.pdb_loaded_name = Some(request.display_name.clone());
    state.pdb_symbols.clear();
    state.pdb_types.clear();
    push_log(
        state,
        format!(
            "Downloading PDB {} from Microsoft symbol server...",
            request.display_name
        ),
    );
    std::thread::spawn(move || {
        let result = rdbg_win32::symbol_server::download_pdb(
            &request.display_name,
            &request.guid,
            request.age,
        )
        .and_then(|path| {
            let path = path.to_string_lossy().to_string();
            rdbg_decompiler::pdb::load_pdb_info(&path, image_base, &section_rvas)
        })
        .map_err(|e| e.to_string());
        let _ = tx.send(result);
    });
}

pub fn poll_pdb_load(state: &mut GuiState) {
    let Some(rx) = &state.pdb_rx else {
        return;
    };
    let result = match rx.try_recv() {
        Ok(result) => result,
        Err(TryRecvError::Empty) => return,
        Err(TryRecvError::Disconnected) => Err("PDB loader stopped".to_string()),
    };
    state.pdb_rx = None;
    state.pdb_loading = false;
    match result {
        Ok(info) => {
            let names = if state.pdb_request_names {
                let count = info.symbols.len();
                state.pdb_symbols = info.symbols;
                state.functions_loaded = false;
                count
            } else {
                0
            };
            let types = if state.pdb_request_types {
                let count = info.types.len();
                state.pdb_types = info.types;
                count
            } else {
                0
            };
            push_log(
                state,
                format!("PDB loaded: {names} names, {types} types"),
            );
        }
        Err(e) => {
            state.pdb_loaded_name = None;
            push_log(state, format!("PDB load failed: {e}"));
        }
    }
}

pub(crate) fn pdb_image_layout(state: &GuiState) -> (u64, Vec<u32>) {
    let mcp = mcp_arc(state);
    let guard = lock_mcp(&mcp);
    match guard.pe.as_ref() {
        Some(pe) => (
            pe.info.image_base,
            pe.sections.iter().map(|s| s.virtual_address).collect(),
        ),
        None => (0, Vec::new()),
    }
}

pub(crate) fn start_pdb_load(state: &mut GuiState, prompt: PdbPrompt) {
    if !prompt.load_types && !prompt.load_names {
        push_log(state, "PDB skipped: nothing selected".into());
        return;
    }
    let (image_base, section_rvas) = pdb_image_layout(state);
    let (tx, rx) = std::sync::mpsc::channel();
    state.pdb_rx = Some(rx);
    state.pdb_loading = true;
    state.pdb_request_types = prompt.load_types;
    state.pdb_request_names = prompt.load_names;
    state.pdb_loaded_name = Some(prompt.display_name.clone());
    state.pdb_symbols.clear();
    state.pdb_types.clear();
    let pdb_path = prompt.pdb_path.clone();
    std::thread::spawn(move || {
        let result = rdbg_decompiler::pdb::load_pdb_info(&pdb_path, image_base, &section_rvas)
            .map_err(|e| e.to_string());
        let _ = tx.send(result);
    });
    push_log(state, format!("Loading PDB {}...", prompt.display_name));
}

pub fn render_pdb_dialog(ctx: &egui::Context, state: &mut GuiState) {
    let Some(mut prompt) = state.pdb_prompt.take() else {
        return;
    };
    let mut accept = false;
    let mut decline = false;
    egui::Window::new("Load PDB file")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.set_min_width(330.0);
            ui.label("The input file was linked with debug information stored here:");
            ui.label(egui::RichText::new(&prompt.display_name).strong().monospace());
            ui.add_space(6.0);
            ui.label("Load the names and types from this PDB file?");
            ui.add_space(8.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.checkbox(&mut prompt.load_types, "Load types");
                ui.checkbox(&mut prompt.load_names, "Load names");
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add_sized([90.0, 28.0], egui::Button::new("Yes"))
                    .clicked()
                {
                    accept = true;
                }
                if ui
                    .add_sized([90.0, 28.0], egui::Button::new("No"))
                    .clicked()
                {
                    decline = true;
                }
            });
        });
    if accept {
        start_pdb_load(state, prompt);
    } else if decline {
        push_log(state, format!("PDB load declined: {}", prompt.display_name));
    } else {
        state.pdb_prompt = Some(prompt);
    }
}



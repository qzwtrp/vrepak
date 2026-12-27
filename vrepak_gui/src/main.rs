//! vrepak-gui: native GUI for vrepak with Endpoint Configuration (AES) + pak tools.
//!
//! Pure Rust egui: no WebView, no JavaScript, no IPC. Endpoint fetching and
//! pak operations run in worker threads; the UI only polls results.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use eframe::egui;
use strum::VariantNames;

const INSTRUCTION: &str = "In order to make this work you first need to understand JSON and its query language. If you don't, please close this window. If your game never changes its AES keys or is not even encrypted, please close this window. If you do understand what you are doing, you have to know that the AES expression supports up to 2 elements.\n\nThe first element is mandatory and will be assigned to the main AES key. It has to be looking like a key, else your configuration will not be valid (the key validity against your files will not be checked). Said key must be hexadecimal and can start without \"0x\".\n\nIf your game uses several AES keys, you can specify a second element that will be your list of dynamic keys. The format needed is a list of objects with, at least, the next 2 variables:\n{\n  \"guid\": \"the archive guid\",\n  \"key\": \"the archive aes key\"\n}";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Endpoint,
    Pak,
    Pack,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusKind {
    Info,
    Ok,
    Err,
}

impl StatusKind {
    fn color(self) -> egui::Color32 {
        match self {
            StatusKind::Info => egui::Color32::LIGHT_GRAY,
            StatusKind::Ok => egui::Color32::from_rgb(126, 231, 135),
            StatusKind::Err => egui::Color32::from_rgb(255, 123, 114),
        }
    }
}

enum JobResult {
    EndpointJson {
        pretty: String,
        ok: bool,
        status: String,
    },
    EndpointTest {
        report: String,
        ok: bool,
        status: String,
    },
    Pak {
        text: String,
        ok: bool,
        status: String,
    },
    Pack {
        text: String,
        ok: bool,
        status: String,
    },
}

fn aes_from_bytes(bytes: &[u8; 32]) -> aes::Aes256 {
    use aes::cipher::KeyInit;
    aes::Aes256::new_from_slice(bytes).expect("32 bytes")
}

use vrepak_endpoint::KeySource;

fn fetch_keys(
    endpoint: Option<String>,
    expression: Option<String>,
) -> Result<Option<vrepak_endpoint::ResolvedKeys>, String> {
    endpoint
        .filter(|s| !s.trim().is_empty())
        .map(|ep| {
            let cfg = vrepak_endpoint::EndpointConfig::new(ep, expression.unwrap_or_default());
            vrepak_endpoint::fetch_and_resolve(&cfg)
                .map(|(_, keys)| keys)
                .map_err(|e| e.to_string())
        })
        .transpose()
}

fn resolve_key_for_pak(
    pak_path: &str,
    explicit_key: Option<String>,
    endpoint: Option<String>,
    expression: Option<String>,
) -> Result<(Option<aes::Aes256>, KeySource, Option<String>), String> {
    let keys = if explicit_key.is_some() {
        None
    } else {
        fetch_keys(endpoint, expression)?
    };
    resolve_cached(pak_path, explicit_key, keys.as_ref())
}

fn resolve_cached(
    pak_path: &str,
    explicit_key: Option<String>,
    resolved: Option<&vrepak_endpoint::ResolvedKeys>,
) -> Result<(Option<aes::Aes256>, KeySource, Option<String>), String> {
    if let Some(k) = explicit_key {
        if k.trim().is_empty() {
            return Ok((None, KeySource::None, None));
        }
        return vrepak_endpoint::parse_aes_key(&k)
            .map(|b| {
                (
                    Some(aes_from_bytes(&b)),
                    KeySource::Explicit,
                    Some(vrepak_endpoint::key_to_hex(&b)),
                )
            })
            .map_err(|e| e.to_string());
    }
    if let Some(resolved) = resolved {
        let guid = File::open(pak_path)
            .ok()
            .and_then(|mut f| vrepak::PakReader::peek_encryption_guid(&mut BufReader::new(&mut f)));
        let dynamics = resolved.dynamic_keys.len();
        let matched = guid.and_then(|g| {
            resolved
                .dynamic_keys
                .iter()
                .find(|d| d.guid == g)
                .map(|_| g)
        });
        let bytes = resolved.key_for_guid(guid);
        let source = match matched {
            Some(g) => KeySource::EndpointDynamic { guid: g },
            None => KeySource::EndpointMain { guid, dynamics },
        };
        return Ok((
            Some(aes_from_bytes(&bytes)),
            source,
            Some(vrepak_endpoint::key_to_hex(&bytes)),
        ));
    }
    Ok((None, KeySource::None, None))
}

fn pak_info_text(
    pak_path: &str,
    aes_key: Option<String>,
    endpoint: Option<String>,
    expression: Option<String>,
    engine: vrepak::Engine,
) -> Result<String, String> {
    let (key, source, _hex) = resolve_key_for_pak(pak_path, aes_key, endpoint, expression)?;
    let mut builder = vrepak::PakBuilder::new().engine(engine);
    if let Some(k) = key {
        builder = builder.key(k);
    }
    let mut reader = BufReader::new(File::open(pak_path).map_err(|e| e.to_string())?);
    let pak = builder.reader(&mut reader).map_err(|e| e.to_string())?;
    Ok(format!(
        "[engine: {engine}]\n[key: {}]\nmount point: {}\nversion: {}\nencrypted index: {}\nencryption guid: {:032X?}\n{} file entries",
        source.describe(),
        pak.mount_point(),
        pak.version(),
        pak.encrypted_index(),
        pak.encryption_guid(),
        pak.files().len()
    ))
}

fn pak_list_text(
    pak_path: &str,
    aes_key: Option<String>,
    endpoint: Option<String>,
    expression: Option<String>,
    engine: vrepak::Engine,
) -> Result<String, String> {
    let (key, source, _hex) = resolve_key_for_pak(pak_path, aes_key, endpoint, expression)?;
    let mut builder = vrepak::PakBuilder::new().engine(engine);
    if let Some(k) = key {
        builder = builder.key(k);
    }
    let mut reader = BufReader::new(File::open(pak_path).map_err(|e| e.to_string())?);
    let pak = builder.reader(&mut reader).map_err(|e| e.to_string())?;
    let mount = PathBuf::from(pak.mount_point());
    let prefix = PathBuf::from("../../../");
    let mut out: Vec<String> = pak
        .files()
        .into_iter()
        .map(|f| {
            mount
                .join(&f)
                .strip_prefix(&prefix)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(f)
                .replace('\\', "/")
        })
        .collect();
    out.sort();
    out.insert(0, format!("[key: {}]", source.describe()));
    Ok(out.join("\n"))
}

fn pak_unpack_with_key(
    pak_path: &str,
    out_dir: &str,
    key: Option<aes::Aes256>,
    engine: vrepak::Engine,
    key_hex: Option<String>,
    key_source: Option<String>,
    force: bool,
) -> Result<String, String> {
    let mut builder = vrepak::PakBuilder::new().engine(engine);
    if let Some(k) = key {
        builder = builder.key(k);
    }
    let mut reader = BufReader::new(File::open(pak_path).map_err(|e| e.to_string())?);
    let pak = builder.reader(&mut reader).map_err(|e| e.to_string())?;
    let count = vrepak_app::unpack(
        std::path::Path::new(pak_path),
        std::path::Path::new(out_dir),
        &pak,
        vrepak_app::UnpackOptions {
            prefix: std::path::Path::new("../../../"),
            engine,
            force,
            saved_key: key_hex.zip(key_source),
        },
        |_| true,
        |_| {},
    )
    .map_err(|e| e.to_string())?;
    Ok(format!("Unpacked {count} files to {out_dir}"))
}

fn pak_diff_text(
    pak_path1: &str,
    pak_path2: &str,
    aes_key: Option<String>,
    endpoint: Option<String>,
    expression: Option<String>,
    engine: vrepak::Engine,
) -> Result<String, String> {
    use std::collections::BTreeMap;

    fn open(
        pak_path: &str,
        aes_key: &Option<String>,
        keys: Option<&vrepak_endpoint::ResolvedKeys>,
        engine: vrepak::Engine,
    ) -> Result<vrepak::PakReader, String> {
        let (key, _, _) = resolve_cached(pak_path, aes_key.clone(), keys)?;
        let mut builder = vrepak::PakBuilder::new().engine(engine);
        if let Some(k) = key {
            builder = builder.key(k);
        }
        let mut reader = BufReader::new(File::open(pak_path).map_err(|e| e.to_string())?);
        builder.reader(&mut reader).map_err(|e| e.to_string())
    }
    fn hash_file(pak: &vrepak::PakReader, pak_path: &str, path: &str) -> Result<Vec<u8>, String> {
        use sha2::Digest;

        let mut hasher = sha2::Sha256::new();
        let mut reader = BufReader::new(File::open(pak_path).map_err(|e| e.to_string())?);
        pak.read_file(path, &mut reader, &mut hasher)
            .map_err(|e| e.to_string())?;
        Ok(hasher.finalize().to_vec())
    }

    let keys = if aes_key.is_some() {
        None
    } else {
        fetch_keys(endpoint, expression)?
    };
    let pak1 = open(pak_path1, &aes_key, keys.as_ref(), engine)?;
    let pak2 = open(pak_path2, &aes_key, keys.as_ref(), engine)?;
    let prefix = std::path::Path::new("../../../");
    let mut map1 = BTreeMap::new();
    let mut map2 = BTreeMap::new();
    for (pak, map) in [(&pak1, &mut map1), (&pak2, &mut map2)] {
        let mount = PathBuf::from(pak.mount_point());
        for f in pak.files() {
            let stripped = mount
                .join(&f)
                .strip_prefix(prefix)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let size = pak.entry_info(&f).map(|i| i.uncompressed_size).unwrap_or(0);
            map.insert(stripped, (f, size));
        }
    }

    let mut out = format!(
        "--- {pak_path1} ({}, {} files)\n+++ {pak_path2} ({}, {} files)\n",
        pak1.version(),
        map1.len(),
        pak2.version(),
        map2.len()
    );
    let only1: Vec<&String> = map1.keys().filter(|k| !map2.contains_key(*k)).collect();
    let only2: Vec<&String> = map2.keys().filter(|k| !map1.contains_key(*k)).collect();
    out.push_str(&format!("Only in {pak_path1} ({}):\n", only1.len()));
    for f in &only1 {
        out.push_str(&format!("  {f}\n"));
    }
    out.push_str(&format!("Only in {pak_path2} ({}):\n", only2.len()));
    for f in &only2 {
        out.push_str(&format!("  {f}\n"));
    }
    let mut differing = vec![];
    let mut identical = 0;
    for f in map1.keys().filter(|k| map2.contains_key(*k)) {
        let (p1, s1) = &map1[f];
        let (p2, s2) = &map2[f];
        if s1 != s2 {
            differing.push(format!("  {f} ({s1} -> {s2} bytes)"));
        } else if hash_file(&pak1, pak_path1, p1).map_err(|e| e.to_string())?
            != hash_file(&pak2, pak_path2, p2).map_err(|e| e.to_string())?
        {
            differing.push(format!("  {f} ({s1} bytes, content differs)"));
        } else {
            identical += 1;
        }
    }
    differing.sort();
    out.push_str(&format!("Differing ({}):\n", differing.len()));
    for d in &differing {
        out.push_str(&format!("{d}\n"));
    }
    out.push_str(&format!("Identical files: {identical}\n"));
    Ok(out)
}

fn redact_keys(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(o) => o.values_mut().for_each(redact_keys),
        serde_json::Value::Array(a) => a.iter_mut().for_each(redact_keys),
        serde_json::Value::String(s) if vrepak_endpoint::parse_aes_key(s).is_ok() => {
            *s = "[redacted]".into()
        }
        _ => {}
    }
}

struct GuiApp {
    tab: Tab,
    endpoint: String,
    expression: String,
    json_text: String,
    expr_report: String,
    status: (String, StatusKind),
    pak_path: String,
    pak_path2: String,
    aes_key: String,
    engine: Option<vrepak::Engine>,
    pak_output: String,
    pack_input: String,
    pack_output: String,
    pack_mount: String,
    pack_source: String,
    pack_version: Option<vrepak::Version>,
    store_keys: bool,
    overwrite: bool,
    pack_compression: Option<vrepak::Compression>,
    pack_guid: String,
    pack_custom_data: String,
    pack_log: String,
    pending: Option<Receiver<JobResult>>,
    busy: bool,
}

impl GuiApp {
    fn new() -> Self {
        let cfg_path = vrepak_endpoint::default_config_path();
        let saved = vrepak_endpoint::load_config(&cfg_path).unwrap_or_default();
        Self {
            tab: Tab::Endpoint,
            endpoint: saved.endpoint,
            expression: saved.expression,
            json_text: String::new(),
            expr_report: String::new(),
            status: (
                "Configure endpoint, then press Test.".to_string(),
                StatusKind::Info,
            ),
            pak_path: String::new(),
            pak_path2: String::new(),
            aes_key: String::new(),
            engine: None,
            pak_output: String::new(),
            pack_input: String::new(),
            pack_output: String::new(),
            pack_mount: String::new(),
            pack_source: String::new(),
            pack_version: None,
            store_keys: false,
            overwrite: false,
            pack_compression: None,
            pack_guid: String::new(),
            pack_custom_data: String::new(),
            pack_log: String::new(),
            pending: None,
            busy: false,
        }
    }

    fn set_status(&mut self, msg: impl Into<String>, kind: StatusKind) {
        self.status = (msg.into(), kind);
    }

    fn spawn_job(&mut self, job: impl FnOnce() -> JobResult + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        self.pending = Some(rx);
        self.busy = true;
        std::thread::spawn(move || {
            let _ = tx.send(job());
        });
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let res = match self.pending.as_ref() {
            Some(rx) => match rx.try_recv() {
                Ok(r) => Some(r),
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint();
                    None
                }
                Err(TryRecvError::Disconnected) => {
                    self.pending = None;
                    self.busy = false;
                    self.set_status("Worker failed.", StatusKind::Err);
                    return;
                }
            },
            None => None,
        };
        if let Some(res) = res {
            self.pending = None;
            self.busy = false;
            match res {
                JobResult::EndpointJson { pretty, ok, status } => {
                    self.json_text = pretty;
                    self.set_status(status, if ok { StatusKind::Ok } else { StatusKind::Err });
                }
                JobResult::EndpointTest { report, ok, status } => {
                    self.expr_report = report;
                    self.set_status(status, if ok { StatusKind::Ok } else { StatusKind::Err });
                }
                JobResult::Pak { text, ok, status } => {
                    self.pak_output = text;
                    self.set_status(status, if ok { StatusKind::Ok } else { StatusKind::Err });
                }
                JobResult::Pack { text, ok, status } => {
                    self.pack_log = text;
                    self.set_status(status, if ok { StatusKind::Ok } else { StatusKind::Err });
                }
            }
        }
    }

    fn on_send(&mut self) {
        if self.busy || self.endpoint.trim().is_empty() {
            return;
        }
        let endpoint = self.endpoint.clone();
        self.set_status("Fetching endpoint…", StatusKind::Info);
        self.spawn_job(move || match vrepak_endpoint::fetch_json(&endpoint) {
            Ok(mut v) => {
                redact_keys(&mut v);
                let mut pretty = serde_json::to_string_pretty(&v).unwrap_or_else(|e| e.to_string());
                if pretty.len() > 20000 {
                    pretty.truncate(pretty.floor_char_boundary(20000));
                    pretty.push_str("\n…(truncated)");
                }
                JobResult::EndpointJson {
                    pretty,
                    ok: true,
                    status: "Endpoint fetched. Now press Test.".to_string(),
                }
            }
            Err(e) => JobResult::EndpointJson {
                pretty: e.to_string(),
                ok: false,
                status: format!("Fetch failed: {e}"),
            },
        });
    }

    fn on_test(&mut self) {
        if self.busy || self.endpoint.trim().is_empty() {
            return;
        }
        let cfg =
            vrepak_endpoint::EndpointConfig::new(self.endpoint.clone(), self.expression.clone());
        self.set_status("Testing expression…", StatusKind::Info);
        self.spawn_job(move || match vrepak_endpoint::fetch_and_resolve(&cfg) {
            Ok((_json, resolved)) => {
                let mut report = format!(
                    "main key: {}\ndynamic keys: {}\n",
                    "[redacted]",
                    resolved.dynamic_keys.len()
                );
                for d in resolved.dynamic_keys.iter().take(20) {
                    report.push_str(&format!("  {} => {}\n", d.guid_str, "[redacted]"));
                }
                if resolved.dynamic_keys.len() > 20 {
                    report.push_str(&format!("  …and {} more\n", resolved.dynamic_keys.len() - 20));
                }
                JobResult::EndpointTest {
                    report,
                    ok: true,
                    status: "Your endpoint configuration is valid! Please, avoid any unnecessary modifications!".to_string(),
                }
            }
            Err(e) => JobResult::EndpointTest {
                report: e.to_string(),
                ok: false,
                status: format!("Invalid: {e}"),
            },
        });
    }

    fn on_ok(&mut self) {
        let cfg =
            vrepak_endpoint::EndpointConfig::new(self.endpoint.clone(), self.expression.clone());
        let path = vrepak_endpoint::default_config_path();
        match vrepak_endpoint::save_config(&path, &cfg) {
            Ok(()) => self.set_status(
                format!("Saved to {}", path.to_string_lossy()),
                StatusKind::Ok,
            ),
            Err(e) => self.set_status(format!("Save failed: {e}"), StatusKind::Err),
        }
    }

    fn endpoint_args(&self) -> (Option<String>, Option<String>) {
        (
            if self.endpoint.trim().is_empty() {
                None
            } else {
                Some(self.endpoint.clone())
            },
            if self.expression.trim().is_empty() {
                None
            } else {
                Some(self.expression.clone())
            },
        )
    }

    fn on_read(&mut self, list: bool) {
        if self.busy || self.pak_path.trim().is_empty() {
            return;
        }
        let path = self.pak_path.clone();
        let (ep, ex) = self.endpoint_args();
        let aes = (!self.aes_key.trim().is_empty()).then(|| self.aes_key.clone());
        let engine = self.engine.unwrap_or_default();
        self.set_status("Reading archive…", StatusKind::Info);
        self.spawn_job(move || {
            let read = if list { pak_list_text } else { pak_info_text };
            match read(&path, aes, ep, ex, engine) {
                Ok(text) => JobResult::Pak {
                    text,
                    ok: true,
                    status: "Archive loaded.".into(),
                },
                Err(text) => JobResult::Pak {
                    status: format!("Read failed: {text}"),
                    text,
                    ok: false,
                },
            }
        });
    }

    fn on_unpack(&mut self) {
        if self.busy || self.pak_path.trim().is_empty() {
            return;
        }
        let path = self.pak_path.clone();
        let output = PathBuf::from(&path).with_extension("");
        let (ep, ex) = self.endpoint_args();
        let aes = (!self.aes_key.trim().is_empty()).then(|| self.aes_key.clone());
        let engine = self.engine.unwrap_or_default();
        let store = self.store_keys;
        let overwrite = self.overwrite;
        self.set_status("Unpacking…", StatusKind::Info);
        self.spawn_job(move || {
            let result = resolve_key_for_pak(&path, aes, ep, ex).and_then(|(key, source, hex)| {
                pak_unpack_with_key(
                    &path,
                    &output.to_string_lossy(),
                    key,
                    engine,
                    hex.filter(|_| store),
                    Some(source.describe()),
                    overwrite,
                )
                .map(|msg| format!("{msg} [key: {}]", source.describe()))
            });
            match result {
                Ok(text) => JobResult::Pak {
                    status: text.clone(),
                    text,
                    ok: true,
                },
                Err(text) => JobResult::Pak {
                    status: format!("Unpack failed: {text}"),
                    text,
                    ok: false,
                },
            }
        });
    }

    fn on_diff(&mut self) {
        if self.busy || self.pak_path.trim().is_empty() || self.pak_path2.trim().is_empty() {
            return;
        }
        let pak1 = self.pak_path.clone();
        let pak2 = self.pak_path2.clone();
        let (ep, ex) = self.endpoint_args();
        let aes = if self.aes_key.trim().is_empty() {
            None
        } else {
            Some(self.aes_key.clone())
        };
        let engine = self.engine.unwrap_or_default();
        self.set_status("Diffing…", StatusKind::Info);
        self.spawn_job(
            move || match pak_diff_text(&pak1, &pak2, aes, ep, ex, engine) {
                Ok(t) => JobResult::Pak {
                    text: t.clone(),
                    ok: true,
                    status: t.lines().last().unwrap_or("Diff done").to_string(),
                },
                Err(e) => JobResult::Pak {
                    text: e.clone(),
                    ok: false,
                    status: format!("Diff failed: {e}"),
                },
            },
        );
    }

    /// Single-line labeled field with an optional trailing button.
    /// Returns true when the button was clicked.
    /// Widths are computed from the space actually available, so the
    /// button can never be pushed out of its column.
    fn field_row(
        ui: &mut egui::Ui,
        label: &str,
        text: &mut String,
        hint: &str,
        button_text: Option<&str>,
    ) -> bool {
        let mut clicked = false;
        ui.horizontal(|ui| {
            ui.label(label);
            let reserve = if button_text.is_some() { 76.0 } else { 8.0 };
            let w = (ui.available_width() - reserve).max(60.0);
            ui.add(
                egui::TextEdit::singleline(text)
                    .hint_text(hint)
                    .desired_width(w),
            );
            if let Some(b) = button_text
                && ui.button(b).clicked()
            {
                clicked = true;
            }
        });
        clicked
    }

    /// Rows of multiline code that fill the remaining panel height.
    fn fill_rows(ui: &egui::Ui) -> usize {
        let line_h = ui.text_style_height(&egui::TextStyle::Monospace).max(10.0);
        ((ui.available_height() - 8.0) / line_h).max(6.0) as usize
    }

    fn show_endpoint_tab(&mut self, ui: &mut egui::Ui) {
        ui.columns(2, |cols| {
            // left: endpoint + raw JSON
            cols[0].vertical(|ui| {
                if Self::field_row(
                    ui,
                    "Endpoint",
                    &mut self.endpoint,
                    "https://...",
                    Some("Send"),
                ) {
                    self.on_send();
                }
                let rows = Self::fill_rows(ui);
                ui.add(
                    egui::TextEdit::multiline(&mut self.json_text)
                        .code_editor()
                        .desired_rows(rows)
                        .desired_width(f32::INFINITY),
                );
            });
            // right: instruction + expression + result
            cols[1].vertical(|ui| {
                ui.heading("Instruction");
                ui.label(INSTRUCTION);
                if Self::field_row(
                    ui,
                    "Expression",
                    &mut self.expression,
                    "$['mainKey', 'dynamicKeys']",
                    Some("Test"),
                ) {
                    self.on_test();
                }
                let rows = Self::fill_rows(ui);
                ui.add(
                    egui::TextEdit::multiline(&mut self.expr_report)
                        .code_editor()
                        .desired_rows(rows)
                        .desired_width(f32::INFINITY),
                );
            });
        });
    }

    fn show_pak_tab(&mut self, ui: &mut egui::Ui) {
        if Self::field_row(
            ui,
            "Pak file",
            &mut self.pak_path,
            r"C:\games\pakchunk0.pak",
            Some("…"),
        ) && let Some(p) = rfd::FileDialog::new()
            .add_filter("Unreal pak", &["pak"])
            .pick_file()
        {
            self.pak_path = p.to_string_lossy().into_owned();
        }
        ui.horizontal(|ui| {
            ui.label("AES key (optional if endpoint set)");
            ui.add(
                egui::TextEdit::singleline(&mut self.aes_key)
                    .password(true)
                    .hint_text("0x..."),
            );
        });
        ui.horizontal(|ui| {
            if ui.button("Info").clicked() {
                self.on_read(false);
            }
            if ui.button("List").clicked() {
                self.on_read(true);
            }
            ui.checkbox(&mut self.store_keys, "Store plaintext keys in manifest");
            ui.checkbox(&mut self.overwrite, "Overwrite existing files");
            if ui.button("Unpack").clicked() {
                self.on_unpack();
            }
            if ui.button("Diff vs below").clicked() {
                self.on_diff();
            }
        });
        Self::field_row(
            ui,
            "Pak file 2 (diff)",
            &mut self.pak_path2,
            r"C:\games\other.pak",
            None,
        );
        let rows = Self::fill_rows(ui);
        ui.add(
            egui::TextEdit::multiline(&mut self.pak_output)
                .code_editor()
                .desired_rows(rows)
                .desired_width(f32::INFINITY),
        );
    }

    fn show_pack_tab(&mut self, ui: &mut egui::Ui) {
        if Self::field_row(
            ui,
            "Input dir",
            &mut self.pack_input,
            r"C:\mods\mymod",
            Some("…"),
        ) && let Some(p) = rfd::FileDialog::new().pick_folder()
        {
            self.pack_input = p.to_string_lossy().into_owned();
            if self.pack_output.trim().is_empty() {
                self.pack_output = format!("{}.pak", self.pack_input);
            }
        }
        Self::field_row(
            ui,
            "Output pak",
            &mut self.pack_output,
            r"C:\mods\mymod.pak",
            None,
        );
        if Self::field_row(
            ui,
            "Reuse blocks",
            &mut self.pack_source,
            "Optional original WuWa pak",
            Some("…"),
        ) && let Some(path) = rfd::FileDialog::new()
            .add_filter("Pak", &["pak"])
            .pick_file()
        {
            self.pack_source = path.to_string_lossy().into_owned();
        }
        Self::field_row(
            ui,
            "Mount point",
            &mut self.pack_mount,
            "Auto (manifest or ../../../)",
            None,
        );
        ui.horizontal(|ui| {
            ui.label("Version");
            egui::ComboBox::from_id_salt("pack_version")
                .selected_text(
                    self.pack_version
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "Auto".into()),
                )
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.pack_version, None, "Auto");
                    for name in vrepak::Version::VARIANTS {
                        let v: vrepak::Version = name.parse().unwrap();
                        ui.selectable_value(&mut self.pack_version, Some(v), *name);
                    }
                });
            ui.label("Compression");
            let label = self
                .pack_compression
                .map(|c| c.to_string())
                .unwrap_or_else(|| "Auto".to_string());
            egui::ComboBox::from_id_salt("pack_compression")
                .selected_text(label)
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.pack_compression, None, "Auto");
                    for name in vrepak::Compression::VARIANTS {
                        let c: vrepak::Compression = name.parse().unwrap();
                        ui.selectable_value(&mut self.pack_compression, Some(c), *name);
                    }
                });
        });
        Self::field_row(
            ui,
            "Encryption GUID",
            &mut self.pack_guid,
            "(empty = zeros; needs AES key above or endpoint)",
            None,
        );
        Self::field_row(
            ui,
            "WuWa CustomData",
            &mut self.pack_custom_data,
            "empty = auto (manifest, else 2)",
            None,
        );
        ui.horizontal(|ui| {
            if ui.button("Pack").clicked() {
                self.on_pack();
            }
            ui.label("Keys from the AES field, manifest or endpoint. Choose the engine above.");
        });
        let rows = Self::fill_rows(ui);
        ui.add(
            egui::TextEdit::multiline(&mut self.pack_log)
                .code_editor()
                .desired_rows(rows)
                .desired_width(f32::INFINITY),
        );
    }

    fn on_pack(&mut self) {
        if self.busy || self.pack_input.trim().is_empty() {
            return;
        }
        let input = self.pack_input.clone();
        let output = if self.pack_output.trim().is_empty() {
            match vrepak_app::default_output(std::path::Path::new(&input)) {
                Ok(p) => p.to_string_lossy().into_owned(),
                Err(e) => {
                    self.set_status(e.to_string(), StatusKind::Err);
                    return;
                }
            }
        } else {
            self.pack_output.clone()
        };
        let (ep, ex) = self.endpoint_args();
        let aes = if self.aes_key.trim().is_empty() {
            None
        } else {
            Some(self.aes_key.clone())
        };
        let explicit_bytes: Option<[u8; 32]> = match aes {
            Some(k) => match vrepak_endpoint::parse_aes_key(&k) {
                Ok(b) => Some(b),
                Err(e) => {
                    self.pack_log = e.to_string();
                    self.set_status(format!("Pack failed [key]: {e}"), StatusKind::Err);
                    return;
                }
            },
            None => None,
        };
        let guid: Option<u128> = if self.pack_guid.trim().is_empty() {
            None
        } else {
            match vrepak_endpoint::parse_guid(&self.pack_guid) {
                Ok((g, _)) => Some(g),
                Err(e) => {
                    self.pack_log = e.to_string();
                    self.set_status(format!("Pack failed [guid]: {e}"), StatusKind::Err);
                    return;
                }
            }
        };
        let custom_data: Option<u8> = if self.pack_custom_data.trim().is_empty() {
            None
        } else {
            match self.pack_custom_data.trim().parse() {
                Ok(n) => Some(n),
                Err(_) => {
                    self.pack_log = "CustomData must be a number (0, 1, 2 or 4)".to_string();
                    self.set_status("Pack failed [custom data]", StatusKind::Err);
                    return;
                }
            }
        };
        let reuse_from =
            (!self.pack_source.trim().is_empty()).then(|| PathBuf::from(self.pack_source.trim()));
        let mount = self.pack_mount.clone();
        let version = self.pack_version;
        let compression = self.pack_compression;
        let engine = self.engine;
        self.set_status("Packing…", StatusKind::Info);
        self.spawn_job(move || {
            let endpoint = if explicit_bytes.is_some() {
                None
            } else {
                match fetch_keys(ep, ex) {
                    Ok(keys) => keys,
                    Err(text) => {
                        return JobResult::Pack {
                            status: format!("Endpoint failed: {text}"),
                            text,
                            ok: false,
                        };
                    }
                }
            };
            match vrepak_app::pack(
                std::path::Path::new(&input),
                std::path::Path::new(&output),
                (!mount.is_empty()).then_some(mount.as_str()),
                vrepak_app::PackOptions {
                    engine,
                    version,
                    compression,
                    explicit: explicit_bytes,
                    endpoint,
                    guid,
                    custom: custom_data,
                    reuse_from,
                    ..Default::default()
                },
                |_| {},
            )
            .map(|count| format!("Packed {count} files to {output}"))
            .map_err(|e| e.to_string())
            {
                Ok(t) => JobResult::Pack {
                    text: t.clone(),
                    ok: true,
                    status: t,
                },
                Err(e) => JobResult::Pack {
                    text: e.clone(),
                    ok: false,
                    status: format!("Pack failed: {e}"),
                },
            }
        });
    }
}

impl eframe::App for GuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);

        egui::TopBottomPanel::top("top").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.strong("Endpoint Configuration (AES)");
                ui.separator();
                ui.selectable_value(&mut self.tab, Tab::Endpoint, "Endpoint (AES)");
                ui.selectable_value(&mut self.tab, Tab::Pak, "Pak Tools");
                ui.selectable_value(&mut self.tab, Tab::Pack, "Pack");
                ui.separator();
                ui.label("Engine");
                ui.selectable_value(&mut self.engine, None, "Auto (manifest on pack)");
                ui.selectable_value(&mut self.engine, Some(vrepak::Engine::Stock), "Stock UE");
                ui.selectable_value(
                    &mut self.engine,
                    Some(vrepak::Engine::WutheringWaves),
                    "Wuthering Waves",
                );
                if self.busy {
                    ui.spinner();
                }
            });
        });

        egui::TopBottomPanel::bottom("bottom").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.label(concat!("vrepak-gui ", env!("CARGO_PKG_VERSION"), " (native)"));
                ui.colored_label(self.status.1.color(), &self.status.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Online Evaluator").clicked()
                        && let Err(e) = open::that("https://jsonpath.com/") {
                            self.set_status(format!("Cannot open browser: {e}"), StatusKind::Err);
                        }
                    if ui.button("Expression Syntax").clicked()
                        && let Err(e) = open::that(
                            "https://github.com/4sval/FModel/wiki/Settings-Explanation#endpoint-configuration",
                        ) {
                            self.set_status(format!("Cannot open browser: {e}"), StatusKind::Err);
                        }
                    if ui.button("OK").clicked() {
                        self.on_ok();
                    }
                });
            });
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Endpoint => self.show_endpoint_tab(ui),
            Tab::Pak => self.show_pak_tab(ui),
            Tab::Pack => self.show_pack_tab(ui),
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Endpoint Configuration (AES) - vrepak GUI")
            .with_inner_size([1100.0, 700.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Endpoint Configuration (AES) - vrepak GUI",
        options,
        Box::new(|cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(GuiApp::new()))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hides_keys_in_endpoint_preview() {
        let mut value = serde_json::json!({"key":"42".repeat(32),"nested":[{"key":"ab".repeat(32),"name":"demo"}]});
        redact_keys(&mut value);
        assert_eq!(value["key"], "[redacted]");
        assert_eq!(value["nested"][0]["key"], "[redacted]");
        assert_eq!(value["nested"][0]["name"], "demo");
    }

    #[test]
    fn explicit_key_skips_endpoint() {
        let (_, source, _) =
            resolve_key_for_pak("", Some("42".repeat(32)), Some("invalid".into()), None).unwrap();
        assert_eq!(source, KeySource::Explicit);
    }
}

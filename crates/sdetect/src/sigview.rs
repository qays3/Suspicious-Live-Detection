use crate::theme;
use sdcore::ai::profiles;
use sdcore::ai::sigs::{PortSig, Sig, Signatures};
use egui::RichText;
use std::path::PathBuf;

#[derive(PartialEq, Eq, Clone, Copy)]
pub enum Group {
    ProcessNames,
    PathFragments,
    ConfigPaths,
    Domains,
    Ports,
    Packages,
    Extensions,
    RemoteAccess,
    ScreenShare,
    Virtualization,
    PortableHints,
    ModelExtensions,
    Allowlist,
}

impl Group {
    fn label(self) -> &'static str {
        match self {
            Group::ProcessNames => "process names",
            Group::PathFragments => "path fragments",
            Group::ConfigPaths => "config paths",
            Group::Domains => "ai domains",
            Group::Ports => "listener ports",
            Group::Packages => "packages",
            Group::Extensions => "browser extensions",
            Group::RemoteAccess => "remote access tools",
            Group::ScreenShare => "screen share tools",
            Group::Virtualization => "virtualization tools",
            Group::PortableHints => "portable launcher hints",
            Group::ModelExtensions => "model file extensions",
            Group::Allowlist => "allowlist paths",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Group::ProcessNames => "matched against the program name, with or without .exe",
            Group::PathFragments => "matched anywhere inside a full path",
            Group::ConfigPaths => "a file or folder that an ai tool leaves behind",
            Group::Domains => "matched against visited urls and command lines",
            Group::Ports => "a port found listening on the workstation",
            Group::Packages => "a package installed for python or node",
            Group::Extensions => "a browser extension id",
            Group::RemoteAccess => "someone else driving this workstation",
            Group::ScreenShare => "the screen being captured or shared",
            Group::Virtualization => "a machine or emulator running beside the exam",
            Group::PortableHints => "a program running from a place programs do not belong",
            Group::ModelExtensions => "a local model file, counted when larger than the size below",
            Group::Allowlist => "paths that are never reported, whatever matches",
        }
    }

    pub fn all() -> &'static [Group] {
        &[
            Group::ProcessNames,
            Group::PathFragments,
            Group::ConfigPaths,
            Group::Domains,
            Group::Ports,
            Group::Packages,
            Group::Extensions,
            Group::RemoteAccess,
            Group::ScreenShare,
            Group::Virtualization,
            Group::PortableHints,
            Group::ModelExtensions,
            Group::Allowlist,
        ]
    }
}

pub struct SigView {
    pub sigs: Signatures,
    pub profile: String,
    pub selected: Vec<String>,
    pub scan_total: usize,
    pub profiles: Vec<profiles::ProfileInfo>,
    pub new_profile: String,
    pub import_path: String,
    pub source: Option<PathBuf>,
    pub group: Group,
    pub filter: String,
    pub new_name: String,
    pub new_label: String,
    pub new_weight: i64,
    pub message: Option<(String, bool)>,
    pub dirty: bool,
}

impl Default for SigView {
    fn default() -> Self {
        let selected = profiles::active_names();
        let profile = selected
            .first()
            .cloned()
            .unwrap_or_else(|| profiles::BUILTIN_NAME.to_string());
        let sigs = profiles::load(&profile).unwrap_or_else(|_| Signatures::embedded());
        let (merged, _, errs) = profiles::load_selected();
        let err = if errs.is_empty() { None } else { Some(errs.join("; ")) };
        let source = if profiles::is_builtin(&profile) {
            None
        } else {
            Some(profiles::path_for(&profile))
        };
        SigView {
            sigs,
            profile,
            selected,
            scan_total: merged.total(),
            profiles: profiles::list(),
            new_profile: String::new(),
            import_path: String::new(),
            source,
            group: Group::ProcessNames,
            filter: String::new(),
            new_name: String::new(),
            new_label: String::new(),
            new_weight: 90,
            message: err.map(|e| (e, false)),
            dirty: false,
        }
    }
}

impl SigView {
    pub fn signatures(&self) -> &Signatures {
        &self.sigs
    }

    fn count(&self, g: Group) -> usize {
        match g {
            Group::ProcessNames => self.sigs.process_names.len(),
            Group::PathFragments => self.sigs.path_fragments.len(),
            Group::ConfigPaths => self.sigs.config_paths.len(),
            Group::Domains => self.sigs.ai_domains.len(),
            Group::Ports => self.sigs.listener_ports.len(),
            Group::Packages => self.sigs.packages.len(),
            Group::Extensions => self.sigs.browser_extension_ids.len(),
            Group::RemoteAccess => self.sigs.remote_access_tools.len(),
            Group::ScreenShare => self.sigs.screen_share_tools.len(),
            Group::Virtualization => self.sigs.virtualization_tools.len(),
            Group::PortableHints => self.sigs.portable_launcher_hints.len(),
            Group::ModelExtensions => self.sigs.model_extensions.len(),
            Group::Allowlist => self.sigs.allowlist_paths.len(),
        }
    }

    fn list_mut(&mut self, g: Group) -> Option<&mut Vec<Sig>> {
        match g {
            Group::ProcessNames => Some(&mut self.sigs.process_names),
            Group::PathFragments => Some(&mut self.sigs.path_fragments),
            Group::ConfigPaths => Some(&mut self.sigs.config_paths),
            Group::Packages => Some(&mut self.sigs.packages),
            Group::Extensions => Some(&mut self.sigs.browser_extension_ids),
            Group::RemoteAccess => Some(&mut self.sigs.remote_access_tools),
            Group::ScreenShare => Some(&mut self.sigs.screen_share_tools),
            Group::Virtualization => Some(&mut self.sigs.virtualization_tools),
            Group::PortableHints => Some(&mut self.sigs.portable_launcher_hints),
            _ => None,
        }
    }

    fn add_entry(&mut self) {
        let name = self.new_name.trim().to_string();
        if name.is_empty() {
            self.message = Some(("Type what to match first.".to_string(), false));
            return;
        }
        let label = if self.new_label.trim().is_empty() {
            name.clone()
        } else {
            self.new_label.trim().to_string()
        };
        let weight = self.new_weight.clamp(1, 100);
        let group = self.group;
        match group {
            Group::Domains => {
                let v = name.to_lowercase();
                if self.sigs.ai_domains.iter().any(|d| d.eq_ignore_ascii_case(&v)) {
                    self.message = Some((format!("{v} is already in the list."), false));
                    return;
                }
                self.sigs.ai_domains.push(v);
                self.sigs.ai_domains.sort();
            }
            Group::Ports => match name.parse::<u16>() {
                Ok(p) => {
                    if self.sigs.listener_ports.iter().any(|x| x.port == p) {
                        self.message = Some((format!("port {p} is already in the list."), false));
                        return;
                    }
                    self.sigs.listener_ports.push(PortSig {
                        port: p,
                        label,
                        weight,
                    });
                    self.sigs.listener_ports.sort_by_key(|x| x.port);
                }
                Err(_) => {
                    self.message = Some(("A port must be a number from 1 to 65535.".to_string(), false));
                    return;
                }
            },
            Group::ModelExtensions => {
                let mut v = name.to_lowercase();
                if !v.starts_with('.') {
                    v.insert(0, '.');
                }
                if self.sigs.model_extensions.contains(&v) {
                    self.message = Some((format!("{v} is already in the list."), false));
                    return;
                }
                self.sigs.model_extensions.push(v);
            }
            Group::Allowlist => {
                let v = name.to_lowercase();
                if self.sigs.allowlist_paths.contains(&v) {
                    self.message = Some((format!("{v} is already in the list."), false));
                    return;
                }
                self.sigs.allowlist_paths.push(v);
            }
            _ => {
                let exists = self
                    .list_mut(group)
                    .map(|l| l.iter().any(|s| s.name.eq_ignore_ascii_case(&name)))
                    .unwrap_or(false);
                if exists {
                    self.message = Some((format!("{name} is already in the list."), false));
                    return;
                }
                if let Some(list) = self.list_mut(group) {
                    list.push(Sig {
                        name,
                        label,
                        weight,
                    });
                }
            }
        }
        self.new_name.clear();
        self.new_label.clear();
        self.dirty = true;
        self.message = Some((
            format!("Added to {}. Save it to use it in the next collection.", group.label()),
            true,
        ));
    }

    fn remove(&mut self, g: Group, index: usize) {
        match g {
            Group::Domains => {
                if index < self.sigs.ai_domains.len() {
                    self.sigs.ai_domains.remove(index);
                }
            }
            Group::Ports => {
                if index < self.sigs.listener_ports.len() {
                    self.sigs.listener_ports.remove(index);
                }
            }
            Group::ModelExtensions => {
                if index < self.sigs.model_extensions.len() {
                    self.sigs.model_extensions.remove(index);
                }
            }
            Group::Allowlist => {
                if index < self.sigs.allowlist_paths.len() {
                    self.sigs.allowlist_paths.remove(index);
                }
            }
            _ => {
                if let Some(list) = self.list_mut(g) {
                    if index < list.len() {
                        list.remove(index);
                    }
                }
            }
        }
        self.dirty = true;
    }

    fn refresh(&mut self) {
        self.profiles = profiles::list();
    }

    fn save(&mut self) {
        if profiles::is_builtin(&self.profile) {
            self.message = Some((
                "The built in profile cannot be changed. Type a name under new profile and press create to keep these changes.".to_string(),
                false,
            ));
            return;
        }
        match profiles::save(&self.profile, &self.sigs) {
            Ok(p) => {
                self.source = Some(p.clone());
                self.dirty = false;
                self.refresh();
                self.message = Some((format!("Saved {} to {}", self.profile, p.display()), true));
            }
            Err(e) => self.message = Some((format!("Could not save: {e}"), false)),
        }
    }

    fn recount(&mut self) {
        let (merged, _, _) = profiles::load_selected();
        self.scan_total = merged.total();
    }

    fn commit_selection(&mut self) {
        if self.selected.is_empty() {
            self.selected.push(profiles::BUILTIN_NAME.to_string());
        }
        let _ = profiles::set_active_names(&self.selected);
        self.recount();
    }

    fn toggle_selected(&mut self, name: &str) {
        match self
            .selected
            .iter()
            .position(|x| x.eq_ignore_ascii_case(name))
        {
            Some(i) => {
                self.selected.remove(i);
                if self.selected.is_empty() {
                    self.selected.push(name.to_string());
                    self.message = Some((
                        "At least one profile has to stay selected.".to_string(),
                        false,
                    ));
                    return;
                }
            }
            None => self.selected.push(name.to_string()),
        }
        self.commit_selection();
    }

    fn switch_to(&mut self, name: &str) {
        match profiles::load(name) {
            Ok(s) => {
                self.sigs = s;
                self.profile = name.to_string();
                self.source = if profiles::is_builtin(name) {
                    None
                } else {
                    Some(profiles::path_for(name))
                };
                self.dirty = false;
                self.recount();
            }
            Err(e) => self.message = Some((format!("Could not open {name}: {e}"), false)),
        }
    }

    fn create_profile(&mut self, from_current: bool) {
        let name = self.new_profile.trim().to_string();
        if name.is_empty() {
            self.message = Some(("Type a name for the new profile first.".to_string(), false));
            return;
        }
        if profiles::path_for(&name).is_file() {
            self.message = Some((format!("{name} already exists."), false));
            return;
        }
        let sigs = if from_current {
            self.sigs.clone()
        } else {
            profiles::empty_profile()
        };
        match profiles::save(&name, &sigs) {
            Ok(p) => {
                self.sigs = sigs;
                self.profile = name.clone();
                self.source = Some(p);
                self.dirty = false;
                self.new_profile.clear();
                if !self
                    .selected
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(&name))
                {
                    self.selected.push(name.clone());
                }
                self.commit_selection();
                self.refresh();
                self.message = Some((
                    format!("Created {name} and it is now used for scanning."),
                    true,
                ));
            }
            Err(e) => self.message = Some((format!("Could not create it: {e}"), false)),
        }
    }

    pub fn import_file(&mut self, file: &std::path::Path) {
        let name = if self.new_profile.trim().is_empty() {
            file.file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "imported".to_string())
        } else {
            self.new_profile.trim().to_string()
        };
        match profiles::import(&name, file) {
            Ok((p, count)) => {
                self.new_profile.clear();
                self.import_path.clear();
                self.source = Some(p);
                self.profile = name.clone();
                self.dirty = false;
                if !self
                    .selected
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(&name))
                {
                    self.selected.push(name.clone());
                }
                self.commit_selection();
                if let Ok(s) = profiles::load(&name) {
                    self.sigs = s;
                }
                self.refresh();
                self.message = Some((
                    format!("Loaded {count} signatures into {name} and it is now used for scanning."),
                    true,
                ));
            }
            Err(e) => self.message = Some((format!("Could not read that file: {e}"), false)),
        }
    }

    fn delete_profile(&mut self) {
        let name = self.profile.clone();
        match profiles::remove(&name) {
            Ok(()) => {
                self.selected
                    .retain(|x| !x.eq_ignore_ascii_case(&name));
                if self.selected.is_empty() {
                    self.selected.push(profiles::BUILTIN_NAME.to_string());
                }
                let _ = profiles::set_active_names(&self.selected);
                self.refresh();
                self.switch_to(profiles::BUILTIN_NAME);
                self.message = Some((format!("{name} was removed."), true));
            }
            Err(e) => self.message = Some((format!("Could not remove it: {e}"), false)),
        }
    }

    fn ui_profiles(&mut self, ui: &mut egui::Ui) {
        theme::card(theme::PANEL, theme::SECONDARY).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("Profiles used for scanning")
                        .color(theme::SECONDARY)
                        .strong()
                        .size(14.0),
                );
                ui.label(
                    RichText::new(format!(
                        "{} selected, {} signatures together",
                        self.selected.len(),
                        self.scan_total
                    ))
                    .color(theme::ACCENT),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Rescan folder").clicked() {
                        self.refresh();
                        self.recount();
                    }
                });
            });
            ui.label(
                RichText::new("tick every profile the next collection should look for. Click a name to open it below.")
                    .color(theme::DIM)
                    .size(11.5),
            );
            ui.add_space(4.0);

            let mut toggle: Option<String> = None;
            let mut open: Option<String> = None;
            let mut drop: Option<String> = None;
            egui::ScrollArea::vertical()
                .id_salt("profile_list")
                .max_height(150.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for p in self.profiles.clone() {
                        let on = self
                            .selected
                            .iter()
                            .any(|x| x.eq_ignore_ascii_case(&p.name));
                        let editing = self.profile.eq_ignore_ascii_case(&p.name);
                        ui.horizontal(|ui| {
                            let mut checked = on;
                            if ui.checkbox(&mut checked, "").changed() {
                                toggle = Some(p.name.clone());
                            }
                            let name_text = RichText::new(&p.name)
                                .color(if editing { theme::ACCENT } else { theme::TEXT })
                                .strong()
                                .size(13.0);
                            if ui
                                .add_sized([210.0, 22.0], egui::Button::new(name_text)
                                    .fill(if editing { theme::PANEL_ALT } else { theme::PANEL })
                                    .stroke(egui::Stroke::new(
                                        1.0,
                                        if editing { theme::PRIMARY } else { theme::PANEL },
                                    )))
                                .clicked()
                            {
                                open = Some(p.name.clone());
                            }
                            let note = if let Some(e) = &p.error {
                                RichText::new(format!("cannot be read: {e}")).color(theme::CRITICAL)
                            } else if p.builtin {
                                RichText::new(format!("{} signatures, built in", p.count))
                                    .color(theme::MUTED)
                            } else {
                                RichText::new(format!("{} signatures", p.count)).color(theme::MUTED)
                            };
                            ui.label(note.size(11.5));
                            if !p.builtin {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("delete").clicked() {
                                            drop = Some(p.name.clone());
                                        }
                                    },
                                );
                            }
                        });
                    }
                });
            if let Some(n) = toggle {
                self.toggle_selected(&n);
            }
            if let Some(n) = open {
                self.switch_to(&n);
            }
            if let Some(n) = drop {
                self.profile = n.clone();
                self.delete_profile();
            }

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("New profile").color(theme::MUTED));
                let w = (ui.available_width() * 0.3).clamp(140.0, 260.0);
                ui.add_sized(
                    [w, 24.0],
                    egui::TextEdit::singleline(&mut self.new_profile).hint_text("profile name"),
                );
                let create = egui::Button::new(RichText::new("Create empty").color(theme::TEXT))
                    .fill(theme::PANEL_ALT)
                    .stroke(egui::Stroke::new(1.0, theme::PRIMARY));
                if ui.add_sized([110.0, 26.0], create).clicked() {
                    self.create_profile(false);
                }
                let copy = egui::Button::new(RichText::new("Copy of this one").color(theme::TEXT))
                    .fill(theme::PANEL_ALT)
                    .stroke(egui::Stroke::new(1.0, theme::PRIMARY));
                if ui.add_sized([140.0, 26.0], copy).clicked() {
                    self.create_profile(true);
                }
            });

            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Upload signatures json").color(theme::MUTED));
                let w = (ui.available_width() - 150.0).clamp(180.0, 460.0);
                ui.add_sized(
                    [w, 24.0],
                    egui::TextEdit::singleline(&mut self.import_path)
                        .hint_text("path to a .json file, or drag it onto this window"),
                );
                let imp = egui::Button::new(RichText::new("Upload").color(theme::TEXT).strong())
                    .fill(theme::PRIMARY_DEEP);
                if ui.add_sized([92.0, 26.0], imp).clicked() {
                    let path = PathBuf::from(self.import_path.trim());
                    if path.as_os_str().is_empty() {
                        self.message =
                            Some(("Give the path of a json file, or drag it onto the window.".to_string(), false));
                    } else {
                        self.import_file(&path);
                    }
                }
            });
            ui.label(
                RichText::new(format!(
                    "profiles are kept in {}",
                    profiles::profiles_dir().display()
                ))
                .color(theme::DIM)
                .size(11.0),
            );
        });
    }

    fn reset(&mut self) {
        self.sigs = Signatures::embedded();
        self.dirty = true;
        self.message = Some((
            "The built in list is loaded. Save it under this profile to keep it.".to_string(),
            true,
        ));
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        let dropped: Vec<PathBuf> = ui.ctx().input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if let Some(f) = dropped
            .into_iter()
            .find(|p| p.extension().map(|e| e == "json").unwrap_or(false))
        {
            self.import_file(&f);
        }

        self.ui_profiles(ui);
        ui.add_space(6.0);

        theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Editing {}", self.profile))
                        .color(theme::SECONDARY)
                        .strong()
                        .size(15.0),
                );
                ui.label(RichText::new("|").color(theme::LINE));
                ui.label(
                    RichText::new(format!("{} signatures", self.sigs.total()))
                        .color(theme::TEXT)
                        .strong(),
                );
                ui.label(RichText::new("|").color(theme::LINE));
                ui.label(
                    RichText::new(format!("version {}", self.sigs.version)).color(theme::MUTED),
                );
                if !self.sigs.updated.is_empty() {
                    ui.label(RichText::new("|").color(theme::LINE));
                    ui.label(RichText::new(format!("updated {}", self.sigs.updated)).color(theme::MUTED));
                }
                ui.label(RichText::new("|").color(theme::LINE));
                match &self.source {
                    Some(p) => ui.label(
                        RichText::new(p.display().to_string())
                            .color(theme::ACCENT)
                            .size(11.5),
                    ),
                    None => ui.label(RichText::new("built into the program").color(theme::DIM)),
                };
                if self.dirty {
                    ui.label(RichText::new("not saved yet").color(theme::HIGH).strong());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let save = egui::Button::new(RichText::new("Save").color(theme::TEXT).strong())
                        .fill(theme::PRIMARY_DEEP);
                    if ui.add_sized([80.0, 26.0], save).clicked() {
                        self.save();
                    }
                    if ui.button("Built in list").clicked() {
                        self.reset();
                    }
                    if ui.button("Reload").clicked() {
                        let name = self.profile.clone();
                        self.switch_to(&name);
                    }
                });
            });
            if let Some((text, good)) = self.message.clone() {
                ui.label(
                    RichText::new(text)
                        .color(if good { theme::OK } else { theme::CRITICAL })
                        .size(11.5),
                );
            }
        });

        ui.add_space(6.0);

        egui::Panel::left("sig_groups")
            .resizable(true)
            .default_size(236.0)
            .min_size(170.0)
            .max_size(380.0)
            .show(ui, |ui| {
                ui.add_space(2.0);
                egui::ScrollArea::vertical()
                    .id_salt("sig_group_list")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let w = (ui.available_width() - 14.0).max(120.0);
                        for g in Group::all() {
                            let selected = self.group == *g;
                            let text = format!("{}  ({})", g.label(), self.count(*g));
                            let btn = egui::Button::new(
                                RichText::new(text)
                                    .color(if selected { theme::ACCENT } else { theme::TEXT })
                                    .size(12.5),
                            )
                            .fill(if selected {
                                theme::PRIMARY.linear_multiply(0.28)
                            } else {
                                theme::PANEL
                            })
                            .stroke(egui::Stroke::new(
                                1.0,
                                if selected { theme::PRIMARY } else { theme::PANEL },
                            ));
                            if ui.add_sized([w, 24.0], btn).clicked() {
                                self.group = *g;
                            }
                            ui.add_space(1.0);
                        }
                    });
                ui.add_space(2.0);
            });

        let group = self.group;
        egui::Frame::new()
            .inner_margin(egui::Margin {
                left: 12,
                right: 2,
                top: 0,
                bottom: 0,
            })
            .show(ui, |ui| {
            ui.label(RichText::new(group.hint()).color(theme::DIM).size(11.5));
            ui.add_space(4.0);
            theme::card(theme::PANEL, theme::PRIMARY).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Add").color(theme::SECONDARY).strong());
                    let name_hint = match group {
                        Group::Ports => "port number",
                        Group::Domains => "example.com",
                        Group::ModelExtensions => ".gguf",
                        Group::Allowlist => "c:\\program files\\",
                        _ => "what to match",
                    };
                    let simple = matches!(
                        group,
                        Group::Domains | Group::ModelExtensions | Group::Allowlist
                    );
                    let room = ui.available_width();
                    let name_w = if simple {
                        (room - 110.0).clamp(140.0, 420.0)
                    } else {
                        ((room - 220.0) * 0.45).clamp(130.0, 300.0)
                    };
                    ui.add_sized(
                        [name_w, 24.0],
                        egui::TextEdit::singleline(&mut self.new_name).hint_text(name_hint),
                    );
                    if !simple {
                        let label_w = ((ui.available_width() - 190.0)).clamp(130.0, 320.0);
                        ui.add_sized(
                            [label_w, 24.0],
                            egui::TextEdit::singleline(&mut self.new_label)
                                .hint_text("what to call it in the report"),
                        );
                        ui.label(RichText::new("score").color(theme::MUTED));
                        ui.add(egui::DragValue::new(&mut self.new_weight).range(1..=100));
                    }
                    let add = egui::Button::new(RichText::new("Add").color(theme::TEXT).strong())
                        .fill(theme::PRIMARY_DEEP);
                    if ui.add_sized([70.0, 26.0], add).clicked() {
                        self.add_entry();
                    }
                });
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Filter").color(theme::MUTED));
                let fw = (ui.available_width() * 0.4).clamp(140.0, 300.0);
                ui.add_sized(
                    [fw, 24.0],
                    egui::TextEdit::singleline(&mut self.filter).hint_text("name or label"),
                );
                if matches!(group, Group::ModelExtensions) {
                    ui.label(RichText::new("count a model file from").color(theme::MUTED));
                    let mut mib = (self.sigs.model_min_bytes / 1048576) as i64;
                    if ui
                        .add(egui::DragValue::new(&mut mib).range(1..=100000).suffix(" MiB"))
                        .changed()
                    {
                        self.sigs.model_min_bytes = (mib.max(1) as u64) * 1048576;
                        self.dirty = true;
                    }
                }
                if matches!(group, Group::Domains) {
                    ui.label(RichText::new("score for every domain").color(theme::MUTED));
                    let mut w = self.sigs.ai_domain_weight;
                    if ui.add(egui::DragValue::new(&mut w).range(1..=100)).changed() {
                        self.sigs.ai_domain_weight = w;
                        self.dirty = true;
                    }
                }
            });
            ui.add_space(4.0);

            let needle = self.filter.to_lowercase();
            let rows: Vec<(usize, String, String, i64)> = match group {
                Group::Domains => self
                    .sigs
                    .ai_domains
                    .iter()
                    .enumerate()
                    .map(|(i, d)| (i, d.clone(), "ai site".to_string(), self.sigs.ai_domain_weight))
                    .collect(),
                Group::Ports => self
                    .sigs
                    .listener_ports
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (i, p.port.to_string(), p.label.clone(), p.weight))
                    .collect(),
                Group::ModelExtensions => self
                    .sigs
                    .model_extensions
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i, e.clone(), "local model file".to_string(), 0))
                    .collect(),
                Group::Allowlist => self
                    .sigs
                    .allowlist_paths
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (i, e.clone(), "never reported".to_string(), 0))
                    .collect(),
                Group::ProcessNames => rows_of(&self.sigs.process_names),
                Group::PathFragments => rows_of(&self.sigs.path_fragments),
                Group::ConfigPaths => rows_of(&self.sigs.config_paths),
                Group::Packages => rows_of(&self.sigs.packages),
                Group::Extensions => rows_of(&self.sigs.browser_extension_ids),
                Group::RemoteAccess => rows_of(&self.sigs.remote_access_tools),
                Group::ScreenShare => rows_of(&self.sigs.screen_share_tools),
                Group::Virtualization => rows_of(&self.sigs.virtualization_tools),
                Group::PortableHints => rows_of(&self.sigs.portable_launcher_hints),
            };
            let shown: Vec<&(usize, String, String, i64)> = rows
                .iter()
                .filter(|(_, n, l, _)| {
                    needle.is_empty()
                        || n.to_lowercase().contains(&needle)
                        || l.to_lowercase().contains(&needle)
                })
                .collect();
            ui.label(
                RichText::new(format!("{} of {} shown", shown.len(), rows.len()))
                    .color(theme::DIM)
                    .size(11.0),
            );

            let mut remove: Option<usize> = None;
            egui::ScrollArea::vertical()
                .id_salt("sig_rows")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("sig_grid")
                        .num_columns(4)
                        .striped(true)
                        .spacing([18.0, 5.0])
                        .min_col_width(110.0)
                        .show(ui, |ui| {
                            for (i, name, label, weight) in shown {
                                ui.label(
                                    RichText::new(name)
                                        .monospace()
                                        .color(theme::TEXT)
                                        .size(11.5),
                                );
                                ui.label(RichText::new(label).color(theme::MUTED).size(11.5));
                                if *weight > 0 {
                                    ui.label(
                                        RichText::new(weight.to_string())
                                            .color(theme::score_color(*weight))
                                            .size(11.5),
                                    );
                                } else {
                                    ui.label("");
                                }
                                if ui.small_button("remove").clicked() {
                                    remove = Some(*i);
                                }
                                ui.end_row();
                            }
                        });
                });
            if let Some(i) = remove {
                self.remove(group, i);
            }
        });
    }
}

fn rows_of(list: &[Sig]) -> Vec<(usize, String, String, i64)> {
    list.iter()
        .enumerate()
        .map(|(i, s)| (i, s.name.clone(), s.label.clone(), s.weight))
        .collect()
}

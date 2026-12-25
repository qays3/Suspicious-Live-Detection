use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const EMBEDDED: &str = include_str!("../../../../config/profiles/ai-tooling.json");

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Sig {
    pub name: String,
    pub label: String,
    #[serde(default)]
    pub weight: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PortSig {
    pub port: u16,
    pub label: String,
    #[serde(default)]
    pub weight: i64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Signatures {
    pub version: u32,
    #[serde(default)]
    pub updated: String,
    #[serde(default)]
    pub process_names: Vec<Sig>,
    #[serde(default)]
    pub path_fragments: Vec<Sig>,
    #[serde(default)]
    pub config_paths: Vec<Sig>,
    #[serde(default)]
    pub model_extensions: Vec<String>,
    #[serde(default)]
    pub model_min_bytes: u64,
    #[serde(default)]
    pub listener_ports: Vec<PortSig>,
    #[serde(default)]
    pub ai_domains: Vec<String>,
    #[serde(default)]
    pub ai_domain_weight: i64,
    #[serde(default)]
    pub packages: Vec<Sig>,
    #[serde(default)]
    pub browser_extension_ids: Vec<Sig>,
    #[serde(default)]
    pub remote_access_tools: Vec<Sig>,
    #[serde(default)]
    pub screen_share_tools: Vec<Sig>,
    #[serde(default)]
    pub virtualization_tools: Vec<Sig>,
    #[serde(default)]
    pub portable_launcher_hints: Vec<Sig>,
    #[serde(default)]
    pub allowlist_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Category {
    AiTool,
    AiChatSite,
    RemoteAccess,
    ScreenShare,
    Virtualization,
    ModelFile,
    AiConfig,
    AiPackage,
    BrowserExtension,
    SuspiciousLocation,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::AiTool => "ai_tool",
            Category::AiChatSite => "ai_chat_site",
            Category::RemoteAccess => "remote_access",
            Category::ScreenShare => "screen_share",
            Category::Virtualization => "virtualization",
            Category::ModelFile => "model_file",
            Category::AiConfig => "ai_config",
            Category::AiPackage => "ai_package",
            Category::BrowserExtension => "browser_extension",
            Category::SuspiciousLocation => "suspicious_location",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub category: Category,
    pub label: String,
    pub pattern: String,
    pub weight: i64,
}

impl Signatures {
    pub fn embedded() -> Signatures {
        serde_json::from_str(EMBEDDED).expect("embedded signature file must parse")
    }

    pub fn load(path: Option<&Path>) -> Result<Signatures> {
        match path {
            Some(p) => {
                let text = std::fs::read_to_string(p)?;
                Ok(serde_json::from_str(&text)?)
            }
            None => Ok(Signatures::embedded()),
        }
    }

    pub fn file_beside_executable() -> std::path::PathBuf {
        crate::casepath::exe_dir().join("signatures.json")
    }

    pub fn load_preferred() -> (Signatures, Option<std::path::PathBuf>, Option<String>) {
        let p = Signatures::file_beside_executable();
        if p.is_file() {
            match Signatures::load(Some(&p)) {
                Ok(s) => return (s, Some(p), None),
                Err(e) => {
                    return (
                        Signatures::embedded(),
                        None,
                        Some(format!("{} could not be read: {e}", p.display())),
                    )
                }
            }
        }
        (Signatures::embedded(), None, None)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self)?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        std::fs::write(path, text)?;
        Ok(())
    }

    pub fn counts(&self) -> Vec<(&'static str, usize)> {
        vec![
            ("process names", self.process_names.len()),
            ("path fragments", self.path_fragments.len()),
            ("config paths", self.config_paths.len()),
            ("ai domains", self.ai_domains.len()),
            ("listener ports", self.listener_ports.len()),
            ("packages", self.packages.len()),
            ("browser extensions", self.browser_extension_ids.len()),
            ("remote access tools", self.remote_access_tools.len()),
            ("screen share tools", self.screen_share_tools.len()),
            ("virtualization tools", self.virtualization_tools.len()),
            ("portable launcher hints", self.portable_launcher_hints.len()),
            ("model extensions", self.model_extensions.len()),
            ("allowlist paths", self.allowlist_paths.len()),
        ]
    }

    pub fn total(&self) -> usize {
        self.counts().iter().map(|(_, n)| n).sum()
    }

    pub fn is_allowlisted(&self, path_lower: &str) -> bool {
        self.allowlist_paths.iter().any(|a| path_lower.starts_with(a))
    }

    fn match_list(list: &[Sig], hay: &str, cat: Category, out: &mut Vec<Hit>) {
        for s in list {
            if hay.contains(&s.name.to_lowercase()) {
                out.push(Hit {
                    category: cat.clone(),
                    label: s.label.clone(),
                    pattern: s.name.clone(),
                    weight: s.weight,
                });
            }
        }
    }

    pub fn match_image(&self, image: &str, cmdline: Option<&str>) -> Vec<Hit> {
        let path = image.replace('/', "\\").to_lowercase();
        let unix = image.to_lowercase();
        let name = crate::model::basename(&unix).to_lowercase();
        let mut hits = Vec::new();
        for s in &self.process_names {
            let pat = s.name.to_lowercase();
            if name == pat || name == format!("{pat}.exe") || name.starts_with(&format!("{pat} ")) || name == pat.trim_end_matches(".exe") {
                hits.push(Hit {
                    category: Category::AiTool,
                    label: s.label.clone(),
                    pattern: s.name.clone(),
                    weight: s.weight,
                });
            }
        }
        Self::match_list(&self.path_fragments, &path, Category::AiTool, &mut hits);
        Self::match_list(&self.path_fragments, &unix, Category::AiTool, &mut hits);
        Self::match_list(&self.remote_access_tools, &name, Category::RemoteAccess, &mut hits);
        Self::match_list(&self.screen_share_tools, &name, Category::ScreenShare, &mut hits);
        Self::match_list(&self.virtualization_tools, &name, Category::Virtualization, &mut hits);
        if !self.is_allowlisted(&path) && !self.is_allowlisted(&unix) {
            Self::match_list(&self.portable_launcher_hints, &path, Category::SuspiciousLocation, &mut hits);
            Self::match_list(&self.portable_launcher_hints, &unix, Category::SuspiciousLocation, &mut hits);
        }
        if let Some(c) = cmdline {
            let cl = c.to_lowercase();
            for s in &self.process_names {
                if cl.contains(&format!(" {}", s.name.to_lowercase()))
                    || cl.starts_with(&s.name.to_lowercase())
                {
                    hits.push(Hit {
                        category: Category::AiTool,
                        label: format!("{} referenced on the command line", s.label),
                        pattern: s.name.clone(),
                        weight: (s.weight / 2).max(10),
                    });
                }
            }
            for d in &self.ai_domains {
                if cl.contains(&d.to_lowercase()) {
                    hits.push(Hit {
                        category: Category::AiChatSite,
                        label: format!("Command line references {d}"),
                        pattern: d.clone(),
                        weight: self.ai_domain_weight,
                    });
                }
            }
        }
        hits.sort_by(|a, b| b.weight.cmp(&a.weight));
        hits.dedup_by(|a, b| a.pattern == b.pattern && a.category == b.category);
        hits
    }

    pub fn match_path(&self, path: &str, size: Option<u64>) -> Vec<Hit> {
        let p = path.to_lowercase().replace('\\', "/");
        let mut hits = Vec::new();
        for s in &self.config_paths {
            let pat = s.name.to_lowercase().replace('\\', "/");
            if p.contains(&format!("/{pat}")) || p.ends_with(&pat) || p.contains(&format!("{pat}/")) {
                hits.push(Hit {
                    category: Category::AiConfig,
                    label: s.label.clone(),
                    pattern: s.name.clone(),
                    weight: s.weight,
                });
            }
        }
        Self::match_list(&self.path_fragments, &p, Category::AiTool, &mut hits);
        for ext in &self.model_extensions {
            if p.ends_with(ext) {
                let big = size.map(|s| s >= self.model_min_bytes).unwrap_or(false);
                let unknown_size = size.unwrap_or(0) == 0;
                hits.push(Hit {
                    category: Category::ModelFile,
                    label: if big {
                        format!("Local model file ({ext}) of {} MiB", size.unwrap_or(0) / (1 << 20))
                    } else {
                        format!("File with model extension {ext}")
                    },
                    pattern: ext.clone(),
                    weight: if big {
                        65
                    } else if unknown_size {
                        40
                    } else {
                        15
                    },
                });
            }
        }
        hits.sort_by(|a, b| b.weight.cmp(&a.weight));
        hits.dedup_by(|a, b| a.pattern == b.pattern && a.category == b.category);
        hits
    }

    pub fn match_url(&self, url: &str) -> Option<Hit> {
        let host = crate::win::browser::host_of(url);
        let full = url.to_lowercase();
        for d in &self.ai_domains {
            let dl = d.to_lowercase();
            if dl.contains('/') {
                if full.contains(&dl) {
                    return Some(Hit {
                        category: Category::AiChatSite,
                        label: format!("Visited {d}"),
                        pattern: d.clone(),
                        weight: self.ai_domain_weight,
                    });
                }
            } else if host == dl || host.ends_with(&format!(".{dl}")) {
                return Some(Hit {
                    category: Category::AiChatSite,
                    label: format!("Visited {d}"),
                    pattern: d.clone(),
                    weight: self.ai_domain_weight,
                });
            }
        }
        None
    }

    pub fn match_port(&self, port: u16) -> Option<Hit> {
        self.listener_ports.iter().find(|p| p.port == port).map(|p| Hit {
            category: Category::AiTool,
            label: format!("Listening on port {} ({})", p.port, p.label),
            pattern: p.port.to_string(),
            weight: p.weight,
        })
    }

    pub fn match_package(&self, name: &str) -> Option<Hit> {
        let n = name.to_lowercase();
        self.packages
            .iter()
            .find(|p| p.name.to_lowercase() == n)
            .map(|p| Hit {
                category: Category::AiPackage,
                label: p.label.clone(),
                pattern: p.name.clone(),
                weight: p.weight,
            })
    }

    pub fn match_extension_id(&self, id: &str, name: &str) -> Option<Hit> {
        let idl = id.to_lowercase();
        if let Some(s) = self
            .browser_extension_ids
            .iter()
            .find(|e| e.name.to_lowercase() == idl)
        {
            if s.weight == 0 {
                return None;
            }
            return Some(Hit {
                category: Category::BrowserExtension,
                label: s.label.clone(),
                pattern: s.name.clone(),
                weight: s.weight,
            });
        }
        let nl = name.to_lowercase();
        for s in &self.process_names {
            if !nl.is_empty() && nl.contains(&s.name.to_lowercase()) {
                return Some(Hit {
                    category: Category::BrowserExtension,
                    label: format!("Browser extension matching {}", s.label),
                    pattern: s.name.clone(),
                    weight: (s.weight / 2).max(20),
                });
            }
        }
        None
    }
}

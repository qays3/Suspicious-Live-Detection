use crate::theme;
use sdcore::ai::sigs::Signatures;
use sdcore::live::{self, LiveProcess, LiveSnapshot};
use egui::{Align2, Color32, FontId, Pos2, Rect, Sense, Stroke, Vec2};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const NODE_W: f32 = 232.0;
const NODE_H: f32 = 32.0;
const GAP_X: f32 = 86.0;
const GAP_Y: f32 = 6.0;
const FLASH_SECONDS: f32 = 12.0;

pub struct Tick {
    pub snapshot: LiveSnapshot,
    pub at: Instant,
}

struct Worker {
    rx: Receiver<Tick>,
    stop: Arc<AtomicBool>,
    interval: Arc<AtomicU64>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct Node {
    pid: i64,
    ppid: i64,
    name: String,
    image: String,
    cmdline: String,
    user: String,
    container: String,
    rss_bytes: i64,
    threads: i64,
    start_ms: Option<i64>,
    exe_deleted: bool,
    hits: Vec<String>,
    score: i64,
    depth: usize,
    rect: Rect,
    first_seen: Instant,
    descendants: usize,
}

impl Node {
    fn is_new(&self, now: Instant) -> bool {
        now.duration_since(self.first_seen).as_secs_f32() < FLASH_SECONDS
    }
}

pub struct LiveMap {
    worker: Option<Worker>,
    sigs: Signatures,
    nodes: Vec<Node>,
    index: HashMap<i64, usize>,
    first_seen: HashMap<i64, Instant>,
    gone: Vec<(String, i64, Instant)>,
    started: Vec<(String, i64, Instant)>,
    errors: Vec<String>,
    hostname: String,
    raw: Vec<LiveProcess>,
    hide_kernel: bool,
    kernel_hidden: usize,
    content: Vec<f32>,
    extent: Vec2,
    pan: Vec2,
    zoom: f32,
    fitted: bool,
    selected: Option<i64>,
    filter: String,
    only_flagged: bool,
    paused: bool,
    interval_seconds: u64,
    primed: bool,
    last_tick: Option<Instant>,
    tick_count: u64,
    collect_ms: u64,
}

impl Default for LiveMap {
    fn default() -> Self {
        LiveMap {
            worker: None,
            sigs: Signatures::embedded(),
            nodes: Vec::new(),
            index: HashMap::new(),
            first_seen: HashMap::new(),
            gone: Vec::new(),
            started: Vec::new(),
            errors: Vec::new(),
            hostname: String::new(),
            raw: Vec::new(),
            hide_kernel: true,
            kernel_hidden: 0,
            content: Vec::new(),
            extent: Vec2::ZERO,
            pan: Vec2::ZERO,
            zoom: 1.0,
            fitted: false,
            selected: None,
            filter: String::new(),
            only_flagged: false,
            paused: false,
            interval_seconds: 2,
            primed: false,
            last_tick: None,
            tick_count: 0,
            collect_ms: 0,
        }
    }
}

impl LiveMap {
    pub fn signatures(&mut self, sigs: Signatures) {
        self.sigs = sigs;
    }

    pub fn running(&self) -> bool {
        self.worker.is_some()
    }

    pub fn process_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn flagged_count(&self) -> usize {
        self.nodes.iter().filter(|n| !n.hits.is_empty()).count()
    }

    pub fn start(&mut self) {
        if self.worker.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel::<Tick>();
        let stop = Arc::new(AtomicBool::new(false));
        let interval = Arc::new(AtomicU64::new(self.interval_seconds.max(1)));
        let thread_stop = stop.clone();
        let thread_interval = interval.clone();
        std::thread::spawn(move || loop {
            if thread_stop.load(Ordering::Relaxed) {
                return;
            }
            let began = Instant::now();
            let snapshot = live::collect();
            if thread_stop.load(Ordering::Relaxed) {
                return;
            }
            if tx
                .send(Tick {
                    snapshot,
                    at: Instant::now(),
                })
                .is_err()
            {
                return;
            }
            let wait = Duration::from_secs(thread_interval.load(Ordering::Relaxed).max(1));
            let spent = began.elapsed();
            let mut left = wait.saturating_sub(spent);
            while !left.is_zero() {
                if thread_stop.load(Ordering::Relaxed) {
                    return;
                }
                let step = left.min(Duration::from_millis(150));
                std::thread::sleep(step);
                left -= step;
            }
        });
        self.worker = Some(Worker {
            rx,
            stop,
            interval,
        });
    }

    pub fn stop(&mut self) {
        self.worker = None;
    }

    fn pump(&mut self) -> bool {
        let mut latest: Option<Tick> = None;
        let mut disconnected = false;
        if let Some(worker) = &self.worker {
            loop {
                match worker.rx.try_recv() {
                    Ok(tick) => latest = Some(tick),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.worker = None;
        }
        match latest {
            Some(tick) => {
                if !self.paused {
                    let began = Instant::now();
                    self.apply(tick);
                    self.collect_ms = began.elapsed().as_millis() as u64;
                }
                true
            }
            None => false,
        }
    }

    fn apply(&mut self, tick: Tick) {
        let now = tick.at;
        let snapshot = tick.snapshot;
        self.hostname = snapshot.system.hostname.clone();
        self.errors = snapshot.errors.clone();
        self.raw = snapshot.processes;
        self.rebuild(now, true);
        self.last_tick = Some(now);
        self.tick_count += 1;
    }

    fn kernel_pids(&self) -> HashSet<i64> {
        let mut out: HashSet<i64> = HashSet::new();
        let mut roots: Vec<i64> = Vec::new();
        for p in &self.raw {
            let name = p.name.to_lowercase();
            if name == "kthreadd" || name == "[kthreadd]" {
                roots.push(p.pid);
            }
        }
        if roots.is_empty() {
            return out;
        }
        let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
        for p in &self.raw {
            children.entry(p.ppid).or_default().push(p.pid);
        }
        let mut stack = roots;
        while let Some(pid) = stack.pop() {
            if !out.insert(pid) {
                continue;
            }
            if let Some(kids) = children.get(&pid) {
                stack.extend(kids.iter().copied());
            }
        }
        out
    }

    fn rebuild(&mut self, now: Instant, from_tick: bool) {
        let kernel = if self.hide_kernel {
            self.kernel_pids()
        } else {
            HashSet::new()
        };
        self.kernel_hidden = kernel.len();
        let visible: Vec<LiveProcess> = self
            .raw
            .iter()
            .filter(|p| !kernel.contains(&p.pid))
            .cloned()
            .collect();

        let present: HashSet<i64> = visible.iter().map(|p| p.pid).collect();
        let had_any = !self.nodes.is_empty();
        if from_tick {
            let known: Vec<(i64, String)> =
                self.nodes.iter().map(|n| (n.pid, n.name.clone())).collect();
            for (pid, name) in known {
                if !present.contains(&pid) {
                    self.first_seen.remove(&pid);
                    self.gone.push((name, pid, now));
                }
            }
        }
        self.first_seen.retain(|pid, _| present.contains(pid));

        let baseline = !self.primed;
        let stamp = if baseline {
            now - Duration::from_secs_f32(FLASH_SECONDS * 4.0)
        } else {
            now
        };
        let mut nodes: Vec<Node> = Vec::with_capacity(visible.len());
        for p in &visible {
            let fresh = !self.first_seen.contains_key(&p.pid);
            let seen = *self.first_seen.entry(p.pid).or_insert(stamp);
            let (hits, score) = self.score(p);
            if fresh && had_any && from_tick && !baseline {
                self.started.push((p.name.clone(), p.pid, now));
            }
            nodes.push(Node {
                pid: p.pid,
                ppid: p.ppid,
                name: if p.name.is_empty() {
                    format!("pid {}", p.pid)
                } else {
                    p.name.clone()
                },
                image: p.image.clone(),
                cmdline: p.cmdline.clone(),
                user: p.user.clone(),
                container: p.container.clone(),
                rss_bytes: p.rss_bytes,
                threads: p.threads,
                start_ms: p.start_ms,
                exe_deleted: p.exe_deleted,
                hits,
                score,
                depth: 0,
                rect: Rect::NOTHING,
                first_seen: seen,
                descendants: 0,
            });
        }

        let cut = now - Duration::from_secs_f32(FLASH_SECONDS * 6.0);
        self.gone.retain(|(_, _, t)| *t > cut);
        self.started.retain(|(_, _, t)| *t > cut);
        if self.gone.len() > 300 {
            let drop = self.gone.len() - 300;
            self.gone.drain(0..drop);
        }
        if self.started.len() > 300 {
            let drop = self.started.len() - 300;
            self.started.drain(0..drop);
        }

        self.nodes = nodes;
        if from_tick {
            self.primed = true;
        }
        self.layout();
    }

    fn score(&self, p: &LiveProcess) -> (Vec<String>, i64) {
        let cmd = if p.cmdline.is_empty() {
            None
        } else {
            Some(p.cmdline.as_str())
        };
        let image = if p.image.is_empty() {
            p.name.as_str()
        } else {
            p.image.as_str()
        };
        let mut labels: Vec<String> = Vec::new();
        let mut score = 0i64;
        for hit in self.sigs.match_image(image, cmd) {
            score += hit.weight;
            if !labels.contains(&hit.label) {
                labels.push(hit.label);
            }
        }
        if p.exe_deleted {
            score += 40;
            labels.push("image deleted from disk".to_string());
        }
        (labels, score.min(100))
    }

    fn layout(&mut self) {
        let count = self.nodes.len();
        self.index.clear();
        for (i, n) in self.nodes.iter().enumerate() {
            self.index.insert(n.pid, i);
        }

        let mut children: HashMap<i64, Vec<usize>> = HashMap::new();
        let mut roots: Vec<usize> = Vec::new();
        for (i, n) in self.nodes.iter().enumerate() {
            let parent = self.index.get(&n.ppid).copied();
            match parent {
                Some(p) if p != i => children.entry(n.ppid).or_default().push(i),
                _ => roots.push(i),
            }
        }
        for list in children.values_mut() {
            list.sort_by_key(|i| (self.nodes[*i].name.to_lowercase(), self.nodes[*i].pid));
        }
        roots.sort_by_key(|i| (self.nodes[*i].name.to_lowercase(), self.nodes[*i].pid));

        let mut row = 0f32;
        let mut max_depth = 0usize;
        let mut stack: Vec<(usize, usize, bool)> = Vec::new();
        let mut visited = vec![false; count];
        for r in roots.into_iter().rev() {
            stack.push((r, 0, false));
        }
        let mut subtree_rows: Vec<(usize, f32)> = Vec::new();
        while let Some((i, depth, closing)) = stack.pop() {
            if closing {
                let start = subtree_rows.pop().map(|(_, r)| r).unwrap_or(row);
                self.nodes[i].descendants = ((row - start) as usize).saturating_sub(1);
                continue;
            }
            if visited[i] {
                continue;
            }
            visited[i] = true;
            max_depth = max_depth.max(depth);
            let x = depth as f32 * (NODE_W + GAP_X);
            let y = row * (NODE_H + GAP_Y);
            self.nodes[i].depth = depth;
            self.nodes[i].rect =
                Rect::from_min_size(Pos2::new(x, y), Vec2::new(NODE_W, NODE_H));
            subtree_rows.push((i, row));
            row += 1.0;
            stack.push((i, depth, true));
            let pid = self.nodes[i].pid;
            if let Some(kids) = children.get(&pid) {
                for k in kids.iter().rev() {
                    if !visited[*k] {
                        stack.push((*k, depth + 1, false));
                    }
                }
            }
        }
        for i in 0..count {
            if !visited[i] {
                let y = row * (NODE_H + GAP_Y);
                self.nodes[i].depth = 0;
                self.nodes[i].rect =
                    Rect::from_min_size(Pos2::new(0.0, y), Vec2::new(NODE_W, NODE_H));
                row += 1.0;
            }
        }

        self.content = vec![0.0; max_depth + 1];
        self.extent = Vec2::new(
            (max_depth as f32 + 1.0) * (NODE_W + GAP_X),
            row * (NODE_H + GAP_Y),
        );
    }

    fn matches(&self, n: &Node) -> bool {
        if self.only_flagged && n.hits.is_empty() {
            return false;
        }
        if self.filter.trim().is_empty() {
            return true;
        }
        let needle = self.filter.to_lowercase();
        n.name.to_lowercase().contains(&needle)
            || n.image.to_lowercase().contains(&needle)
            || n.cmdline.to_lowercase().contains(&needle)
            || n.user.to_lowercase().contains(&needle)
            || n.pid.to_string().contains(&needle)
    }

    fn fit(&mut self, view: Rect) {
        if self.extent.x <= 1.0 || self.extent.y <= 1.0 {
            return;
        }
        let sx = (view.width() - 40.0) / self.extent.x;
        let sy = (view.height() - 40.0) / self.extent.y;
        self.zoom = if sy >= sx {
            sx.min(1.0).max(0.3)
        } else {
            sx.clamp(0.45, 1.0)
        };
        self.pan = Vec2::new(20.0, 20.0);
        self.fitted = true;
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        let changed = self.pump();
        if self.worker.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(400));
        }
        if changed {
            self.fitted = self.fitted && !self.nodes.is_empty();
        }

        self.ui_controls(ui);
        ui.add_space(4.0);

        if self.worker.is_none() && self.nodes.is_empty() {
            theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                ui.label(
                    egui::RichText::new("The live map is not running.")
                        .color(theme::TEXT)
                        .size(14.0),
                );
                ui.label(
                    egui::RichText::new(
                        "Press start to read the process table of this workstation every few seconds and draw it as a parent to child diagram. Processes that appear while you watch are outlined in green, processes that match an ai signature in red.",
                    )
                    .color(theme::MUTED),
                );
            });
            return;
        }
        if self.nodes.is_empty() {
            ui.label(egui::RichText::new("reading the process table").color(theme::MUTED));
            return;
        }

        let detail = self.selected.and_then(|pid| {
            self.index
                .get(&pid)
                .and_then(|i| self.nodes.get(*i))
                .cloned()
        });

        if let Some(node) = detail {
            egui::Panel::right("live_detail")
                .resizable(true)
                .default_size(340.0)
                .min_size(260.0)
                .max_size(520.0)
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("live_detail_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.ui_detail(ui, &node));
                });
        }
        self.ui_canvas(ui);
        self.ui_legend(ui);
    }

    fn ui_controls(&mut self, ui: &mut egui::Ui) {
        theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if self.worker.is_some() {
                    if ui.button("Stop").clicked() {
                        self.stop();
                    }
                } else if ui.button("Start live map").clicked() {
                    self.start();
                }
                ui.checkbox(&mut self.paused, "hold the picture");
                ui.separator();
                ui.label(egui::RichText::new("refresh").color(theme::MUTED));
                let mut secs = self.interval_seconds as i64;
                if ui
                    .add(
                        egui::DragValue::new(&mut secs)
                            .range(1..=60)
                            .suffix(" s")
                            .speed(0.2),
                    )
                    .changed()
                {
                    self.interval_seconds = secs.clamp(1, 60) as u64;
                    if let Some(w) = &self.worker {
                        w.interval
                            .store(self.interval_seconds, Ordering::Relaxed);
                    }
                }
                ui.separator();
                ui.label(egui::RichText::new("Filter").color(theme::MUTED));
                ui.add_sized(
                    [200.0, 22.0],
                    egui::TextEdit::singleline(&mut self.filter).hint_text("name, path, pid"),
                );
                ui.checkbox(&mut self.only_flagged, "flagged only");
                if ui
                    .checkbox(&mut self.hide_kernel, "hide kernel threads")
                    .changed()
                {
                    let now = Instant::now();
                    self.rebuild(now, false);
                    self.fitted = false;
                }
                ui.separator();
                if ui.button("Fit").clicked() {
                    self.fitted = false;
                }
                if ui.button("100%").clicked() {
                    self.zoom = 1.0;
                    self.pan = Vec2::new(20.0, 20.0);
                    self.fitted = true;
                }
                if self.selected.is_some() && ui.button("Clear selection").clicked() {
                    self.selected = None;
                }
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let flagged = self.flagged_count();
                ui.label(
                    egui::RichText::new(format!("{} processes", self.nodes.len()))
                        .color(theme::TEXT),
                );
                ui.label(egui::RichText::new("|").color(theme::LINE));
                ui.label(
                    egui::RichText::new(format!("{} flagged", flagged)).color(if flagged > 0 {
                        theme::CRITICAL
                    } else {
                        theme::MUTED
                    }),
                );
                ui.label(egui::RichText::new("|").color(theme::LINE));
                let recent_new = self
                    .nodes
                    .iter()
                    .filter(|n| n.is_new(Instant::now()))
                    .count();
                ui.label(
                    egui::RichText::new(format!("{} started just now", recent_new)).color(
                        if recent_new > 0 {
                            theme::OK
                        } else {
                            theme::MUTED
                        },
                    ),
                );
                ui.label(egui::RichText::new("|").color(theme::LINE));
                let age = self
                    .last_tick
                    .map(|t| t.elapsed().as_secs_f32())
                    .unwrap_or(0.0);
                ui.label(
                    egui::RichText::new(format!(
                        "refresh {} | {:.0}s ago | draw {} ms",
                        self.tick_count, age, self.collect_ms
                    ))
                    .color(theme::DIM),
                );
                if self.kernel_hidden > 0 {
                    ui.label(egui::RichText::new("|").color(theme::LINE));
                    ui.label(
                        egui::RichText::new(format!("{} kernel threads hidden", self.kernel_hidden))
                            .color(theme::DIM),
                    );
                }
                if !self.hostname.is_empty() {
                    ui.label(egui::RichText::new("|").color(theme::LINE));
                    ui.label(egui::RichText::new(&self.hostname).color(theme::SECONDARY));
                }
            });
            if !self.errors.is_empty() {
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(format!(
                        "{} source could not be read: {}",
                        self.errors.len(),
                        self.errors.join("; ")
                    ))
                    .color(theme::MEDIUM)
                    .size(11.0),
                );
            }
        });
    }

    fn ui_canvas(&mut self, ui: &mut egui::Ui) {
        let mut size = ui.available_size();
        size.y = (size.y - 22.0).max(120.0);
        let (response, painter) = ui.allocate_painter(size, Sense::click_and_drag());
        let view = response.rect;
        painter.rect_filled(view, 8.0, theme::PANEL);
        painter.rect_stroke(
            view,
            8.0,
            Stroke::new(1.0, theme::LINE),
            egui::StrokeKind::Inside,
        );

        if !self.fitted {
            self.fit(view);
        }

        if response.dragged() {
            self.pan += response.drag_delta();
        }
        if response.hovered() {
            let scroll = ui.ctx().input(|i| i.smooth_scroll_delta.y);
            let zoom_gesture = ui.ctx().input(|i| i.zoom_delta());
            if scroll.abs() > 0.1 || (zoom_gesture - 1.0).abs() > 0.001 {
                let pointer = ui
                    .ctx()
                    .input(|i| i.pointer.hover_pos())
                    .unwrap_or(view.center());
                let before = self.zoom;
                let factor = if (zoom_gesture - 1.0).abs() > 0.001 {
                    zoom_gesture
                } else {
                    1.0 + scroll * 0.0016
                };
                self.zoom = (self.zoom * factor).clamp(0.08, 3.0);
                let local = pointer - view.min - self.pan;
                self.pan -= local * (self.zoom / before - 1.0);
            }
        }

        let to_screen = |p: Pos2, pan: Vec2, zoom: f32| -> Pos2 {
            view.min + pan + Vec2::new(p.x * zoom, p.y * zoom)
        };
        let zoom = self.zoom;
        let pan = self.pan;
        let clip = view.shrink(1.0);
        let painter = painter.with_clip_rect(clip);
        let now = Instant::now();

        for node in &self.nodes {
            let Some(parent_i) = self.index.get(&node.ppid).copied() else {
                continue;
            };
            let parent = &self.nodes[parent_i];
            if parent.pid == node.pid {
                continue;
            }
            let from = to_screen(
                Pos2::new(parent.rect.max.x, parent.rect.center().y),
                pan,
                zoom,
            );
            let to = to_screen(Pos2::new(node.rect.min.x, node.rect.center().y), pan, zoom);
            if from.x > clip.max.x && to.x > clip.max.x {
                continue;
            }
            if from.y < clip.min.y - 40.0 && to.y < clip.min.y - 40.0 {
                continue;
            }
            if from.y > clip.max.y + 40.0 && to.y > clip.max.y + 40.0 {
                continue;
            }
            let dim = !self.matches(node) && !self.matches(parent);
            let color = if dim {
                theme::LINE
            } else if !node.hits.is_empty() {
                theme::CRITICAL.linear_multiply(0.75)
            } else if node.is_new(now) {
                theme::OK.linear_multiply(0.7)
            } else {
                theme::BAR
            };
            let mid = (from.x + to.x) * 0.5;
            painter.line_segment([from, Pos2::new(mid, from.y)], Stroke::new(1.0, color));
            painter.line_segment(
                [Pos2::new(mid, from.y), Pos2::new(mid, to.y)],
                Stroke::new(1.0, color),
            );
            painter.line_segment([Pos2::new(mid, to.y), to], Stroke::new(1.0, color));
        }

        let mut clicked: Option<i64> = None;
        let mut tip: Option<(Pos2, String)> = None;
        let pointer = response.interact_pointer_pos();
        let hover = ui.ctx().input(|i| i.pointer.hover_pos());
        let label_font = FontId::proportional((12.0 * zoom).clamp(7.0, 14.0));
        let small_font = FontId::monospace((10.0 * zoom).clamp(6.0, 12.0));
        let show_text = zoom > 0.42;

        for node in &self.nodes {
            let min = to_screen(node.rect.min, pan, zoom);
            let size = Vec2::new(node.rect.width() * zoom, node.rect.height() * zoom);
            let rect = Rect::from_min_size(min, size);
            if !clip.intersects(rect) {
                continue;
            }
            let shown = self.matches(node);
            let selected = self.selected == Some(node.pid);
            let fresh = node.is_new(now);
            let flagged = !node.hits.is_empty();

            let fill = if !shown {
                theme::PANEL_ALT.linear_multiply(0.45)
            } else if flagged {
                Color32::from_rgb(0x2A, 0x0E, 0x14)
            } else if fresh {
                Color32::from_rgb(0x0C, 0x22, 0x1A)
            } else {
                theme::PANEL_ALT
            };
            let stroke_color = if selected {
                theme::ACCENT
            } else if !shown {
                theme::LINE
            } else if flagged {
                theme::CRITICAL
            } else if fresh {
                theme::OK
            } else {
                theme::LINE
            };
            let stroke_w = if selected || flagged { 2.0 } else { 1.0 };
            painter.rect_filled(rect, 5.0, fill);
            painter.rect_stroke(
                rect,
                5.0,
                Stroke::new(stroke_w, stroke_color),
                egui::StrokeKind::Inside,
            );
            if flagged {
                let bar = Rect::from_min_size(rect.min, Vec2::new(3.0_f32.max(3.0 * zoom), rect.height()));
                painter.rect_filled(bar, 2.0, theme::CRITICAL);
            }

            if show_text {
                let text_color = if !shown {
                    theme::DIM
                } else if flagged {
                    theme::TEXT
                } else {
                    theme::TEXT
                };
                painter.text(
                    rect.min + Vec2::new(8.0 * zoom, 4.0 * zoom),
                    Align2::LEFT_TOP,
                    &node.name,
                    label_font.clone(),
                    text_color,
                );
                let mut line = format!("pid {}", node.pid);
                if !node.user.is_empty() {
                    line.push_str(&format!("  {}", node.user));
                }
                if node.descendants > 0 {
                    line.push_str(&format!("  +{}", node.descendants));
                }
                painter.text(
                    rect.min + Vec2::new(8.0 * zoom, 18.0 * zoom),
                    Align2::LEFT_TOP,
                    line,
                    small_font.clone(),
                    if shown { theme::MUTED } else { theme::DIM },
                );
            }

            if let Some(p) = pointer {
                if response.clicked() && rect.contains(p) {
                    clicked = Some(node.pid);
                }
            }
            if let Some(h) = hover {
                if rect.contains(h) {
                    tip = Some((h, format!("{} (pid {})", node.name, node.pid)));
                }
            }
        }

        if let Some((at, text)) = tip {
            let galley =
                painter.layout_no_wrap(text, FontId::proportional(12.0), theme::TEXT);
            let size = galley.rect.size() + Vec2::new(14.0, 8.0);
            let mut origin = at + Vec2::new(14.0, 16.0);
            if origin.x + size.x > clip.max.x {
                origin.x = clip.max.x - size.x - 4.0;
            }
            if origin.y + size.y > clip.max.y {
                origin.y = at.y - size.y - 8.0;
            }
            let box_rect = Rect::from_min_size(origin, size);
            painter.rect_filled(box_rect, 5.0, theme::BG);
            painter.rect_stroke(
                box_rect,
                5.0,
                Stroke::new(1.0, theme::PRIMARY),
                egui::StrokeKind::Inside,
            );
            painter.galley(origin + Vec2::new(7.0, 4.0), galley, theme::TEXT);
        }

        if let Some(pid) = clicked {
            self.selected = if self.selected == Some(pid) {
                None
            } else {
                Some(pid)
            };
        }

    }

    fn ui_legend(&self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            for (color, text) in [
                (theme::CRITICAL, "matches an ai signature"),
                (theme::OK, "started while watching"),
                (theme::LINE, "already running"),
            ] {
                let (rect, _) =
                    ui.allocate_exact_size(Vec2::new(10.0, 10.0), egui::Sense::hover());
                ui.painter().circle_filled(rect.center(), 4.0, color);
                ui.label(egui::RichText::new(text).color(theme::MUTED).size(11.0));
                ui.add_space(10.0);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    egui::RichText::new("drag to pan, scroll to zoom, click a box for detail")
                        .color(theme::DIM)
                        .size(11.0),
                );
            });
        });
    }

    fn ui_detail(&mut self, ui: &mut egui::Ui, node: &Node) {
        theme::card(theme::PANEL, if node.hits.is_empty() { theme::LINE } else { theme::CRITICAL })
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(&node.name)
                        .color(theme::SECONDARY)
                        .size(15.0)
                        .strong(),
                );
                if !node.hits.is_empty() {
                    ui.label(
                        egui::RichText::new(format!("flagged, score {}", node.score))
                            .color(theme::CRITICAL)
                            .strong(),
                    );
                    for hit in &node.hits {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("- {}", hit)).color(theme::TEXT),
                            )
                            .wrap(),
                        );
                    }
                    ui.add_space(4.0);
                }
                let parent = self
                    .index
                    .get(&node.ppid)
                    .and_then(|i| self.nodes.get(*i))
                    .map(|p| format!("{} (pid {})", p.name, p.pid))
                    .unwrap_or_else(|| format!("pid {}", node.ppid));
                let started = node
                    .start_ms
                    .map(sdcore::timeconv::fmt_ms_local)
                    .unwrap_or_else(|| "unknown".to_string());
                let rows: Vec<(&str, String)> = vec![
                    ("pid", node.pid.to_string()),
                    ("parent", parent),
                    ("user", if node.user.is_empty() { "unknown".into() } else { node.user.clone() }),
                    ("started", started),
                    ("image", if node.image.is_empty() { "unknown".into() } else { node.image.clone() }),
                    ("threads", node.threads.to_string()),
                    ("memory", format!("{:.1} MiB", node.rss_bytes as f64 / 1048576.0)),
                    ("children", node.descendants.to_string()),
                ];
                for (k, v) in rows {
                    ui.horizontal_top(|ui| {
                        ui.add_sized(
                            [72.0, 16.0],
                            egui::Label::new(egui::RichText::new(k).color(theme::MUTED).size(11.0)),
                        );
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(v).color(theme::TEXT).size(11.0),
                            )
                            .wrap(),
                        );
                    });
                }
                if !node.container.is_empty() {
                    ui.label(
                        egui::RichText::new(format!("container {}", node.container))
                            .color(theme::INFO)
                            .size(11.0),
                    );
                }
                if node.exe_deleted {
                    ui.label(
                        egui::RichText::new("the image is no longer on disk")
                            .color(theme::CRITICAL)
                            .size(11.0),
                    );
                }
                if !node.cmdline.is_empty() {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new("command line").color(theme::MUTED).size(11.0));
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&node.cmdline)
                                .color(theme::TEXT)
                                .monospace()
                                .size(11.0),
                        )
                        .wrap(),
                    );
                }
            });

        if !self.started.is_empty() || !self.gone.is_empty() {
            ui.add_space(6.0);
            theme::card(theme::PANEL, theme::LINE).show(ui, |ui| {
                ui.label(egui::RichText::new("while watching").color(theme::SECONDARY));
                for (name, pid, _) in self.started.iter().rev().take(12) {
                    ui.label(
                        egui::RichText::new(format!("started  {} (pid {})", name, pid))
                            .color(theme::OK)
                            .size(11.0),
                    );
                }
                for (name, pid, _) in self.gone.iter().rev().take(12) {
                    ui.label(
                        egui::RichText::new(format!("ended    {} (pid {})", name, pid))
                            .color(theme::DIM)
                            .size(11.0),
                    );
                }
            });
        }
    }
}

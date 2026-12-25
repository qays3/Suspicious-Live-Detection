use egui::Color32;

pub const BG: Color32 = Color32::from_rgb(0x05, 0x08, 0x0F);
pub const PANEL: Color32 = Color32::from_rgb(0x0A, 0x11, 0x20);
pub const PANEL_ALT: Color32 = Color32::from_rgb(0x14, 0x1B, 0x30);
pub const LINE: Color32 = Color32::from_rgb(0x23, 0x2B, 0x40);
pub const TEXT: Color32 = Color32::from_rgb(0xE3, 0xE9, 0xF4);
pub const MUTED: Color32 = Color32::from_rgb(0x94, 0xAA, 0xD2);
pub const DIM: Color32 = Color32::from_rgb(0x7E, 0x8A, 0xA3);

pub const PRIMARY: Color32 = Color32::from_rgb(0xB0, 0x6C, 0xFF);
pub const SECONDARY: Color32 = Color32::from_rgb(0xC9, 0x94, 0xFF);
pub const ACCENT: Color32 = Color32::from_rgb(0xD9, 0xB3, 0xFF);
pub const PRIMARY_DEEP: Color32 = Color32::from_rgb(0x8A, 0x2B, 0xFF);

pub const CRITICAL: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
pub const HIGH: Color32 = Color32::from_rgb(0xF9, 0x73, 0x16);
pub const MEDIUM: Color32 = Color32::from_rgb(0xFB, 0xBF, 0x24);
pub const LOW: Color32 = Color32::from_rgb(0x14, 0xB8, 0xA6);
pub const OK: Color32 = Color32::from_rgb(0x22, 0xC5, 0x5E);
pub const INFO: Color32 = Color32::from_rgb(0x3B, 0x82, 0xF6);

pub const RUNNING: Color32 = Color32::from_rgb(0x3B, 0x82, 0xF6);
pub const BAR: Color32 = Color32::from_rgb(0x4F, 0x5A, 0x73);
pub const BAR_WINDOW: Color32 = PRIMARY;
pub const WINDOW_FILL: Color32 = Color32::from_rgba_premultiplied(0x27, 0x18, 0x3A, 0xB4);
pub const ROW_STRIPE: Color32 = Color32::from_rgba_premultiplied(0x0F, 0x0A, 0x18, 0x40);

pub const CREDIT_NAME: &str = "qayssarayra.com";
pub const CREDIT_URL: &str = "https://qayssarayra.com";

pub fn severity_color(s: sdcore::model::Severity) -> Color32 {
    use sdcore::model::Severity::*;
    match s {
        Critical => CRITICAL,
        High => HIGH,
        Medium => MEDIUM,
        Low => LOW,
        Info => DIM,
    }
}

pub fn score_color(score: i64) -> Color32 {
    match score {
        s if s >= 90 => CRITICAL,
        s if s >= 65 => HIGH,
        s if s >= 40 => MEDIUM,
        s if s >= 15 => LOW,
        _ => DIM,
    }
}

pub fn status_color(status: &str) -> Color32 {
    match status {
        "collected" => OK,
        "empty" => HIGH,
        "disabled" => CRITICAL,
        "truncated" => HIGH,
        "missing" => MEDIUM,
        _ => MUTED,
    }
}

pub fn apply(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = PANEL;
    visuals.extreme_bg_color = PANEL_ALT;
    visuals.faint_bg_color = PANEL_ALT;
    visuals.override_text_color = Some(TEXT);
    visuals.hyperlink_color = PRIMARY;
    visuals.selection.bg_fill = PRIMARY.linear_multiply(0.35);
    visuals.selection.stroke = egui::Stroke::new(1.0, ACCENT);

    visuals.widgets.noninteractive.bg_fill = PANEL;
    visuals.widgets.noninteractive.weak_bg_fill = PANEL;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, LINE);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, TEXT);

    visuals.widgets.inactive.bg_fill = PANEL_ALT;
    visuals.widgets.inactive.weak_bg_fill = PANEL_ALT;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, LINE);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, MUTED);

    visuals.widgets.hovered.bg_fill = PRIMARY.linear_multiply(0.22);
    visuals.widgets.hovered.weak_bg_fill = PRIMARY.linear_multiply(0.18);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, PRIMARY);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, TEXT);

    visuals.widgets.active.bg_fill = PRIMARY.linear_multiply(0.45);
    visuals.widgets.active.weak_bg_fill = PRIMARY.linear_multiply(0.4);
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, ACCENT);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, TEXT);

    visuals.widgets.open.bg_fill = PANEL_ALT;
    visuals.widgets.open.bg_stroke = egui::Stroke::new(1.0, PRIMARY);

    ctx.set_visuals(visuals);
    ctx.all_styles_mut(|style| {
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(12.0, 5.0);
        style.spacing.interact_size.y = 24.0;
        style.visuals.widgets.noninteractive.corner_radius = 6.into();
        style.visuals.widgets.inactive.corner_radius = 6.into();
        style.visuals.widgets.hovered.corner_radius = 6.into();
        style.visuals.widgets.active.corner_radius = 6.into();
    });
}

pub fn card(fill: Color32, stroke: Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, stroke))
        .inner_margin(10.0)
        .corner_radius(8.0)
}

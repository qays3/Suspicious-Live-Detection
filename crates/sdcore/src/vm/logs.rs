use chrono::DateTime;

#[derive(Debug, Clone, Default)]
pub struct PowerWindow {
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub states: Vec<(Option<i64>, String)>,
}

pub fn parse_vbox_log(text: &str) -> PowerWindow {
    let mut w = PowerWindow::default();
    for line in text.lines() {
        if let Some(rest) = line.find("Log opened ").map(|i| &line[i + 11..]) {
            let token = rest.split_whitespace().next().unwrap_or("");
            if let Ok(dt) = DateTime::parse_from_rfc3339(token.trim_end_matches('Z').to_string().as_str())
                .or_else(|_| DateTime::parse_from_rfc3339(token))
            {
                w.first = Some(dt.timestamp_millis());
            } else if let Ok(ms) = crate::timeconv::parse_time(token.replace('T', " ").trim_end_matches('Z')) {
                w.first = Some(ms);
            }
        }
        if line.contains("Changing the VM state from") {
            let state = line
                .split("from")
                .nth(1)
                .unwrap_or("")
                .trim()
                .to_string();
            w.states.push((None, state));
        }
        if line.contains("Console: Machine state changed to") {
            let state = line.rsplit("to").next().unwrap_or("").trim().to_string();
            w.states.push((None, state));
        }
    }
    w
}

pub fn parse_vmware_log(text: &str) -> PowerWindow {
    let mut w = PowerWindow::default();
    for line in text.lines() {
        let token = line.split('|').next().unwrap_or("").trim();
        let ts = DateTime::parse_from_rfc3339(token)
            .ok()
            .map(|d| d.timestamp_millis());
        if let Some(t) = ts {
            if w.first.is_none() {
                w.first = Some(t);
            }
            w.last = Some(t);
        }
        let l = line.to_lowercase();
        if l.contains("powering on") || l.contains("poweron") {
            w.states.push((ts, "power_on".into()));
        }
        if l.contains("vmx exit") || l.contains("powering off") || l.contains("poweroff") {
            w.states.push((ts, "power_off".into()));
        }
    }
    w
}

pub fn parse_qemu_log(text: &str) -> PowerWindow {
    let mut w = PowerWindow::default();
    for line in text.lines() {
        if let Ok(ms) = crate::timeconv::parse_time(line.split_whitespace().take(2).collect::<Vec<_>>().join(" ").as_str()) {
            if w.first.is_none() {
                w.first = Some(ms);
            }
            w.last = Some(ms);
        }
    }
    w
}

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

pub static LAST: Mutex<Option<String>> = Mutex::new(None);

pub fn path() -> PathBuf {
    sdcore::casepath::exe_dir().join("sdetect-crash.log")
}

pub fn install() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown place".to_string());
        let message = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown reason".to_string()
        };
        let backtrace = std::backtrace::Backtrace::force_capture();
        let text = format!(
            "suspicious detection {}\nwhen {}\nwhere {}\nwhat {}\n\n{}\n\n",
            sdcore::TOOL_VERSION,
            sdcore::timeconv::fmt_ms_local(sdcore::timeconv::now_ms()),
            location,
            message,
            backtrace
        );
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path())
        {
            let _ = file.write_all(text.as_bytes());
        }
        if let Ok(mut slot) = LAST.lock() {
            *slot = Some(format!("{message}  ({location})"));
        }
        previous(info);
    }));
}

#[allow(dead_code)]
pub fn take() -> Option<String> {
    LAST.lock().ok().and_then(|mut s| s.take())
}

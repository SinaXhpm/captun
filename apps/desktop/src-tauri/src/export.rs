//! Saving what the app exports (usage as CSV, recorded connections as CSV,
//! JSON or a file for Wireshark) in the user's Downloads folder, and showing
//! it there. Only what the app made, only as one of those kinds under a name
//! made safe, never over an existing file; only the file just saved is ever
//! shown.

use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};

use base64::Engine as _;
use tauri::{AppHandle, Manager};

use crate::error::{CommandError, ErrorKind};

type CommandResult<T> = Result<T, CommandError>;

/// Far more than a year of daily rows for hundreds of devices.
const MAX_BYTES: usize = 64 << 20;

/// The file saved last: the one "Show" may open the folder of.
static LAST: Mutex<Option<PathBuf>> = Mutex::new(None);

/// The kinds of file the app saves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Csv,
    Json,
    /// For Wireshark; given in base64.
    Pcap,
}

impl Kind {
    fn named(kind: Option<&str>) -> Option<Self> {
        match kind.unwrap_or("csv") {
            "csv" => Some(Self::Csv),
            "json" => Some(Self::Json),
            "pcap" => Some(Self::Pcap),
            _ => None,
        }
    }

    fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Json => "json",
            Self::Pcap => "pcap",
        }
    }

    /// The file's bytes from what the app gave.
    fn bytes(self, text: String) -> Option<Vec<u8>> {
        match self {
            Self::Csv | Self::Json => Some(text.into_bytes()),
            Self::Pcap => base64::engine::general_purpose::STANDARD.decode(text).ok(),
        }
    }
}

/// `name` cut to what is safe in a file name on every system: letters,
/// digits, spaces, dots, dashes and underscores, at most 80 of them, without
/// the `extension` it may end in.
fn safe_stem(name: &str, extension: &str) -> String {
    let kept: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
        .take(80)
        .collect();
    let kept = kept.trim();
    let stem = kept.strip_suffix(&format!(".{extension}")).unwrap_or(kept).trim_matches('.').trim();
    if stem.is_empty() { "captun-export".to_owned() } else { stem.to_owned() }
}

/// Writes `bytes` as a new file `<stem>.<extension>` in `dir`, or
/// `<stem> (2).<extension>` and so on when that name is taken. Created new,
/// so nothing there is ever overwritten, even by a file made meanwhile.
fn write_new(dir: &Path, stem: &str, extension: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    for n in 1..1000 {
        let name = if n == 1 { format!("{stem}.{extension}") } else { format!("{stem} ({n}).{extension}") };
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(bytes)?;
                file.sync_all()?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("too many files with that name already"))
}

/// Saves `text` (an export the app made) in the Downloads folder as a file
/// of `kind` (`csv` when none; `json`; `pcap`, given in base64) named after
/// `name`, and returns where it went.
#[tauri::command]
pub(crate) fn save_export(app: AppHandle, name: String, text: String, kind: Option<String>) -> CommandResult<String> {
    if text.len() > MAX_BYTES {
        return Err(CommandError::new(ErrorKind::BadRequest, "the export is too large to save"));
    }
    let kind = Kind::named(kind.as_deref()).ok_or_else(|| CommandError::new(ErrorKind::BadRequest, "the app cannot save that kind of file"))?;
    let bytes = kind.bytes(text).ok_or_else(|| CommandError::new(ErrorKind::BadRequest, "the file to save is damaged"))?;
    let dir = app
        .path()
        .download_dir()
        .map_err(|e| CommandError::new(ErrorKind::Internal, format!("cannot find your Downloads folder: {e}")))?;
    std::fs::create_dir_all(&dir).map_err(|e| CommandError::new(ErrorKind::Internal, format!("cannot open {}: {e}", dir.display())))?;
    let path = write_new(&dir, &safe_stem(&name, kind.extension()), kind.extension(), &bytes)
        .map_err(|e| CommandError::new(ErrorKind::Internal, format!("cannot save the export in {}: {e}", dir.display())))?;
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.clone());
    Ok(path.display().to_string())
}

/// Shows the file saved last in the system's file manager.
#[tauri::command]
pub(crate) fn show_export() -> CommandResult<()> {
    let Some(path) = LAST.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
        return Err(CommandError::new(ErrorKind::NotFound, "nothing was saved yet"));
    };
    let shown = {
        #[cfg(windows)]
        {
            // Explorer from Windows' own folder, never one found elsewhere.
            let windows = std::env::var_os("SystemRoot").map(PathBuf::from).filter(|p| p.is_absolute()).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            std::process::Command::new(windows.join("explorer.exe")).arg("/select,").arg(&path).spawn()
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("/usr/bin/open").arg("-R").arg(&path).spawn()
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open").arg(path.parent().unwrap_or(Path::new("/"))).spawn()
        }
    };
    shown.map(|_| ()).map_err(|e| CommandError::new(ErrorKind::Internal, format!("cannot show the file: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_made_safe_and_kept_short() {
        assert_eq!(safe_stem("captun-usage-2026-11", "csv"), "captun-usage-2026-11");
        assert_eq!(safe_stem("../../evil\\name:here.csv", "csv"), "evilnamehere");
        assert_eq!(safe_stem("usage.csv", "csv"), "usage");
        assert_eq!(safe_stem("capture.pcap", "pcap"), "capture");
        assert_eq!(safe_stem("capture.pcap", "json"), "capture.pcap");
        assert_eq!(safe_stem("   ", "csv"), "captun-export");
        assert_eq!(safe_stem(&"x".repeat(200), "csv").len(), 80);
    }

    #[test]
    fn only_the_kinds_the_app_makes_are_saved() {
        assert_eq!(Kind::named(None), Some(Kind::Csv));
        assert_eq!(Kind::named(Some("exe")), None);
        assert_eq!(Kind::Pcap.bytes("1MOyoQ==".to_owned()), Some(vec![0xd4, 0xc3, 0xb2, 0xa1]));
        assert_eq!(Kind::Pcap.bytes("not base64!".to_owned()), None);
        assert_eq!(Kind::Json.bytes("{}".to_owned()), Some(b"{}".to_vec()));
    }

    #[test]
    fn a_new_file_never_replaces_one_already_there() {
        let dir = std::env::temp_dir().join(format!("captun-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let first = write_new(&dir, "usage", "csv", b"a,b\n").unwrap();
        let second = write_new(&dir, "usage", "csv", b"c,d\n").unwrap();
        assert_eq!(first.file_name().unwrap(), "usage.csv");
        assert_eq!(second.file_name().unwrap(), "usage (2).csv");
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "a,b\n");
        let _ = std::fs::remove_dir_all(dir);
    }
}

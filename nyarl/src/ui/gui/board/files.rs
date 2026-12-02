use crate::network::board::Attachment;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;

pub(super) enum Picked {
    Send(Attachment),
    Saved,
    Cancel,
}
pub(super) type Task = Receiver<Result<Picked, String>>;

#[cfg(windows)]
fn choose(name: Option<&str>) -> Result<Option<PathBuf>, String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let mut buf = vec![0u16; 32768];
    if let Some(name) = name {
        for (to, from) in buf.iter_mut().zip(name.encode_utf16()) {
            *to = from;
        }
    }
    let title: Vec<u16> = if name.is_some() {
        "保存收到的文件"
    } else {
        "选择要发送的文件"
    }
    .encode_utf16()
    .chain(Some(0))
    .collect();
    // Both APIs are synchronous and keep no references after returning.
    let mut dialog: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    dialog.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    dialog.lpstrFile = buf.as_mut_ptr();
    dialog.nMaxFile = buf.len() as u32;
    dialog.lpstrTitle = title.as_ptr();
    dialog.Flags = OFN_NOCHANGEDIR | OFN_PATHMUSTEXIST | OFN_EXPLORER | OFN_NOTESTFILECREATE;
    let ok = unsafe {
        if name.is_some() {
            GetSaveFileNameW(&mut dialog)
        } else {
            dialog.Flags |= OFN_FILEMUSTEXIST;
            GetOpenFileNameW(&mut dialog)
        }
    };
    if ok == 0 {
        return if unsafe { CommDlgExtendedError() } == 0 {
            Ok(None)
        } else {
            Err("无法打开文件选择器。".into())
        };
    }
    let end = buf.iter().position(|c| *c == 0).ok_or("路径过长")?;
    Ok(Some(std::ffi::OsString::from_wide(&buf[..end]).into()))
}
#[cfg(not(windows))]
fn choose(_name: Option<&str>) -> Result<Option<PathBuf>, String> {
    Err("请使用文件路径。".into())
}

pub(super) fn start(ctx: egui::Context, save: Option<Attachment>, path: Option<PathBuf>) -> Task {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let result = (|| {
            let path = match path {
                Some(p) => Some(p),
                None => choose(save.as_ref().map(|f| f.name.as_str()))?,
            };
            let Some(path) = path else {
                return Ok(Picked::Cancel);
            };
            if let Some(file) = save {
                file.save(&path)
                    .map_err(|e| format!("保存失败，请选择一个新文件名。{e}"))?;
                Ok(Picked::Saved)
            } else {
                Attachment::load(&path)
                    .map(Picked::Send)
                    .map_err(|e| e.to_string())
            }
        })();
        let _ = tx.send(result);
        ctx.request_repaint();
    });
    rx
}

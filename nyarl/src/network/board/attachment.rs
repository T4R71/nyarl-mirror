use super::{group::Group, Result, LIVE_SLOTS};
use crate::basename::sanitize_download_basename;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Read, Write},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub(crate) const FILE_LIMIT: usize = super::limits::DIRECT as usize;
pub(super) const TAG: &[u8] = b"\xffNYB1/file\0";
const BLOCK: usize = 24 * 1024;

#[derive(Clone)]
pub(crate) struct Attachment {
    pub name: String,
    pub data: Arc<Zeroizing<Vec<u8>>>,
}
impl Attachment {
    pub fn load(path: &Path) -> Result<Self> {
        let name = sanitize_download_basename(
            path.file_name()
                .and_then(|n| n.to_str())
                .ok_or("文件名无效")?,
        )?;
        if name.len() > 255 {
            return Err("文件名过长".into());
        }
        let file = std::fs::File::open(path)?;
        if !file.metadata()?.is_file() || file.metadata()?.len() > FILE_LIMIT as u64 {
            return Err("请选择不超过 8 MiB 的普通文件".into());
        }
        let mut data = Zeroizing::new(Vec::new());
        file.take(FILE_LIMIT as u64 + 1).read_to_end(&mut data)?;
        if data.len() > FILE_LIMIT {
            return Err("文件超过 8 MiB".into());
        }
        Ok(Self {
            name,
            data: Arc::new(data),
        })
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        crate::file_permissions::restrict_to_owner(file.path())?;
        file.write_all(&self.data)?;
        file.as_file().sync_all()?;
        file.persist_noclobber(path).map_err(|e| e.error)?;
        Ok(())
    }
}
pub(super) struct Sending {
    file: Attachment,
    id: [u8; 16],
    hash: [u8; 32],
    offset: usize,
}
impl Sending {
    pub fn new(file: Attachment) -> Self {
        let hash = Sha256::digest(file.data.as_slice()).into();
        Self {
            file,
            id: rand::random(),
            hash,
            offset: 0,
        }
    }
    pub fn next(&mut self, g: &mut Group) -> Result<(Vec<u8>, Option<Attachment>)> {
        let file = &self.file;
        let end = (self.offset + BLOCK).min(file.data.len());
        let mut msg = Zeroizing::new(TAG.to_vec());
        msg.extend_from_slice(&self.id);
        msg.extend_from_slice(&self.hash);
        msg.extend_from_slice(&(file.data.len() as u32).to_be_bytes());
        msg.extend_from_slice(&(self.offset as u32).to_be_bytes());
        msg.push(u8::try_from(file.name.len())?);
        msg.extend_from_slice(file.name.as_bytes());
        msg.extend_from_slice(&file.data[self.offset..end]);
        let slot = g.application(&msg)?;
        self.offset = end;
        Ok((slot, (end == file.data.len()).then(|| file.clone())))
    }
}
struct Partial {
    id: [u8; 16],
    hash: [u8; 32],
    name: String,
    total: usize,
    data: Zeroizing<Vec<u8>>,
    last: Instant,
}
#[derive(Default)]
pub(super) struct Receiving(HashMap<String, Partial>);
impl Receiving {
    pub fn expire(&mut self) {
        self.0
            .retain(|_, p| p.last.elapsed() < Duration::from_secs(120));
    }
    pub fn push(&mut self, author: &str, msg: &[u8]) -> Result<Option<Attachment>> {
        let msg = msg.strip_prefix(TAG).ok_or("文件格式无效")?;
        let (meta, rest) = msg.split_at_checked(57).ok_or("文件片段不完整")?;
        let id = meta[..16].try_into()?;
        let hash = meta[16..48].try_into()?;
        let total = u32::from_be_bytes(meta[48..52].try_into()?) as usize;
        let offset = u32::from_be_bytes(meta[52..56].try_into()?) as usize;
        let (name, data) = rest
            .split_at_checked(meta[56] as usize)
            .ok_or("文件名不完整")?;
        let name = sanitize_download_basename(std::str::from_utf8(name)?)?;
        if total > FILE_LIMIT
            || offset > total
            || !offset.is_multiple_of(BLOCK)
            || data.len() != (total - offset).min(BLOCK)
            || (offset == total && total != 0)
        {
            return Err("文件片段长度无效".into());
        }
        if offset == 0 {
            if !self.0.contains_key(author) && self.0.len() >= LIVE_SLOTS {
                return Err("同时接收的文件过多".into());
            }
            self.0.insert(
                author.into(),
                Partial {
                    id,
                    hash,
                    name: name.clone(),
                    total,
                    data: Zeroizing::new(Vec::new()),
                    last: Instant::now(),
                },
            );
        }
        let p = self.0.get_mut(author).ok_or("文件接收中断，请重新发送")?;
        if p.id != id
            || p.hash != hash
            || p.total != total
            || p.data.len() != offset
            || p.name != name
        {
            return Err("文件片段不匹配，请重新发送".into());
        }
        p.data.extend_from_slice(data);
        p.last = Instant::now();
        if p.data.len() < total {
            return Ok(None);
        }
        let p = self.0.remove(author).expect("known transfer");
        if Sha256::digest(p.data.as_slice()).as_slice() != hash {
            return Err("文件校验失败".into());
        }
        Ok(Some(Attachment {
            name: p.name,
            data: Arc::new(p.data),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::board::{group::fingerprint, BoardEvent, CELL};

    #[test]
    fn signed_chunks_fit_a_cell_and_round_trip_with_a_full_filename() {
        let mut owner = Group::new(None).unwrap();
        let mut peer = Group::new(Some(
            hex::decode(owner.owner()).unwrap().try_into().unwrap(),
        ))
        .unwrap();
        let request = peer.request().to_vec();
        owner
            .approve(&request, &fingerprint(&request), |welcome| {
                peer.join(welcome)
            })
            .unwrap();
        for size in [0, BLOCK + 1] {
            let file = Attachment {
                name: "n".repeat(255),
                data: Arc::new(Zeroizing::new(vec![0xa7; size])),
            };
            let mut transfer = Sending::new(file.clone());
            loop {
                let (slot, sent) = transfer.next(&mut peer).unwrap();
                assert_eq!(slot.len(), CELL);
                let event = owner.receive(&slot).unwrap();
                if sent.is_some() {
                    assert!(
                        matches!(event, Some(BoardEvent::File { author: Some(id), file: received })
                        if id == peer.device && received.name == file.name && received.data == file.data)
                    );
                    break;
                }
                assert!(event.is_none());
            }
        }
    }
}

//! 房间密钥控制帧：线格式的构造、解析与代次准入（设计 §4.3）。
//!
//! 控制帧不带内层信封，否则没有房间密钥的成员永远解不开它（鸡生蛋）。
//! 这里只做字节格式，不碰网络、不碰密钥封装：封装由调用方按 live/durable 各自实现。

use super::{fields, pack, Result};

/// `"\xffNYBCTL\0"`
pub(in crate::network::board) const CTL_MAGIC: [u8; 8] =
    [0xFF, 0x4E, 0x59, 0x42, 0x43, 0x54, 0x4C, 0x00];
/// 交付：body = gen:u32le || wrap_count:u8 || wrap_i
pub(in crate::network::board) const OP_DELIVER: u8 = 1;
/// 请求：body 空，任何成员可发，不含任何秘密
pub(in crate::network::board) const OP_REQUEST: u8 = 2;
/// 每条交付帧最多封装几个设备（设计 §4.3）
pub(in crate::network::board) const MAX_WRAPS: usize = 8;

// 一个封装 = pack([gen_le, key32]) ≈ 44B，外面套 ML-KEM-1024 胶囊 ≈ 1.6KB，
// 再加长度前缀；8 个封装连同签名一起要装进一个 CELL。
const MAX_WRAP: usize = 4096;
const MAX_FRAME: usize = 16 * 1024;

/// 解析后的交付帧
pub(in crate::network::board) struct Delivery {
    pub(in crate::network::board) generation: u32,
    pub(in crate::network::board) wraps: Vec<Vec<u8>>,
}

/// 是否一条控制帧（op 位已确定）
pub(in crate::network::board) fn is_control(bytes: &[u8]) -> bool {
    bytes.len() > CTL_MAGIC.len() && bytes.starts_with(&CTL_MAGIC)
}

/// 控制帧的操作码
pub(in crate::network::board) fn opcode(bytes: &[u8]) -> Option<u8> {
    is_control(bytes).then(|| bytes[CTL_MAGIC.len()])
}

/// 构造 op 2 请求帧
pub(in crate::network::board) fn request() -> Vec<u8> {
    let mut out = CTL_MAGIC.to_vec();
    out.push(OP_REQUEST);
    out
}

/// 构造 op 1 交付帧（封装列表由调用方按设备公钥生成）
pub(in crate::network::board) fn deliver(generation: u32, wraps: &[Vec<u8>]) -> Result<Vec<u8>> {
    if wraps.is_empty() || wraps.len() > MAX_WRAPS {
        return Err(format!("房间密钥交付帧的封装数量 {} 无效", wraps.len()).into());
    }
    let mut out = Vec::with_capacity(CTL_MAGIC.len() + 5 + wraps.len() * 512);
    out.extend_from_slice(&CTL_MAGIC);
    out.push(OP_DELIVER);
    out.extend_from_slice(&generation.to_le_bytes());
    out.push(u8::try_from(wraps.len())?);
    for wrap in wraps {
        if wrap.is_empty() || wrap.len() > MAX_WRAP {
            return Err(format!("房间密钥封装长度 {} 无效", wrap.len()).into());
        }
        out.extend_from_slice(&(wrap.len() as u32).to_be_bytes());
        out.extend_from_slice(wrap);
    }
    Ok(out)
}

/// 解析并校验 op 1 交付帧
pub(in crate::network::board) fn parse_delivery(frame: &[u8]) -> Result<Delivery> {
    if opcode(frame) != Some(OP_DELIVER) {
        return Err("不是房间密钥交付帧".into());
    }
    if frame.len() > MAX_FRAME {
        return Err("房间密钥交付帧过长".into());
    }
    let body = frame
        .get(CTL_MAGIC.len() + 1..)
        .ok_or("房间密钥交付帧截断")?;
    let (generation, rest) = body.split_at_checked(4).ok_or("房间密钥交付帧截断")?;
    let generation = u32::from_le_bytes(generation.try_into()?);
    let (&count, mut rest) = rest.split_first().ok_or("房间密钥交付帧截断")?;
    let count = usize::from(count);
    if count == 0 || count > MAX_WRAPS {
        return Err(format!("房间密钥交付帧的封装数量 {count} 越界").into());
    }
    let mut wraps = Vec::with_capacity(count);
    for _ in 0..count {
        let (header, left) = rest.split_at_checked(4).ok_or("房间密钥交付帧截断")?;
        let n = u32::from_be_bytes(header.try_into()?) as usize;
        let (wrap, left) = left.split_at_checked(n).ok_or("房间密钥交付帧截断")?;
        if wrap.is_empty() || wrap.len() > MAX_WRAP {
            return Err("房间密钥封装长度无效".into());
        }
        wraps.push(wrap.to_vec());
        rest = left;
    }
    if !rest.is_empty() {
        return Err("房间密钥交付帧尾部有多余字节".into());
    }
    Ok(Delivery { generation, wraps })
}

/// 单个封装里的明文：`pack([gen_le, key32])`
pub(in crate::network::board) fn wrap_plain(generation: u32, key: &[u8; 32]) -> Vec<u8> {
    pack(&[&generation.to_le_bytes(), key])
}

/// 试开成功后取出的代次与密钥
pub(in crate::network::board) fn open_wrap(plain: &[u8]) -> Result<(u32, [u8; 32])> {
    let parsed = fields(plain)?;
    let &[generation, key] = parsed.as_slice() else {
        return Err("房间密钥封装格式错误".into());
    };
    let generation = u32::from_le_bytes(
        generation
            .try_into()
            .map_err(|_| "房间密钥封装代次长度不符")?,
    );
    let key = key.try_into().map_err(|_| "房间密钥封装密钥长度不符")?;
    Ok((generation, key))
}

/// 代次准入：本机还没有密钥时任何代次都收，否则只收更晚的一代（回滚即拒）。
pub(in crate::network::board) fn is_newer(has_key: bool, local: u32, delivered: u32) -> bool {
    !has_key || delivered > local
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap(tag: u8) -> Vec<u8> {
        let mut bytes = vec![tag; 40];
        bytes[..4].copy_from_slice(&(40u32).to_be_bytes());
        bytes
    }

    #[test]
    fn delivery_frame_round_trips_with_generation_and_wraps() {
        let wraps = vec![wrap(1), wrap(2), wrap(3)];
        let frame = deliver(7, &wraps).unwrap();
        assert!(is_control(&frame));
        assert_eq!(opcode(&frame), Some(OP_DELIVER));
        let parsed = parse_delivery(&frame).unwrap();
        assert_eq!(parsed.generation, 7);
        assert_eq!(parsed.wraps, wraps);
        assert_eq!(&frame[..CTL_MAGIC.len()], &CTL_MAGIC);
    }

    #[test]
    fn request_frame_carries_no_secret() {
        let frame = request();
        assert_eq!(frame.len(), CTL_MAGIC.len() + 1);
        assert_eq!(opcode(&frame), Some(OP_REQUEST));
        assert!(parse_delivery(&frame).is_err());
        assert!(!is_control(&CTL_MAGIC));
    }

    #[test]
    fn delivery_frame_rejects_bad_counts_and_trailing_bytes() {
        assert!(deliver(0, &[]).is_err(), "空封装表不是合法交付帧");
        assert!(deliver(0, &vec![wrap(9); MAX_WRAPS + 1]).is_err());
        let good = deliver(1, &[wrap(4)]).unwrap();
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(parse_delivery(&trailing).is_err(), "尾部多余字节必须拒绝");
        let mut zero_count = good.clone();
        zero_count[CTL_MAGIC.len() + 5] = 0;
        assert!(parse_delivery(&zero_count).is_err(), "封装数量 0 必须拒绝");
        let mut too_many = good;
        too_many[CTL_MAGIC.len() + 5] = (MAX_WRAPS + 1) as u8;
        assert!(parse_delivery(&too_many).is_err());
    }

    #[test]
    fn wrap_plain_round_trips_and_generation_gate_is_strict() {
        let key = [0x5A; 32];
        let plain = wrap_plain(9, &key);
        assert_eq!(open_wrap(&plain).unwrap(), (9, key));
        assert!(open_wrap(&[0; 8]).is_err());
        assert!(is_newer(false, 0, 0), "本机无钥时任何代次都可装");
        assert!(!is_newer(true, 3, 3), "同代次不推进");
        assert!(!is_newer(true, 3, 2), "代次回滚必须拒绝");
        assert!(is_newer(true, 3, 4));
    }
}

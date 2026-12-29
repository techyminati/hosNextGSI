//! LZMA2 through liblzma, with settings for each kind of data.

use crate::Result;
use liblzma_sys as x;
use std::mem::MaybeUninit;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settings {
    pub lc: u8,
    pub lp: u8,
    pub pb: u8,
}

fn run(filters: &[x::lzma_filter; 2], encode: bool, data: &[u8], out: &mut Vec<u8>, size: Option<usize>) -> Result<()> {
    unsafe {
        let mut s = MaybeUninit::<x::lzma_stream>::zeroed();
        let s = s.as_mut_ptr();
        let r = if encode { x::lzma_raw_encoder(s, filters.as_ptr()) } else { x::lzma_raw_decoder(s, filters.as_ptr()) };
        if r != x::LZMA_OK {
            return Err(format!("liblzma refuses its settings ({r})"));
        }
        (*s).next_in = data.as_ptr();
        (*s).avail_in = data.len();
        out.reserve_exact(size.unwrap_or(data.len() / 2 + 65536));
        let result = loop {
            if out.capacity() == out.len() {
                if size.is_some() {
                    break Err("more data than expected".to_string());
                }
                out.reserve(out.len() / 2);
            }
            let room = out.capacity() - out.len();
            (*s).next_out = out.as_mut_ptr().add(out.len());
            (*s).avail_out = room;
            let r = x::lzma_code(s, x::LZMA_FINISH);
            out.set_len(out.len() + room - (*s).avail_out);
            match r {
                x::LZMA_STREAM_END => break Ok(()),
                x::LZMA_OK if size.is_none() || out.len() < out.capacity() => {}
                x::LZMA_OK => {
                    // All of the output is there; the end marker is not read yet.
                    let mut one = 0u8;
                    (*s).next_out = &mut one;
                    (*s).avail_out = 1;
                    break if x::lzma_code(s, x::LZMA_FINISH) == x::LZMA_STREAM_END { Ok(()) } else { Err("damaged data".into()) };
                }
                r => break Err(format!("damaged data ({r})")),
            }
        };
        x::lzma_end(s);
        result
    }
}

fn with_filters<T>(settings: Settings, dictionary: u32, f: impl FnOnce(&[x::lzma_filter; 2]) -> T) -> Result<T> {
    unsafe {
        let mut o = MaybeUninit::<x::lzma_options_lzma>::zeroed();
        if x::lzma_lzma_preset(o.as_mut_ptr(), 9 | x::LZMA_PRESET_EXTREME) != 0 {
            return Err("liblzma has no preset 9e".into());
        }
        let o = &mut *o.as_mut_ptr();
        o.dict_size = dictionary;
        o.lc = settings.lc as u32;
        o.lp = settings.lp as u32;
        o.pb = settings.pb as u32;
        o.nice_len = 273;
        let filters = [
            x::lzma_filter { id: x::LZMA_FILTER_LZMA2, options: o as *mut _ as *mut _ },
            x::lzma_filter { id: x::LZMA_VLI_UNKNOWN, options: std::ptr::null_mut() },
        ];
        Ok(f(&filters))
    }
}

/// The settings are in front of the data.
pub fn compress(data: &[u8], s: Settings) -> Result<Vec<u8>> {
    let dictionary = data.len().clamp(1 << 16, 1 << 30) as u32;
    let mut out = vec![s.lc, s.lp, s.pb];
    out.extend_from_slice(&dictionary.to_le_bytes());
    let mut body = Vec::new();
    with_filters(s, dictionary, |f| run(f, true, data, &mut body, None))??;
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decompress(data: &[u8], size: usize) -> Result<Vec<u8>> {
    if data.len() < 7 {
        return Err("damaged data".into());
    }
    let s = Settings { lc: data[0], lp: data[1], pb: data[2] };
    let mut out = Vec::new();
    with_filters(s, u32::from_le_bytes(data[3..7].try_into().unwrap()), |f| run(f, false, &data[7..], &mut out, Some(size.max(1))))??;
    if out.len() != size {
        return Err("less data than expected".into());
    }
    Ok(out)
}

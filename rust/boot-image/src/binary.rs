// SPDX-License-Identifier: MIT
//! Bounded reads of integer fields in the image and its payloads.

use crate::{Error, Result};

pub(crate) fn slice(data: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    data.get(start..start.saturating_add(len))
        .ok_or(Error("truncated binary field"))
}

macro_rules! integer {
    ($method:ident, $type:ty, $order:ident, $len:literal) => {
        pub(crate) fn $method(data: &[u8], start: usize) -> Result<$type> {
            let bytes = slice(data, start, $len)?
                .try_into()
                .map_err(|_| Error("truncated integer field"))?;
            Ok(<$type>::$order(bytes))
        }
    };
}

integer!(le16, u16, from_le_bytes, 2);
integer!(le32, u32, from_le_bytes, 4);
integer!(le64, u64, from_le_bytes, 8);
integer!(be32, u32, from_be_bytes, 4);
integer!(be64, u64, from_be_bytes, 8);

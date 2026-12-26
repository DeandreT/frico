// SPDX-License-Identifier: MIT
//! Synthetic container layout and a separate arithmetic-only runtime range comparison.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::arm64::Kernel;
use crate::fdt::{Dtb, HandoffDtb};
use crate::{Error, M2, MAX_DTB, MIB, PAGE, PHYS_LIMIT, Result, require};

mod dynamic;

pub(crate) const MAX_EVIDENCE: usize = 16 * 1024;
const MAX_RANGES: usize = 128;
const GIB: u64 = 1024 * MIB as u64;
const PAGE64: u64 = PAGE as u64;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct Span(pub(crate) u64, pub(crate) u64);

impl Span {
    pub(crate) fn with_size(start: u64, size: u64) -> Option<Self> {
        let span = Self(start, start.checked_add(size)?);
        Self(0, PHYS_LIMIT).covers(span).then_some(span)
    }

    fn covers(self, other: Self) -> bool {
        self.0 <= other.0 && other.0 < other.1 && other.1 <= self.1
    }

    fn overlaps(self, other: Self) -> bool {
        self.0.max(other.0) < self.1.min(other.1)
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout {
    #[serde(deserialize_with = "layout_number")]
    pub(crate) page_size: u64,
    #[serde(deserialize_with = "layout_number")]
    pub(crate) kernel_addr: u64,
    #[serde(deserialize_with = "layout_number")]
    pub(crate) ramdisk_addr: u64,
    #[serde(deserialize_with = "layout_number")]
    pub(crate) tags_addr: u64,
    #[serde(deserialize_with = "layout_number")]
    pub(crate) dtb_addr: u64,
    #[serde(deserialize_with = "layout_number")]
    window_start: u64,
    #[serde(deserialize_with = "layout_number")]
    window_size: u64,
}

fn layout_number<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Number {
        Decimal(u64),
        Hex(String),
    }
    let value = match Number::deserialize(deserializer)? {
        Number::Decimal(value) => Some(value),
        Number::Hex(value) => value
            .strip_prefix("0x")
            .filter(|digits| {
                (1..=12).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .and_then(|digits| u64::from_str_radix(digits, 16).ok()),
    };
    value
        .filter(|&number| number < PHYS_LIMIT)
        .ok_or_else(|| de::Error::custom("invalid numeric field"))
}

impl Layout {
    pub(crate) fn read(data: Option<&[u8]>, text_offset: u64) -> Result<Self> {
        if let Some(data) = data {
            return serde_json::from_slice(data)
                .map_err(|_| Error("layout: invalid or duplicate numeric JSON fields"));
        }
        Ok(Self {
            page_size: PAGE64,
            kernel_addr: 0x02000000 + text_offset,
            ramdisk_addr: 0x12200000,
            tags_addr: 0,
            dtb_addr: 0x12600000,
            window_start: 0x02000000,
            window_size: 0x11000000,
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
enum LayoutKind {
    CallerNumericReference,
    SyntheticFileTest,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Coverage {
    Unknown,
    Covered,
    Conflicting,
}

/// Stock A8110 header values are loader metadata. They overlap for the actual
/// Image and must never enter the ARM64 physical range arithmetic.
#[derive(Clone, Copy, Serialize)]
pub(crate) struct Header {
    page_size: u64,
    pub kernel_addr: u64,
    pub ramdisk_addr: u64,
    pub tags_addr: u64,
    pub dtb_addr: u64,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum LayoutReport {
    Model(Model),
    Phoenix {
        kind: &'static str,
        fields: Header,
        dtb_ram_banks: usize,
        dtb_static_reservations: usize,
        dtb_dynamic_reservations: usize,
        physical_handoff_verified: bool,
    },
}

#[derive(Serialize)]
pub(crate) struct Model {
    kind: LayoutKind,
    fields: Layout,
    load_intervals_end_exclusive: BTreeMap<&'static str, Span>,
    dtb_mapping_interval_end_exclusive: Span,
    dtb_ram_banks: usize,
    dtb_ram_coverage: Coverage,
    outside_described_dtb_ram: Vec<&'static str>,
    dtb_static_reservations: usize,
    dtb_reservation_overlaps: Vec<&'static str>,
    dtb_dynamic_reservations: usize,
    physical_handoff_verified: bool,
}

type Regions = [(&'static str, Span)];

// All callers construct kernel, ramdisk, and DTB regions in this order.
fn check_load_intervals(regions: &Regions) -> Result<()> {
    for (index, (_, region)) in regions.iter().enumerate() {
        require(
            Span(0, PHYS_LIMIT).covers(*region),
            "load region outside the 48-bit physical address space",
        )?;
        require(
            !regions[index + 1..]
                .iter()
                .any(|(_, candidate)| region.overlaps(*candidate)),
            "load region overlaps another component",
        )?;
    }
    if let [(_, kernel), (_, ramdisk), ..] = regions {
        let start = kernel.0.min(ramdisk.0) & !(GIB - 1);
        require(
            kernel.1.max(ramdisk.1) <= start + 32 * GIB,
            "kernel and initramfs exceed the ARM64 joint 32 GiB window",
        )?;
    }
    Ok(())
}

fn normalize_spans(spans: &[Span]) -> Vec<Span> {
    let mut sorted = spans.to_vec();
    sorted.sort_unstable();
    let mut continuous: Vec<Span> = Vec::new();
    for span in sorted {
        match continuous.last_mut() {
            Some(last) if span.0 <= last.1 => last.1 = last.1.max(span.1),
            _ => continuous.push(span),
        }
    }
    continuous
}

fn spans_covered_by(required: &[Span], normalized_container: &[Span]) -> bool {
    required
        .iter()
        .all(|&span| normalized_container.iter().any(|area| area.covers(span)))
}

fn outside_ram(banks: &[Span], regions: &Regions) -> Vec<&'static str> {
    let continuous = normalize_spans(banks);
    regions
        .iter()
        .filter_map(|&(name, span)| {
            (!continuous.iter().any(|bank| bank.covers(span))).then_some(name)
        })
        .collect()
}

fn reserved_overlaps(reserved: &[Span], regions: &Regions) -> Vec<&'static str> {
    regions
        .iter()
        .filter_map(|&(name, span)| {
            reserved
                .iter()
                .any(|area| span.overlaps(*area))
                .then_some(name)
        })
        .collect()
}

fn dtb_mapping(span: Span) -> Span {
    Span(span.0 & !(M2 - 1), span.1.next_multiple_of(M2))
}

fn kernel_base(address: u64, kernel: &Kernel) -> Result<u64> {
    address
        .checked_sub(kernel.text_offset)
        .filter(|base| base % M2 == 0)
        .ok_or(Error(
            "kernel address must equal a 2 MiB base plus ARM64 text_offset",
        ))
}

pub(crate) fn check_layout(
    layout: Layout,
    kernel: &Kernel,
    stored_size: usize,
    ramdisk_size: usize,
    dtb: &Dtb,
    dtb_size: usize,
    reference: bool,
) -> Result<LayoutReport> {
    require(
        layout.page_size == PAGE64,
        "layout: boot image pages must be 4096 bytes",
    )?;
    let base = kernel_base(layout.kernel_addr, kernel)?;
    require(
        layout.kernel_addr <= u64::from(u32::MAX),
        "layout: kernel address exceeds 32 bits",
    )?;
    require(
        (1..1 << 32).contains(&layout.ramdisk_addr) && layout.ramdisk_addr.is_multiple_of(PAGE64),
        "layout: ramdisk address must be a nonzero 32-bit 4 KiB-aligned address",
    )?;
    require(
        layout.tags_addr <= u64::from(u32::MAX) && layout.tags_addr.is_multiple_of(4),
        "layout: invalid tags address",
    )?;
    require(
        (1..PHYS_LIMIT).contains(&layout.dtb_addr) && layout.dtb_addr.is_multiple_of(8),
        "layout: invalid DTB address",
    )?;
    let window = Span::with_size(layout.window_start, layout.window_size)
        .filter(|_| {
            layout.window_start.is_multiple_of(PAGE64)
                && layout.window_size.is_multiple_of(PAGE64)
                && layout.window_size <= 32 * GIB
        })
        .ok_or(Error("layout: invalid declared address window"))?;
    require(
        window.covers(Span(base, base + 1)),
        "layout: ARM64 kernel base outside the declared address window",
    )?;

    let ramdisk = Span(
        layout.ramdisk_addr,
        layout.ramdisk_addr + (ramdisk_size as u64).next_multiple_of(PAGE64),
    );
    let blob = Span(layout.dtb_addr, layout.dtb_addr + dtb_size as u64);
    let mut regions = vec![
        (
            "kernel",
            Span(
                layout.kernel_addr,
                layout.kernel_addr
                    + kernel
                        .ram_size()
                        .max(stored_size as u64)
                        .next_multiple_of(PAGE64),
            ),
        ),
        ("ramdisk", ramdisk),
        ("dtb", blob),
    ];
    if layout.tags_addr != 0 {
        regions.push(("tags", Span(layout.tags_addr, layout.tags_addr + PAGE64)));
    }
    require(
        regions.iter().all(|(_, region)| window.covers(*region)),
        "layout: component outside the declared address window",
    )?;
    check_load_intervals(&regions)?;
    let mapping = dtb_mapping(blob);
    let mut mapped = regions.clone();
    mapped[2].1 = mapping;
    let overlaps = reserved_overlaps(&dtb.reserved, &mapped);
    mapped.push(("kernel-base", Span(base, base + 1)));
    let (coverage, outside) = if dtb.ram.is_empty() {
        (Coverage::Unknown, Vec::new())
    } else {
        let outside = outside_ram(&dtb.ram, &mapped);
        let coverage = if outside.is_empty() {
            Coverage::Covered
        } else {
            Coverage::Conflicting
        };
        (coverage, outside)
    };
    require(
        !reference || (overlaps.is_empty() && outside.is_empty()),
        "layout: DTB memory contradicts the reference (reserved overlap or outside DT RAM)",
    )?;
    Ok(LayoutReport::Model(Model {
        kind: if reference {
            LayoutKind::CallerNumericReference
        } else {
            LayoutKind::SyntheticFileTest
        },
        fields: layout,
        load_intervals_end_exclusive: regions.into_iter().collect(),
        dtb_mapping_interval_end_exclusive: mapping,
        dtb_ram_banks: dtb.ram.len(),
        dtb_ram_coverage: coverage,
        outside_described_dtb_ram: outside,
        dtb_static_reservations: dtb.reserved.len(),
        dtb_reservation_overlaps: overlaps,
        dtb_dynamic_reservations: dtb.dynamic_reservations,
        physical_handoff_verified: false,
    }))
}

impl LayoutReport {
    pub(crate) fn phoenix(dtb: &Dtb) -> Self {
        Self::Phoenix {
            kind: "phoenix-stock-header",
            fields: Header {
                page_size: PAGE64,
                kernel_addr: 0x8000,
                ramdisk_addr: 0x01000000,
                tags_addr: 0x100,
                dtb_addr: 0x01f00000,
            },
            dtb_ram_banks: dtb.ram.len(),
            dtb_static_reservations: dtb.reserved.len(),
            dtb_dynamic_reservations: dtb.dynamic_reservations,
            physical_handoff_verified: false,
        }
    }

    pub(crate) fn header(&self) -> Header {
        match self {
            Self::Phoenix { fields, .. } => *fields,
            Self::Model(model) => {
                let l = &model.fields;
                Header {
                    page_size: l.page_size,
                    kernel_addr: l.kernel_addr,
                    ramdisk_addr: l.ramdisk_addr,
                    tags_addr: l.tags_addr,
                    dtb_addr: l.dtb_addr,
                }
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    kernel_addr: u64,
    ramdisk_span: Span,
    dtb_span: Span,
    ram_banks: Vec<Span>,
    reserved_ranges: Vec<Span>,
}

fn strict_ranges(values: &mut [Span]) -> bool {
    values.sort_unstable();
    values.len() <= MAX_RANGES
        && values.iter().all(|span| Span(0, PHYS_LIMIT).covers(*span))
        && values.windows(2).all(|pair| pair[0].1 <= pair[1].0)
}

#[derive(Serialize)]
pub struct HandoffDtbReport {
    consistency_only: bool,
    dtb_bytes: usize,
    ram_banks: usize,
    memreserve_entries: usize,
    static_reserved_memory_entries: usize,
    dynamic_reservations: usize,
    chosen_bootargs_present: bool,
    physical_handoff_verified: bool,
}

#[derive(Serialize)]
pub struct HandoffReport {
    kind: &'static str,
    load_intervals_end_exclusive: BTreeMap<&'static str, Span>,
    ramdisk_page_interval_end_exclusive: Span,
    dtb_mapping_interval_end_exclusive: Span,
    supplied_ram_banks: usize,
    supplied_reserved_ranges: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_dtb: Option<HandoffDtbReport>,
    physical_handoff_verified: bool,
}

pub(crate) fn compare_handoff(
    data: &[u8],
    handoff_dtb: Option<&HandoffDtb>,
    kernel: &Kernel,
    ramdisk_size: usize,
    dtb: &Dtb,
) -> Result<HandoffReport> {
    let mut evidence: Evidence = serde_json::from_slice(data)
        .map_err(|_| Error("handoff evidence: invalid, duplicate, or missing fields"))?;
    let space = Span(0, PHYS_LIMIT);
    require(
        (1..PHYS_LIMIT).contains(&evidence.kernel_addr)
            && !evidence.ram_banks.is_empty()
            && strict_ranges(&mut evidence.ram_banks)
            && strict_ranges(&mut evidence.reserved_ranges)
            && space.covers(evidence.ramdisk_span)
            && space.covers(evidence.dtb_span),
        "handoff evidence: invalid, overlapping, or incomplete ranges",
    )?;
    let base = kernel_base(evidence.kernel_addr, kernel)?;
    let Span(rd_start, rd_end) = evidence.ramdisk_span;
    require(
        rd_start != 0 && rd_end - rd_start == ramdisk_size as u64,
        "handoff evidence: ramdisk span does not match the verified gzip ramdisk length",
    )?;
    let Span(dt_start, dt_end) = evidence.dtb_span;
    require(
        dt_start != 0 && dt_start % 8 == 0 && (40..=MAX_DTB as u64).contains(&(dt_end - dt_start)),
        "handoff evidence: invalid final DTB alignment or size",
    )?;
    let ramdisk = Span(rd_start & !(PAGE64 - 1), rd_end.next_multiple_of(PAGE64));
    let kernel = Span(
        evidence.kernel_addr,
        evidence.kernel_addr + kernel.ram_size().next_multiple_of(PAGE64),
    );
    check_load_intervals(&[
        ("kernel", kernel),
        ("ramdisk", ramdisk),
        ("dtb", evidence.dtb_span),
    ])?;
    let mapping = dtb_mapping(evidence.dtb_span);
    let mapped = [
        ("kernel", kernel),
        ("ramdisk", ramdisk),
        ("dtb", mapping),
        ("kernel-base", Span(base, base + 1)),
    ];
    require(
        outside_ram(&evidence.ram_banks, &mapped).is_empty(),
        "handoff evidence: outside supplied RAM",
    )?;
    require(
        reserved_overlaps(&evidence.reserved_ranges, &mapped).is_empty(),
        "handoff evidence: overlap with supplied reservations",
    )?;
    require(
        reserved_overlaps(&dtb.reserved, &mapped).is_empty(),
        "handoff evidence: overlap with packaged DT static reservations",
    )?;
    let final_dtb = if let Some(final_tree) = handoff_dtb {
        require(
            dt_end - dt_start == final_tree.byte_len as u64,
            "handoff DTB: final DTB length does not match evidence dtb_span",
        )?;
        require(
            final_tree.initrd == evidence.ramdisk_span
                && final_tree.initrd.1 - final_tree.initrd.0 == ramdisk_size as u64,
            "handoff DTB: /chosen initrd range does not match evidence or verified gzip ramdisk",
        )?;
        let final_ram = normalize_spans(&final_tree.ram);
        let json_ram = normalize_spans(&evidence.ram_banks);
        require(
            outside_ram(&final_ram, &mapped).is_empty(),
            "handoff DTB: boot footprint outside final DTB RAM banks",
        )?;
        require(
            json_ram == final_ram,
            "handoff DTB: evidence ram_banks contradict final DTB RAM",
        )?;
        let final_reserved = normalize_spans(&final_tree.reserved);
        let json_reserved = normalize_spans(&evidence.reserved_ranges);
        require(
            reserved_overlaps(&final_reserved, &mapped).is_empty(),
            "handoff DTB: boot footprint overlaps final DTB static reservation",
        )?;
        require(
            json_reserved == final_reserved,
            "handoff DTB: evidence reserved_ranges contradict final DTB static exclusions",
        )?;
        require(
            spans_covered_by(&dtb.reserved, &final_reserved),
            "handoff DTB: final DTB omits a packaged DT static reservation",
        )?;
        dynamic::check(
            &final_ram,
            &final_tree.early_static,
            &final_tree.reserved[..final_tree.memreserve_entries],
            &final_tree.dynamic_reservations,
        )?;
        Some(HandoffDtbReport {
            consistency_only: true,
            dtb_bytes: final_tree.byte_len,
            ram_banks: final_tree.ram.len(),
            memreserve_entries: final_tree.memreserve_entries,
            static_reserved_memory_entries: final_tree.static_reserved_memory_entries,
            dynamic_reservations: final_tree.dynamic_reservations.len(),
            chosen_bootargs_present: final_tree.chosen_bootargs_present,
            physical_handoff_verified: false,
        })
    } else {
        None
    };
    Ok(HandoffReport {
        kind: if final_dtb.is_some() {
            "caller-supplied-final-dtb-consistency"
        } else {
            "caller-supplied-range-comparison"
        },
        load_intervals_end_exclusive: [
            ("kernel", kernel),
            ("ramdisk", evidence.ramdisk_span),
            ("dtb", evidence.dtb_span),
        ]
        .into_iter()
        .collect(),
        ramdisk_page_interval_end_exclusive: ramdisk,
        dtb_mapping_interval_end_exclusive: mapping,
        supplied_ram_banks: evidence.ram_banks.len(),
        supplied_reserved_ranges: evidence.reserved_ranges.len(),
        final_dtb,
        physical_handoff_verified: false,
    })
}

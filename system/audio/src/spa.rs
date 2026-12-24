// SPDX-License-Identifier: MIT
//! Strict SPA provider selection and software-only endpoint initialization.

use std::ffi::CStr;

use crate::abi::{self, Dict, EnumFactory, Factory, Library, Support, symbol};
use crate::refusal;

const NODE: &CStr = c"Spa:Pointer:Interface:Node";
const SYSTEM: &CStr = c"Spa:Pointer:Interface:System";
const DATA_SYSTEM: &CStr = c"Spa:Pointer:Interface:DataSystem";
const LOOP: &CStr = c"Spa:Pointer:Interface:Loop";
const DATA_LOOP: &CStr = c"Spa:Pointer:Interface:DataLoop";
const LOOP_CONTROL: &CStr = c"Spa:Pointer:Interface:LoopControl";
const LOOP_UTILS: &CStr = c"Spa:Pointer:Interface:LoopUtils";

fn find(enumerate: EnumFactory, name: &CStr) -> Option<&'static Factory> {
    let mut index = 0;
    // SAFETY: the symbol came from a pinned, process-lifetime SPA provider.
    while let Some(found) = unsafe { abi::next_factory(enumerate, &mut index) } {
        if let Some(factory) = found
            && factory.name() == Some(name)
        {
            return Some(factory);
        }
    }
    None
}

fn report_factories(enumerate: EnumFactory) -> Result<(), u8> {
    let mut count = 0;
    let mut index = 0;
    print!("spa_alsa_factories=");
    // SAFETY: the symbol came from a pinned, process-lifetime SPA provider.
    while let Some(found) = unsafe { abi::next_factory(enumerate, &mut index) } {
        let name = found.and_then(Factory::name).ok_or_else(|| {
            refusal(
                14,
                format_args!("malformed spa_handle_factory at index {index}"),
            )
        })?;
        if count != 0 {
            print!(",");
        }
        print!("{}", name.to_string_lossy());
        count += 1;
    }
    println!("\nspa_alsa_factory_count={count}");
    Ok(())
}

pub(crate) fn probe_null_endpoints(path: &CStr) -> Result<(), u8> {
    let alsa = Library::open(path)
        .ok_or_else(|| refusal(12, format_args!("dlopen SPA ALSA provider failed")))?;
    let alsa_enum = symbol!(alsa, c"spa_handle_factory_enum", EnumFactory)
        .ok_or_else(|| refusal(13, format_args!("dlsym spa_handle_factory_enum failed")))?;
    report_factories(alsa_enum)?;

    let support = Library::open(c"/usr/lib/spa-0.2/support/libspa-support.so")
        .ok_or_else(|| refusal(15, format_args!("dlopen SPA support provider failed")))?;
    let support_enum =
        symbol!(support, c"spa_handle_factory_enum", EnumFactory).ok_or_else(|| {
            refusal(
                15,
                format_args!("dlsym support spa_handle_factory_enum failed"),
            )
        })?;
    let (Some(system), Some(event_loop), Some(sink), Some(source)) = (
        find(support_enum, c"support.system"),
        find(support_enum, c"support.loop"),
        find(alsa_enum, c"api.alsa.pcm.sink"),
        find(alsa_enum, c"api.alsa.pcm.source"),
    ) else {
        return Err(refusal(16, format_args!("missing required SPA factory")));
    };

    // SAFETY: no options or support dependencies for the system handle.
    let system = unsafe { system.create(None, &[]) }
        .map_err(|rc| refusal(17, format_args!("init support.system failed: {rc}")))?;
    let (_, system_iface) = system.get(SYSTEM);
    let loop_support = [
        Support::new(SYSTEM, system_iface),
        Support::new(DATA_SYSTEM, system_iface),
    ];
    // SAFETY: the support array and system handle both outlive the loop handle.
    let event_loop = unsafe { event_loop.create(None, &loop_support) }
        .map_err(|rc| refusal(18, format_args!("init support.loop failed: {rc}")))?;
    let (_, loop_iface) = event_loop.get(LOOP);
    let (_, control_iface) = event_loop.get(LOOP_CONTROL);
    let (_, utils_iface) = event_loop.get(LOOP_UTILS);
    let alsa_support = [
        Support::new(SYSTEM, system_iface),
        Support::new(DATA_SYSTEM, system_iface),
        Support::new(LOOP, loop_iface),
        Support::new(DATA_LOOP, loop_iface),
        Support::new(LOOP_CONTROL, control_iface),
        Support::new(LOOP_UTILS, utils_iface),
    ];
    let properties = abi::null_properties();
    let info = Dict::new(&properties);
    for (label, factory, code) in [("sink", sink, 19), ("source", source, 21)] {
        // SAFETY: dictionary and support array remain live, as do the loop and
        // system handles, until this endpoint is cleared and freed.
        let endpoint = unsafe { factory.create(Some(&info), &alsa_support) }
            .map_err(|rc| refusal(code, format_args!("init {label} on ALSA null failed: {rc}")))?;
        let (rc, iface) = endpoint.get(NODE);
        drop(endpoint);
        if rc != 0 || iface.is_null() {
            return Err(refusal(
                code,
                format_args!("get_interface(Node) failed for {label}: {rc}"),
            ));
        }
        println!("spa_null_{label}_init=ok");
    }
    Ok(())
}

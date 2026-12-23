// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Deterministic JSON and human-readable report formatters for FricoXrReport.

#ifndef FRICO_XR_JSON_H
#define FRICO_XR_JSON_H

#include "frico_xr_probe.h"

#ifdef __cplusplus
extern "C" {
#endif

// Returns a newly malloc'd UTF-8 JSON document describing *report, or NULL on OOM.
// Caller must free() the returned pointer.
char *frico_xr_format_json(const FricoXrReport *report);

// Returns a newly malloc'd human-readable capability summary for *report, or NULL on OOM.
// Caller must free() the returned pointer.
char *frico_xr_format_text(const FricoXrReport *report);

#ifdef __cplusplus
}
#endif

#endif // FRICO_XR_JSON_H

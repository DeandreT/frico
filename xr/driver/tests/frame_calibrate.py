# SPDX-License-Identifier: MIT
"""Append observations to the public source in the disposable build only."""

from pathlib import Path

# Single writer per stream. Initialization precedes worker start; print only
# after joining that worker. Each entry is a tag and seven integer fields.
BUFFER = r"""
static long events[1024][8], used, generation, batch, position;
#define NOTE(tag,a,b,c,d,e,f,g) do { \
    if (used < 1024) { \
        long row[] = {tag,a,b,c,d,e,f,g}; \
        __builtin_memcpy(events[used],row,sizeof(row)); \
    } \
    ++used; \
} while (0)
static void dump_events(void) {
    for (long i=0;i<used && i<1024;++i) {
        long *r=events[i];
        printf("LABEL %ld %ld %ld %ld %ld %ld %ld %ld\n",
            r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7]);
    }
    printf("LABEL 9 %ld 0 0 0 0 0 0\n",used);
}
"""


def instrument(pico: Path) -> None:
    for name, label in (("hmd", "HCAL"), ("slam", "SCAL")):
        instrument_file(pico / f"pico4_{name}.c", name, label)


def instrument_file(path: Path, name: str, label: str) -> None:
    original = path.read_text().splitlines(keepends=True)
    added: dict[int, str] = {}

    def insert(anchor: str, code: str, *, before: bool = False) -> None:
        (index,) = [i for i, line in enumerate(original) if line.strip() == anchor]
        key = index + int(not before)
        added[key] = added.get(key, "") + code + "\n"

    radio = name == "hmd"
    insert(
        "#include <stdio.h>",
        BUFFER.replace("LABEL", label)
        if radio
        else BUFFER.replace("LABEL", label).replace(", batch, position", ""),
    )
    best = "best_window" if radio else "best"
    value = "h->qtimer_offset_ns" if radio else "offset"
    insert(
        "int64_t best_window = INT64_MAX;"
        if radio
        else "int64_t best = INT64_MAX, offset = 0;",
        "++generation;",
    )
    insert(
        f"if (after - before < {best}) {{",
        f"NOTE(1,generation,i,before,ticks,after,{best},0);",
        before=True,
    )
    insert(
        f"{value} = before + (after - before) / 2 - (int64_t)qtimer_to_ns(ticks);",
        f"NOTE(2,generation,i,{value},{best},0,0,0);",
    )
    if radio:
        insert(
            "if (!calibrate_clock(h)) {",
            "NOTE(3,generation,0,0,0,0,0,0);",
            before=True,
        )
        insert(
            "if (pico4_ssc_subscribe(&h->ssc, types, suids, 2, rate, 1000) == 0 && calibrate_clock(h)) {",
            "NOTE(3,generation,3,batch,0,0,0,0);",
        )
        insert(
            "int n = pico4_ssc_read(h->ssc, 100, samples, (int)ARRAY_SIZE(samples));",
            "++batch;",
        )
        insert(
            "if (now - clock_ns >= U_TIME_1S_IN_NS) {",
            "NOTE(3,generation,1,batch,now,clock_ns,n,0);",
        )
        insert(
            "if (slept - slept_ns > PICO4_SLEEP_DETECT_NS) {",
            "NOTE(3,generation,2,batch,slept,slept_ns,n,0);",
        )
        insert("handle_sample(h, &samples[i]);", "position=i;", before=True)
        insert(
            "h->blemcu_packets++;",
            "NOTE(4,generation,batch,position,s->ticks,h->qtimer_offset_ns,ts,0);",
        )
        insert("os_thread_helper_destroy(&h->oth);", "dump_events();")
    else:
        insert(
            "s->qtimer_offset_ns = s->qtimer_first_offset_ns = qtimer_offset();",
            "NOTE(3,generation,0,0,0,0,0,0);",
            before=True,
        )
        insert(
            "s->qtimer_offset_ns = qtimer_offset();",
            "NOTE(3,generation,1,f->frame_id,now,s->qtimer_measured_ns,slept,s->slept_ns);",
            before=True,
        )
        insert(
            "return f->sof_qtimer_ns + s->qtimer_offset_ns;",
            "NOTE(4,generation,f->frame_id,f->slot,s->factory_of_slot[f->slot],f->sof_qtimer_ns,s->qtimer_offset_ns,0);",
            before=True,
        )
        insert(
            "s->leds.taken[k] = exposure_middle(sof, meta);",
            "NOTE(5,generation,f->frame_id,k,sof,meta->exposure_lines,s->leds.taken[k],0);",
        )
        insert("os_thread_helper_destroy(&s->oth);", "dump_events();")
    # Only insert whole lines. Never replace a condition, read or assignment.
    path.write_text(
        "".join(
            added.get(i, "").replace("generation", "trace_generation") + line
            for i, line in enumerate(original)
        )
    )

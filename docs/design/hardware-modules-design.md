# hardware-modules-design.md — hardware as its own module kind

**Status:** first slice built · **Date:** 2026-10-08 · **For:** `artwork-autopsy`
**Data:** `src/autopsy/static/tools/data/hardware_catalog.json` · **Code:** `static/tools/hardware_bus.py`

## Why

Runtime modules (`runtime-catalog.yaml`) answer *what software runs this work*. They cannot see the
box at the other end of a cable, and that box is often the work: a video analyser, a stepper rig, a
MIDI interface, a genlock. Until now hardware reached the report only two ways:

- as prose in a runtime module's `fidelity_notes` ("expansion hardware leaves no trace in the files");
- as `host.peripherals`, filled only from what a human typed at intake.

A 1994 Max installation showed the cost. Two of its own Max externals reach a custom camera
analyser over SCSI: seven `_SCSIDispatch` (`A815`) traps each in their 68k code. The report listed
both as `max-external` and said nothing about SCSI; a human reading drew the link as serial. Photos
of the opened box confirm an NCR 53C80 SCSI controller.

**The module is general.** Nothing in it knows that installation. The catalog holds buses and
generic device classes only (a MIDI interface); a work's own device is described by what its code
says about it, never by a catalog entry. A per-work entry would be overfitting, and it would leak
the answer into every blind run.

The trace hardware leaves in software is the operating-system call that reaches it. That call is
platform-specific and independent of the runtime, so hardware gets its own module kind, read across
all members, not per runtime.

## Shape

**Catalog (data).** `hardware_catalog.json` has two levels:

- `buses`: `scsi`, `serial`, `parallel`. Each lists its per-platform signatures (`mac68k_traps`,
  `mac_strings`, `amiga_devices`, `max_objects`), an `emulation` note and a `fidelity` note.
- `devices`: generic device classes on a bus (`midi-interface`: the string "MIDI", or the Max
  objects `notein`/`noteout`/…). A device is only named on a bus the same file already uses.
- per bus: `keywords` (`SCSI`; `serial`, `modem port`, …) and an optional `flag` (SCSI: a non-disk
  device is custom, no emulator models it).

**What the code says.** `bus_strings()` collects the printable strings in the same file that name
the bus ("Found no … at this SCSI ID#!", "SCSI ID# must be between 0 and 6."), Pascal length bytes
cut off. The report prints them under the device; they name a custom device better than a catalog
could, and the module stays ignorant of any one work.

**Readers (one `hardware` finding shape).** `hardware_bus.bus_finding()` is the single constructor:
`kind="hardware"`, layer HOST, `detail.bus`, `detail.platform`, `detail.devices`, emulation and
fidelity text from the catalog.

| Platform | Reader | Signal |
|---|---|---|
| Mac 68k | `hardware_bus` (static tool) | A-line trap words at even offsets in code resources (`CODE`, `CCOD`, `mAxL`, `XCMD`, `XFCN`, `DRVR`, `INIT`, `cdev`, `NBAs`); serial driver names `.AIn/.AOut/.BIn/.BOut` |
| Amiga | `amiga_hunk` | `*.device` names the program opens (`serial.device`, `scsi.device`, `parallel.device`) |
| Max | `max_patch` | object classes: a bus's `max_objects` (`serial`), a device class's `max_objects` (`notein`/`noteout` = MIDI interface) |

**Projection.** `domain/graph/projection._peripherals_from_findings` turns `hardware` findings into
`host.peripherals`, one line per (bus, device) with the members that use it. Members under a
`System Folder` (the OS's own drivers) or inside a wrapper subtree stay out. Human intake
peripherals stay and are not overwritten.

## Decisions

- **Trap words count only inside code resources and at even offsets.** A `PICT` full of `A815` or an
  odd-aligned match is data, not a call. One trap = MEDIUM, two or more or a driver name = HIGH.
- **ADB was tried and dropped.** `_ADBOp` (`A07C`) gave single stray hits in plain applications on
  that installation's disk, and a keyboard or mouse needs no conservation note.
- **JSON, not YAML.** Same as `max_stock_objects.json`; keeps `pyyaml` confined to the runtime engine.
- **Domain stays free of the catalog.** Readers write the catalog's text into the finding; the
  projection only reads findings.

Measured on that installation's full system disk (1374 resource carriers): hits are the work's two
externals (SCSI), Max's `msd` (SCSI sampler dump), Apple CD-ROM and PC Exchange (SCSI), and the
printer drivers (serial). No false bus on the work's own files.

## Next

1. Windows: `wnaspi32.dll` / ASPI imports (SCSI), `\\.\COM` and `DeviceIoControl` (serial, custom
   drivers), `inpout32` / `dlportio` (parallel). Reader: `pe_behavior`.
2. Mac: Serial Manager / MIDI Manager / OMS calls beyond driver names; Sound Input; NuBus slot
   manager (`_SlotManager`, video and digitiser boards).
3. Amiga expansion boards: checked on one installation's Amiga disk (2026-10-08). `Expansion/` was
   empty, `Devs/` and `Libs/` held only stock files. A genlock leaves no trace in software: 222 ILBM
   `CAMG` words carried NTSC + hires (+ lace), never the `GENLOCK_VIDEO` bit, and no program named
   `VideoControl`. A genlock stays human evidence (item 5). Board drivers in `Expansion/` and
   non-stock `*.library` names are the signal to add when a disk has them.
4. ~~Runbook~~ DONE: a `hardware` finding's `emulation` text is a HOST runbook step; a bus with a
   `flag` (SCSI) adds a `RunbookFlag`.
5. Human evidence: photos and service notes as HUMAN-authority `hardware` findings that confirm or
   contradict the code signal (photos of an opened device, service notes).
6. Device models: a work's SCSI command set read from its own code, as a target model for QEMU
   q800 or MAME. Work-specific, so it lives with the work's record, not in this repo.

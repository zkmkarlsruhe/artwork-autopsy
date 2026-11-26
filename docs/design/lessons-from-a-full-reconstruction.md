# lessons-from-a-full-reconstruction.md — what a hand-made restoration plan says about autopsy

**Status:** analysis + backlog · **Date:** 2026-10-08 · **For:** `artwork-autopsy`

## What happened

A 1994–95 camera-targeting installation (two classic Macs running a Max 2/3 patch, a custom SCSI video
analyser that also drives stepper heads, four Amigas playing overlay animations over a genlock, a MIDI
sampler for sound) was analysed twice:

1. by autopsy on the bench (blind, same intake as before, with the new hardware module);
2. by hand, with four parallel agent deep-dives (68k disassembly of the custom Max externals, a
   corrected decode of the binary patch, the Amiga overlay player, the sampler floppies) plus
   material outside the submitted bundle (photos of the opened analyser, the stepper driver's manual,
   an exhibition video, the sampler disks and handwritten start-up notes).

The hand-made result is a complete restoration plan and a working software re-construction. This
document cross-references the two: which facts the plan needed, where they came from, and what autopsy
delivered. The gaps are general; nothing below is specific to this work.

## Cross-reference

| Fact the plan needed | Where it came from | Autopsy |
|---|---|---|
| a SCSI device and a MIDI link exist | trap scan, `serial.device`, Max objects | **yes** (hardware module) |
| the targeting state machine: states, timers, target choice, hit memory | 68k disassembly of a custom external | **no**: only menu labels |
| the host↔device protocol (SCSI command set, RAM block for the motors) | 68k disassembly | **no** |
| the device's firmware is stored inside a host resource and downloaded at start | resource type + content (a CPU32 vector table) | **no**: the resource type is listed, its content is not read |
| how heads are found (top of silhouette, 16 tracked slots) | 68k disassembly | **no** |
| clock, re-homing period, firing durations | patch semantics (`metro`, `counter`, `select`, `delay`) | **no** |
| geometry: field of view, steps per turn, limits | constants and presets in patch abstractions | **wrong**: negative ints decoded unsigned (`limit 65336 200` for `limit -200 200`), floats and `#1` dropped |
| weapon table, MIDI notes and channels | `coll` contents, `noteout` arguments, `+ 4` | **no** |
| meaning of the ten values in the settings file | patch wiring `coll` → `unpack` → labelled number boxes | **no**: the file is an asset |
| Mac status notes 1–5 on channel 4 ↔ Amiga animation lists | the Amiga control file read against the Mac patch | **no**: control file reported as "asm, no reader" |
| two cameras per Mac, a second Mac, four Amigas | two `robocam` subpatchers, a second settings file, a MIDI merge, a disk named "Amiga4" | **no** |
| no network | conservator intake | **contradicted**: "network operations" from strings in the player app |
| runbook for Max 2/3 on System 7.5 | patch version | **wrong**: Max 5 / OS X 10.6, Arduino, `jit.uldl`, Package Manager template steps |
| run path | patch graph | **partly wrong**: invented edges between two patch versions, an unused abstraction as "subpatcher" |
| reticle fixed in the frame centre; live camera image under the overlay | exhibition video | **no**: outside the bundle |
| sampler model, samples, note → sample map | sampler floppies | **no**: outside the bundle |
| analyser chips, stepper driver and its interface | photos, manual | **no**: outside the bundle |

Of 1799 findings, about 79 % came from format identification (exif, magika, tika, siegfried). Almost
none carried code semantics.

## Lessons → backlog

### Priority 1

1. **68k code deep-reader for classic-Mac code resources** (`CODE`, `CCOD`, `mAxL`, `XCMD`, `XFCN`,
   `DRVR`, `INIT`): capstone (m68k), split at MacsBug symbol names, resolve THINK C jump tables, name
   A-traps, attach strings per function, emit a call graph. Custom externals stop being black boxes.
   The deep-dive did this in minutes per external.
2. **Foreign firmware inside resources:** a resource whose body is a code image for another CPU
   (vector table, name and version header) means "a device gets its software from the host". Emit it
   as a hardware + preservation finding (the image is the device's firmware, already preserved).
3. **Max 2/3 binary decoder corrections** (done in the same change as this document): signed 2-byte
   ints, 4-byte ints, floats, abstraction arguments `#0`–`#9`. Then patcher semantics: subpatcher tree,
   resolved connections (objects are numbered in reverse order of appearance per patcher), `coll` /
   `preset` / `umenu` data, and comments next to number boxes as **parameter names** → a parameter
   table of the work.
4. **Collection context, not just the bundle:** take sibling media of the same accession (floppies,
   photos, manuals, video) into the intake, or at least report "related material exists and was not
   analysed". Sound, devices and the image composition of the plan all came from there.

### Priority 2

5. **Cross-runtime protocol matching:** what one side emits (MIDI channel and notes from `noteout`
   arguments and tables; serial writes; file names written) against what the other side accepts
   (a player's MIDI listener settings; files read). This yields the machine-to-machine coupling and
   removes false network edges.
6. **Read data files through the code that loads them:** a `coll` name in a patch points at the
   settings file; the wiring gives each value its meaning. Add readers for authoring-tool and device
   formats met here (an overlay player's control files, sampler disks).
7. **Era-correct runbooks:** the Max module must branch on the patch generation (Max 2/3 → the period
   runtime on System 7). Template steps tied to objects (Arduino serial, `jit.uldl`) only when those
   objects occur.
8. **Human intake beats weak capability strings:** "no network" from the conservator outranks TCP
   strings in an application that the work never calls.

### Priority 3

9. **Restoration inventory as output:** equipment with quantities derived from code (two camera
   subpatchers → two heads), and missing-sibling hints (channels and settings files of a second
   machine).
10. **System and signal graph** next to the file graph: devices, buses, channels, video paths. This is
    the first diagram a restoration plan needs.
11. **Fold identification noise:** exif/magika/tika per file into one identity record, not counted as
    findings.
12. **Narrate behaviour with evidence class:** the understand layer lists files; it should state what
    the work does from code semantics, each claim marked observed / inferred / template.

## Measure of success

Re-run the same blind job after each item. The cross-reference table above is the test: every "no"
that turns into "yes" without work-specific knowledge in the repository is progress.

## Re-run after the backlog (2026-10-09)

Same blind bench job, same intake, after items 1, 2, 3a, 3b, 5, 7, 8, 9, 10, 12, 14 (with LLM):

| Fact the plan needed | before | after |
|---|---|---|
| SCSI device and MIDI link exist | yes | yes |
| targeting state machine | no | **partly**: all 12 state names; the tracker's functions named (lock, fire, target lost); timers not read |
| host↔device protocol | no | **partly**: the SCSI functions are named in the listing; command set not decoded |
| device firmware in a host resource | no | **yes**: three images, named and versioned |
| how heads are found | no | **partly**: the analyser's head-tracking functions are named; method not explained |
| clock, periods, durations | no | no (constants readable in the patch text, not interpreted) |
| geometry | wrong | **partly**: constants decode correctly; "angle of view", "steps in circle" surface as labelled parameters |
| weapon table, MIDI notes and channels | no | **yes** |
| meaning of the settings values | no | **yes**: labelled parameters; MIDI channels resolved from the settings file |
| Mac → overlay player mapping | no | **yes**: channel 4, notes 1–5 → frame sequences |
| units and machines | no | **partly**: two motor units, a second sender, receivers on channels 3, 7, 8 not in the bundle |
| no network | contradicted | **yes**: no endpoint, no network step |
| era-correct runbook | wrong | **yes** |
| run path | partly wrong | partly wrong (unused abstractions still narrated as called) |
| image composition, sampler, device photos | no | sampler: **yes** with `context/`; image composition, photos: no |

Job time 50 min → 16 min. The narrator now leads with behaviour (states, camera control over SCSI, MIDI
to the overlay player) and cites the code facts; one LLM error remains ("Orpheus video system is
proprietary hardware"; on that disk it is software).

### With a `context/` folder (items 4 and 6)

The bundle plus `context/`: the two sampler floppies, their labels, the motor-controller manual, two
photos. The sampler disks yield the performance (8 parts on channels 1–8) and the key map; the notes
the patch sends are traced from message boxes and settings-table columns. Result: the weapon sounds
link from the Mac to the sampler on channels 7/8 (NY settings; 5/6 in the second patch variant), each
note named with its sample (47 SHOT1, 50/57 SHOT2, 67 SHOT3, 79/80 SHOT4, 90 BLAST). The receivers on
channels 7 and 8 are no longer "not in bundle"; channel 3 still is. Context files are listed apart and
stay out of the asset catalogue and the behaviour map. Bench job 33 min (the disk images and PDF add
format work); the photos and the manual are identified, not read.

## To-do

- [x] 1. `mac_code`: 68k deep-reader for classic-Mac code resources (capstone seam, MacsBug symbol
      split, A-trap names, strings per function, listing written as decompiled source for the analyst)
- [x] 2. foreign firmware inside resources (CPU image with vector table → hardware + preservation finding)
- [x] 3a. pmax decoder corrections (signed ints, 4-byte ints, floats, `#0`–`#9`) — `09e6a2c`
- [x] 3b. patcher semantics: subpatcher tree, resolved connections, `coll`/`preset`/`umenu` data,
      parameter table from labelled number boxes
- [x] 4. collection context: a `context/` (or `_context/`) folder at the top of the bundle (or inside
      its one wrapper folder) holds material that belongs to the work but is not the work (device
      disks, manuals, photos). It is read like everything else, listed in the report and KB as
      "Context material", and kept out of the asset catalogue. Without it, a work whose code
      addresses equipment the bundle lacks gets a "related material not submitted" notice.
- [x] 5. cross-runtime protocol matching (MIDI emitted vs accepted, serial, files)
- [x] 6. data files read through the code that loads them: `coll` settings files resolved through the
      patch wiring and player control files (Orpheus) done with 5; Roland S-7xx sampler disks
      (`sampler_disk`: performance parts, MIDI channels, key map, samples). The notes the code sends
      are traced (message boxes, `coll` columns through `unpack`), so a MIDI link names the sample
      each note plays.
- [x] 7. era-correct Max runbook (Max 2/3 vs 4+); object-gated template steps
- [x] 8. human "no network" outranks weak capability strings
- [x] 9. restoration inventory output (equipment, quantities, missing siblings)
- [x] 10. system / signal graph
- [ ] 11. fold identification noise into one identity record per file
- [x] 12. understand layer narrates behaviour with evidence class
- [ ] 13. base-VM catalog has no 68k classic-Mac base (System 6/7 on MAME / QEMU q800 / Basilisk II):
      without intake the runbook falls back to "closest: mac-os-9 (ppc)"
- [x] 14. `test_ghidra_adapter::test_job_budget_lowered_timeouts_backlog_dedup_and_commodity` fails
      intermittently under `pytest -n auto` (passes alone)

# Architecture

This is a prototype of a new architecture for Pulsar. It lives in `next/`, next to the current code, and doesn't change anything outside of it. The daemon is `pulsard-next`. The oldest supported kernel is Linux 5.10.

Today every module gets every event from a bus and keeps its own state. The prototype replaces the bus with one pipeline:

```text
probes -> ring buffer -> ingest task -> processor task ─> reporter tasks
                                        decode, process table, tracker, detectors
```

## Main ideas

1. Every probe, including probes of extensions, writes into one pinned BPF ring buffer, so userspace reads all records in a single order. Records that can't be written are counted in the kernel, and every record carries that counter. This way userspace knows exactly where records are missing. Before the ring is full, probes start to shed records by class: packets when it is half full, file operations, connections and records of extensions at three quarters. The process lifecycle is never shed. Shed records are counted per class, and userspace reads the counts every second, so it knows how many records were shed, but not exactly where.
2. Records are defined once, in plain C headers (`bpf/include/pulsar/abi.h`). Each record starts with a header: producer, kind, size, timestamp and the process it is about. Rust types are generated from the headers with bindgen, and records are decoded without unsafe code. A record is identified by (producer, kind) tuple. Producer ids are assigned when objects are loaded, so there is no global registry of kinds.
3. A single processor task decodes records, keeps the process table, runs detectors and builds threats. A build can have any number of detectors: every event goes to each detector that wants its kind, one after another. Detectors must not block. Reporters receive only threats, each on its own task. A slow reporter loses its oldest threats instead of slowing down the processor. Probes, detectors and reporters come in named modules, such as `network-monitor`, which the configuration turns on or off as one. Modules are fixed at start: none can be started or stopped while Pulsar runs, and a part that fails to start stops Pulsar. Two modules can't have the same name, and neither can two probes, detectors or reporters. An API on a Unix socket reports the modules and the counts, and streams threats, or every event and threat, to monitors. Monitors run on a thread of their own, and like reporters they lose their oldest items when they fall behind, instead of slowing Pulsar down. A monitor of threats only loses threats only: a flood of events doesn't fill its queue.
4. Values that are unknown stay unknown. A field a probe couldn't read, or one that depends on lost records, is `None`, never an empty string or 0. A rule condition on an unknown value is false. The rules engine adds the `Some` steps itself, so the shipped rules didn't change.
5. Extensions are types, not plugins. A build chooses two enums, its payloads and its threat kinds, composed by macros from the OSS variants and its own. Probes, detectors and reporters are generic over them, and rules can match extension payloads. `extension-example` shows how pulsar-enterprise would use this: its probe writes into the shared ring, and it adds its own payload, rule, tracker, detector and reporter, using only public APIs.
6. The process table keeps only what records say about each process: its parent, image, credentials and container. A build that needs more state per process brings a tracker. The processor tells it about every process the table adds or removes, and shows it every event before any detector sees it. Every threat carries the tracker's context for its process. Detectors can read the tracker only while they handle an event, and the types enforce it. OSS has no tracker, so its threats carry an empty context (`null` in JSON).
7. No record is lost at start. The ring is read before any probe is attached, process probes are attached before `/proc` is read, and all other probes after that.

Details are in the code. Good starting points are `core/src/core.rs` and `bpf/include/pulsar/abi.h`.

## Crates

The crate in folder `core` is the package `pulsar-next-core`, with its root in `src/core.rs` instead of `src/lib.rs`. The other crates are named the same way.

- `api`: the API: status and monitors, on a Unix socket. Its server is behind the `server` feature, and its client behind `client`, so that clients build without the core.
- `cli`: the `pulsar-next` binary, with the commands `status` and `monitor`. It runs on a Tokio runtime of a single thread.
- `bpf-builder`: compiles probes and generates Rust types from ABI headers. Extensions use it too.
- `bpf`: all kernel code, the C SDK in `include/pulsar/`, the loader and the ring reader.
- `core`: events, payloads, threats, the process table, trackers, detectors, modules, the processor and the builder.
- `rules-engine`, `reporters/threat-logger`, `reporters/desktop-notifier`, `reporters/smtp-notifier`: copies of the current crates, adapted.
- `oss`: the configuration (`pulsar.toml`) and the OSS components it enables. Daemons, including extensions, are built on it.
- `pulsard`: the `pulsard-next` binary.
- `extension-example`: a stand-in for pulsar-enterprise, with the `pulsard-example` binary.

## Not done

Not all modules were ported, as I wanted to have minimal working structure showcasing the new architecture.

- Container details.
- CI for `next/`. What it tests, and which compilers are supported, will be decided later. For now the test suite runs locally with clang 18 as well (see `test-suite/vm.sh`).
- The number of scratch slots per CPU (`slots_per_cpu`) and whether one pool serves every probe (`shared_slots`) are set for all probes at once. Later they could be set per probe, with groups of probes sharing a pool.
- Seeding the interest map at start still has a gap for processes forked meanwhile. Reading the running processes with a BPF task iterator makes it shorter. /proc is read only on kernels without BTF.
- Tests of detectors and reporters: the test suite checks only the events of the probes.
- Tests of `btf_path` on a kernel built without BTF. The test suite only reads the running kernel's BTF from a file.

## Open questions

- Currently `header.container` being `None` can mean either that process is not in a container, or that we failed to get this information. Should we distinguish those two states (have something like `Option<Option<Container>>`)?
- Container details (name, image, digest) aren't resolved, only the engine and id from the cgroup. The current daemon looks them up on every fork and exec in a container, reading files private to the engines, which locks podman's database (#373). Should they be resolved asynchronously outside the processor, only for threats, or only in EE?
- No loop is unrolled, so paths follow up to 100 components on every kernel (before, 20 on kernels without `bpf_loop`, before 5.17). There the verifier works more. Measured on 5.10:
  - The largest program shrinks from 11,567 to 1,488 instructions.
  - Processed instructions (the limit is 1M): `path_rename` and `path_link` 61K → 531–544K, exec and the other file hooks about 30K → 270K, `sched_switch` 29K → 132K.
  - Verification at start takes 2.2–2.6 s instead of 0.3 s.
  - Kernels with `bpf_loop` are unaffected.

  Is this cost acceptable?
- Lost lifecycle records aren't repaired: after a lost exec the image is unknown, and after a lost exit the process stays in the table until its pid is reused. Should the table be repaired (image from `/proc/<pid>/exe`, exits by comparing with `/proc`), or should it stay unknown?
- Seeding at start: for now the plan is a BPF task iterator (#336), which makes the gap much shorter but doesn't close it. The current daemon closes it by overwriting the map and replaying the forks and execs since the probes were attached. Which should it be?
- C header files are passed to downstream crates using cargo build system (see `extension-example/build.rs` and its usage of `DEP_BPF_ABI_INCLUDE` env variable). Is it ok? Or should they be vendored by EE?
- Detectors must not block, and they can report threats only while handling an event. EE runs ML inference and AV scans, which take long. Today each EE module has its own task and reports when it is done. Here that work has to run on another thread, and its result can be reported only at the detector's next event, which on an idle system may come much later. Should a detector be able to report later, for example by sending the threat back through the processor's input queue?

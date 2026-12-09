# Architecture

This is a prototype of a new architecture for Pulsar. It lives in `next/`, next to the current code, and doesn't change anything outside of it. The daemon is `pulsard-next`. The oldest supported kernel is Linux 5.10.

Today every module gets every event from a bus and keeps its own state. The prototype replaces the bus with one pipeline:

```text
probes ─▶ ring buffer ─▶ ingest task ─▶ processor task ─▶ reporter tasks
                                        decode, process table, detectors
```

## Main ideas

1. Every probe, including probes of extensions, writes into one pinned BPF ring buffer, so userspace reads all records in a single order. Records that can't be written are counted in the kernel, and every record carries that counter. This way userspace knows exactly where records are missing. Before the ring is full, probes start to shed records by class: packets when it is half full, file operations, connections and records of extensions at three quarters. The process lifecycle is never shed. Shed records are counted per class, and userspace reads the counts every second, so it knows how many records were shed, but not exactly where.
2. Records are defined once, in plain C headers (`bpf/include/pulsar/abi.h`). Each record starts with a header: producer, kind, size, timestamp and the process it is about. Rust types are generated from the headers with bindgen, and records are decoded without unsafe code. A record is identified by (producer, kind) tuple. Producer ids are assigned when objects are loaded, so there is no global registry of kinds.
3. A single processor task decodes records, keeps the process table, runs detectors and builds threats. Detectors must not block. Reporters receive only threats, each on its own task. A slow reporter loses its oldest threats instead of slowing down the processor.
4. Values that are unknown stay unknown. A field a probe couldn't read, or one that depends on lost records, is `None`, never an empty string or 0. A rule condition on an unknown value is false. The rules engine adds the `Some` steps itself, so the shipped rules didn't change.
5. Extensions are types, not plugins. A build chooses two enums, its payloads and its threat kinds, composed by macros from the OSS variants and its own. Probes, detectors and reporters are generic over them, and rules can match extension payloads. `extension-example` shows how pulsar-enterprise would use this: its probe writes into the shared ring, and it adds its own payload, rule, detector and reporter, using only public APIs.
6. No record is lost at start. The ring is read before any probe is attached, process probes are attached before `/proc` is read, and all other probes after that.

Details are in the code. Good starting points are `core/src/core.rs` and `bpf/include/pulsar/abi.h`.

## Crates

The crate in folder `core` is the package `pulsar-next-core`, with its root in `src/core.rs` instead of `src/lib.rs`. The other crates are named the same way.

- `bpf-builder`: compiles probes and generates Rust types from ABI headers. Extensions use it too.
- `bpf`: all kernel code, the C SDK in `include/pulsar/`, the loader and the ring reader.
- `core`: events, payloads, threats, the process table, the processor and the builder.
- `rules-engine`, `reporters/threat-logger`, `reporters/desktop-notifier`, `reporters/smtp-notifier`: copies of the current crates, adapted.
- `oss`: the configuration (`pulsar.toml`) and the OSS components it enables. Daemons, including extensions, are built on it.
- `pulsard`: the `pulsard-next` binary.
- `extension-example`: a stand-in for pulsar-enterprise, with the `pulsard-example` binary.

## Not done

Not all modules were ported, as I wanted to have minimal working structure showcasing the new architecture.

- The HTTP API and container details.
- Checks with clang 18: for now they run locally after the implementation, with the test suite on 5.10 and the newest kernel, built with clang 18 and with the default clang. What CI tests, and which compilers are supported, will be decided later.
- Fields longer than 8 KiB (argv, packet payloads) arrive as missing instead of cut, because their status is marked before their length is added. To be fixed by passing the length to `buffer_index_mark`, so the order can't be wrong. Every kind of field that can be cut needs a test: argv has one, packet payloads and strings don't.
- Kernels without `bpf_loop` (before 5.17) run unrolled loops, so paths follow only 20 components. A cut path keeps its end, but looks like an absolute path. To be done: no unrolled loops at all (the verifier accepts bounded loops since 5.3), and a cut path marked as cut at its start. This makes the verifier work more on kernels without `bpf_loop`. Measured on 5.10 with this change, where paths follow up to 100 components:
  - `open_deep_path` passes, and the largest program shrinks from 11,567 to 1,488 instructions.
  - Processed instructions (the limit is 1M): `path_rename` and `path_link` 61K → 531–544K, exec and the other file hooks about 30K → 270K, `sched_switch` 29K → 132K.
  - Verification at start takes 2.2–2.6 s instead of 0.3 s.
  - Kernels with `bpf_loop` are unaffected.
- Records lost because a preempted program was skipped are counted only by the kernel, in `recursion_misses`. To be done: read it for every program each second and report it like shed records.
- Scratch slots, and the buffer of path components, are per CPU and assume that programs only nest. Preemption breaks this: two programs on one CPU can share a slot and emit mixed records. To be done: slots in task-local storage (from 5.11), with an owner tag checked before output. A record whose slot was taken over meanwhile is dropped and counted. On 5.10 the slots stay per CPU, with the same check.
- Seeding the interest map at start has a gap for processes forked meanwhile, and it ignores `ignore_self`, so the daemon records its own activity. To be done: seeding through a BPF task iterator, and the same rules for seeding as for the probes (the test harness then sets `ignore_self = false`, and needs a test of `ignore_self`).
- Sockets that existed before start have no owner until a process uses them, so their packets are unattributed. To be done: seed their owners at start with the same BPF task iterator that seeds the interest map.
- Tests of detectors and reporters: the test suite checks only the events of the probes.
- `btf_path`: kernel BTF read from a file, for kernels without `/sys/kernel/btf/vmlinux`. To be ported in the `[daemon]` section, with tests on a kernel built without BTF.

## Open questions

- Should event windows and lineage be part of open pulsar, or should they only exist in EE? This draft shows how the former version could look like.
- Currently `header.container` being `None` can mean either that process is not in a container, or that we failed to get this information. Should we distinguish those two states (have something like `Option<Option<Container>>`)?
- Container details (name, image, digest) aren't resolved, only the engine and id from the cgroup. The current daemon looks them up on every fork and exec in a container, reading files private to the engines, which locks podman's database (#373). Should they be resolved asynchronously outside the processor, only for threats, or only in EE?
- No unrolled loops: is the extra verifier work on kernels without `bpf_loop` acceptable (see "Not done")?
- Lost lifecycle records aren't repaired: after a lost exec the image is unknown, and after a lost exit the process stays in the table until its pid is reused. Should the table be repaired (image from `/proc/<pid>/exe`, exits by comparing with `/proc`), or should it stay unknown?
- Seeding at start: for now the plan is a BPF task iterator (#336), which makes the gap much shorter but doesn't close it. The current daemon closes it by overwriting the map and replaying the forks and execs since the probes were attached. Which should it be?
- For now we remove ELF detection (`ElfOpened`). The current daemon reads the file again from userspace after it was opened. This is racy, and for processes in containers it reads a file from the host instead. It's off by default, and no shipped rule uses it. In the kernel it can be detected from Linux 6.19, with `bpf_dynptr_from_file` in a sleepable `file_open` LSM program. On older kernels, and with kprobes, it would be unknown. Should it stay removed, or be detected in the kernel where possible?
- C header files are passed to downstream crates using cargo build system (see `extension-example/build.rs` and its usage of `DEP_BPF_ABI_INCLUDE` env variable). Is it ok? Or should they be vendored by EE?

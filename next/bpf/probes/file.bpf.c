// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
#include "pulsar/abi/file.h"

#include "vmlinux.h"

#include "bpf/bpf_core_read.h"

#include "pulsar/buffer.bpf.h"
#include "pulsar/common.bpf.h"
#include "pulsar/get_path.bpf.h"
#include "pulsar/interest_tracking.bpf.h"
#include "pulsar/ring.bpf.h"

char LICENSE[] SEC("license") = "GPL v2";

GLOBAL_INTEREST_MAP_DECLARATION;

PULSAR_SCRATCH_TYPE(pulsar_file_path);
PULSAR_SCRATCH_TYPE(pulsar_file_opened);
PULSAR_SCRATCH_TYPE(pulsar_file_link);
PULSAR_SCRATCH_TYPE(pulsar_file_rename);

static __always_inline struct task_struct *current_task(void) {
  return (struct task_struct *)bpf_get_current_task();
}

// LSM hooks pass a new or removed entry as its dentry and the path of its
// directory. The entry's own path is the dentry on the directory's mount.
static __always_inline struct path make_path(struct dentry *dentry,
                                             struct path *dir) {
  struct path path = {
      .dentry = dentry,
      .mnt = BPF_CORE_READ(dir, mnt),
  };
  return path;
}

// Emits a record of @kind with the path of @dentry in @dir.
static __always_inline void emit_path(__u16 kind, struct path *dir,
                                      struct dentry *dentry) {
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct path path = make_path(dentry, dir);
  struct pulsar_file_path_scratch *rec =
      PULSAR_SCRATCH(struct pulsar_file_path_scratch, PULSAR_CLASS_CONTROL,
                     kind, current_task());
  if (!rec)
    return;
  get_path_str(&path, &rec->buffer, &rec->body.path, PULSAR_SCRATCH_WORK(rec));
  PULSAR_OUTPUT(rec);
}

// Also called when open(2) creates a regular file.
PULSAR_LSM_HOOK(path_mknod, struct path *, dir, struct dentry *, dentry,
                umode_t, mode, unsigned int, dev);
static __always_inline void on_path_mknod(void *ctx, struct path *dir,
                                          struct dentry *dentry, umode_t mode,
                                          unsigned int dev) {
  emit_path(PULSAR_FILE_CREATED, dir, dentry);
}

PULSAR_LSM_HOOK(path_unlink, struct path *, dir, struct dentry *, dentry);
static __always_inline void on_path_unlink(void *ctx, struct path *dir,
                                           struct dentry *dentry) {
  emit_path(PULSAR_FILE_DELETED, dir, dentry);
}

PULSAR_LSM_HOOK(path_mkdir, struct path *, dir, struct dentry *, dentry,
                umode_t, mode);
static __always_inline void on_path_mkdir(void *ctx, struct path *dir,
                                          struct dentry *dentry, umode_t mode) {
  emit_path(PULSAR_FILE_DIR_CREATED, dir, dentry);
}

PULSAR_LSM_HOOK(path_rmdir, struct path *, dir, struct dentry *, dentry);
static __always_inline void on_path_rmdir(void *ctx, struct path *dir,
                                          struct dentry *dentry) {
  emit_path(PULSAR_FILE_DIR_DELETED, dir, dentry);
}

PULSAR_LSM_HOOK(file_open, struct file *, file);
static __always_inline void on_file_open(void *ctx, struct file *file) {
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct path path = BPF_CORE_READ(file, f_path);
  struct pulsar_file_opened_scratch *rec =
      PULSAR_SCRATCH(struct pulsar_file_opened_scratch, PULSAR_CLASS_CONTROL,
                     PULSAR_FILE_OPENED, current_task());
  if (!rec)
    return;
  get_path_str(&path, &rec->buffer, &rec->body.filename,
               PULSAR_SCRATCH_WORK(rec));
  rec->body.flags = BPF_CORE_READ(file, f_flags);
  PULSAR_OUTPUT(rec);
}

// The source is the new link, the destination the file it links to.
PULSAR_LSM_HOOK(path_link, struct dentry *, old_dentry, struct path *, new_dir,
                struct dentry *, new_dentry);
static __always_inline void on_path_link(void *ctx, struct dentry *old_dentry,
                                         struct path *new_dir,
                                         struct dentry *new_dentry) {
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  // A hard link can't cross mounts: the file is on the mount of new_dir.
  struct path source = make_path(new_dentry, new_dir);
  struct path destination = make_path(old_dentry, new_dir);
  struct pulsar_file_link_scratch *rec =
      PULSAR_SCRATCH(struct pulsar_file_link_scratch, PULSAR_CLASS_CONTROL,
                     PULSAR_FILE_LINK, current_task());
  if (!rec)
    return;
  get_path_str(&source, &rec->buffer, &rec->body.source,
               PULSAR_SCRATCH_WORK(rec));
  get_path_str(&destination, &rec->buffer, &rec->body.destination,
               PULSAR_SCRATCH_WORK(rec));
  rec->body.flags = PULSAR_FILE_LINK_HARD;
  PULSAR_OUTPUT(rec);
}

// The destination is the target as written, not resolved: a symbolic link
// may point anywhere, or nowhere.
PULSAR_LSM_HOOK(path_symlink, struct path *, dir, struct dentry *, dentry,
                char *, old_name);
static __always_inline void on_path_symlink(void *ctx, struct path *dir,
                                            struct dentry *dentry,
                                            char *old_name) {
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct path path = make_path(dentry, dir);
  struct pulsar_file_link_scratch *rec =
      PULSAR_SCRATCH(struct pulsar_file_link_scratch, PULSAR_CLASS_CONTROL,
                     PULSAR_FILE_LINK, current_task());
  if (!rec)
    return;
  get_path_str(&path, &rec->buffer, &rec->body.source,
               PULSAR_SCRATCH_WORK(rec));
  buffer_index_init(&rec->buffer, &rec->body.destination);
  buffer_append_str(&rec->buffer, &rec->body.destination, old_name, BUFFER_MAX,
                    0);
  PULSAR_OUTPUT(rec);
}

static __always_inline void on_path_rename(struct path *old_dir,
                                           struct dentry *old_dentry,
                                           struct path *new_dir,
                                           struct dentry *new_dentry) {
  if (tracker_interesting_tgid(&GLOBAL_INTEREST_MAP) < 0)
    return;
  struct path source = make_path(old_dentry, old_dir);
  struct path destination = make_path(new_dentry, new_dir);
  struct pulsar_file_rename_scratch *rec =
      PULSAR_SCRATCH(struct pulsar_file_rename_scratch, PULSAR_CLASS_CONTROL,
                     PULSAR_FILE_RENAME, current_task());
  if (!rec)
    return;
  get_path_str(&source, &rec->buffer, &rec->body.source,
               PULSAR_SCRATCH_WORK(rec));
  get_path_str(&destination, &rec->buffer, &rec->body.destination,
               PULSAR_SCRATCH_WORK(rec));
  PULSAR_OUTPUT(rec);
}

// Written by hand: the hook gained a `flags` argument in 5.19, which moves
// the earlier verdict from ctx[4] to ctx[5]. LINUX_KERNEL_VERSION is set at
// load, so the verifier only sees the branch of the running kernel.
#ifdef FEATURE_LSM
#define PATH_RENAME_VERDICT_BEFORE_5_19 4
#define PATH_RENAME_VERDICT 5

// Each verdict is read in a function of its own: inlined, clang reads both
// with one load at a computed offset, and the verifier allows only constant
// offsets into the context.
static __noinline int path_rename_verdict(unsigned long long *ctx) {
  return (int)ctx[PATH_RENAME_VERDICT];
}

static __noinline int
path_rename_verdict_before_5_19(unsigned long long *ctx) {
  return (int)ctx[PATH_RENAME_VERDICT_BEFORE_5_19];
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename, struct path *old_dir, struct dentry *old_dentry,
             struct path *new_dir, struct dentry *new_dentry) {
  on_path_rename(old_dir, old_dentry, new_dir, new_dentry);
  if (LINUX_KERNEL_VERSION >= KERNEL_VERSION(5, 19, 0))
    return path_rename_verdict(ctx);
  return path_rename_verdict_before_5_19(ctx);
}
#else
SEC("kprobe/security_path_rename")
int BPF_KPROBE(security_path_rename, struct path *old_dir,
               struct dentry *old_dentry, struct path *new_dir,
               struct dentry *new_dentry) {
  on_path_rename(old_dir, old_dentry, new_dir, new_dentry);
  return 0;
}
#endif

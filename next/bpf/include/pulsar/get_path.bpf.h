/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "vmlinux.h"

#include "buffer.bpf.h"
#include "common.bpf.h"
#include "loop.bpf.h"
#include "ring.bpf.h"

// Note on kernel data structures:
//
// - struct super_block:
//     is implemented by each filesystem and is used to store information about
//     that specific filesystem.
//
// - struct vfsmount:
//     contains information about the mount point, such as its location and
//     mount flags. It's contained inside struct mount.
//
// - struct inode:
//     metadata about a file or directory, such as owner, permissions, size,
//     etc. Unix file-systems usually store inodes on a special section on disk,
//     while some other file-systems attach this to the file blob itself.
//
// - struct dentry:
//     a directory entry is a specific component in a path. Among other things,
//     it contains the path component name, a pointer to the parent dentry and a
//     pointer to associated inode. These are not physically persisted on disk
//     and VFS constructs dentry objects on the fly, as needed, when performing
//     directory operations.
//
// - struct file:
//     represent a file opened by a process. It's created in response to the
//     open system call. There can be multiple struct file objects for the same
//     file. The pointed at dentry/inode instead are unique.
//
// - struct path:
//     it's a simple container. A dentry by itself has no pointer to its mount
//     point, making it insufficient for determining a full path. This is why
//     the functions in this file operate on struct path instead.
//     struct path {
//     	struct vfsmount *mnt;
//     	struct dentry *dentry;
//     };
//

#define MAX_PATH_COMPONENTS 100

// Array of path components which is kept inside `struct ctx_get_path`.
// bpf_loop requires `ctx_get_path` to be a stack variable, but that prevents
// us to store MAX_PATH_COMPONENTS items inside, as that's more than the allowed
// stack space for eBPF programs. For this reason they are kept in the working
// memory of the scratch slot the record is built in.
struct components {
  u32 total_components;
  const unsigned char *component_name[MAX_PATH_COMPONENTS];
  u32 component_len[MAX_PATH_COMPONENTS];
};

_Static_assert(sizeof(struct components) <=
                   sizeof(((struct pulsar_scratch_slot *)0)->work),
               "the path components don't fit in a scratch slot");

struct ctx_get_path {
  // Output of get_path_str
  struct pulsar_buffer *buffer;
  struct pulsar_buffer_index *index;

  // Current dentry and vfsmount being iterated by loop_get_dentry_name.
  struct path current;

  // Internal list of path components, from dentry to the root
  struct components *components;

  // How the walk ended: at the global root, or at a dentry that isn't a mount
  // root. Neither is set when the loop ran out of iterations.
  bool reached_root;
  bool failed;
  // Components were dropped because `components` was full.
  bool dropped;
};

// Used to iterate over all the dentry ancestors of a file and append
// their name to struct components.
static __always_inline long loop_get_dentry_name(u32 i, void *callback_ctx) {
  struct ctx_get_path *c = callback_ctx;
  // NOTE: we need to store fields in temporary variables because a call like
  // the the following results in a relocation error in kernel 5.5 x86:
  // BPF_CORE_READ(c->current.dentry, d_parent);
  // > applying relocation `FieldByteOffset` missing target BTF info for type
  //   `909` at instruction #472
  // This happens only in `sched_process_exec`, which uses raw tracepoints,
  // while it doesn't happen in file-system-monitor, which uses lsm/kprobe
  // programs.
  struct dentry *current_dentry = c->current.dentry;
  struct vfsmount *current_mnt = c->current.mnt;
  struct dentry *parent_dentry = BPF_CORE_READ(current_dentry, d_parent);

  // Get root dentry of the file-system mount point.
  struct dentry *root_dentry = BPF_CORE_READ(current_mnt, mnt_root);

  // If a dentry is the parent of itself, we should have reached to root.
  // The topmost dentry must match root_dentry.
  if (current_dentry == parent_dentry && current_dentry != root_dentry) {
    LOG_ERROR("We reached root, but not mount root");
    c->failed = true;
    return LOOP_STOP;
  }

  // If we've successfully reached the top of our file-system
  if (current_dentry == root_dentry) {
    struct mount *current_mount =
        container_of(c->current.mnt, struct mount, mnt);
    struct mount *parent_mount = BPF_CORE_READ(current_mount, mnt_parent);
    if (current_mount == parent_mount) {
      // Global root - path fully parsed
      c->reached_root = true;
      return LOOP_STOP;
    } else {
      // We reached root, but not global root - continue with mount point.
      // mnt_mountpoint contains the dentry where this mount point is mounted
      // at.
      c->current.mnt = &parent_mount->mnt;
      c->current.dentry = BPF_CORE_READ(current_mount, mnt_mountpoint);
      return LOOP_CONTINUE;
    }
  }

  // Add this dentry name to path
  struct qstr entry = BPF_CORE_READ(current_dentry, d_name);
  u32 next = c->components->total_components;
  if (next < MAX_PATH_COMPONENTS) {
    c->components->component_len[next] = entry.len;
    c->components->component_name[next] = entry.name;
    c->components->total_components++;
  } else {
    c->dropped = true;
  }
  c->current.dentry = parent_dentry;
  return LOOP_CONTINUE;
}

// Build the full path by joining the output components of loop_get_dentry_name.
// The loop starts from the end (t goes from (MAX_PATH_COMPONENTS-1) to 0)
// because the first component will always be the initial dentry.
static __always_inline long loop_append_path_component(u32 i,
                                                       void *callback_ctx) {
  struct ctx_get_path *c = callback_ctx;
  // The buffer is full: the rest would only be cut again.
  if (c->index->status == PULSAR_FIELD_TRUNCATED)
    return LOOP_STOP;
  int t = c->components->total_components - i - 1;
  if (t < 0 || t >= MAX_PATH_COMPONENTS)
    return LOOP_STOP;
  char *name = (char *)c->components->component_name[t];
  int len = c->components->component_len[t];
  buffer_append_str(c->buffer, c->index, "/", 1, 0);
  buffer_append_str(c->buffer, c->index, name, len, 0);
  return LOOP_CONTINUE;
}

// Copy to buffer/index the path of the file pointed by dentry/path, with @work
// the working memory of the record's scratch slot (PULSAR_SCRATCH_WORK). A path
// whose walk failed is marked missing. One whose walk stopped before the root
// keeps its end and is marked truncated at its start, and one longer than the
// buffer keeps its beginning and is marked truncated.
static void get_path_str(struct path *path, struct pulsar_buffer *buffer,
                         struct pulsar_buffer_index *index, void *work) {
  struct ctx_get_path c;
  buffer_index_init(buffer, index);
  struct components *components = work;
  c.components = components;
  components->total_components = 0;
  c.index = index;
  c.buffer = buffer;
  c.current.dentry = path->dentry;
  c.current.mnt = path->mnt;
  c.reached_root = false;
  c.failed = false;
  c.dropped = false;
  LOOP(MAX_PATH_COMPONENTS, loop_get_dentry_name, &c);
  LOOP(MAX_PATH_COMPONENTS, loop_append_path_component, &c);
  if (c.failed)
    index->status = PULSAR_FIELD_MISSING;
  else if ((!c.reached_root || c.dropped) && index->len > 0)
    // The walk stopped before the root: what was read is the path's end.
    index->status = index->status == PULSAR_FIELD_TRUNCATED
                        ? PULSAR_FIELD_TRUNCATED_BOTH
                        : PULSAR_FIELD_TRUNCATED_START;
}

/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

// The LOOP macro allows to iterate using the `bpf_loop` helper function when
// available (kernel >= 5.17) and falls back on a regular loop when the kernel
// is too old.
//
// The macro takes:
// - the maximum number of iterations.
// - a callback function, which will be called until it returns LOOP_STOP.
// - a pointer which will be passed to the context, which can be used to keep
//   state across iterations.

// Note: callback_fn must be declared as `static __always_inline` to satisfy the
// verifier. For some reason, having this double call to the same non-inline
// function seems to cause issues.
#ifdef FEATURE_BPF_LOOP
#define LOOP(max_iterations, callback_fn, ctx)                                 \
  bpf_loop(max_iterations, callback_fn, ctx, 0);
#else
// On kernel <= 5.13 taking the address of a function results in a verifier
// error, even if inside a dead-code elimination branch.
//
// A bounded loop, not unrolled: the verifier walks every iteration, as it
// would an unrolled copy, but the body is emitted once.
#define LOOP(max_iterations, callback_fn, ctx)                                 \
  _Pragma("clang loop unroll(disable)") for (u32 i = 0; i < (max_iterations);  \
                                             i++) {                            \
    if (callback_fn(i, ctx) == LOOP_STOP)                                      \
      break;                                                                   \
  }
#endif

#define LOOP_CONTINUE 0
#define LOOP_STOP 1

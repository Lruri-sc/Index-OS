#pragma once

// [Windowless] FIFOs: a pipe with a name in the file system.
//
// The name is an inode of type FIFO on ext2, or a FIFO node on tmpfs (mknodat makes it). It holds no data: while
// anybody has it open its bytes are in an Aiwass pipe, the same thing that pipe() makes, so that reading, writing,
// polling, waiting and the signals are the pipe's. This table joins the two: (file system, inode) -> pipe, as long as
// the pipe has an open end.
//
//   - The first open() makes the pipe (a "named" one: both ends begin closed, and may be opened, closed and opened
//     again), later ones join it.
//   - With the last end the pipe goes, and whatever was still in it, as in Linux.
//   - The pipe keeps the FILE: a FIFO that is unlinked or renamed while it is open goes on working, and its inode
//     number is not given to a new file, which would then join the old pipe.
//
// Who waits for whom at open() is the business of the system calls (linux_fifo_open in linux_abi.cpp).
//
// A lock of its own, above that of the pipes. Nothing here may be called with g_esper_lock held, and nothing here
// wakes anybody.

#include <stdint.h>

#include "index/lateran.hpp"

namespace index {

struct PipeMaker;

// Takes an end, or both, of the FIFO whose file is `h`; the pin on it that the caller has goes along. The number of the
// pipe, with one reference to each end asked for; or -12 (-ENOMEM).
int windowless_open(const LateranHandle &h, bool read_end, bool write_end, const PipeMaker &by);

// An end of this pipe, which was a FIFO's, has just been closed, and whoever had to be woken is: if nobody has it open any
// more, it goes.
void windowless_pipe_closed(int pipe_idx);

// The file of the FIFO that this pipe, of which the caller has an end, is open as, with a pin of its own. False: it
// is a pipe() without a name.
bool windowless_file(int pipe_idx, LateranHandle *out);

} // namespace index

"""
ebpf/probes.py — eBPF probe loader and event dispatcher (v1 + AfterKill v2).

Captures:
- v1 ``SyscallEvent`` stream via ``events`` perf buffer (backward compatible),
  with critical security and accuracy fixes:
  * Raw ``write()`` buffer contents are NEVER read (no secret-value leakage).
  * ``connect()`` and ``sendto()`` capture IPv4/IPv6 destinations and ports.
  * ``openat()`` / ``openat2()`` capture dirfd, flags, path, and return code.
  * ``my_pid_map`` uses ``bpf_get_ns_current_pid_tgid`` (no cross-PID race).
  * Single ``sys_enter_ptrace`` hook (optional x86_64 kprobe fallback only if
    tracepoint attachment is disabled/unavailable).
  * Rate limiting is keyed by ``(pid, syscall_id)`` so reads cannot drop
    network telemetry.
  * ``blacklist`` is cgroup-scoped in sandbox mode via ``kill_cgroups`` so the
    in-kernel kill switch cannot target processes outside allowed containers.
- v2 ``TraceEvent`` stream via ``trace_events`` perf buffer:
  * ``sched_process_fork`` (parent_pid, child_pid, cgroup_id)
  * ``sched_process_exec`` (pid, ppid, filename, cgroup_id)
  * ``sys_enter_openat`` + ``sys_exit_openat`` (path, dirfd, flags, ret)
  * ``sys_enter_openat2`` + ``sys_exit_openat2`` (path, dirfd, flags, ret)
  * ``sys_enter_connect`` / ``sys_enter_sendto`` (dest_ip, dest_port, family)
"""

from __future__ import annotations

import ctypes as ct
import ipaddress
import logging
import os
import threading
from dataclasses import dataclass
from typing import Callable, Optional, Set

# ---------------------------------------------------------------------------
# Graceful import of BCC — give a clear message when running off-target.
# ---------------------------------------------------------------------------
try:
    from bcc import BPF  # type: ignore[import-untyped]
except ImportError as _exc:
    raise ImportError(
        "python3-bcc is required but not installed.  "
        "On Fedora:  sudo dnf install python3-bcc bcc bcc-tools\n"
        "Make sure you are running on a Linux host with a BPF-capable kernel."
    ) from _exc

logger = logging.getLogger("ebpf-shield.probes")

# TraceEvent type constants (kept in sync with the embedded BPF C program)
TRACE_FORK = 1
TRACE_EXEC = 2
TRACE_OPENAT = 3
TRACE_CONNECT = 4
TRACE_SENDTO = 5
TRACE_EXIT = 6

TRACE_TYPE_NAMES = {
    TRACE_FORK: "fork",
    TRACE_EXEC: "exec",
    TRACE_OPENAT: "openat",
    TRACE_CONNECT: "connect",
    TRACE_SENDTO: "sendto",
    TRACE_EXIT: "exit",
}

AF_INET = 2
AF_INET6 = 10


# =============================================================================
# User-space event dataclasses
# =============================================================================

@dataclass(frozen=True, slots=True)
class SyscallEvent:
    """Immutable record produced for every intercepted v1 syscall."""

    pid: int
    ppid: int
    uid: int
    syscall_id: int
    timestamp_ns: int
    comm: str
    arg: str


@dataclass(frozen=True, slots=True)
class TraceEvent:
    """Structured AfterKill v2 event for process-tree and exfil tracing."""

    event_type: str
    pid: int
    ppid: int
    child_pid: int
    uid: int
    cgroup_id: int
    timestamp_ns: int
    comm: str
    path: str
    dirfd: int
    flags: int
    ret: int
    dest_ip: str
    dest_port: int
    addr_family: int
    local_pid: int = 0


# =============================================================================
# ctypes mirrors of C structs
# =============================================================================

class _EventCt(ct.Structure):
    _fields_ = [
        ("pid", ct.c_uint32),
        ("ppid", ct.c_uint32),
        ("uid", ct.c_uint32),
        ("syscall_id", ct.c_uint32),
        ("timestamp_ns", ct.c_uint64),
        ("addr_family", ct.c_uint16),
        ("dest_port", ct.c_uint16),
        ("dest_ip", ct.c_uint8 * 16),
        ("comm", ct.c_char * 16),
        ("arg", ct.c_char * 128),
    ]


class _TraceEventCt(ct.Structure):
    _fields_ = [
        ("event_type", ct.c_uint32),
        ("pid", ct.c_uint32),
        ("ppid", ct.c_uint32),
        ("child_pid", ct.c_uint32),
        ("local_pid", ct.c_uint32),
        ("uid", ct.c_uint32),
        ("addr_family", ct.c_uint16),
        ("dest_port", ct.c_uint16),
        ("cgroup_id", ct.c_uint64),
        ("timestamp_ns", ct.c_uint64),
        ("dirfd", ct.c_int32),
        ("pad", ct.c_int32),
        ("flags", ct.c_uint64),
        ("ret", ct.c_int64),
        ("dest_ip", ct.c_uint8 * 16),
        ("comm", ct.c_char * 16),
        ("path", ct.c_char * 256),
    ]


class _NsCfgCt(ct.Structure):
    _fields_ = [
        ("dev", ct.c_uint64),
        ("ino", ct.c_uint64),
        ("local_pid", ct.c_uint32),
        ("pad", ct.c_uint32),
    ]


def _format_ip(addr_family: int, raw_ip) -> str:
    """Convert raw sockaddr IP bytes into a canonical IP string."""
    if addr_family == AF_INET:
        return str(ipaddress.IPv4Address(bytes(raw_ip[:4])))
    if addr_family == AF_INET6:
        return str(ipaddress.IPv6Address(bytes(raw_ip[:16])))
    return ""


# =============================================================================
# Embedded eBPF C program
# =============================================================================

_BPF_PROGRAM: str = r"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <uapi/linux/in.h>
#include <uapi/linux/in6.h>
#include <uapi/linux/socket.h>

#define TRACE_FORK    1
#define TRACE_EXEC    2
#define TRACE_OPENAT  3
#define TRACE_CONNECT 4
#define TRACE_SENDTO  5
#define TRACE_EXIT    6

#define RATE_LIMIT_NS 100000000ULL

struct event {
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 syscall_id;
    u64 timestamp_ns;
    u16 addr_family;
    u16 dest_port;
    u8  dest_ip[16];
    char comm[16];
    char arg[128];
};

struct trace_event {
    u32 event_type;
    u32 pid;
    u32 ppid;
    u32 child_pid;
    u32 local_pid;
    u32 uid;
    u16 addr_family;
    u16 dest_port;
    u64 cgroup_id;
    u64 timestamp_ns;
    s32 dirfd;
    s32 pad;
    u64 flags;
    s64 ret;
    u8  dest_ip[16];
    char comm[16];
    char path[256];
};

struct ns_cfg {
    u64 dev;
    u64 ino;
    u32 local_pid;
    u32 pad;
};

struct rl_key {
    u32 pid;
    u32 syscall_id;
};

struct openat_arg {
    s32 dirfd;
    s32 pad;
    u64 flags;
    u64 ts_ns;
    u64 cgroup_id;
    char path[256];
};

/* Perf buffers */
BPF_PERF_OUTPUT(events);
BPF_PERF_OUTPUT(trace_events);

/* Kill switch maps */
/* blacklist: pid -> authorized cgroup_id (0 only allowed when kill_policy[0] == 0) */
BPF_HASH(blacklist, u32, u64);
/* kill_cgroups: allowlist of active sandbox container cgroup IDs */
BPF_HASH(kill_cgroups, u64, u32);
/* kill_policy[0]: 1 = require cgroup scope match, 0 = legacy v1 unscoped */
BPF_ARRAY(kill_policy, u32, 1);

/* Optional cgroup filter for trace_events:
 * trace_filter_mode[0]: 0 = emit trace_events globally, 1 = only trace_cgroups
 */
BPF_ARRAY(trace_filter_mode, u32, 1);
BPF_HASH(trace_cgroups, u64, u32);

/* Optional flag to disable v1 high-volume perf output when running trace-only */
BPF_ARRAY(emit_v1_events, u32, 1);

/* Race-free global PID discovery */
BPF_ARRAY(ns_cfg_map, struct ns_cfg, 1);
BPF_ARRAY(my_pid_map, u32, 1);

/* Per-(pid, syscall_id) rate limit so read bursts never hide sendto/write */
BPF_HASH(rate_limit, struct rl_key, u64);

/* In-flight openat/openat2 entry args keyed by pid_tgid */
BPF_HASH(openat_inflight, u64, struct openat_arg, 16384);

/* Pre-allocated scratch buffer for trace_event (avoids exceeding 512B BPF stack) */
BPF_PERCPU_ARRAY(trace_scratch, struct trace_event, 1);
BPF_PERCPU_ARRAY(openat_scratch, struct openat_arg, 1);

static __always_inline u32 read_parent_tgid(void) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *real_parent = NULL;
    u32 ppid = 0;
    if (task) {
        bpf_probe_read_kernel(&real_parent, sizeof(real_parent), &task->real_parent);
        if (real_parent) {
            bpf_probe_read_kernel(&ppid, sizeof(ppid), &real_parent->tgid);
        }
    }
    return ppid;
}

static __always_inline int check_blacklist(void) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    u64 *target_cg = blacklist.lookup(&pid);
    if (!target_cg) {
        return 0;
    }

    u32 k = 0;
    u32 *scoped = kill_policy.lookup(&k);
    u64 cur_cg = bpf_get_current_cgroup_id();

    if (scoped && *scoped == 1) {
        if (*target_cg == 0 || *target_cg != cur_cg) {
            return 0;
        }
        u32 *allowed = kill_cgroups.lookup(&cur_cg);
        if (!allowed || *allowed != 1) {
            return 0;
        }
        bpf_send_signal(9);
        return 1;
    }

    /* Legacy unscoped mode (explicitly disabled in AfterKill sandbox runs) */
    if (*target_cg == 0 || *target_cg == cur_cg) {
        bpf_send_signal(9);
        return 1;
    }
    return 0;
}

static __always_inline int should_emit_v1(void) {
    u32 k = 0;
    u32 *flag = emit_v1_events.lookup(&k);
    if (flag && *flag == 0) {
        return 0;
    }
    return 1;
}

static __always_inline int should_emit_trace(u64 cgid) {
    u32 k = 0;
    u32 *mode = trace_filter_mode.lookup(&k);
    if (mode && *mode == 1) {
        u32 *ok = trace_cgroups.lookup(&cgid);
        return (ok && *ok == 1) ? 1 : 0;
    }
    return 1;
}

static __always_inline int check_rate_limit(u32 syscall_id) {
    struct rl_key key = {};
    key.pid = bpf_get_current_pid_tgid() >> 32;
    key.syscall_id = syscall_id;
    u64 now = bpf_ktime_get_ns();
    u64 *last = rate_limit.lookup(&key);
    if (last && (now - *last) < RATE_LIMIT_NS) {
        return 1;
    }
    rate_limit.update(&key, &now);
    return 0;
}

static __always_inline void fill_event(struct event *e, u32 syscall_id) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid  = bpf_get_current_uid_gid();

    e->pid          = pid_tgid >> 32;
    e->ppid         = read_parent_tgid();
    e->uid          = uid_gid & 0xFFFFFFFF;
    e->syscall_id   = syscall_id;
    e->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

static __always_inline void read_sockaddr(
    const struct sockaddr *uaddr,
    int addrlen,
    u16 *family_out,
    u16 *port_out,
    u8 ip_out[16]
) {
    if (!uaddr || addrlen < 2) {
        return;
    }
    u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), &uaddr->sa_family) != 0) {
        return;
    }
    *family_out = family;
    if (family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
        struct sockaddr_in sa4 = {};
        if (bpf_probe_read_user(&sa4, sizeof(sa4), uaddr) == 0) {
            *port_out = bpf_ntohs(sa4.sin_port);
            __builtin_memcpy(ip_out, &sa4.sin_addr.s_addr, 4);
        }
    } else if (family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sa6 = {};
        if (bpf_probe_read_user(&sa6, sizeof(sa6), uaddr) == 0) {
            *port_out = bpf_ntohs(sa6.sin6_port);
            bpf_probe_read_kernel(ip_out, 16, &sa6.sin6_addr);
        }
    }
}

static __always_inline u32 read_local_tgid(void) {
    u32 k = 0;
    struct ns_cfg *cfg = ns_cfg_map.lookup(&k);
    if (cfg && cfg->ino != 0) {
        struct bpf_pidns_info ns = {};
        if (bpf_get_ns_current_pid_tgid(cfg->dev, cfg->ino, &ns, sizeof(ns)) == 0) {
            return ns.tgid;
        }
    }
    return 0;
}

static __always_inline struct trace_event *get_trace_buf(u32 event_type, u64 cgid) {
    u32 k = 0;
    struct trace_event *te = trace_scratch.lookup(&k);
    if (!te) {
        return NULL;
    }
    __builtin_memset(te, 0, sizeof(*te));
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u64 uid_gid  = bpf_get_current_uid_gid();
    te->event_type   = event_type;
    te->pid          = pid_tgid >> 32;
    te->ppid         = read_parent_tgid();
    te->local_pid    = read_local_tgid();
    te->uid          = uid_gid & 0xFFFFFFFF;
    te->cgroup_id    = cgid;
    te->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&te->comm, sizeof(te->comm));
    return te;
}

/* ================================================================== */
/* Race-free self global PID lookup                                   */
/* ================================================================== */
TRACEPOINT_PROBE(syscalls, sys_enter_getpid) {
    u32 k = 0;
    struct ns_cfg *cfg = ns_cfg_map.lookup(&k);
    if (!cfg || cfg->ino == 0 || cfg->local_pid == 0) {
        return 0;
    }
    struct bpf_pidns_info ns = {};
    if (bpf_get_ns_current_pid_tgid(cfg->dev, cfg->ino, &ns, sizeof(ns)) == 0) {
        if (ns.tgid == cfg->local_pid) {
            u32 gpid = bpf_get_current_pid_tgid() >> 32;
            my_pid_map.update(&k, &gpid);
        }
    }
    return 0;
}

/* ================================================================== */
/* v2 Process-tree lifecycle tracepoints                              */
/* ================================================================== */
TRACEPOINT_PROBE(sched, sched_process_fork) {
    u64 cgid = bpf_get_current_cgroup_id();
    if (!should_emit_trace(cgid)) {
        return 0;
    }
    struct trace_event *te = get_trace_buf(TRACE_FORK, cgid);
    if (!te) {
        return 0;
    }
    te->pid = args->parent_pid;
    te->ppid = read_parent_tgid();
    te->child_pid = args->child_pid;
    bpf_probe_read_kernel_str(te->comm, sizeof(te->comm), args->child_comm);
    trace_events.perf_submit(args, te, sizeof(*te));
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_exec) {
    u64 cgid = bpf_get_current_cgroup_id();
    if (!should_emit_trace(cgid)) {
        return 0;
    }
    struct trace_event *te = get_trace_buf(TRACE_EXEC, cgid);
    if (!te) {
        return 0;
    }
    te->pid = args->pid;
    te->child_pid = args->old_pid;
    unsigned short offset = args->data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(te->path, sizeof(te->path), (const char *)args + offset);
    trace_events.perf_submit(args, te, sizeof(*te));
    return 0;
}

/* ================================================================== */
/* Syscall hooks                                                      */
/* ================================================================== */

/* 0 — execve */
TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 0);
    bpf_probe_read_user_str(e.arg, sizeof(e.arg), args->filename);
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* open (legacy x86_64 syscall 2 — used by musl libc / Alpine BusyBox!) */
TRACEPOINT_PROBE(syscalls, sys_enter_open) {
    if (check_blacklist()) return 0;
    u64 cgid = bpf_get_current_cgroup_id();

    if (should_emit_trace(cgid)) {
        u32 k = 0;
        struct openat_arg *oa = openat_scratch.lookup(&k);
        if (oa) {
            __builtin_memset(oa, 0, sizeof(*oa));
            oa->dirfd = -100; /* AT_FDCWD */
            oa->flags = args->flags;
            oa->ts_ns = bpf_ktime_get_ns();
            oa->cgroup_id = cgid;
            bpf_probe_read_user_str(oa->path, sizeof(oa->path), args->filename);
            u64 id = bpf_get_current_pid_tgid();
            openat_inflight.update(&id, oa);
        }
    }

    if (should_emit_v1()) {
        struct event e = {};
        fill_event(&e, 1);
        bpf_probe_read_user_str(e.arg, sizeof(e.arg), args->filename);
        events.perf_submit(args, &e, sizeof(e));
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_open) {
    u64 id = bpf_get_current_pid_tgid();
    struct openat_arg *oa = openat_inflight.lookup(&id);
    if (!oa) return 0;

    struct trace_event *te = get_trace_buf(TRACE_OPENAT, oa->cgroup_id);
    if (te) {
        te->dirfd = oa->dirfd;
        te->flags = oa->flags;
        te->ret = args->ret;
        te->timestamp_ns = oa->ts_ns;
        bpf_probe_read_kernel_str(te->path, sizeof(te->path), oa->path);
        trace_events.perf_submit(args, te, sizeof(*te));
    }
    openat_inflight.delete(&id);
    return 0;
}

/* 1 — openat (entry + exit correlation) */
TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    if (check_blacklist()) return 0;
    u64 cgid = bpf_get_current_cgroup_id();

    if (should_emit_trace(cgid)) {
        u32 k = 0;
        struct openat_arg *oa = openat_scratch.lookup(&k);
        if (oa) {
            __builtin_memset(oa, 0, sizeof(*oa));
            oa->dirfd = args->dfd;
            oa->flags = args->flags;
            oa->ts_ns = bpf_ktime_get_ns();
            oa->cgroup_id = cgid;
            bpf_probe_read_user_str(oa->path, sizeof(oa->path), args->filename);
            u64 id = bpf_get_current_pid_tgid();
            openat_inflight.update(&id, oa);
        }
    }

    if (should_emit_v1()) {
        struct event e = {};
        fill_event(&e, 1);
        bpf_probe_read_user_str(e.arg, sizeof(e.arg), args->filename);
        events.perf_submit(args, &e, sizeof(e));
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat) {
    u64 id = bpf_get_current_pid_tgid();
    struct openat_arg *oa = openat_inflight.lookup(&id);
    if (!oa) return 0;

    struct trace_event *te = get_trace_buf(TRACE_OPENAT, oa->cgroup_id);
    if (te) {
        te->dirfd = oa->dirfd;
        te->flags = oa->flags;
        te->ret = args->ret;
        te->timestamp_ns = oa->ts_ns;
        bpf_probe_read_kernel_str(te->path, sizeof(te->path), oa->path);
        trace_events.perf_submit(args, te, sizeof(*te));
    }
    openat_inflight.delete(&id);
    return 0;
}

/* openat2 (entry + exit correlation for v2 tracing) */
TRACEPOINT_PROBE(syscalls, sys_enter_openat2) {
    if (check_blacklist()) return 0;
    u64 cgid = bpf_get_current_cgroup_id();
    if (!should_emit_trace(cgid)) return 0;

    u32 k = 0;
    struct openat_arg *oa = openat_scratch.lookup(&k);
    if (oa) {
        __builtin_memset(oa, 0, sizeof(*oa));
        oa->dirfd = args->dfd;
        oa->ts_ns = bpf_ktime_get_ns();
        oa->cgroup_id = cgid;
        if (args->how) {
            u64 flags = 0;
            bpf_probe_read_user(&flags, sizeof(flags), args->how);
            oa->flags = flags;
        }
        bpf_probe_read_user_str(oa->path, sizeof(oa->path), args->filename);
        u64 id = bpf_get_current_pid_tgid();
        openat_inflight.update(&id, oa);
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_openat2) {
    u64 id = bpf_get_current_pid_tgid();
    struct openat_arg *oa = openat_inflight.lookup(&id);
    if (!oa) return 0;

    struct trace_event *te = get_trace_buf(TRACE_OPENAT, oa->cgroup_id);
    if (te) {
        te->dirfd = oa->dirfd;
        te->flags = oa->flags;
        te->ret = args->ret;
        te->timestamp_ns = oa->ts_ns;
        bpf_probe_read_kernel_str(te->path, sizeof(te->path), oa->path);
        trace_events.perf_submit(args, te, sizeof(*te));
    }
    openat_inflight.delete(&id);
    return 0;
}

/* 2 — connect (captures IPv4/IPv6 destination IP + port!) */
TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    if (check_blacklist()) return 0;
    u64 cgid = bpf_get_current_cgroup_id();

    u16 family = 0;
    u16 port = 0;
    u8 ip[16] = {};
    read_sockaddr(args->uservaddr, args->addrlen, &family, &port, ip);

    if (should_emit_trace(cgid)) {
        struct trace_event *te = get_trace_buf(TRACE_CONNECT, cgid);
        if (te) {
            te->dirfd = args->fd;
            te->addr_family = family;
            te->dest_port = port;
            __builtin_memcpy(te->dest_ip, ip, 16);
            trace_events.perf_submit(args, te, sizeof(*te));
        }
    }

    if (should_emit_v1()) {
        struct event e = {};
        fill_event(&e, 2);
        e.addr_family = family;
        e.dest_port = port;
        __builtin_memcpy(e.dest_ip, ip, 16);
        e.arg[0] = '\0';
        events.perf_submit(args, &e, sizeof(e));
    }
    return 0;
}

/* 3 — ptrace (single tracepoint; no duplicate kprobe on kernels where TP fires) */
TRACEPOINT_PROBE(syscalls, sys_enter_ptrace) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 3);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 4 — setuid */
TRACEPOINT_PROBE(syscalls, sys_enter_setuid) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 4);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 5 — clone */
TRACEPOINT_PROBE(syscalls, sys_enter_clone) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 5);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 6 — write (rate-limited; NEVER reads buffer contents to protect secrets!) */
TRACEPOINT_PROBE(syscalls, sys_enter_write) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    if (check_rate_limit(6)) return 0;
    struct event e = {};
    fill_event(&e, 6);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 7 — mprotect */
TRACEPOINT_PROBE(syscalls, sys_enter_mprotect) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 7);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 8 — mmap */
TRACEPOINT_PROBE(syscalls, sys_enter_mmap) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 8);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 9 — execveat */
TRACEPOINT_PROBE(syscalls, sys_enter_execveat) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 9);
    bpf_probe_read_user_str(e.arg, sizeof(e.arg), (void *)args->filename);
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 10 — sendto (per-syscall rate-limit for v1; captures dest sockaddr for v2) */
TRACEPOINT_PROBE(syscalls, sys_enter_sendto) {
    if (check_blacklist()) return 0;
    u64 cgid = bpf_get_current_cgroup_id();

    if (args->addr && args->addr_len > 0 && should_emit_trace(cgid)) {
        u16 family = 0;
        u16 port = 0;
        u8 ip[16] = {};
        read_sockaddr(args->addr, args->addr_len, &family, &port, ip);
        if (family == AF_INET || family == AF_INET6) {
            struct trace_event *te = get_trace_buf(TRACE_SENDTO, cgid);
            if (te) {
                te->dirfd = args->fd;
                te->addr_family = family;
                te->dest_port = port;
                __builtin_memcpy(te->dest_ip, ip, 16);
                trace_events.perf_submit(args, te, sizeof(*te));
            }
        }
    }

    if (!should_emit_v1()) return 0;
    if (check_rate_limit(10)) return 0;
    struct event e = {};
    fill_event(&e, 10);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 11 — recvfrom (rate-limited per syscall) */
TRACEPOINT_PROBE(syscalls, sys_enter_recvfrom) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    if (check_rate_limit(11)) return 0;
    struct event e = {};
    fill_event(&e, 11);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 12 — read (rate-limited per syscall) */
TRACEPOINT_PROBE(syscalls, sys_enter_read) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    if (check_rate_limit(12)) return 0;
    struct event e = {};
    fill_event(&e, 12);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 13 — socket */
TRACEPOINT_PROBE(syscalls, sys_enter_socket) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 13);
    e.arg[0] = '\0';
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 14 — unlink */
TRACEPOINT_PROBE(syscalls, sys_enter_unlink) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 14);
    bpf_probe_read_user_str(e.arg, sizeof(e.arg), (void *)args->pathname);
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}

/* 15 — rename */
TRACEPOINT_PROBE(syscalls, sys_enter_rename) {
    if (check_blacklist()) return 0;
    if (!should_emit_v1()) return 0;
    struct event e = {};
    fill_event(&e, 15);
    bpf_probe_read_user_str(e.arg, sizeof(e.arg), (void *)args->oldname);
    events.perf_submit(args, &e, sizeof(e));
    return 0;
}
"""


# =============================================================================
# SyscallProbe — Python-side BCC loader and event dispatcher
# =============================================================================

class SyscallProbe:
    """Load the eBPF program, attach tracepoints, and dispatch v1 + v2 events."""

    def __init__(
        self,
        callback: Optional[Callable[[SyscallEvent], None]] = None,
        exclude_pids: Optional[Set[int]] = None,
        trace_callback: Optional[Callable[[TraceEvent], None]] = None,
        require_cgroup_scope: bool = False,
        emit_v1: bool = True,
        trace_cgroup_filter: Optional[Set[int]] = None,
    ) -> None:
        self._callback = callback
        self._trace_callback = trace_callback
        self._exclude_pids: Set[int] = set(exclude_pids or set())
        self._running = threading.Event()
        self._bpf: Optional[BPF] = None
        self._lost_samples: int = 0
        self._lost_trace_samples: int = 0

        logger.info("Compiling eBPF program …")
        try:
            self._bpf = BPF(text=_BPF_PROGRAM)

            # Configure kill-switch scoping and v1 output toggle
            self._bpf["kill_policy"][ct.c_uint32(0)] = ct.c_uint32(1 if require_cgroup_scope else 0)
            self._bpf["emit_v1_events"][ct.c_uint32(0)] = ct.c_uint32(1 if (emit_v1 and callback is not None) else 0)

            if trace_cgroup_filter is not None:
                self.set_trace_cgroups(trace_cgroup_filter)
            else:
                self._bpf["trace_filter_mode"][ct.c_uint32(0)] = ct.c_uint32(0)

            # Race-free global PID discovery via PID namespace info
            st = os.stat("/proc/self/ns/pid")
            self._bpf["ns_cfg_map"][ct.c_uint32(0)] = _NsCfgCt(
                dev=st.st_dev,
                ino=st.st_ino,
                local_pid=os.getpid(),
                pad=0,
            )
            os.getpid()  # Trigger sys_enter_getpid for our exact local PID
            global_pid = self._bpf["my_pid_map"][ct.c_uint32(0)].value
            self.global_pid = global_pid if global_pid else os.getpid()

            if self.global_pid != os.getpid():
                logger.info(
                    "Namespace detected: Local PID %d -> Global PID %d",
                    os.getpid(),
                    self.global_pid,
                )
            self._exclude_pids.add(self.global_pid)

        except Exception as exc:
            logger.error("Failed to compile eBPF program: %s", exc)
            raise RuntimeError(
                "BPF compilation failed. Are you running as root on a "
                "BPF-capable kernel with kheaders/kernel-devel available?"
            ) from exc

        def _lost_cb(lost_count: int) -> None:
            self._lost_samples += lost_count

        def _lost_trace_cb(lost_count: int) -> None:
            self._lost_trace_samples += lost_count

        self._bpf["events"].open_perf_buffer(
            self._handle_event,
            page_cnt=256,
            lost_cb=_lost_cb,
        )
        self._bpf["trace_events"].open_perf_buffer(
            self._handle_trace_event,
            page_cnt=256,
            lost_cb=_lost_trace_cb,
        )
        logger.info("eBPF tracepoints attached — probe ready.")

    @property
    def blacklist_map(self):
        return self._bpf["blacklist"]

    def allow_kill_cgroup(self, cgroup_id: int) -> None:
        """Allow the in-kernel kill switch to act strictly inside *cgroup_id*."""
        self._bpf["kill_cgroups"][ct.c_uint64(cgroup_id)] = ct.c_uint32(1)

    def revoke_kill_cgroup(self, cgroup_id: int) -> None:
        """Remove *cgroup_id* from the in-kernel kill switch allowlist."""
        try:
            del self._bpf["kill_cgroups"][ct.c_uint64(cgroup_id)]
        except KeyError:
            pass

    def clear_blacklist(self) -> None:
        """Clear all blacklisted PIDs (call during sandbox teardown)."""
        try:
            self._bpf["blacklist"].clear()
        except Exception:  # noqa: BLE001
            pass

    def blacklist_pid(self, pid: int, cgroup_id: int = 0) -> None:
        """Arm the in-kernel kill switch for *pid* scoped to *cgroup_id*."""
        self._bpf["blacklist"][ct.c_uint32(pid)] = ct.c_uint64(cgroup_id)

    def set_trace_cgroups(self, cgroup_ids: Optional[Set[int]]) -> None:
        """Restrict ``trace_events`` emission to *cgroup_ids* (``None`` = global)."""
        tmap = self._bpf["trace_cgroups"]
        tmap.clear()
        if cgroup_ids is None:
            self._bpf["trace_filter_mode"][ct.c_uint32(0)] = ct.c_uint32(0)
            return
        for cgid in cgroup_ids:
            tmap[ct.c_uint64(cgid)] = ct.c_uint32(1)
        self._bpf["trace_filter_mode"][ct.c_uint32(0)] = ct.c_uint32(1)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        """Enter a blocking poll loop, dispatching events until ``stop()``."""
        self._running.set()
        logger.info("Starting perf-buffer poll loop …")
        try:
            while self._running.is_set():
                self._bpf.perf_buffer_poll(timeout=50)
        except KeyboardInterrupt:
            logger.info("KeyboardInterrupt — stopping probe.")
        finally:
            self.stop()

    def stop(self) -> None:
        """Signal the poll loop to exit."""
        self._running.clear()
        logger.info("eBPF probe stopped.")

    # ------------------------------------------------------------------
    # Internal perf-buffer callbacks
    # ------------------------------------------------------------------

    def _handle_event(self, cpu: int, data: ct.c_void_p, size: int) -> None:
        if self._callback is None:
            return
        try:
            raw = ct.cast(data, ct.POINTER(_EventCt)).contents
            pid = raw.pid
            if pid in self._exclude_pids:
                return

            arg = raw.arg.decode("utf-8", errors="replace").rstrip("\x00")
            if raw.syscall_id == 2 and raw.addr_family in (AF_INET, AF_INET6):
                ip_str = _format_ip(raw.addr_family, raw.dest_ip)
                if raw.addr_family == AF_INET6:
                    arg = f"[{ip_str}]:{raw.dest_port}"
                else:
                    arg = f"{ip_str}:{raw.dest_port}"

            event = SyscallEvent(
                pid=pid,
                ppid=raw.ppid,
                uid=raw.uid,
                syscall_id=raw.syscall_id,
                timestamp_ns=raw.timestamp_ns,
                comm=raw.comm.decode("utf-8", errors="replace").rstrip("\x00"),
                arg=arg,
            )
            self._callback(event)
        except Exception:  # noqa: BLE001
            logger.exception("Error handling perf-buffer event on CPU %d", cpu)

    def _handle_trace_event(self, cpu: int, data: ct.c_void_p, size: int) -> None:
        if self._trace_callback is None:
            return
        try:
            raw = ct.cast(data, ct.POINTER(_TraceEventCt)).contents
            if raw.pid in self._exclude_pids and raw.event_type != TRACE_FORK:
                return

            ip_str = _format_ip(raw.addr_family, raw.dest_ip)
            event = TraceEvent(
                event_type=TRACE_TYPE_NAMES.get(raw.event_type, f"unknown({raw.event_type})"),
                pid=raw.pid,
                ppid=raw.ppid,
                child_pid=raw.child_pid,
                uid=raw.uid,
                cgroup_id=raw.cgroup_id,
                timestamp_ns=raw.timestamp_ns,
                comm=raw.comm.decode("utf-8", errors="replace").rstrip("\x00"),
                path=raw.path.decode("utf-8", errors="replace").rstrip("\x00"),
                dirfd=raw.dirfd,
                flags=raw.flags,
                ret=raw.ret,
                dest_ip=ip_str,
                dest_port=raw.dest_port,
                addr_family=raw.addr_family,
                local_pid=raw.local_pid,
            )
            self._trace_callback(event)
        except Exception:  # noqa: BLE001
            logger.exception("Error handling trace_event on CPU %d", cpu)

    def __enter__(self) -> "SyscallProbe":
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.stop()

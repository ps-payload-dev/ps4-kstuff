/* Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3 of the License, or (at your
option) any later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.
*/

#include <stddef.h>
#include <stdint.h>

#include "offsets.h"
#include "sections.h"
#include "sparse.h"

#include "freebsd_helper.h"
#include "amd_helper.h"

#define FIELD(type, base, offset) (*(type *)((uint8_t *)(base) + (offset)))

#define PROC_NEXT 0x0
#define PROC_UCRED 0x40
#define PROC_FD 0x48
#define PROC_PID 0xb0
#define PROC_DYNLIB 0x340
#define PROC_TITLEID 0x390
#define PROC_CONTENTID 0x3d4

#define THREAD_PROC 0x8
#define THREAD_RETVAL 0x398

#define UCRED_UID 0x4
#define UCRED_RUID 0x8
#define UCRED_RGID 0x14
#define UCRED_PRISON 0x30
#define UCRED_AUTHID 0x58
#define UCRED_CAPS 0x60
#define UCRED_GROUPS 0x118

#define FD_CDIR 0x10
#define FD_RDIR 0x18
#define FD_JDIR 0x20

#define DYNLIB_MAPBASE 0x30

#define SYSENT_SIZE 0x30
#define SYSENT_CALL 0x8
#define SYSENT_THRCNT 0x2c

#define SYS_read 3
#define SYS_open 5
#define SYS_close 6
#define SYS_mdbg_service 601
#define SYS_nanosleep 240

#define MODULE_PROBE 0x6e780000
#define MODULE_WAIT 0x6e780001
#define MODULE_REPLY 0x6e780002
#define MODULE_MAGIC 0x6e784e58
#define MODULE_NAP_NS 5000000
#define MODULE_CALLER_NAPS 4000
#define MODULE_SERVER_NAPS 200
#define MODULE_FAILED ((uint64_t)-1)

enum {
  SLOT_FREE,
  SLOT_FILLING,
  SLOT_PENDING,
  SLOT_TAKEN,
  SLOT_DONE,
  SLOT_ABANDONED
};

#define SDK_VERSION 0x100
#define SDK_AUTHID 0x3801000000000013ULL
#define SFO_LIMIT 0x10000

extern void *(*memcpy)(void *dst, const void *src, size_t len)PAYLOAD_BSS;
extern void *(*memset)(void *s, int c, size_t n)PAYLOAD_BSS;
extern void *(*malloc)(unsigned long size, void *type, int flags)PAYLOAD_BSS;
extern void (*free)(void *addr, void *type) PAYLOAD_BSS;
extern int (*proc_rwmem)(struct proc *p, struct uio *uio) PAYLOAD_BSS;

extern void *M_TEMP PAYLOAD_BSS;
extern struct proc **ALLPROC PAYLOAD_BSS;
extern struct sysent *SYSENT PAYLOAD_BSS;

struct sdk_cmd_args {
  uint64_t cmd;
  void *data;
};

struct sdk_jailbreak {
  uint32_t uid;
  uint32_t ruid;
  uint32_t rgid;
  uint32_t group;
  uint64_t authid;
  uint64_t caps[2];
  void *prison;
  void *cdir;
  void *jdir;
  void *rdir;
};

struct sdk_proc_info {
  int pid;
  char name[40];
  char path[64];
  char titleid[16];
  char contentid[64];
  char version[6];
  uint64_t base_address;
} __attribute__((packed));

struct sdk_proc_rw {
  uint64_t address;
  void *data;
  uint64_t length;
  uint64_t write_flags;
} __attribute__((packed));

struct sdk_prx_load {
  char process_name[32];
  char prx_path[100];
  uint64_t res;
} __attribute__((packed));

struct sdk_prx_unload {
  char process_name[32];
  uint64_t prx_handle;
  uint64_t res;
} __attribute__((packed));

struct module_request {
  uint32_t kind;
  int32_t pid;
  uint64_t handle;
  char path[104];
};

static uint32_t module_slot PAYLOAD_BSS;
static int32_t module_server PAYLOAD_BSS;
static uint64_t module_result PAYLOAD_BSS;
static struct module_request module_pending PAYLOAD_BSS;

struct proc_list_entry {
  char p_comm[32];
  int pid;
} __attribute__((packed));

struct proc_list_args {
  struct proc_list_entry *procs;
  uint64_t *num;
};

struct proc_rw_args {
  uint64_t pid;
  uint64_t address;
  void *data;
  uint64_t length;
  uint64_t write;
};

PAYLOAD_CODE static void set_result(struct thread *td, uint64_t value) {
  FIELD(uint64_t, td, THREAD_RETVAL) = value;
}

PAYLOAD_CODE static void *thread_proc(struct thread *td) {
  return FIELD(void *, td, THREAD_PROC);
}

PAYLOAD_CODE static char *proc_comm(void *p) {
  return (char *)p + payload_header.firmware.symbols.proc_p_comm_offset;
}

PAYLOAD_CODE static char *proc_path(void *p) {
  return (char *)p + payload_header.firmware.symbols.proc_path_offset;
}

PAYLOAD_CODE static void *find_proc(int pid) {
  for (void *p = *ALLPROC; p; p = FIELD(void *, p, PROC_NEXT))
    if (FIELD(int, p, PROC_PID) == pid)
      return p;

  return NULL;
}

PAYLOAD_CODE static int same_string(const char *a, const char *b,
                                    size_t limit) {
  for (size_t i = 0; i < limit; ++i) {
    if (a[i] != b[i])
      return 0;

    if (!a[i])
      return 1;
  }

  return 1;
}

PAYLOAD_CODE static int call_syscall(struct thread *td, unsigned number,
                                     uint64_t *args) {
  int (*call)(struct thread *, void *) =
      FIELD(void *, SYSENT, number * SYSENT_SIZE + SYSENT_CALL);

  return call(td, args);
}

PAYLOAD_CODE static int jailbreak(void *p, struct sdk_jailbreak *backup) {
  void *cred = FIELD(void *, p, PROC_UCRED);
  void *fd = FIELD(void *, p, PROC_FD);
  void *init = find_proc(1);

  if (!cred || !fd || !init || !FIELD(void *, init, PROC_UCRED) ||
      !FIELD(void *, init, PROC_FD))
    return -1;

  void *prison = FIELD(void *, FIELD(void *, init, PROC_UCRED), UCRED_PRISON);
  void *root = FIELD(void *, FIELD(void *, init, PROC_FD), FD_RDIR);
  uint32_t *groups = FIELD(uint32_t *, cred, UCRED_GROUPS);

  if (!prison || !root)
    return -1;

  if (backup) {
    backup->uid = FIELD(uint32_t, cred, UCRED_UID);
    backup->ruid = FIELD(uint32_t, cred, UCRED_RUID);
    backup->rgid = FIELD(uint32_t, cred, UCRED_RGID);
    backup->group = groups ? *groups : 0;
    backup->authid = FIELD(uint64_t, cred, UCRED_AUTHID);
    backup->caps[0] = FIELD(uint64_t, cred, UCRED_CAPS);
    backup->caps[1] = FIELD(uint64_t, cred, UCRED_CAPS + 8);
    backup->prison = FIELD(void *, cred, UCRED_PRISON);
    backup->cdir = FIELD(void *, fd, FD_CDIR);
    backup->jdir = FIELD(void *, fd, FD_JDIR);
    backup->rdir = FIELD(void *, fd, FD_RDIR);
  }

  FIELD(uint32_t, cred, UCRED_UID) = 0;
  FIELD(uint32_t, cred, UCRED_RUID) = 0;
  FIELD(uint32_t, cred, UCRED_RGID) = 0;

  if (groups)
    *groups = 0;

  FIELD(uint64_t, cred, UCRED_AUTHID) = SDK_AUTHID;
  FIELD(uint64_t, cred, UCRED_CAPS) = ~UINT64_C(0);
  FIELD(uint64_t, cred, UCRED_CAPS + 8) = ~UINT64_C(0);
  FIELD(void *, cred, UCRED_PRISON) = prison;
  FIELD(void *, fd, FD_CDIR) = root;
  FIELD(void *, fd, FD_RDIR) = root;
  FIELD(void *, fd, FD_JDIR) = root;

  return 0;
}

PAYLOAD_CODE static void unjailbreak(void *p,
                                     const struct sdk_jailbreak *backup) {
  void *cred = FIELD(void *, p, PROC_UCRED);
  void *fd = FIELD(void *, p, PROC_FD);

  if (!cred || !fd || !backup)
    return;

  uint32_t *groups = FIELD(uint32_t *, cred, UCRED_GROUPS);

  FIELD(uint32_t, cred, UCRED_UID) = backup->uid;
  FIELD(uint32_t, cred, UCRED_RUID) = backup->ruid;
  FIELD(uint32_t, cred, UCRED_RGID) = backup->rgid;

  if (groups)
    *groups = backup->group;

  FIELD(uint64_t, cred, UCRED_AUTHID) = backup->authid;
  FIELD(uint64_t, cred, UCRED_CAPS) = backup->caps[0];
  FIELD(uint64_t, cred, UCRED_CAPS + 8) = backup->caps[1];
  FIELD(void *, cred, UCRED_PRISON) = backup->prison;
  FIELD(void *, fd, FD_CDIR) = backup->cdir;
  FIELD(void *, fd, FD_RDIR) = backup->rdir;
  FIELD(void *, fd, FD_JDIR) = backup->jdir;
}

PAYLOAD_CODE static int proc_rw(void *p, uint64_t address, void *data,
                                uint64_t length, int write) {
  struct iovec iov;
  struct uio uio;

  if (!p)
    return 1;

  if (!length)
    return 0;

  memset(&iov, 0, sizeof(iov));
  iov.iov_base = (uint64_t)data;
  iov.iov_len = length;

  memset(&uio, 0, sizeof(uio));
  uio.uio_iov = (uint64_t)&iov;
  uio.uio_iovcnt = 1;
  uio.uio_offset = address;
  uio.uio_resid = length;
  uio.uio_segflg = UIO_SYSSPACE;
  uio.uio_rw = write ? UIO_WRITE : UIO_READ;
  uio.uio_td = curthread();

  return proc_rwmem((struct proc *)p, &uio);
}

PAYLOAD_CODE static size_t append(char *buffer, size_t at, const char *text) {
  while (*text)
    buffer[at++] = *text++;

  buffer[at] = 0;

  return at;
}

PAYLOAD_CODE static int64_t read_file(struct thread *td, const char *path,
                                      uint8_t *buffer, size_t size) {
  uint64_t open_args[3] = {(uint64_t)path, 0, 0};

  if (call_syscall(td, SYS_open, open_args))
    return -1;

  uint64_t fd = FIELD(uint64_t, td, THREAD_RETVAL);
  uint64_t read_args[3] = {fd, (uint64_t)buffer, size};
  int64_t got = call_syscall(td, SYS_read, read_args)
                    ? -1
                    : (int64_t)FIELD(uint64_t, td, THREAD_RETVAL);
  uint64_t close_args[1] = {fd};

  call_syscall(td, SYS_close, close_args);

  return got;
}

PAYLOAD_CODE static void sfo_string(const uint8_t *sfo, size_t size,
                                    const char *key, char *out,
                                    size_t out_size) {
  if (size < 0x14 || sfo[0] || sfo[1] != 'P' || sfo[2] != 'S' ||
      sfo[3] != 'F')
    return;

  uint32_t keys = FIELD(uint32_t, sfo, 0x8);
  uint32_t values = FIELD(uint32_t, sfo, 0xc);
  uint32_t count = FIELD(uint32_t, sfo, 0x10);

  for (uint32_t i = 0; i < count; ++i) {
    size_t entry = 0x14 + (size_t)i * 0x10;

    if (entry + 0x10 > size)
      return;

    size_t name = keys + FIELD(uint16_t, sfo, entry);
    uint32_t length = FIELD(uint32_t, sfo, entry + 0x4);
    size_t value = values + FIELD(uint32_t, sfo, entry + 0xc);

    if (name >= size || value >= size)
      continue;

    if (!same_string((const char *)sfo + name, key, size - name))
      continue;

    size_t copied = 0;

    while (copied + 1 < out_size && copied < length && value + copied < size &&
           sfo[value + copied]) {
      out[copied] = sfo[value + copied];
      ++copied;
    }

    out[copied] = 0;
    return;
  }
}

PAYLOAD_CODE static void app_version(struct thread *td, void *p, char *out,
                                     size_t out_size) {
  const char *titleid = (const char *)p + PROC_TITLEID;

  if (!titleid[0])
    return;

  uint8_t *buffer = malloc(SFO_LIMIT, M_TEMP, 2);

  if (!buffer)
    return;

  struct sdk_jailbreak saved;
  int64_t size = -1;

  if (!jailbreak(p, &saved)) {
    for (unsigned i = 0; i < 2 && size <= 0; ++i) {
      char path[96];
      size_t at = append(path, 0,
                         i ? "/system_data/priv/appmeta/external/"
                           : "/system_data/priv/appmeta/");

      at = append(path, at, titleid);
      append(path, at, "/param.sfo");
      size = read_file(td, path, buffer, SFO_LIMIT);
    }

    unjailbreak(p, &saved);
  }

  if (size > 0)
    sfo_string(buffer, (size_t)size, "APP_VER", out, out_size);

  free(buffer, M_TEMP);
}

PAYLOAD_CODE static int proc_info(struct thread *td, void *p,
                                  struct sdk_proc_info *info) {
  memset(info, 0, sizeof(*info));
  info->pid = FIELD(int, p, PROC_PID);
  memcpy(info->name, proc_comm(p), 32);
  memcpy(info->path, proc_path(p), sizeof(info->path));
  memcpy(info->titleid, (char *)p + PROC_TITLEID, sizeof(info->titleid));
  memcpy(info->contentid, (char *)p + PROC_CONTENTID, sizeof(info->contentid));
  app_version(td, p, info->version, sizeof(info->version));

  void *dynlib = FIELD(void *, p, PROC_DYNLIB);
  void *main_module = dynlib ? FIELD(void *, dynlib, 0) : NULL;

  if (main_module)
    info->base_address = FIELD(uint64_t, main_module, DYNLIB_MAPBASE);

  return 0;
}

PAYLOAD_CODE static int nap(struct thread *td) {
  uint64_t time[2] = {0, MODULE_NAP_NS};
  uint64_t args[2] = {(uint64_t)time, 0};

  return call_syscall(td, SYS_nanosleep, args);
}

PAYLOAD_CODE static int slot_move(uint32_t from, uint32_t to) {
  uint32_t expected = from;

  return __atomic_compare_exchange_n(&module_slot, &expected, to, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}

PAYLOAD_CODE static int server_alive(void) {
  int32_t server = __atomic_load_n(&module_server, __ATOMIC_ACQUIRE);

  return server > 0 && find_proc(server);
}

PAYLOAD_CODE static void *find_proc_named(const char *name) {
  size_t length = 0;

  while (length < 32 && name[length])
    ++length;

  if (!length)
    return NULL;

  for (void *p = *ALLPROC; p; p = FIELD(void *, p, PROC_NEXT)) {
    const char *comm = proc_comm(p);
    size_t i = 0;

    while (i < length && comm[i] == name[i])
      ++i;

    if (i == length)
      return p;
  }

  return NULL;
}

PAYLOAD_CODE static uint64_t module_call(struct thread *td, uint32_t kind,
                                         int pid, const char *path,
                                         uint64_t handle) {
  unsigned naps = 0;

  while (!slot_move(SLOT_FREE, SLOT_FILLING))
    if (!server_alive() || ++naps > MODULE_CALLER_NAPS || nap(td))
      return MODULE_FAILED;

  memset(&module_pending, 0, sizeof(module_pending));
  module_pending.kind = kind;
  module_pending.pid = pid;
  module_pending.handle = handle;

  for (size_t i = 0; path && i + 1 < sizeof(module_pending.path) && path[i];
       ++i)
    module_pending.path[i] = path[i];

  __atomic_store_n(&module_slot, SLOT_PENDING, __ATOMIC_RELEASE);

  for (;;) {
    if (__atomic_load_n(&module_slot, __ATOMIC_ACQUIRE) == SLOT_DONE) {
      uint64_t result = module_result;

      __atomic_store_n(&module_slot, SLOT_FREE, __ATOMIC_RELEASE);
      return result;
    }

    if (server_alive() && ++naps <= MODULE_CALLER_NAPS && !nap(td))
      continue;

    if (slot_move(SLOT_PENDING, SLOT_FREE) ||
        slot_move(SLOT_TAKEN, SLOT_ABANDONED))
      return MODULE_FAILED;
  }
}

PAYLOAD_CODE static uint64_t module_wait(struct thread *td,
                                         struct module_request *out) {
  int32_t self = FIELD(int32_t, thread_proc(td), PROC_PID);

  if (!out)
    return 0;

  __atomic_store_n(&module_server, self, __ATOMIC_RELEASE);
  slot_move(SLOT_ABANDONED, SLOT_FREE);

  for (unsigned naps = 0; naps < MODULE_SERVER_NAPS; ++naps) {
    if (slot_move(SLOT_PENDING, SLOT_TAKEN)) {
      memcpy(out, &module_pending, sizeof(*out));
      return 1;
    }

    if (nap(td))
      break;
  }

  return 0;
}

PAYLOAD_CODE static void module_reply(struct thread *td, uint64_t result) {
  int32_t self = FIELD(int32_t, thread_proc(td), PROC_PID);

  if (self != __atomic_load_n(&module_server, __ATOMIC_ACQUIRE))
    return;

  module_result = result;

  if (!slot_move(SLOT_TAKEN, SLOT_DONE))
    slot_move(SLOT_ABANDONED, SLOT_FREE);
}

PAYLOAD_CODE static uint64_t prx_load(struct thread *td,
                                      struct sdk_prx_load *args) {
  if (!args || !args->prx_path[0])
    return 1;

  void *target = find_proc_named(args->process_name);

  if (!target)
    return 1;

  char path[sizeof(args->prx_path) + 1];

  memcpy(path, args->prx_path, sizeof(args->prx_path));
  path[sizeof(args->prx_path)] = 0;
  args->res = module_call(td, 6, FIELD(int, target, PROC_PID), path, 0);

  return 0;
}

PAYLOAD_CODE static uint64_t prx_unload(struct thread *td,
                                        struct sdk_prx_unload *args) {
  if (!args || !args->prx_handle)
    return 1;

  void *target = find_proc_named(args->process_name);

  if (!target)
    return 1;

  args->res = module_call(td, 7, FIELD(int, target, PROC_PID), NULL,
                          args->prx_handle);

  return 0;
}

PAYLOAD_CODE static int sdk_cmd(struct thread *td, struct sdk_cmd_args *uap) {
  void *p = thread_proc(td);
  void *data = uap->data;
  uint64_t result = 0;

  switch (uap->cmd) {
  case 0:
    result = SDK_VERSION;
    break;
  case 1:
    if (data) {
      uint64_t args[3] = {7, (uint64_t)data, 0};

      call_syscall(td, SYS_mdbg_service, args);
    }
    break;
  case 2:
    jailbreak(p, data);
    break;
  case 3:
    unjailbreak(p, data);
    break;
  case 4:
    result = data ? proc_info(td, p, data) : 1;
    break;
  case 5:
    if (data) {
      struct sdk_proc_rw *rw = data;

      result = proc_rw(p, rw->address, rw->data, rw->length,
                       rw->write_flags != 0);
    }
    break;
  case 6:
    result = prx_load(td, data);
    break;
  case 7:
    result = prx_unload(td, data);
    break;
  case MODULE_PROBE:
    result = MODULE_MAGIC;
    break;
  case MODULE_WAIT:
    result = module_wait(td, data);
    break;
  case MODULE_REPLY:
    module_reply(td, (uint64_t)data);
    break;
  default:
    result = 1;
    break;
  }

  set_result(td, result);

  return 0;
}

PAYLOAD_CODE static int proc_list(struct thread *td,
                                  struct proc_list_args *uap) {
  int result = 0;

  if (!uap->num) {
    result = 1;
  } else if (!uap->procs) {
    uint64_t count = 0;

    for (void *p = *ALLPROC; p; p = FIELD(void *, p, PROC_NEXT))
      ++count;

    *uap->num = count;
  } else {
    uint64_t count = *uap->num;
    void *p = *ALLPROC;

    for (uint64_t i = 0; i < count && p; ++i) {
      memcpy(uap->procs[i].p_comm, proc_comm(p),
             sizeof(uap->procs[i].p_comm));
      uap->procs[i].pid = FIELD(int, p, PROC_PID);
      p = FIELD(void *, p, PROC_NEXT);
    }
  }

  set_result(td, result);

  return result;
}

PAYLOAD_CODE static int proc_rw_syscall(struct thread *td,
                                        struct proc_rw_args *uap) {
  int result = proc_rw(find_proc((int)uap->pid), uap->address, uap->data,
                       uap->length, uap->write != 0);

  set_result(td, result);

  return result;
}

PAYLOAD_CODE static int goldhen_proc_rw(struct thread *td,
                                        struct proc_rw_args *uap) {
  set_result(td, proc_rw(find_proc((int)uap->pid), uap->address, uap->data,
                         uap->length, uap->write != 0));

  return 0;
}

/* GoldHEN-compatible sys_kexec (syscall 11).
 *
 * The ps-payload SDK's userland kexec() wrapper issues syscall 11 as
 * kexec(fn, a0, a1, ...) -> syscall(11, fn, a0, a1, ...), so the kernel sees
 * uap = { fn, a0, a1, ... } with the callee at offset 0. GoldHEN installs a
 * resident handler here and invokes fn(td, uap); the callee reads its own
 * arguments from uap[1..] (which are userland pointers it may dereference in
 * ring 0) and returns a value through td's retval. ps4-kstuff only installs
 * 107/108/198/500 and relies on a *transient* bootstrap kexec, so after boot
 * SDK payloads built against libkernel (e.g. the PBS capture payload) have no
 * syscall 11 and their __kernel_init leaves KERNEL_ADDRESS_IMAGE_BASE == 0.
 * Installing a resident handler restores that GoldHEN behaviour.
 *
 * This matches both the SDK's own kexec helpers (which index uap from offset
 * 0x8) and ps4-kstuff's kstuff_kernel_exec(td, struct kernel_args *), whose
 * struct overlays uap exactly. */
PAYLOAD_CODE static int kexec(struct thread *td, void *uap) {
  uint64_t (*fn)(struct thread *, void *) = FIELD(void *, uap, 0);

  if (!fn) {
    set_result(td, (uint64_t)-1);

    return 0;
  }

  /* fn lives in the calling process's USERLAND text, so executing it in ring 0
   * is blocked by SMEP (CR4.20) on this CPU -- a naive call faults and panics
   * the kernel (observed on fw 13.52). SMAP (CR4.21) is not enforced here (the
   * data syscalls 107/108/198/500 already deref userland pointers in ring 0),
   * but we clear it too for symmetry. CR4 is restored right after the call.
   * Gadgets that touch kernel .text (e.g. kexec_copyin) do their own CR0.WP
   * toggling, so WP is left alone here.
   *
   * NOTE (build 79, diagnostic): interrupts are NOT disabled around fn(). The
   * earlier intr_disable()/intr_restore() wrapper froze the whole console for
   * 5-10s on every SDK payload launch -- the first kexec call in the SDK crt's
   * init_offsets() touches a not-yet-paged userland pointer, and servicing that
   * page fault with interrupts off cannot complete (no timer/scheduler/IO), so
   * the system stalls until it recovers. Short, warm calls (e.g. the capture
   * layout scan's copyouts) never tripped it, which is why capture worked. */
  uint64_t cr4 = readCr4();

  writeCr4(cr4 & ~(X86_CR4_SMEP | X86_CR4_SMAP));

  uint64_t result = fn(td, uap);

  writeCr4(cr4);

  set_result(td, result);

  return 0;
}

PAYLOAD_CODE static void install(unsigned number, void *handler) {
  uint8_t *entry = (uint8_t *)SYSENT + number * SYSENT_SIZE;

  memset(entry, 0, SYSENT_SIZE);
  FIELD(uint32_t, entry, 0) = 8;
  FIELD(void *, entry, SYSENT_CALL) = handler;
  FIELD(uint32_t, entry, SYSENT_THRCNT) = 1;
}

PAYLOAD_CODE void kstuff_install_syscalls(void) {
  install(11, kexec);
  install(107, proc_list);
  install(108, proc_rw_syscall);
  install(198, goldhen_proc_rw);
  install(500, sdk_cmd);
}

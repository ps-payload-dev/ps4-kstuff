/* Copyright (C) 2026 ItsJokerZz

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.
*/

#include "patches.h"
#include "runtime.h"
#include <cerrno>
#include <cstring>
#include <ps4/kernel.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

extern "C" {
#include "ptrace.h"
}

struct parity_offsets {
  uint32_t version, psvr, trophies, screenshot, create_user, debug_menu,
      store_mode;
};

static const parity_offsets offsets[] = {
#include "parity_table.inc"
};

static unsigned apply(pid_t pid, uintptr_t base, const char *where,
                      const uint32_t *targets, const uint8_t (*bytes)[8],
                      const uint8_t *lengths, unsigned count) {
  unsigned done = 0;

  if (pid <= 0 || !base || pt_attach(pid)) {
    kstuff_log("[Parity] %s is not reachable (pid=%d base=%#lx)\n", where,
               (int)pid, (unsigned long)base);
    return 0;
  }

  for (unsigned i = 0; i < count; ++i) {
    uint8_t current[8]{};
    kstuff_patch change{};

    if (!targets[i] || targets[i] > 0x4000000) {
      kstuff_log("[Parity] %s patch %u has no valid offset\n", where, i);
      continue;
    }

    if (pt_copyout(pid, base + targets[i], current, lengths[i])) {
      kstuff_log("[Parity] %s +%#x cannot be read\n", where, targets[i]);
      continue;
    }

    if (!memcmp(current, bytes[i], lengths[i])) {
      ++done;
      continue;
    }

    change.address = base + targets[i];
    change.length = lengths[i];
    memcpy(change.replacement, bytes[i], lengths[i]);

    if (kstuff_patch_prepare(pid, &change) ||
        kstuff_patch_commit(pid, &change)) {
      kstuff_log("[Parity] %s +%#x could not be written (errno=%d)\n", where,
                 targets[i], errno);
      continue;
    }

    ++done;
  }

  pt_detach(pid, 0);

  return done;
}

static void block_updates() {
  static const char *markers[] = {"/update/PS4UPDATE.PUP",
                                  "/update/PS4UPDATE.PUP.net.temp"};

  for (const char *marker : markers) {
    unlink(marker);
    rmdir(marker);
    mkdir(marker, 0777);
  }

  if (unmount("/update", 0x80000) < 0 && unmount("/update", 0) < 0)
    kstuff_log("[Parity] /update could not be unmounted (errno=%d)\n", errno);
  else
    kstuff_log("[Parity] Firmware updates blocked\n");
}

void kstuff_hen_parity(uint32_t version) {
  const parity_offsets *fw = nullptr;

  for (const auto &entry : offsets)
    if (entry.version == version)
      fw = &entry;

  if (!fw) {
    kstuff_log("[Parity] No patches known for firmware %u.%02u\n",
               version / 100, version % 100);
    return;
  }

  pid_t core = kstuff_find_pid("SceShellCore");
  uintptr_t core_base = core > 0 ? kernel_dynlib_mapbase_addr(core, 0) : 0;
  const uint32_t core_targets[] = {fw->psvr, fw->trophies, fw->screenshot};
  uint8_t core_bytes[][8] = {
      {0x31, 0xc0, 0xc3}, {0x31, 0xc0, 0xeb, 0x01}, {0xeb, 0x03}};
  uint8_t core_lengths[] = {3, 4, 2};

  if (version >= 150 && version <= 176) {
    static const uint8_t unsigned_trophies[] = {0xc6, 0x07, 0x00,
                                                0x31, 0xc0, 0xc3};

    memcpy(core_bytes[1], unsigned_trophies, sizeof(unsigned_trophies));
    core_lengths[1] = sizeof(unsigned_trophies);
  }

  unsigned core_done = apply(core, core_base, "SceShellCore", core_targets,
                             core_bytes, core_lengths, 3);

  pid_t ui = kstuff_find_pid("SceShellUI");
  uintptr_t ui_base = ui > 0 ? kernel_dynlib_mapbase_addr(ui, 0) : 0;
  const uint32_t ui_targets[] = {fw->create_user};
  const uint8_t ui_bytes[][8] = {{0x48, 0x31, 0xc0, 0xc3}};
  const uint8_t ui_lengths[] = {4};
  unsigned ui_done =
      apply(ui, ui_base, "SceShellUI", ui_targets, ui_bytes, ui_lengths, 1);

  uint32_t handle = 0;
  uintptr_t sys_base = 0;

  const char *sys_name =
      version < 400 ? "libkernel.sprx" : "libkernel_sys.sprx";

  if (ui > 0 && !kernel_dynlib_handle(ui, sys_name, &handle))
    sys_base = kernel_dynlib_mapbase_addr(ui, handle);

  const uint32_t sys_targets[] = {fw->debug_menu, fw->store_mode};
  const uint8_t sys_bytes[][8] = {{0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3},
                                  {0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3}};
  const uint8_t sys_lengths[] = {6, 6};
  unsigned sys_done =
      apply(ui, sys_base, sys_name, sys_targets, sys_bytes, sys_lengths, 2);

  block_updates();

  kstuff_log("[Parity] ShellCore %u of 3, ShellUI %u of 1, debug settings %u "
             "of 2\n",
             core_done, ui_done, sys_done);
}

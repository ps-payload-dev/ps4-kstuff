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

#include "firmware.h"
#include <stddef.h>

struct kernel_args {
  void *fn;
  uintptr_t base, image, size, unused[2];
};

static void kernel_text_poke(volatile void *address, uint64_t value,
                             size_t length) {
  uintptr_t flags;
  uintptr_t cr0;

  __asm__ volatile("pushfq\n\tpopq %0\n\tcli" : "=r"(flags) : : "memory");
  __asm__ volatile("mov %%cr0, %0" : "=r"(cr0));
  __asm__ volatile("mov %0, %%cr0"
                   :
                   : "r"(cr0 & ~(uintptr_t)(1 << 16))
                   : "memory");
  if (length == sizeof(value))
    *(volatile uint64_t *)address = value;
  else
    *(volatile uint8_t *)address = (uint8_t)value;

  __asm__ volatile("mov %0, %%cr0" : : "r"(cr0) : "memory");
  __asm__ volatile("pushq %0\n\tpopfq" : : "r"(flags) : "memory", "cc");
}

int kstuff_kernel_exec(void *td, struct kernel_args *args) {
  (void)td;

  uintptr_t base = args->base, image = args->image;
  struct kstuff_header *header = (void *)image;
  const struct kstuff_firmware *fw = &header->firmware;
  volatile uint8_t *check = (void *)(base + fw->pmap_check);
  uint8_t guard = *check, skip = guard == 0x75 ? 0xeb : 0x07;

  if (!args->size || args->size > KSTUFF_KERNEL_LIMIT ||
      header->magic != KSTUFF_MAGIC || header->abi != KSTUFF_ABI ||
      header->entry < sizeof(*header) || header->entry >= args->size ||
      (guard != 0x75 && guard != 0x06))
    return 22;

  void (*pmap_protect)(void *, uintptr_t, uintptr_t, uint8_t) =
      (void *)(base + fw->pmap_protect);

  uintptr_t start = image & ~(uintptr_t)0x3fff;
  uintptr_t end = (image + args->size + 0x3fff) & ~(uintptr_t)0x3fff;
  void *store = (void *)(base + fw->pmap_store);

  if (fw->pmap_nx[0]) {
    const uint64_t clear_no_execute = UINT64_C(0x001f0f3ff1ba0f48);
    volatile uint64_t *sites[2];
    uint64_t original[2];

    for (int i = 0; i < 2; ++i) {
      sites[i] = (void *)(base + fw->pmap_nx[i]);
      original[i] = *sites[i];

      if ((uint32_t)original[i] != KSTUFF_PMAP_NX_CODE)
        return 22;
    }

    for (int i = 0; i < 2; ++i)
      kernel_text_poke(sites[i], clear_no_execute, sizeof(uint64_t));

    pmap_protect(store, start, end, 3);

    for (int i = 0; i < 2; ++i)
      kernel_text_poke(sites[i], original[i], sizeof(uint64_t));
  } else {
    kernel_text_poke(check, skip, 1);
    pmap_protect(store, start, end, 7);
    kernel_text_poke(check, guard, 1);
  }

  return ((int (*)(void))(image + header->entry))();
}

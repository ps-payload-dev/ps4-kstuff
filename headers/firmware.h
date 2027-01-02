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

#pragma once

#include <stddef.h>
#include <stdint.h>

#define KSTUFF_MAGIC UINT64_C(0x315546465554534b)
#define KSTUFF_ABI 7
#define KSTUFF_KERNEL_LIMIT 0x10000
#define KSTUFF_CALL_COUNT 29
#define KSTUFF_PATCH_COUNT 3
#define KSTUFF_SHELLCORE_COUNT 17
#define KSTUFF_PMAP_NX_CODE 0x250c0b48

struct kstuff_symbols {
  uint32_t XFAST_SYSCALL_addr;
  uint32_t M_TEMP_addr;
  uint32_t MINI_SYSCORE_SELF_BINARY_addr;
  uint32_t ALLPROC_addr;
  uint32_t SBL_DRIVER_MAPPED_PAGES_addr;
  uint32_t SBL_PFS_SX_addr;
  uint32_t SBL_KEYMGR_KEY_SLOTS_addr;
  uint32_t SBL_KEYMGR_KEY_RBTREE_addr;
  uint32_t SBL_KEYMGR_BUF_VA_addr;
  uint32_t SBL_KEYMGR_BUF_GVA_addr;
  uint32_t FPU_CTX_addr;
  uint32_t SYSENT_addr;
  uint32_t memcmp_addr;
  uint32_t _sx_xlock_addr;
  uint32_t _sx_xunlock_addr;
  uint32_t _mtx_lock_flags_addr;
  uint32_t _mtx_unlock_flags_addr;
  uint32_t malloc_addr;
  uint32_t free_addr;
  uint32_t strstr_addr;
  uint32_t fpu_kern_enter_addr;
  uint32_t fpu_kern_leave_addr;
  uint32_t memcpy_addr;
  uint32_t memset_addr;
  uint32_t strlen_addr;
  uint32_t printf_addr;
  uint32_t eventhandler_register_addr;
  uint32_t sceSblACMgrGetPathId_addr;
  uint32_t sceSblServiceMailbox_addr;
  uint32_t sceSblAuthMgrSmIsLoadable2_addr;
  uint32_t _sceSblAuthMgrGetSelfInfo_addr;
  uint32_t _sceSblAuthMgrSmStart_addr;
  uint32_t sceSblAuthMgrVerifyHeader_addr;
  uint32_t sceSblPfsSetKeys_addr;
  uint32_t sceSblKeymgrCleartKey_addr;
  uint32_t sceSblKeymgrSetKeyForPfs_addr;
  uint32_t sceSblKeymgrSetKeyStorage_addr;
  uint32_t sceSblKeymgrSmCallfunc_addr;
  uint32_t sceSblDriverSendMsg_0_addr;
  uint32_t RsaesPkcs1v15Dec2048CRT_addr;
  uint32_t AesCbcCfb128Encrypt_addr;
  uint32_t AesCbcCfb128Decrypt_addr;
  uint32_t Sha256Hmac_addr;
  uint32_t proc_rwmem_addr;
  uint32_t proc_p_comm_offset;
  uint32_t proc_path_offset;
  uint32_t proc_titleid_offset;
  uint32_t proc_contentid_offset;
  uint32_t thread_retval_offset;
  uint32_t sceSblPfsKeymgrGenEKpfs_addr;
  uint32_t sceSblPfsSetKey_addr;
  uint32_t sceSblServiceCryptAsync_addr;
  uint32_t segment_context;
  uint32_t block_context;
};

struct kstuff_call_site {
  uint32_t offset, target;
};

struct kstuff_kernel_patch {
  uint32_t offset;
  uint8_t bytes[3];
};

struct kstuff_exploit_patch {
  uint32_t offset;
  uint8_t length;
  uint8_t bytes[16];
};

struct kstuff_firmware {
  uint32_t version, pmap_protect, pmap_check, pmap_store, storage;
  struct kstuff_symbols symbols;
  struct kstuff_call_site calls[KSTUFF_CALL_COUNT];
  struct kstuff_kernel_patch patches[KSTUFF_PATCH_COUNT];
  uint32_t shellcore[KSTUFF_SHELLCORE_COUNT];
  uint32_t pmap_nx[2];
};

struct kstuff_header {
  uint64_t magic, entry, size, abi, installed, image_hash;
  uint64_t handlers[KSTUFF_CALL_COUNT];
  struct kstuff_firmware firmware;
};

#ifdef __cplusplus
extern "C" {
#endif

const struct kstuff_firmware *kstuff_firmware_for(uint32_t sdk_version);

#ifdef __cplusplus
}
#endif

#!/usr/bin/env python3
# Copyright (C) 2026 ItsJokerZz
#
# This program is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 3 of the License, or (at your
# option) any later version.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; see the file COPYING. If not, see
# <http://www.gnu.org/licenses/>.

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

CALLS = [
    ("sceSblAuthMgrIsLoadable2_hook", "sceSblAuthMgrSmIsLoadable2_addr"),
    ("sceSblAuthMgrVerifyHeader_hook1", "sceSblAuthMgrVerifyHeader_addr"),
    ("sceSblAuthMgrVerifyHeader_hook2", "sceSblAuthMgrVerifyHeader_addr"),
    ("sceSblAuthMgrSmLoadSelfSegment__sceSblServiceMailbox_hook", "sceSblServiceMailbox_addr"),
    ("sceSblAuthMgrSmLoadSelfBlock__sceSblServiceMailbox_hook", "sceSblServiceMailbox_addr"),
    ("sceSblAuthMgrIsLoadable__sceSblACMgrGetPathId_hook", "sceSblACMgrGetPathId_addr"),
    ("sceSblKeymgrSmCallfunc_npdrm_decrypt_isolated_rif_hook", "sceSblKeymgrSmCallfunc_addr"),
    ("sceSblKeymgrSmCallfunc_npdrm_decrypt_rif_new_hook", "sceSblKeymgrSmCallfunc_addr"),
    ("sceSblKeymgrSetKeyStorage__sceSblDriverSendMsg_hook", "sceSblDriverSendMsg_0_addr"),
    ("sceSblKeymgrInvalidateKey__sx_xlock_hook", "_sx_xlock_addr"),
    ("mountpfs__sceSblPfsSetKeys_hook1", "sceSblPfsSetKeys_addr"),
    ("mountpfs__sceSblPfsSetKeys_hook2", "sceSblPfsSetKeys_addr"),
]

OLDER_CALLS = CALLS + [
    ("sceSblAuthMgrSmLoadSelfSegment_registers_hook", "sceSblServiceMailbox_addr"),
    ("sceSblAuthMgrSmLoadSelfBlock_registers_hook", "sceSblServiceMailbox_addr"),
    ("npdrm_decrypt_isolated_rif__sceSblServiceMailbox_hook", "sceSblServiceMailbox_addr"),
    ("sceSblPfsKeymgrIoctl__sceSblPfsKeymgrGenEKpfs_hook1", "sceSblPfsKeymgrGenEKpfs_addr"),
    ("sceSblPfsKeymgrIoctl__sceSblPfsKeymgrGenEKpfs_hook2", "sceSblPfsKeymgrGenEKpfs_addr"),
    ("pfs_sbl_init__sceSblPfsSetKey_hook1", "sceSblPfsSetKey_addr"),
    ("pfs_sbl_init__sceSblPfsSetKey_hook2", "sceSblPfsSetKey_addr"),
    *((f"pfs_crypto__sceSblServiceCryptAsync_hook{index}", "sceSblServiceCryptAsync_addr") for index in range(1, 8)),
    *((f"sceSblAuthMgrVerifyHeader_hook{index}", "sceSblAuthMgrVerifyHeader_addr") for index in range(3, 6)),
]

STRUCTURE_OFFSETS = {
    "proc_titleid_offset": 0x390,
    "proc_contentid_offset": 0x3D4,
    "thread_retval_offset": 0x398,
}

OLDER_ONLY = {
    "sceSblPfsKeymgrGenEKpfs_addr",
    "sceSblPfsSetKey_addr",
    "sceSblServiceCryptAsync_addr",
    "segment_context",
    "block_context",
}

NEWER_ONLY = {
    "SBL_PFS_SX_addr",
    "SBL_KEYMGR_KEY_SLOTS_addr",
    "SBL_KEYMGR_BUF_VA_addr",
    "SBL_KEYMGR_BUF_GVA_addr",
    "sceSblPfsSetKeys_addr",
    "sceSblKeymgrCleartKey_addr",
    "sceSblKeymgrSetKeyForPfs_addr",
    "sceSblKeymgrSetKeyStorage_addr",
    "sceSblDriverSendMsg_0_addr",
    "proc_contentid_offset",
    "segment_context",
    "block_context",
}

PATCHES = [
    ("PFS_SIGNATURE_CHECK_PATCH", "0x31, 0xc0, 0xc3"),
    ("DEBUG_RIF_PATCH_1", "0xb0, 1, 0xc3"),
    ("DEBUG_RIF_PATCH_2", "0xb0, 1, 0xc3"),
]

SHELLCORE = [
    "sceKernelIsGenuineCEX_patch1",
    "sceKernelIsGenuineCEX_patch2",
    "sceKernelIsGenuineCEX_patch3",
    "sceKernelIsGenuineCEX_patch4",
    "nidf_libSceDipsw_patch1",
    "nidf_libSceDipsw_patch2",
    "nidf_libSceDipsw_patch3",
    "nidf_libSceDipsw_patch4",
    "enable_data_mount_patch",
    "enable_fpkg_patch",
    "fake_free_patch",
    "pkg_installer_patch",
    "ext_hdd_patch",
    "check_disc_root_param_patch",
    "app_installer_patch",
    "check_system_version",
    "check_title_system_update_patch",
]

REMOTE_PLAY = ["remote_play_menu_patch", "SceRemotePlay_patch1", "SceRemotePlay_patch2"]

PARITY = [
    "enable_psvr_patch",
    "debug_trophies_patch",
    "disable_screenshot_patch",
    "CreateUserForIDU_patch",
    "sceSblRcMgrIsAllowDebugMenuForSettings_patch",
    "sceSblRcMgrIsStoreMode_patch",
]

PMAP_NX = ["PMAP_NX_1", "PMAP_NX_2"]

INSTALLER_KERNEL = [
    "UART_PATCH",
    "COPYIN_PATCH_1",
    "COPYIN_PATCH_2",
    "COPYOUT_PATCH_1",
    "COPYOUT_PATCH_2",
    "COPYINSTR_PATCH_1",
    "COPYINSTR_PATCH_2",
    "COPYINSTR_PATCH_3",
    "SETLOGIN_PATCH",
    "DEBUG_SETTINGS_ERROR_PATCH_1",
    "DEBUG_SETTINGS_ERROR_PATCH_2",
    "DEPTH_LIMIT_PATCH",
]

LIBPS4_KERNEL = ["MMAP_SELF_1", "MMAP_SELF_2", "MMAP_SELF_3", "DISABLE_ASLR"]

# ps4-hen's own offset files are wrong for these; each was independently verified
# against the real decrypted kernel/exploit image.
VERIFIED_OFFSETS = {
    474: {"_sx_xlock_addr": 0x390850},
    500: {"_sx_xlock_addr": 0xf5d00},
    501: {"_sx_xlock_addr": 0xf5d00},
    503: {"_sx_xlock_addr": 0xf5e10},
    556: {"proc_p_comm_offset": 0x450, "proc_path_offset": 0x470},
    600: {"strstr_addr": 0x4247d0},
    602: {"strstr_addr": 0x4247d0},
    651: {"sceSblAuthMgrIsLoadable__sceSblACMgrGetPathId_hook": 0x65817c},
    904: {"disable_screenshot_patch": 0xd1956},
}

# _mtx_lock_flags and _mtx_unlock_flags, which ps4-hen has no offsets for.
MTX_OFFSETS = {
    470: (0x30f910, 0x30fbb0),
    471: (0x30f8a0, 0x30fb40),
    472: (0x30f8a0, 0x30fb40),
    473: (0x30f8a0, 0x30fb40),
    474: (0x30f8a0, 0x30fb40),
    500: (0x401900, 0x401bd0),
    501: (0x401900, 0x401bd0),
    503: (0x401c90, 0x401f60),
    505: (0x401cd0, 0x401fa0),
    507: (0x401cd0, 0x401fa0),
    550: (0x122e50, 0x123120),
    553: (0x122e20, 0x1230f0),
    555: (0x123190, 0x123460),
    556: (0x7470, 0x7740),
    600: (0x7470, 0x7740),
    602: (0x7470, 0x7740),
    620: (0x7470, 0x7740),
    650: (0x496190, 0x496460),
    651: (0x496190, 0x496460),
    670: (0x496540, 0x496810),
    671: (0x496540, 0x496810),
    672: (0x496540, 0x496810),
    700: (0xbb060, 0xbb330),
    701: (0xbb060, 0xbb330),
    702: (0xbb060, 0xbb330),
    750: (0x30fb10, 0x30fdd0),
    751: (0x30fb10, 0x30fdd0),
    755: (0x30fb10, 0x30fdd0),
    800: (0x2979f0, 0x297cb0),
    801: (0x2979f0, 0x297cb0),
    803: (0x2979f0, 0x297cb0),
    850: (0x26f0d0, 0x26f390),
    852: (0x26f0d0, 0x26f390),
    900: (0x2eeeb0, 0x2ef170),
    903: (0x2eeb30, 0x2eedf0),
    904: (0x2eeb30, 0x2eedf0),
    950: (0x38b9f0, 0x38bca0),
    951: (0x38b9f0, 0x38bca0),
    960: (0x38b9f0, 0x38bca0),
    1000: (0x1dfb50, 0x1dfe00),
    1001: (0x1dfb50, 0x1dfe00),
    1050: (0x293240, 0x2934f0),
    1070: (0x293240, 0x2934f0),
    1071: (0x293240, 0x2934f0),
    1100: (0x10e6a0, 0x10e950),
    1102: (0x10e6c0, 0x10e970),
    1150: (0x378080, 0x378330),
    1152: (0x378080, 0x378330),
    1200: (0x3782c0, 0x378570),
    1202: (0x3782c0, 0x378570),
    1250: (0x378300, 0x3785b0),
    1252: (0x378300, 0x3785b0),
    1300: (0x378320, 0x3785d0),
    1302: (0x378330, 0x3785e0),
    1304: (0x378330, 0x3785e0),
    1350: (0x378680, 0x378930),
    1352: (0x378a80, 0x378d30),
    1400: (0x378d30, 0x378fe0),
    1402: (0x3790a0, 0x379350),
    1404: (0x379010, 0x3792c0),
    1405: (0x379b40, 0x379df0),
}

VERIFIED_LIBPS4_OFFSETS = {
    556: {"MMAP_SELF_1": 0x459490, "MMAP_SELF_2": 0x4594a0, "MMAP_SELF_3": 0x2420a7, "DISABLE_ASLR": 0x21d745},
}

VERIFIED_EXPLOIT_OFFSETS = {
    1000: {0x392070b: 0x39207b},
    1001: {0x392070b: 0x39207b},
}

# ps4-hen only has empty placeholders for these. They share the code of the base
# firmware, so only what moved is listed; each was verified against the real
# decrypted files.
PORTED_FIRMWARES = {
    470: {
        "base": 474,
        "offsets": {
            "XFAST_SYSCALL_addr": 0x30b840,
            "memcmp_addr": 0x244f50,
            "_sx_xlock_addr": 0x3908c0,
            "_sx_xunlock_addr": 0x390a50,
            "malloc_addr": 0x3f8630,
            "free_addr": 0x3f8810,
            "strstr_addr": 0x263c00,
            "memset_addr": 0x304e40,
            "strlen_addr": 0x353790,
            "eventhandler_register_addr": 0x3ca710,
            "sceSblServiceMailbox_addr": 0x617a10,
            "sceSblAuthMgrSmIsLoadable2_addr": 0x628fa0,
            "_sceSblAuthMgrGetSelfInfo_addr": 0x6297e0,
            "_sceSblAuthMgrSmStart_addr": 0x625370,
            "sceSblAuthMgrVerifyHeader_addr": 0x629000,
            "sceSblPfsSetKeys_addr": 0x609540,
            "sceSblKeymgrCleartKey_addr": 0x610ce0,
            "sceSblKeymgrSetKeyForPfs_addr": 0x610940,
            "sceSblKeymgrSetKeyStorage_addr": 0x609330,
            "sceSblKeymgrSmCallfunc_addr": 0x611490,
            "sceSblDriverSendMsg_0_addr": 0x603c00,
            "RsaesPkcs1v15Dec2048CRT_addr": 0x3f00e0,
            "Sha256Hmac_addr": 0x2d7e70,
            "sceSblAuthMgrIsLoadable2_hook": 0x62259f,
            "sceSblAuthMgrVerifyHeader_hook1": 0x622cc6,
            "sceSblAuthMgrVerifyHeader_hook2": 0x6238e9,
            "sceSblAuthMgrSmLoadSelfSegment__sceSblServiceMailbox_hook": 0x626c0a,
            "sceSblAuthMgrSmLoadSelfBlock__sceSblServiceMailbox_hook": 0x627831,
            "sceSblAuthMgrIsLoadable__sceSblACMgrGetPathId_hook": 0x62244c,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_isolated_rif_hook": 0x631250,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_rif_new_hook": 0x63202e,
            "sceSblKeymgrSetKeyStorage__sceSblDriverSendMsg_hook": 0x6093d5,
            "sceSblKeymgrInvalidateKey__sx_xlock_hook": 0x611b6d,
            "mountpfs__sceSblPfsSetKeys_hook1": 0x69af44,
            "mountpfs__sceSblPfsSetKeys_hook2": 0x69b174,
            "sceKernelIsGenuineCEX_patch2": 0x6f3dab,
            "sceKernelIsGenuineCEX_patch3": 0x727a23,
            "sceKernelIsGenuineCEX_patch4": 0x8617eb,
            "nidf_libSceDipsw_patch3": 0x6f3dd7,
            "nidf_libSceDipsw_patch4": 0x861817,
            "fake_free_patch": 0xd50428,
            "pkg_installer_patch": 0x8533a1,
            "ext_hdd_patch": 0x50942d,
            "enable_psvr_patch": 0xb3cf20,
            "debug_trophies_patch": 0x62c7c9,
            "remote_play_menu_patch": 0x1299b17,
        },
        "installer": {
            "PFS_SIGNATURE_CHECK_PATCH": 0x6a2d50,
            "DEBUG_RIF_PATCH_1": 0x630a70,
            "DEBUG_RIF_PATCH_2": 0x630a90,
            "PMAP_PROTECT": 0x4211f0,
            "PMAP_PROTECT_P": 0x421234,
            "DEBUG_SETTINGS_ERROR_PATCH_1": 0x4d86c7,
            "DEBUG_SETTINGS_ERROR_PATCH_2": 0x4d9551,
            "DEPTH_LIMIT_PATCH": 0x3ea372,
        },
        "exploit": {
            0x73a6a0: 0x73a620,
            0x3dd4b3: 0x3dd523,
            0x3dd4e5: 0x3dd555,
            0x3dd4dc: 0x3dd54c,
            0x3dd4d1: 0x3dd541,
            0x113b73: (0x113b73, [0xE8, 0x28, 0x66, 0x13]),
            0x397878: 0x3978e8,
            0x3d05ae: 0x3d061e,
        },
    },
    471: {
        "base": 474,
        "offsets": {
            "sceSblServiceMailbox_addr": 0x617990,
            "sceSblAuthMgrSmIsLoadable2_addr": 0x628f20,
            "_sceSblAuthMgrGetSelfInfo_addr": 0x629760,
            "_sceSblAuthMgrSmStart_addr": 0x6252f0,
            "sceSblAuthMgrVerifyHeader_addr": 0x628f80,
            "sceSblPfsSetKeys_addr": 0x6094c0,
            "sceSblKeymgrCleartKey_addr": 0x610c60,
            "sceSblKeymgrSetKeyForPfs_addr": 0x6108c0,
            "sceSblKeymgrSetKeyStorage_addr": 0x6092b0,
            "sceSblKeymgrSmCallfunc_addr": 0x611410,
            "sceSblDriverSendMsg_0_addr": 0x603b80,
            "sceSblAuthMgrIsLoadable2_hook": 0x62251f,
            "sceSblAuthMgrVerifyHeader_hook1": 0x622c46,
            "sceSblAuthMgrVerifyHeader_hook2": 0x623869,
            "sceSblAuthMgrSmLoadSelfSegment__sceSblServiceMailbox_hook": 0x626b8a,
            "sceSblAuthMgrSmLoadSelfBlock__sceSblServiceMailbox_hook": 0x6277b1,
            "sceSblAuthMgrIsLoadable__sceSblACMgrGetPathId_hook": 0x6223cc,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_isolated_rif_hook": 0x6311d0,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_rif_new_hook": 0x631fae,
            "sceSblKeymgrSetKeyStorage__sceSblDriverSendMsg_hook": 0x609355,
            "sceSblKeymgrInvalidateKey__sx_xlock_hook": 0x611aed,
            "mountpfs__sceSblPfsSetKeys_hook1": 0x69aec4,
            "mountpfs__sceSblPfsSetKeys_hook2": 0x69b0f4,
            "sceKernelIsGenuineCEX_patch2": 0x6f3dab,
            "sceKernelIsGenuineCEX_patch3": 0x727a23,
            "sceKernelIsGenuineCEX_patch4": 0x8617eb,
            "nidf_libSceDipsw_patch3": 0x6f3dd7,
            "nidf_libSceDipsw_patch4": 0x861817,
            "fake_free_patch": 0xd50428,
            "pkg_installer_patch": 0x8533a1,
            "ext_hdd_patch": 0x50942d,
            "enable_psvr_patch": 0xb3cf20,
            "debug_trophies_patch": 0x62c7c9,
            "remote_play_menu_patch": 0x1299b17,
        },
        "installer": {
            "PFS_SIGNATURE_CHECK_PATCH": 0x6a2cd0,
            "DEBUG_RIF_PATCH_1": 0x6309f0,
            "DEBUG_RIF_PATCH_2": 0x630a10,
            "DEBUG_SETTINGS_ERROR_PATCH_1": 0x4d8657,
            "DEBUG_SETTINGS_ERROR_PATCH_2": 0x4d94e1,
        },
        "exploit": {0x73a6a0: 0x73a5a0},
    },
    472: {
        "base": 474,
        "offsets": {
            "sceSblServiceMailbox_addr": 0x617990,
            "sceSblAuthMgrSmIsLoadable2_addr": 0x628f20,
            "_sceSblAuthMgrGetSelfInfo_addr": 0x629760,
            "_sceSblAuthMgrSmStart_addr": 0x6252f0,
            "sceSblAuthMgrVerifyHeader_addr": 0x628f80,
            "sceSblPfsSetKeys_addr": 0x6094c0,
            "sceSblKeymgrCleartKey_addr": 0x610c60,
            "sceSblKeymgrSetKeyForPfs_addr": 0x6108c0,
            "sceSblKeymgrSetKeyStorage_addr": 0x6092b0,
            "sceSblKeymgrSmCallfunc_addr": 0x611410,
            "sceSblDriverSendMsg_0_addr": 0x603b80,
            "sceSblAuthMgrIsLoadable2_hook": 0x62251f,
            "sceSblAuthMgrVerifyHeader_hook1": 0x622c46,
            "sceSblAuthMgrVerifyHeader_hook2": 0x623869,
            "sceSblAuthMgrSmLoadSelfSegment__sceSblServiceMailbox_hook": 0x626b8a,
            "sceSblAuthMgrSmLoadSelfBlock__sceSblServiceMailbox_hook": 0x6277b1,
            "sceSblAuthMgrIsLoadable__sceSblACMgrGetPathId_hook": 0x6223cc,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_isolated_rif_hook": 0x6311d0,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_rif_new_hook": 0x631fae,
            "sceSblKeymgrSetKeyStorage__sceSblDriverSendMsg_hook": 0x609355,
            "sceSblKeymgrInvalidateKey__sx_xlock_hook": 0x611aed,
            "mountpfs__sceSblPfsSetKeys_hook1": 0x69aec4,
            "mountpfs__sceSblPfsSetKeys_hook2": 0x69b0f4,
            "sceKernelIsGenuineCEX_patch2": 0x6f3b5b,
            "sceKernelIsGenuineCEX_patch3": 0x7277d3,
            "sceKernelIsGenuineCEX_patch4": 0x86158b,
            "nidf_libSceDipsw_patch3": 0x6f3b87,
            "nidf_libSceDipsw_patch4": 0x8615b7,
            "fake_free_patch": 0xd50028,
            "pkg_installer_patch": 0x853141,
            "ext_hdd_patch": 0x50941d,
            "enable_psvr_patch": 0xb3ccc0,
            "debug_trophies_patch": 0x62c579,
        },
        "installer": {
            "PFS_SIGNATURE_CHECK_PATCH": 0x6a2cd0,
            "DEBUG_RIF_PATCH_1": 0x6309f0,
            "DEBUG_RIF_PATCH_2": 0x630a10,
            "DEBUG_SETTINGS_ERROR_PATCH_1": 0x4d8657,
            "DEBUG_SETTINGS_ERROR_PATCH_2": 0x4d94e1,
        },
        "exploit": {0x73a6a0: 0x73a5a0},
    },
    473: {
        "base": 474,
        "offsets": {
            "sceSblServiceMailbox_addr": 0x617990,
            "sceSblAuthMgrSmIsLoadable2_addr": 0x628f20,
            "_sceSblAuthMgrGetSelfInfo_addr": 0x629760,
            "_sceSblAuthMgrSmStart_addr": 0x6252f0,
            "sceSblAuthMgrVerifyHeader_addr": 0x628f80,
            "sceSblPfsSetKeys_addr": 0x6094c0,
            "sceSblKeymgrCleartKey_addr": 0x610c60,
            "sceSblKeymgrSetKeyForPfs_addr": 0x6108c0,
            "sceSblKeymgrSetKeyStorage_addr": 0x6092b0,
            "sceSblKeymgrSmCallfunc_addr": 0x611410,
            "sceSblDriverSendMsg_0_addr": 0x603b80,
            "sceSblAuthMgrIsLoadable2_hook": 0x62251f,
            "sceSblAuthMgrVerifyHeader_hook1": 0x622c46,
            "sceSblAuthMgrVerifyHeader_hook2": 0x623869,
            "sceSblAuthMgrSmLoadSelfSegment__sceSblServiceMailbox_hook": 0x626b8a,
            "sceSblAuthMgrSmLoadSelfBlock__sceSblServiceMailbox_hook": 0x6277b1,
            "sceSblAuthMgrIsLoadable__sceSblACMgrGetPathId_hook": 0x6223cc,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_isolated_rif_hook": 0x6311d0,
            "sceSblKeymgrSmCallfunc_npdrm_decrypt_rif_new_hook": 0x631fae,
            "sceSblKeymgrSetKeyStorage__sceSblDriverSendMsg_hook": 0x609355,
            "sceSblKeymgrInvalidateKey__sx_xlock_hook": 0x611aed,
            "mountpfs__sceSblPfsSetKeys_hook1": 0x69aec4,
            "mountpfs__sceSblPfsSetKeys_hook2": 0x69b0f4,
            "sceKernelIsGenuineCEX_patch2": 0x6f3b5b,
            "sceKernelIsGenuineCEX_patch3": 0x7277d3,
            "sceKernelIsGenuineCEX_patch4": 0x86158b,
            "nidf_libSceDipsw_patch3": 0x6f3b87,
            "nidf_libSceDipsw_patch4": 0x8615b7,
            "fake_free_patch": 0xd50028,
            "pkg_installer_patch": 0x853141,
            "ext_hdd_patch": 0x50941d,
            "enable_psvr_patch": 0xb3ccc0,
            "debug_trophies_patch": 0x62c579,
        },
        "installer": {
            "PFS_SIGNATURE_CHECK_PATCH": 0x6a2cd0,
            "DEBUG_RIF_PATCH_1": 0x6309f0,
            "DEBUG_RIF_PATCH_2": 0x630a10,
            "DEBUG_SETTINGS_ERROR_PATCH_1": 0x4d8657,
            "DEBUG_SETTINGS_ERROR_PATCH_2": 0x4d94e1,
        },
        "exploit": {0x73a6a0: 0x73a5a0},
    },
}


def fail(message):
    sys.exit(f"generate_tables.py: {message}")


def symbol_names():
    text = (ROOT / "headers" / "firmware.h").read_text()
    body = re.search(r"struct kstuff_symbols \{(.*?)\};", text, re.S)

    if not body:
        fail("struct kstuff_symbols not found in headers/firmware.h")

    return re.findall(r"uint32_t (\w+);", body.group(1))


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)

    return re.sub(r"//[^\n]*", "", text)


def read_offsets(path):
    text = strip_comments(path.read_text())
    values = {}

    for name, value in re.findall(r"\.(\w+)\s*=\s*(0[xX][0-9A-Fa-f]+)", text):
        if name in values:
            fail(f"{path.name}: duplicate offset {name}")

        values[name] = int(value, 16)

    return values


def read_installer(path):
    names = {"PMAP_PROTECT", "PMAP_PROTECT_P", "PMAP_STORE"} | {name for name, _ in PATCHES} | set(INSTALLER_KERNEL)
    table = {}

    for version, name, value in re.findall(r"#define\s+K(\d+)_(\w+)\s+(0[xX][0-9A-Fa-f]+)", path.read_text()):
        if name in names:
            key = (int(version), name)

            if key in table:
                fail(f"{path.name}: duplicate K{version}_{name}")

            table[key] = int(value, 16)

    return table


def read_libps4(path):
    table = {}

    for version, name, value in re.findall(r"#define\s+K(\d+)_(\w+)\s+(0[xX][0-9A-Fa-f]+)", path.read_text()):
        if name in LIBPS4_KERNEL:
            table[(int(version), name)] = int(value, 16)

    return table


def kernel_text_patches(version, installer, libps4):
    def value(table, name):
        key = (version, name)

        if not table.get(key):
            fail(f"{version}: K{version}_{name} is missing")

        return table[key]

    patches = [(value(installer, "UART_PATCH"), [0x00])]

    for name in ("COPYIN", "COPYOUT", "COPYINSTR"):
        patches.append((value(installer, f"{name}_PATCH_1"), [0xEB, 0x00]))

        if version >= 550:
            patches.append((value(installer, f"{name}_PATCH_2"), [0xEB, 0x01]))

    patches.append((value(installer, "COPYINSTR_PATCH_3"), [0xEB, 0x00]))
    patches.append((value(installer, "SETLOGIN_PATCH"), [0x48, 0x31, 0xC0, 0xEB, 0x00]))
    patches.append((value(installer, "DEBUG_SETTINGS_ERROR_PATCH_1"), [0x00] * 4))
    patches.append((value(installer, "DEBUG_SETTINGS_ERROR_PATCH_2"), [0x00] * 4))
    patches.append((value(installer, "DEPTH_LIMIT_PATCH"), [0x40]))
    patches.append((value(libps4, "MMAP_SELF_1"), [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]))
    patches.append((value(libps4, "MMAP_SELF_2"), [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]))
    patches.append((value(libps4, "MMAP_SELF_3"), [0x31, 0xC0, 0xEB, 0x01]))
    patches.append((value(libps4, "DISABLE_ASLR"), [0xEB, 0x00] if version < 556 or version > 755 else [0xEB]))

    return patches


def condition_matches(condition, version):
    values = re.fullmatch(r"fw_version\s*==\s*\d+(?:\s*\|\|\s*fw_version\s*==\s*\d+)*", condition)

    if values:
        versions = [int(value) for value in re.findall(r"fw_version\s*==\s*(\d+)", condition)]
        return version in versions

    range_match = re.fullmatch(r"fw_version\s*>=\s*(\d+)\s*&&\s*fw_version\s*<=\s*(\d+)", condition)

    if range_match:
        return int(range_match.group(1)) <= version <= int(range_match.group(2))

    minimum = re.fullmatch(r"fw_version\s*>=\s*(\d+)", condition)

    if minimum:
        return version >= int(minimum.group(1))

    maximum = re.fullmatch(r"fw_version\s*<=\s*(\d+)", condition)

    if maximum:
        return version <= int(maximum.group(1))

    fail(f"unsupported exploit_fixes() condition: {condition}")


def exploit_fix_patches(lines, version):
    patches = []
    address = None
    values = {}
    active = []
    write_count = 0

    def flush():
        nonlocal address, values

        if address is None or not values:
            address, values = None, {}
            return

        indexes = sorted(values)
        start = previous = indexes[0]
        run = [values[start]]

        for index in indexes[1:]:
            if index != previous + 1:
                patches.append((address + start, run))
                start, run = index, []

            run.append(values[index])
            previous = index

        patches.append((address + start, run))
        address, values = None, {}

    for line in lines:
        code = line.split("//", 1)[0].strip()

        if not code:
            continue

        if "kmem" in code and not (
            re.match(r"uint8_t\s*\*\s*kmem\s*;", code)
            or re.match(r"kmem\s*=\s*\(uint8_t\s*\*\)&kernel_ptr\[0x[0-9A-Fa-f]+\]\s*;", code)
            or re.match(r"kmem\[[^]]+\]\s*=\s*[^;]+;", code)
        ):
            fail(f"{version}: unsupported exploit patch expression {code}")

        if "kernel_ptr[" in code and "kmem" not in code and "&kernel_ptr[" not in code:
            fail(f"{version}: unsupported direct kernel write {code}")

        nested = re.match(r"if\s*\((fw_version[^)]*)\)\s*\{", code)

        if nested:
            active.append((active[-1] if active else True) and condition_matches(nested.group(1), version))
            continue

        if not active or active[-1]:
            target = re.search(r"kmem\s*=\s*\(uint8_t\s*\*\)&kernel_ptr\[(0x[0-9A-Fa-f]+)\]", code)

            if target:
                flush()
                address = int(target.group(1), 16)
            else:
                value = re.search(r"kmem\[([^]]+)\]\s*=\s*([^;]+);", code)

                if value:
                    if address is None:
                        fail(f"{version}: exploit patch bytes have no kernel offset")

                    try:
                        index = int(value.group(1), 0)
                        byte = int(value.group(2), 0)
                    except ValueError:
                        fail(f"{version}: unsupported exploit patch write {code}")

                    values[index] = byte
                    write_count += 1
                elif "kmem[" in code and "=" in code:
                    fail(f"{version}: unsupported exploit patch write {code}")

        if code.startswith("}") and active:
            active.pop()

    flush()

    for offset, data in patches:
        if not data or len(data) > 16 or any(value < 0 or value > 255 for value in data):
            fail(f"{version}: invalid exploit patch at {hexv(offset)}")

    if not write_count:
        fail(f"{version}: no exploit patch writes were imported")

    return patches


def read_exploit_fixes(path, versions):
    text = path.read_text()
    start = text.find("static int kpayload_exploit_fixes")
    end = text.find("// Passes on the result of kpayload_patches", start)

    if start < 0 or end < 0:
        fail("installer/source/kpayloads.c does not contain exploit_fixes()")

    lines = text[start:end].splitlines()
    branches = []

    for index, line in enumerate(lines):
        branch = re.search(r"(?:^|\})\s*(?:if|else if)\s*\((fw_version[^)]*)\)\s*\{", line)

        if branch:
            branches.append((index, branch.group(1)))

    if not branches:
        fail("exploit_fixes() contains no firmware-specific patch blocks")

    def is_write(line):
        code = line.split("//", 1)[0].strip()
        return bool(re.match(r"kmem\s*=", code) or re.match(r"kmem\s*\[[^]]+\]\s*=", code))

    total_writes = sum(is_write(line) for line in lines)
    block_writes = 0

    for index, (line_index, _) in enumerate(branches):
        next_index = branches[index + 1][0] if index + 1 < len(branches) else len(lines)
        block_writes += sum(is_write(line) for line in lines[line_index + 1:next_index])

    if total_writes != block_writes:
        fail("exploit_fixes() has patch writes outside recognized firmware blocks")

    table = {}

    for branch_index, (line_index, condition) in enumerate(branches):
        next_index = branches[branch_index + 1][0] if branch_index + 1 < len(branches) else len(lines)
        body = lines[line_index + 1:next_index]

        for version in sorted(versions):
            if not condition_matches(condition, version):
                continue

            patches = exploit_fix_patches(body, version)

            if version in table:
                fail(f"{version}: duplicate exploit_fixes() firmware block")

            table[version] = patches

    # No matching branch means ps4-hen has no exploit_fixes() writes for this
    # firmware. Keep it in the generated table as an explicitly supported empty set.
    for version in versions - table.keys():
        table[version] = []

    apply_verified_exploit_offsets(table)

    return table


def apply_verified_offsets(version, offsets):
    for name, value in VERIFIED_OFFSETS.get(version, {}).items():
        if name not in offsets:
            fail(f"{version}: {name} is missing from the ps4-hen sources")

        if offsets[name] != value:
            print(f"{version}: {name} {hexv(offsets[name])} from ps4-hen replaced by verified {hexv(value)}")
            offsets[name] = value


def apply_verified_libps4_offsets(libps4):
    for version, replacements in VERIFIED_LIBPS4_OFFSETS.items():
        for name, value in replacements.items():
            if (version, name) not in libps4:
                fail(f"{version}: K{version}_{name} is missing")

            if libps4[version, name] != value:
                print(f"{version}: {name} {hexv(libps4[version, name])} from ps4-payload-sdk replaced by verified {hexv(value)}")
                libps4[version, name] = value


def apply_mtx_offsets(version, offsets):
    if version not in MTX_OFFSETS:
        fail(f"{version}: add its _mtx_lock_flags and _mtx_unlock_flags offsets to MTX_OFFSETS")

    offsets["_mtx_lock_flags_addr"], offsets["_mtx_unlock_flags_addr"] = MTX_OFFSETS[version]


def apply_verified_exploit_offsets(table):
    for version, replacements in VERIFIED_EXPLOIT_OFFSETS.items():
        if version not in table:
            continue

        patches = []

        for offset, data in table[version]:
            if offset in replacements:
                print(f"{version}: exploit patch {hexv(offset)} from ps4-hen replaced by verified {hexv(replacements[offset])}")
                offset = replacements[offset]

            patches.append((offset, data))

        table[version] = patches


def add_ported_firmwares(tables, installer, libps4, exploit_fixes):
    for version, port in PORTED_FIRMWARES.items():
        base = port["base"]

        if version in tables:
            print(f"{version}: ps4-hen has its own offsets, port skipped")
            continue

        if base not in tables:
            fail(f"{version}: the offsets of {base} it is based on are missing")

        for name in port["offsets"]:
            need(tables[base], name, base)

        for name in port["installer"]:
            if (base, name) not in installer:
                fail(f"{base}: K{base}_{name} is missing from installer/include/offsets.h")

        for offset in port["exploit"]:
            if offset not in dict(exploit_fixes[base]):
                fail(f"{version}: exploit patch {hexv(offset)} is no longer in the {base} block")

        tables[version] = tables[base] | port["offsets"]

        for (source, name), value in list(installer.items()):
            if source == base:
                installer[version, name] = port["installer"].get(name, value)

        for name in LIBPS4_KERNEL:
            if (version, name) not in libps4:
                fail(f"{version}: K{version}_{name} is missing")

        exploit_fixes[version] = []

        for offset, data in exploit_fixes[base]:
            moved = port["exploit"].get(offset, offset)
            exploit_fixes[version].append(moved if isinstance(moved, tuple) else (moved, data))


def write_exploit_fixes(path, table):
    lines = ["/* Generated from ps4-hen installer/source/kpayloads.c. */", ""]

    for version, patches in sorted(table.items()):
        if not patches:
            continue

        lines.append(f"static const struct kstuff_exploit_patch exploit_fixes_{version}[] = {{")

        for offset, data in patches:
            bytes_text = ", ".join(hex(value) for value in data)
            lines.append(f"    {{{hex(offset)}, {len(data)}, {{{bytes_text}}}}},")

        lines.append("};")
        lines.append("")

    lines.append("#define EXPLOIT_FIX_SET_LIST \\")

    for index, version in enumerate(sorted(table)):
        suffix = " \\" if index + 1 < len(table) else ""
        if table[version]:
            entry = f"{{{version}, exploit_fixes_{version}, sizeof(exploit_fixes_{version}) / sizeof(exploit_fixes_{version}[0])}}"
        else:
            entry = f"{{{version}, nullptr, 0}}"

        lines.append(f"    {entry}," + suffix)

    with open(path, "w", newline="\n") as out:
        out.write("\n".join(lines) + "\n")


def need(values, name, version):
    if name not in values:
        fail(f"{version}: {name} is missing from the ps4-hen sources")

    return values[name]


def hexv(value):
    return f"0x{value:x}"


def add_older_firmwares(path, tables, installer, exploit_fixes):
    older = set()

    for version, row in json.loads(path.read_text()).items():
        version = int(version)

        if version in tables:
            print(f"{version}: ps4-hen has its own offsets, older row skipped")
            continue

        tables[version] = {name: int(value, 16) for name, value in row["offsets"].items()}

        for name, value in row["installer"].items():
            installer[version, name] = int(value, 16)

        exploit_fixes[version] = [(int(offset, 16), list(bytes.fromhex(data))) for offset, data in row["exploit"]]
        older.add(version)

    return older


def older_entry(version, offsets, installer, symbols):
    def value(table, key):
        return hexv(table.get(key, 0))

    for name in symbols:
        if name not in NEWER_ONLY:
            need(offsets, name, version)

    lines = [f"{{{version},"]
    lines += [f" {value(installer, (version, name))}," for name in ("PMAP_PROTECT", "PMAP_PROTECT_P", "PMAP_STORE", "STORAGE")]
    lines.append(" {")
    lines += [f"     .{name} = {hexv(offsets[name])}," for name in symbols if offsets.get(name)]
    lines.append(" },")

    calls = [f"{{{value(offsets, hook)}, {value(offsets, target) if offsets.get(hook) else '0x0'}}}" for hook, target in OLDER_CALLS]
    patches = [f"{{{value(installer, (version, name))}, {{{data}}}}}" for name, data in PATCHES]
    shellcore = ", ".join(value(offsets, name) for name in SHELLCORE)

    no_execute = [value(installer, (version, name)) for name in PMAP_NX if installer.get((version, name))]

    lines.append(" {" + ",\n  ".join(calls) + "},")
    lines.append(" {" + ",\n  ".join(patches) + "},")
    lines.append(" {" + shellcore + "}" + (", {" + ", ".join(no_execute) + "}" if no_execute else "") + "},")

    return "\n".join(lines)


def firmware_entry(version, offsets, installer, symbols):
    def installer_value(name):
        key = (version, name)

        if not installer.get(key):
            fail(f"{version}: K{version}_{name} is missing from installer/include/offsets.h")

        return installer[key]

    lines = [f"{{{version},", f" {hexv(installer_value('PMAP_PROTECT'))},", f" {hexv(installer_value('PMAP_PROTECT_P'))},", f" {hexv(installer_value('PMAP_STORE'))},", " 0x0,", " {"]

    offsets = STRUCTURE_OFFSETS | offsets

    for name in symbols:
        if name not in OLDER_ONLY:
            lines.append(f"     .{name} = {hexv(need(offsets, name, version))},")

    lines.append(" },")

    calls = [f"{{{hexv(need(offsets, hook, version))}, {hexv(need(offsets, target, version))}}}" for hook, target in CALLS]

    lines.append(" {" + ",\n  ".join(calls) + "},")

    patches = [f"{{{hexv(installer_value(name))}, {{{data}}}}}" for name, data in PATCHES]

    lines.append(" {" + ",\n  ".join(patches) + "},")

    shellcore = ", ".join(hexv(need(offsets, name, version)) for name in SHELLCORE)

    lines.append(" {" + shellcore + "}},")

    return "\n".join(lines)


def remote_play_entry(version, offsets):
    values = ", ".join(hexv(need(offsets, name, version)) for name in REMOTE_PLAY)

    return f"{{{version}, {values}}},"


def parity_entry(version, offsets):
    values = ", ".join(hexv(need(offsets, name, version)) for name in PARITY)

    return f"{{{version}, {values}}},"


def main():
    if len(sys.argv) not in (3, 4):
        fail("usage: generate_tables.py <ps4-hen checkout> <ps4-payload-sdk checkout> [output directory]")

    hen = Path(sys.argv[1])
    libps4_dir = Path(sys.argv[2])
    output = Path(sys.argv[3]) if len(sys.argv) == 4 else ROOT
    offset_dir = hen / "kpayload" / "source" / "offsets"
    source_paths = list(offset_dir.glob("*.c"))

    try:
        sources = sorted(source_paths, key=lambda p: int(p.stem))
    except ValueError as error:
        fail(f"firmware offset filename is not numeric: {error}")

    if not sources:
        fail(f"no offset files under {hen}/kpayload/source/offsets")

    versions = [int(source.stem) for source in sources]

    if len(set(versions)) != len(versions):
        fail("duplicate firmware offset files")

    installer = read_installer(hen / "installer" / "include" / "offsets.h")
    libps4 = read_libps4(libps4_dir / "libPS4" / "include" / "fw_defines.h")

    apply_verified_libps4_offsets(libps4)

    symbols = symbol_names()
    firmware, remote_play, parity = [], [], []
    tables = {}

    for source in sources:
        version = int(source.stem)
        tables[version] = read_offsets(source)

        apply_verified_offsets(version, tables[version])

    exploit_fixes = read_exploit_fixes(hen / "installer" / "source" / "kpayloads.c", set(versions))

    add_ported_firmwares(tables, installer, libps4, exploit_fixes)

    older = add_older_firmwares(ROOT / "tools" / "older_firmwares.json", tables, installer, exploit_fixes)

    versions = sorted(tables)

    for version in versions:
        offsets = tables[version]

        if version in older:
            firmware.append(older_entry(version, offsets, installer, symbols))
        else:
            apply_mtx_offsets(version, offsets)
            firmware.append(firmware_entry(version, offsets, installer, symbols))

        remote_play.append(remote_play_entry(version, offsets))
        parity.append(parity_entry(version, offsets))

    for version in versions:
        if version in older:
            continue

        text = kernel_text_patches(version, installer, libps4)
        seen = {offset for offset, _ in exploit_fixes[version]}

        for offset, _ in text:
            if offset in seen:
                fail(f"{version}: kernel patch at {hexv(offset)} overlaps an exploit fix")

        exploit_fixes[version] = exploit_fixes[version] + text

    for name, rows in (("firmware_table.inc", firmware), ("remoteplay_table.inc", remote_play), ("parity_table.inc", parity)):
        with open(output / "source" / "generated" / name, "w", newline="\n") as out:
            out.write("\n".join(rows) + "\n")

    write_exploit_fixes(output / "source" / "generated" / "exploit_fixes_table.inc", exploit_fixes)

    print(f"{len(versions)} firmwares: {versions[0]} to {versions[-1]}")


main()

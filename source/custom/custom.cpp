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

#include "patches.h"
#include <cerrno>

int kstuff_apply_custom(uintptr_t base, uint32_t version) {
  int error = 0;

  if (kstuff_apply_crash_log(base, version))
    error = errno ? errno : EIO;

  if (kstuff_apply_open_kernel(base, version))
    error = errno ? errno : EIO;

  if (error) {
    errno = error;
    return -1;
  }

  return 0;
}

/*
 * sym.h - symbol table constants for symview.
 *
 * The COFF storage-class, base-type and derived-type constants are already
 * defined by the Windows SDK (winnt.h), so only the pieces the SDK does not
 * provide are declared here. Values follow the Microsoft PE/COFF spec.
 *
 * SPDX-License-Identifier: MIT
 */
#ifndef SYMVIEW_SYM_H
#define SYMVIEW_SYM_H

#include <windows.h>

/*
 * Verify at compile time that the SDK provides the COFF constants this tool
 * relies on. If a future SDK renames them, the build fails here rather than
 * silently producing wrong output.
 */
#if !defined(IMAGE_SYM_CLASS_EXTERNAL) || !defined(IMAGE_SYM_TYPE_INT) || \
    !defined(IMAGE_SYM_DTYPE_FUNCTION)
#error "The Windows SDK is missing the COFF symbol constants symview needs."
#endif

/* ELF section header types used by symview */
#define SHT_SYMTAB 2
#define SHT_DYNSYM 11

#endif /* SYMVIEW_SYM_H */

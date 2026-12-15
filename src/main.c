/*
 * symview - a symbol table inspector for COFF/PE objects and ELF files.
 *
 * COFF (Microsoft) object files carry a symbol table and a string table in
 * the file itself; PE images strip it, but .obj files keep it. This tool
 * decodes that table: symbol name, value, section number, type, storage
 * class, and auxiliary records.
 *
 * ELF files are handled by reading the .symtab / .dynsym section.
 *
 * SPDX-License-Identifier: MIT
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "sym.h"

/* ------------------------------------------------------------------ */
/* COFF symbol table                                                  */
/* ------------------------------------------------------------------ */

static const char *storage_class_str(unsigned sc) {
    switch (sc) {
    case IMAGE_SYM_CLASS_END_OF_FUNCTION: return "end of function";
    case IMAGE_SYM_CLASS_NULL:            return "null";
    case IMAGE_SYM_CLASS_AUTOMATIC:       return "automatic";
    case IMAGE_SYM_CLASS_EXTERNAL:        return "external";
    case IMAGE_SYM_CLASS_STATIC:          return "static";
    case IMAGE_SYM_CLASS_REGISTER:        return "register";
    case IMAGE_SYM_CLASS_EXTERNAL_DEF:    return "external definition";
    case IMAGE_SYM_CLASS_LABEL:           return "label";
    case IMAGE_SYM_CLASS_UNDEFINED_LABEL: return "undefined label";
    case IMAGE_SYM_CLASS_MEMBER_OF_STRUCT: return "member of struct";
    case IMAGE_SYM_CLASS_ARGUMENT:        return "argument";
    case IMAGE_SYM_CLASS_STRUCT_TAG:      return "struct tag";
    case IMAGE_SYM_CLASS_FILE:            return "file name";
    case IMAGE_SYM_CLASS_SECTION:         return "section";
    case IMAGE_SYM_CLASS_WEAK_EXTERNAL:   return "weak external";
    case IMAGE_SYM_CLASS_CLR_TOKEN:       return "CLR token";
    default:                              return "unknown";
    }
}

/* Decode the 16-bit "type" field into base type and derived type. */
static const char *base_type_str(unsigned t) {
    switch (t) {
    case IMAGE_SYM_TYPE_NULL:   return "null";
    case IMAGE_SYM_TYPE_VOID:   return "void";
    case IMAGE_SYM_TYPE_CHAR:   return "char";
    case IMAGE_SYM_TYPE_SHORT:  return "short";
    case IMAGE_SYM_TYPE_INT:    return "int";
    case IMAGE_SYM_TYPE_LONG:   return "long";
    case IMAGE_SYM_TYPE_FLOAT:  return "float";
    case IMAGE_SYM_TYPE_DOUBLE: return "double";
    case IMAGE_SYM_TYPE_STRUCT: return "struct";
    case IMAGE_SYM_TYPE_UNION:  return "union";
    case IMAGE_SYM_TYPE_ENUM:   return "enum";
    case IMAGE_SYM_TYPE_MOE:    return "member of enumeration";
    case IMAGE_SYM_TYPE_BYTE:   return "byte";
    case IMAGE_SYM_TYPE_WORD:   return "word";
    case IMAGE_SYM_TYPE_UINT:   return "uint";
    case IMAGE_SYM_TYPE_DWORD:  return "dword";
    default:                    return "unknown";
    }
}

static const char *derived_type_str(unsigned t) {
    switch (t) {
    case IMAGE_SYM_DTYPE_NULL:     return "";
    case IMAGE_SYM_DTYPE_POINTER:  return "pointer to ";
    case IMAGE_SYM_DTYPE_FUNCTION: return "function ";
    case IMAGE_SYM_DTYPE_ARRAY:    return "array of ";
    default:                       return "";
    }
}

/*
 * Section numbers above IMAGE_SYM_SECTION_MAX are special:
 *   0     -> undefined (a reference to a symbol defined elsewhere)
 *   -1    -> absolute (the value is not relative to a section)
 *   -2    -> debug information
 * The field is signed in the COFF spec.
 */
static const char *section_desc(const IMAGE_SECTION_HEADER *secs, WORD nsec,
                                int secnum) {
    if (secnum == 0) return "UNDEFINED";
    if (secnum == -1) return "ABSOLUTE";
    if (secnum == -2) return "DEBUG";
    if (secnum > 0 && secnum <= (int)nsec) {
        char name[9];
        memcpy(name, secs[secnum - 1].Name, 8);
        name[8] = '\0';
        static char buf[64];
        snprintf(buf, sizeof(buf), "%s (%d)", name, secnum);
        return buf;
    }
    return "special";
}

static int dump_coff(const unsigned char *buf, size_t len, size_t coff_off) {
    if (coff_off + 20 > len) {
        fprintf(stderr, "error: truncated COFF header\n");
        return -1;
    }
    const IMAGE_FILE_HEADER *fh = (const IMAGE_FILE_HEADER *)(buf + coff_off);

    fprintf(stdout, "[COFF header]\n");
    fprintf(stdout, "  Machine              : 0x%04X\n", (unsigned)fh->Machine);
    fprintf(stdout, "  NumberOfSections     : %u\n", (unsigned)fh->NumberOfSections);
    fprintf(stdout, "  TimeDateStamp        : 0x%08X\n", (unsigned)fh->TimeDateStamp);
    fprintf(stdout, "  PointerToSymbolTable : 0x%08X\n", (unsigned)fh->PointerToSymbolTable);
    fprintf(stdout, "  NumberOfSymbols      : %u\n", (unsigned)fh->NumberOfSymbols);
    fprintf(stdout, "  SizeOfOptionalHeader : %u\n", (unsigned)fh->SizeOfOptionalHeader);
    fprintf(stdout, "  Characteristics      : 0x%04X\n", (unsigned)fh->Characteristics);

    /* Section headers follow the optional header. */
    size_t sec_off = coff_off + 20 + fh->SizeOfOptionalHeader;
    if (sec_off + (size_t)fh->NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > len) {
        fprintf(stderr, "error: truncated section table\n");
        return -1;
    }
    const IMAGE_SECTION_HEADER *secs =
        (const IMAGE_SECTION_HEADER *)(buf + sec_off);

    fprintf(stdout, "\n[sections]\n");
    for (WORD i = 0; i < fh->NumberOfSections; i++) {
        char name[9];
        memcpy(name, secs[i].Name, 8);
        name[8] = '\0';
        fprintf(stdout, "  %-9s vaddr=0x%08X vsize=0x%08X rawsize=0x%08X\n",
                name, (unsigned)secs[i].VirtualAddress,
                (unsigned)secs[i].Misc.VirtualSize,
                (unsigned)secs[i].SizeOfRawData);
    }

    if (!fh->PointerToSymbolTable || !fh->NumberOfSymbols) {
        fprintf(stdout, "\n[COFF symbol table] (stripped - this is a linked image)\n");
        return 0;
    }

    size_t sym_off = coff_off + fh->PointerToSymbolTable;
    if (sym_off + (size_t)fh->NumberOfSymbols * sizeof(IMAGE_SYMBOL) > len) {
        fprintf(stderr, "error: truncated symbol table\n");
        return -1;
    }
    const IMAGE_SYMBOL *syms = (const IMAGE_SYMBOL *)(buf + sym_off);

    /* The string table sits immediately after the symbol table. */
    size_t str_off = sym_off + (size_t)fh->NumberOfSymbols * sizeof(IMAGE_SYMBOL);
    if (str_off + 4 > len) {
        fprintf(stderr, "error: missing string table\n");
        return -1;
    }
    const unsigned char *strtab = buf + str_off;
    uint32_t strtab_size = *(const uint32_t *)strtab;
    if (strtab_size < 4 || str_off + strtab_size > len) {
        fprintf(stderr, "error: invalid string table size (%u)\n", (unsigned)strtab_size);
        return -1;
    }

    fprintf(stdout, "\n[COFF symbol table] (%u symbols, string table %u bytes)\n",
            (unsigned)fh->NumberOfSymbols, (unsigned)strtab_size);
    fprintf(stdout, "  %-10s %-10s %-8s %-8s %-20s %s\n",
            "value", "section", "type", "class", "storage", "name");

    for (DWORD i = 0; i < fh->NumberOfSymbols; i++) {
        const IMAGE_SYMBOL *s = &syms[i];
        /* Symbol names follow the PE/COFF rule: if the first four bytes of the
         * inline name field are all zero, the name lives in the string table
         * at the offset stored in the same field.
         *
         * Offset base: the stored value is relative to the start of the
         * string table *structure*, i.e. the 4-byte size field itself, so
         * the name starts at strtab_base + offset. (Verified against
         * clang-cl / MSVC produced .obj files, where the stored offset for
         * "exported_fn" is 0x25 while the name itself sits 4 bytes past the
         * size field.) */
        char name[256];
        const unsigned char *sn = s->N.ShortName;
        int inline_name = !(sn[0] == 0 && sn[1] == 0 && sn[2] == 0 && sn[3] == 0);
        if (inline_name) {
            /* A short name is up to 8 bytes and is NOT guaranteed to be
             * NUL terminated - it may be exactly 8 characters long. */
            size_t n = 0;
            while (n < 8 && sn[n] != '\0') n++;
            memcpy(name, sn, n);
            name[n] = '\0';
        } else {
            uint32_t soff = s->N.Name.Long;
            if (soff < strtab_size && str_off + soff < len) {
                snprintf(name, sizeof(name), "%s", (const char *)(strtab + soff));
            } else {
                snprintf(name, sizeof(name), "<bad strtab offset %u>", (unsigned)soff);
            }
        }

        unsigned base = s->Type & 0x0F;
        unsigned derived = (s->Type >> 4) & 0x0F;

                fprintf(stdout, "  0x%08X %-10s %-8s %-8s %-20s %s\n",
                (unsigned)s->Value,
                section_desc(secs, fh->NumberOfSections, s->SectionNumber),
                derived_type_str(derived),
                base_type_str(base),
                storage_class_str(s->StorageClass),
                name);

        /* Auxiliary entries follow the symbol and must be skipped.
         * The layout of an auxiliary record depends on the storage class of
         * the symbol it belongs to. */
        if (s->NumberOfAuxSymbols) {
            for (WORD a = 0; a < s->NumberOfAuxSymbols; a++) {
                const IMAGE_AUX_SYMBOL *aux =
                    (const IMAGE_AUX_SYMBOL *)&syms[i + 1 + a];
                switch (s->StorageClass) {
                case IMAGE_SYM_CLASS_FUNCTION:
                    fprintf(stdout, "      aux[%u] tagIndex=%u totalSize=%u\n",
                            a, (unsigned)aux->Sym.TagIndex,
                            (unsigned)aux->Sym.Misc.TotalSize);
                    break;
                case IMAGE_SYM_CLASS_STATIC:
                    fprintf(stdout, "      aux[%u] tagIndex=%u line=%u size=%u\n",
                            a, (unsigned)aux->Sym.TagIndex,
                            (unsigned)aux->Sym.Misc.LnSz.Linenumber,
                            (unsigned)aux->Sym.Misc.LnSz.Size);
                    break;
                case IMAGE_SYM_CLASS_FILE:
                    fprintf(stdout, "      aux[%u] filename=%.18s\n", a,
                            (const char *)aux->File.Name);
                    break;
                default:
                    fprintf(stdout, "      aux[%u] sectionLength=%u relocs=%u lines=%u\n",
                            a, (unsigned)aux->Section.Length,
                            (unsigned)aux->Section.NumberOfRelocations,
                            (unsigned)aux->Section.NumberOfLinenumbers);
                    break;
                }
            }
            i += s->NumberOfAuxSymbols;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* ELF symbol table                                                   */
/* ------------------------------------------------------------------ */

static uint16_t rd16e(const unsigned char *p, int little) {
    return little ? (uint16_t)(p[0] | (p[1] << 8))
                  : (uint16_t)(p[1] | (p[0] << 8));
}
static uint32_t rd32e(const unsigned char *p, int little) {
    return little ? ((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                      ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24))
                  : ((uint32_t)p[3] | ((uint32_t)p[2] << 8) |
                     ((uint32_t)p[1] << 16) | ((uint32_t)p[0] << 24));
}
static uint64_t rd64e(const unsigned char *p, int little) {
    if (little) return (uint64_t)rd32e(p, 1) | ((uint64_t)rd32e(p + 4, 1) << 32);
    return (uint64_t)rd32e(p + 4, 0) | ((uint64_t)rd32e(p, 0) << 32);
}

static const char *elf_bind_str(unsigned b) {
    switch (b) {
    case 0:  return "LOCAL";
    case 1:  return "GLOBAL";
    case 2:  return "WEAK";
    case 10: return "GNU_UNIQUE";
    default: return "other";
    }
}

static const char *elf_symtype_str(unsigned t) {
    switch (t) {
    case 0:  return "NOTYPE";
    case 1:  return "OBJECT";
    case 2:  return "FUNC";
    case 3:  return "SECTION";
    case 4:  return "FILE";
    case 5:  return "COMMON";
    case 6:  return "TLS";
    case 10: return "GNU_IFUNC";
    default: return "other";
    }
}

static int dump_elf_symbols(const unsigned char *buf, size_t len) {
    int is64 = (buf[4] == 2);
    int little = (buf[5] == 1);

    uint64_t e_shoff;
    uint16_t e_shentsize, e_shnum, e_shstrndx;
    if (is64) {
        e_shoff = rd64e(buf + 40, little);
        e_shentsize = rd16e(buf + 58, little);
        e_shnum = rd16e(buf + 60, little);
        e_shstrndx = rd16e(buf + 62, little);
    } else {
        e_shoff = rd32e(buf + 32, little);
        e_shentsize = rd16e(buf + 46, little);
        e_shnum = rd16e(buf + 48, little);
        e_shstrndx = rd16e(buf + 50, little);
    }
    if (!e_shoff || !e_shnum) return -1;

    /* Read the section header table into a simple flat array. */
    typedef struct { uint32_t name, type; uint64_t flags, addr, offset, size, link, info, align, entsize; } Sec;
    Sec *secs = (Sec *)calloc(e_shnum, sizeof(Sec));
    if (!secs) return -1;

    for (uint16_t i = 0; i < e_shnum; i++) {
        size_t off = (size_t)(e_shoff + (uint64_t)i * e_shentsize);
        if (off + e_shentsize > len) { free(secs); return -1; }
        const unsigned char *p = buf + off;
        secs[i].name = rd32e(p, little);
        secs[i].type = rd32e(p + 4, little);
        if (is64) {
            secs[i].flags = rd64e(p + 8, little);
            secs[i].addr = rd64e(p + 16, little);
            secs[i].offset = rd64e(p + 24, little);
            secs[i].size = rd64e(p + 32, little);
            secs[i].link = rd32e(p + 40, little);
            secs[i].info = rd32e(p + 44, little);
            secs[i].align = rd64e(p + 48, little);
            secs[i].entsize = rd64e(p + 56, little);
        } else {
            secs[i].flags = rd32e(p + 8, little);
            secs[i].addr = rd32e(p + 12, little);
            secs[i].offset = rd32e(p + 16, little);
            secs[i].size = rd32e(p + 20, little);
            secs[i].link = rd32e(p + 24, little);
            secs[i].info = rd32e(p + 28, little);
            secs[i].align = rd32e(p + 32, little);
            secs[i].entsize = rd32e(p + 36, little);
        }
    }

    if (e_shstrndx >= e_shnum) { free(secs); return -1; }
    uint64_t shstr_off = secs[e_shstrndx].offset;

    for (uint16_t i = 0; i < e_shnum; i++) {
        if (secs[i].type != SHT_SYMTAB && secs[i].type != SHT_DYNSYM) continue;
        if (secs[i].link >= e_shnum) continue;
        uint64_t str_off = secs[secs[i].link].offset;
        uint64_t str_size = secs[secs[i].link].size;
        uint64_t entsize = secs[i].entsize;
        if (!entsize) continue;
        uint64_t count = secs[i].size / entsize;

        fprintf(stdout, "\n[ELF %s] %llu symbol(s)\n",
                secs[i].type == SHT_SYMTAB ? ".symtab" : ".dynsym",
                (unsigned long long)count);
        fprintf(stdout, "  %-14s %-12s %-10s %-8s %-18s %s\n",
                "value", "size", "type", "bind", "section", "name");

        for (uint64_t k = 0; k < count && k < 100000; k++) {
            size_t off = (size_t)(secs[i].offset + k * entsize);
            if (off + entsize > len) break;
            const unsigned char *p = buf + off;
            uint32_t st_name;
            uint64_t st_value, st_size;
            unsigned st_info;
            uint16_t st_shndx;
            if (is64) {
                st_name = rd32e(p, little);
                st_info = p[4];
                st_shndx = rd16e(p + 6, little);
                st_value = rd64e(p + 8, little);
                st_size = rd64e(p + 16, little);
            } else {
                st_name = rd32e(p, little);
                st_value = rd32e(p + 4, little);
                st_size = rd32e(p + 8, little);
                st_info = p[12];
                st_shndx = rd16e(p + 14, little);
            }

            const char *secname = "<none>";
            if (st_shndx == 0xFFF1) secname = "ABS";
            else if (st_shndx == 0xFFF2) secname = "COMMON";
            else if (st_shndx < e_shnum) {
                static char sbuf[64];
                uint32_t noff = secs[st_shndx].name;
                if (shstr_off + noff < len) {
                    snprintf(sbuf, sizeof(sbuf), "%s", (const char *)(buf + shstr_off + noff));
                    secname = sbuf;
                }
            }

            const char *nm = "<invalid>";
            if (st_name < str_size && str_off + st_name < len)
                nm = (const char *)(buf + str_off + st_name);

            fprintf(stdout, "  0x%06llX 0x%08llX %-10s %-8s %-18s %s\n",
                    (unsigned long long)st_value, (unsigned long long)st_size,
                    elf_symtype_str(st_info & 0xF), elf_bind_str(st_info >> 4),
                    secname, nm);
        }
    }
    free(secs);
    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                               */
/* ------------------------------------------------------------------ */

static unsigned char *load_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "error: cannot open '%s'\n", path); return NULL; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); fprintf(stderr, "error: empty file\n"); return NULL; }
    rewind(f);
    unsigned char *buf = (unsigned char *)malloc((size_t)sz);
    if (!buf) { fclose(f); fprintf(stderr, "error: out of memory\n"); return NULL; }
    *out_len = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    return buf;
}

/* Recognise the COFF machine types so that a bare object file can be told
 * apart from an arbitrary binary. */
static int is_known_machine(unsigned m) {
    switch (m) {
    case IMAGE_FILE_MACHINE_I386:
    case IMAGE_FILE_MACHINE_AMD64:
    case IMAGE_FILE_MACHINE_ARM:
    case IMAGE_FILE_MACHINE_ARMNT:
    case IMAGE_FILE_MACHINE_ARM64:
    case IMAGE_FILE_MACHINE_IA64:
        return 1;
    default:
        return 0;
    }
}

static void usage(const char *exe) {
    fprintf(stderr,
        "symview - symbol table inspector for COFF objects and ELF files\n\n"
        "Usage: %s <file>\n\n"
        "Handles:\n"
        "  COFF .obj files  - symbol table + string table + auxiliary records\n"
        "  PE images        - reports that the table was stripped at link time\n"
        "  ELF files        - .symtab and .dynsym sections\n\n"
        "Options:\n"
        "  --help           show this help\n", exe);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(argv[0]); return 2; }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage(argv[0]);
        return 0;
    }

    size_t len = 0;
    unsigned char *buf = load_file(argv[1], &len);
    if (!buf) return 1;

    fprintf(stdout, "SYMVIEW - %s (%zu bytes)\n", argv[1], len);
    fprintf(stdout, "==================================================================\n");

    /* Format detection.
     *   - ELF: the 4-byte magic \x7fELF
     *   - PE image: the "MZ" DOS stub, with the COFF header after the
     *     DOS header and the optional header
     *   - COFF object: starts directly with the IMAGE_FILE_HEADER, so the
     *     machine field at offset 0 is a known COFF machine type
     */
    if (len >= 4 && memcmp(buf, "\177ELF", 4) == 0) {
        fprintf(stdout, "format: ELF\n");
        if (dump_elf_symbols(buf, len) != 0)
            fprintf(stderr, "error: could not read the ELF symbol table\n");
        free(buf);
        return 0;
    }

    size_t coff_off;
    if (len >= 0x40 && buf[0] == 'M' && buf[1] == 'Z') {
        uint32_t lfanew = *(const uint32_t *)(buf + 0x3C);
        if (lfanew + 4 <= len && memcmp(buf + lfanew, "PE\0\0", 4) == 0) {
            fprintf(stdout, "format: PE image\n");
            fprintf(stdout, "note: the COFF symbol table is normally stripped at link time\n");
            coff_off = lfanew + 4;
        } else {
            fprintf(stderr, "error: MZ file without a PE signature\n");
            free(buf);
            return 1;
        }
    } else if (len >= 20 && is_known_machine(buf[0] | (buf[1] << 8))) {
        fprintf(stdout, "format: COFF object\n");
        coff_off = 0;
    } else {
        fprintf(stderr, "error: unrecognised format (not COFF/PE and not ELF)\n");
        free(buf);
        return 1;
    }

    int rc = dump_coff(buf, len, coff_off);
    free(buf);
    return (rc == 0) ? 0 : 1;
}

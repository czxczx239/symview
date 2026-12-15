# symview

A symbol table inspector for COFF objects and ELF files.

Microsoft object files (`.obj`) keep their symbol table and string table
inside the file itself; the linker normally strips them from the final
image. `symview` decodes that table so you can see what a symbol actually
is, where it lives, and how it is typed.

ELF files are handled by reading the `.symtab` and `.dynsym` sections.

## Features

### COFF objects

- `IMAGE_FILE_HEADER` dump: machine, section count, timestamp, symbol table
  location and size
- Section table with names and sizes
- Full symbol table with value, section, type, storage class and name
- Storage classes decoded (`external`, `static`, `file name`, `label`, ...)
- Base and derived types decoded (`function`, `pointer to`, `array of`, ...)
- Auxiliary records decoded per storage class:
  - function symbols: tag index and total size
  - static symbols: tag index, declaration line and size
  - file symbols: the source file name
  - section symbols: length, relocation count and line number count
- Special section numbers resolved: `UNDEFINED`, `ABSOLUTE`, `DEBUG`

### ELF files

- `.symtab` and `.dynsym` sections
- Value, size, symbol type, binding, owning section and name

## Build

Requires LLVM (`clang-cl`), the Windows SDK 10 and the MSVC import libraries.

```bat
build.bat
build.bat clean
```

The binary is written to `build\symview.exe`.

## Usage

```bat
symview.exe <file>
```

| Option | Description |
| --- | --- |
| `--help` | Show the usage summary |

Example:

```bat
symview.exe main.obj
```

## Sample output

```
format: COFF object
[COFF header]
  Machine              : 0x8664
  NumberOfSections     : 6
  PointerToSymbolTable : 0x000001E1
  NumberOfSymbols      : 20

[COFF symbol table] (20 symbols, string table 91 bytes)
  value      section    type     class    storage              name
  0x00000000 .text (1)           null     static               .text
      aux[0] tagIndex=27 line=1 size=0
  0x00000000 .text (1)  function  null     external             exported_fn
  0x00000010 .text (1)  function  null     external             make_point
  0x00000000 DEBUG               null     file name            .file
      aux[0] filename=obj_test.c
```

## Notes

### The COFF name field

The 8-byte name field of an `IMAGE_SYMBOL` holds two different things:

- If the **first four bytes are not all zero**, the name is stored inline in
  those 8 bytes. The name is *not* guaranteed to be NUL terminated, so a
  name of exactly 8 characters fills the field completely.
- If the **first four bytes are all zero**, the name lives in the COFF string
  table, and the next four bytes hold the offset.

The offset is relative to the start of the string table *structure* - that
is, to the 4-byte size field. In practice the name therefore starts four
bytes further into the table than the raw offset suggests. `symview` handles
this correctly, which is why names such as `exported_fn` come out whole
rather than truncated.

## License

MIT. See [LICENSE](LICENSE).

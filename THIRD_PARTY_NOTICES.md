# Third-Party Notices

`rdbg` is licensed under the MIT License (see `LICENSE`). It includes or is
built from the following third-party components, which remain under their own
licenses.

## Ghidra Decompiler

- Source: https://github.com/NationalSecurityAgency/ghidra
  (`Ghidra/Features/Decompiler/src/decompile/cpp/`)
- Path: `crates/rdbg-decompiler/cpp/ghidra_src/cpp/`
- License: Apache License, Version 2.0
- License text: `crates/rdbg-decompiler/cpp/ghidra_src/LICENSE`
- Attribution notices: `crates/rdbg-decompiler/cpp/ghidra_src/NOTICE`

Modifications: only a subset of the Ghidra decompiler C++ sources is vendored;
unused files (Ghidra client, console and test programs, grammar files) were
removed. The retained Ghidra source files were not edited and keep their
original Apache-2.0 headers. The bridge and build files
(`crates/rdbg-decompiler/cpp/rdbg_decomp.cc`,
`crates/rdbg-decompiler/cpp/build_decomp.ps1`) are original `rdbg` code under
MIT. The compiled engine `decompiler/rdbg_decomp.exe` includes the Ghidra
sources under Apache-2.0.

## Ghidra Sleigh language files

- Source: https://github.com/NationalSecurityAgency/ghidra
- Path: `crates/rdbg-decompiler/cpp/languages/`
- Files: `x86.ldefs`, `x86.sla`, `x86.pspec`, `x86win.cspec`, `x86-64.sla`,
  `x86-64.pspec`, `x86-64-win.cspec`
- License: Apache License, Version 2.0

These files are embedded in `decompiler/rdbg_decomp.exe` at build time.

## zlib

- Source: https://www.zlib.net/ (zlib 1.3.1, subset shipped with Ghidra)
- Path: `crates/rdbg-decompiler/cpp/ghidra_src/zlib/`
- License: zlib License

Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler

This software is provided 'as-is', without any express or implied warranty. In
no event will the authors be held liable for any damages arising from the use
of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it freely,
subject to the following restrictions:

1. The origin of this software must not be misrepresented; you must not claim
   that you wrote the original software. If you use this software in a product,
   an acknowledgment in the product documentation would be appreciated but is
   not required.
2. Altered source versions must be plainly marked as such, and must not be
   misrepresented as being the original software.
3. This notice may not be removed or altered from any source distribution.

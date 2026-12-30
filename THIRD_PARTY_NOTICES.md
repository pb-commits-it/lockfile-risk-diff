# Third-Party Notices

This repository bundles Latin-subset WOFF2 web fonts for offline HTML reports and SVG plates,
and builds against permissive open-source Rust crates listed in `Cargo.lock`.

## Bundled Fonts (SIL Open Font License 1.1)

All bundled font files in `assets/fonts/` (and embedded as base64 WOFF2 data URIs in generated
HTML reports and SVG plates in `assets/`) are distributed under the SIL Open Font License,
Version 1.1 (copied in full below and in `assets/fonts/OFL.txt`).

- **Instrument Serif** (`assets/fonts/instrument-serif-latin-400-normal.woff2`):
  Copyright 2022 The Instrument Serif Project Authors (https://github.com/Instrument/instrument-serif).
- **Inter Tight** (`assets/fonts/inter-tight-latin-400-normal.woff2`,
  `assets/fonts/inter-tight-latin-600-normal.woff2`):
  Copyright 2022 The Inter Project Authors (https://github.com/rsms/inter-tight).
- **LRD Mono** (`assets/fonts/lrd-mono-latin-400-normal.woff2`,
  `assets/fonts/lrd-mono-latin-600-normal.woff2`):
  Copyright 2017 IBM Corp. All rights reserved, with Reserved Font Name "Plex".
  **Modification & renaming notice (SIL OFL 1.1 Section 3 & Section 4):**
  `LRD Mono` is a Modified Version consisting of Latin-subsetted WOFF2 faces derived from
  IBM Plex Mono. In accordance with SIL OFL 1.1 Condition 3, the Modified Version has been
  renamed in its SFNT `name` table and CSS declarations to `LRD Mono` so that the Reserved
  Font Name `"Plex"` is not used for the modified font software. Mention of IBM Corp. and
  IBM Plex Mono is solely to acknowledge upstream authorship and does not imply endorsement.

## Rust Crate Dependencies

All workspace crate dependencies and exact versions are pinned in `Cargo.lock`, and allowed
SPDX license identifiers are enforced locally via `deny.toml` (`MIT`, `Apache-2.0`,
`BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, `CDLA-Permissive-2.0`,
`MPL-2.0`).

## SIL Open Font License, Version 1.1

```text
-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```

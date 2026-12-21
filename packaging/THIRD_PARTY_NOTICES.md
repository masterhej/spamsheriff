# SpamSheriff third-party notices

SpamSheriff is distributed under AGPL-3.0-only. See LICENSE and the
[project sources](https://github.com/masterhej/spamsheriff) for the application,
build instructions and pinned revisions in CMakeLists.txt.

## Components

- [Nuski](https://github.com/cyberfracture/nuski), copyright 2026 Cyber System
  Technologies LLC, provides the desktop and core libraries under GPL-3.0-only.
  Its Unicode and CLDR tables include Unicode data © 2024 Unicode, Inc.
- [Whodis](https://github.com/masterhej/whodis) supplies the standalone lookup
  engine under the MIT license reproduced below. Its Go module dependencies
  are listed in v2/go.mod and v2/go.sum in the Whodis source tree.
- The [Public Suffix List](https://publicsuffix.org/list/) in
  data/public_suffix_list.dat is distributed under the
  [Mozilla Public License 2.0](https://mozilla.org/MPL/2.0/).

## Native libraries

The libraries included with a download or supplied by the operating system
depend on the target platform and build configuration.

| Library | License |
| --- | --- |
| [SQLite](https://sqlite.org/copyright.html) | Public domain |
| [c-ares](https://github.com/c-ares/c-ares/blob/main/LICENSE.md) | MIT and component notices |
| [libcurl](https://curl.se/docs/copyright.html) | curl |
| [OpenSSL](https://github.com/openssl/openssl/blob/master/LICENSE.txt) | Apache-2.0 |
| [libidn2](https://www.gnu.org/software/libidn/) | LGPL-3.0-or-later or GPL-2.0-or-later |
| [libunistring](https://www.gnu.org/software/libunistring/) | LGPL-3.0-or-later or GPL-2.0-or-later |
| [GNU libiconv](https://www.gnu.org/software/libiconv/) | LGPL-2.1-or-later (library) |
| [zlib](https://zlib.net/zlib_license.html) | Zlib |

## Whodis

MIT License

Copyright (c) 2026 Aleksandr Oreshkin

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Unicode data used by Nuski

UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2004-2023 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.

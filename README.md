# webdav

**keel_webdav** (`keel::webdav`) is a lightweight, zero-STL, cross-platform C++20 RFC 4918 WebDAV Class 1 & Class 2 client and embeddable server library for the `keelcpp` ecosystem, built on `keel`, `keel::xml`, and `keel::net` under **0BSD**.

## SAST Tools

[![PVS-Studio](https://img.shields.io/badge/PVS--Studio-SAST%20Verified-01a8e5?style=for-the-badge)](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source)

[PVS-Studio](https://pvs-studio.com/pvs-studio/?utm_source=website&utm_medium=github&utm_campaign=open_source) - static code analyzer for Enterprise (C, C++, C#, Go, and Java) and Web (JS and TS) development.

## Features

- **WebDAV Client (`WebDavClient`)**:
  - HTTP/1.1 keep-alive & HTTPS (TLS 1.2 / 1.3 via `keel::net::NetStream`) with automatic reconnect and redirect handling.
  - `Basic`, `Bearer`, and RFC 7616 HTTP `Digest` (`SHA-256`, `SHA-256-sess`, `MD5`, `MD5-sess`, `qop="auth"`) authentication with `AuthScheme::Auto` `401` challenge negotiation and proactive stale-nonce refresh.
  - Full RFC 4918 Class 1 & Class 2 verbs (`OPTIONS`, `PROPFIND`, `PROPPATCH`, `MKCOL`, `GET`, `HEAD`, `PUT`, `DELETE`, `COPY`, `MOVE`, `LOCK`, `UNLOCK`).
  - `O(1)` memory streaming `PROPFIND` directory traversal (`list_dir_stream`) alongside `list_dir` and `stat_entry`.
  - Resumable streaming downloads (`Range` / `206 Partial Content`) and chunked/fixed-length uploads via callbacks, `ByteReader`, `ByteWriter`, `keel::File`, or `Array<u8>`, plus one-shot URL helpers (`connect_url`, `url_download_bytes`, `url_upload_bytes`).
- **Embeddable WebDAV Server (`WebDavServer`)**:
  - Pluggable virtual filesystem (`Vfs`) with chrooted `LocalFsVfs` (immune to `..` and symlink escapes, fast OS-native file/tree copy) and thread-safe `MemoryVfs`.
  - `O(1)` memory chunked-streaming `PROPFIND` XML generation, atomic `PROPPATCH` with validated XML-fragment dead properties (`DAV:displayname` override and `Win32LastModifiedTime` support), Class 2 lock manager (`opaquelocktoken:`, exclusive/shared compatibility, TTL expiry, full RFC 4918 §10.4 `If:` precondition & `<Resource-Tag>` lock evaluation, `423 Locked`), and reverse-proxy `X-Forwarded-Proto` / `X-Forwarded-Host` `Destination:` resolution.
  - Built-in Slowloris header/idle/transfer deadlines, bounded concurrency (`max_clients`), XML body size caps (`413`), and strict XXE / `DOCTYPE` rejection.

## Building & Running Tests

```bash
cmake -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## License

Zero-Clause BSD ([0BSD](LICENSE)).

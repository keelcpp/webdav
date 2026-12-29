#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/fs.h"
#include "keel/function_ref.h"
#include "keel/io.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/smart_ptr.h"
#include "keel/string.h"
#include "keel/sync.h"
#include "keel/webdav/types.h"

namespace keel::webdav {

enum class PermFlags : u16 {
    None      = 0,
    Read      = 1u << 0, // GET, HEAD, PROPFIND (Depth 0)
    List      = 1u << 1, // PROPFIND (Depth 1 / Infinity)
    Write     = 1u << 2, // PUT, PROPPATCH
    Delete    = 1u << 3, // DELETE
    MoveCopy  = 1u << 4, // MOVE, COPY
    CreateDir = 1u << 5, // MKCOL
    Lock      = 1u << 6, // LOCK, UNLOCK
    ReadOnly  = Read | List,
    ReadWrite = Read | List | Write | Delete | MoveCopy | CreateDir | Lock,
};

[[nodiscard]] constexpr PermFlags operator|(PermFlags a, PermFlags b) noexcept {
    return from_underlying<PermFlags>(to_underlying(a) | to_underlying(b));
}

[[nodiscard]] constexpr PermFlags operator&(PermFlags a, PermFlags b) noexcept {
    return from_underlying<PermFlags>(to_underlying(a) & to_underlying(b));
}

[[nodiscard]] constexpr bool has_perm(PermFlags perms, PermFlags req) noexcept {
    return (to_underlying(perms) & to_underlying(req)) == to_underlying(req);
}

struct AuthResult {
    bool granted = false;
    PermFlags permissions = PermFlags::None;
    String principal; // Authenticated user/principal identifier

    AuthResult() noexcept = default;
    explicit AuthResult(Allocator* alloc) noexcept : principal(alloc) {}

    [[nodiscard]] static AuthResult allow(PermFlags perms = PermFlags::ReadWrite, StringRef user = {},
                                          Allocator* alloc = nullptr) {
        AuthResult r(alloc);
        r.granted = true;
        r.permissions = perms;
        r.principal.assign(user);
        return r;
    }

    [[nodiscard]] static AuthResult deny() noexcept { return AuthResult{}; }
};

// Canonicalizes a WebDAV virtual path relative to `base` (always starting with `/`, no trailing `/` except `"/"`),
// collapsing `.` and clamping `..` at `/`.
void canonicalize_virtual_path_into(StringRef base, StringRef input_path, PathBuf& out);
[[nodiscard]] String canonicalize_virtual_path(StringRef base, StringRef input_path, Allocator* alloc = nullptr);

//Guesses a standard MIME `Content-Type` from a filename extension (defaulting to `"application/octet-stream"`).
[[nodiscard]] StringRef guess_mime_type(StringRef path) noexcept;

// Virtual filesystem interface backing `WebDavServer`. Paths passed to `Vfs` methods are always canonicalized
// UTF-8 virtual paths starting with `/` (e.g. `"/docs/report.pdf"`).
class Vfs {
public:
    virtual ~Vfs() noexcept = default;

    [[nodiscard]] virtual Result<DirEntry> stat(StringRef vpath, Allocator* alloc = nullptr) = 0;
    [[nodiscard]] virtual Error list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb,
                                         Allocator* alloc = nullptr) = 0;

    [[nodiscard]] virtual Error make_dir(StringRef vpath) = 0;
    [[nodiscard]] virtual Error remove_dir(StringRef vpath) = 0;
    [[nodiscard]] virtual Error remove_file(StringRef vpath) = 0;
    [[nodiscard]] virtual Error rename(StringRef from_vpath, StringRef to_vpath, bool overwrite) = 0;
    [[nodiscard]] virtual Error copy(StringRef from_vpath, StringRef to_vpath, DavDepth depth, bool overwrite);

    // Optional modification-time update (used by Windows Explorer `Win32LastModifiedTime` PROPPATCH).
    [[nodiscard]] virtual Error set_mtime_ns(StringRef vpath, i64 mtime_ns);

    // Streams up to `max_bytes` starting at `offset` of `vpath` into `sink`.
    [[nodiscard]] virtual Error read_file_stream(
        StringRef vpath,
        u64 offset,
        u64 max_bytes,
        FunctionRef<Error(ByteRef chunk)> sink
    ) = 0;

    // Writes incoming `source` chunks to `vpath` starting at `offset` (truncating first when `truncate == true`).
    [[nodiscard]] virtual Error write_file_stream(
        StringRef vpath,
        u64 offset,
        bool truncate,
        FunctionRef<Result<usize>(MutByteRef buf)> source
    ) = 0;

    // RFC 4918 dead property hooks (optional; default returns empty / `ErrorCode::NotSupported`).
    [[nodiscard]] virtual Result<Array<DavProperty>> get_dead_props(StringRef vpath, Allocator* alloc = nullptr);
    [[nodiscard]] virtual Error patch_dead_props(StringRef vpath, ArrayRef<DavPropPatch> patches);
};

// Chrooted local OS directory VFS with strong ETag computation, `set_mtime_ns`, and in-memory dead properties.
// Rejects any `..` or symlink escape outside `root_dir`.
class LocalFsVfs final : public Vfs {
public:
    LocalFsVfs() noexcept;
    ~LocalFsVfs() noexcept override;

    LocalFsVfs(const LocalFsVfs&) = delete;
    LocalFsVfs& operator=(const LocalFsVfs&) = delete;
    LocalFsVfs(LocalFsVfs&&) noexcept;
    LocalFsVfs& operator=(LocalFsVfs&&) noexcept;

    [[nodiscard]] static Result<LocalFsVfs> open(StringRef root_dir, Allocator* alloc = nullptr);

    [[nodiscard]] StringRef root_dir() const noexcept KEEL_LIFETIMEBOUND;

    [[nodiscard]] Result<DirEntry> stat(StringRef vpath, Allocator* alloc = nullptr) override;
    [[nodiscard]] Error list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb,
                                 Allocator* alloc = nullptr) override;
    [[nodiscard]] Error make_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_file(StringRef vpath) override;
    [[nodiscard]] Error rename(StringRef from_vpath, StringRef to_vpath, bool overwrite) override;
    [[nodiscard]] Error copy(StringRef from_vpath, StringRef to_vpath, DavDepth depth, bool overwrite) override;
    [[nodiscard]] Error set_mtime_ns(StringRef vpath, i64 mtime_ns) override;
    [[nodiscard]] Error read_file_stream(StringRef vpath, u64 offset, u64 max_bytes,
                                         FunctionRef<Error(ByteRef chunk)> sink) override;
    [[nodiscard]] Error write_file_stream(StringRef vpath, u64 offset, bool truncate,
                                          FunctionRef<Result<usize>(MutByteRef buf)> source) override;
    [[nodiscard]] Result<Array<DavProperty>> get_dead_props(StringRef vpath, Allocator* alloc = nullptr) override;
    [[nodiscard]] Error patch_dead_props(StringRef vpath, ArrayRef<DavPropPatch> patches) override;

private:
    struct DeadEntry;
    struct State;

    explicit LocalFsVfs(UniquePtr<State>&& st) noexcept : m_state(keel::move(st)) {}

    [[nodiscard]] Error resolve_sandboxed(StringRef vpath, bool must_exist, PathBuf& out_os_path) const;

    UniquePtr<State> m_state;
};

// Thread-safe in-memory virtual filesystem supporting files, recursive collections, ETags, and dead properties.
class MemoryVfs final : public Vfs {
public:
    explicit MemoryVfs(Allocator* alloc = nullptr);
    ~MemoryVfs() noexcept override;

    MemoryVfs(const MemoryVfs&) = delete;
    MemoryVfs& operator=(const MemoryVfs&) = delete;
    MemoryVfs(MemoryVfs&&) noexcept;
    MemoryVfs& operator=(MemoryVfs&&) noexcept;

    [[nodiscard]] Error put_file(StringRef vpath, ByteRef data, StringRef content_type = {});
    [[nodiscard]] Result<Array<u8>> get_file(StringRef vpath, Allocator* alloc = nullptr);

    [[nodiscard]] Result<DirEntry> stat(StringRef vpath, Allocator* alloc = nullptr) override;
    [[nodiscard]] Error list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb,
                                 Allocator* alloc = nullptr) override;
    [[nodiscard]] Error make_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_dir(StringRef vpath) override;
    [[nodiscard]] Error remove_file(StringRef vpath) override;
    [[nodiscard]] Error rename(StringRef from_vpath, StringRef to_vpath, bool overwrite) override;
    [[nodiscard]] Error copy(StringRef from_vpath, StringRef to_vpath, DavDepth depth, bool overwrite) override;
    [[nodiscard]] Error set_mtime_ns(StringRef vpath, i64 mtime_ns) override;
    [[nodiscard]] Error read_file_stream(StringRef vpath, u64 offset, u64 max_bytes,
                                         FunctionRef<Error(ByteRef chunk)> sink) override;
    [[nodiscard]] Error write_file_stream(StringRef vpath, u64 offset, bool truncate,
                                          FunctionRef<Result<usize>(MutByteRef buf)> source) override;
    [[nodiscard]] Result<Array<DavProperty>> get_dead_props(StringRef vpath, Allocator* alloc = nullptr) override;
    [[nodiscard]] Error patch_dead_props(StringRef vpath, ArrayRef<DavPropPatch> patches) override;

private:
    struct State;
    UniquePtr<State> m_state;
};

} // namespace keel::webdav

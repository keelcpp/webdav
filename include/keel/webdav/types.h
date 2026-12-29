#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/function_ref.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"

namespace keel::webdav {

inline constexpr StringRef kDavNamespaceUri   = "DAV:";
inline constexpr StringRef kWin32NamespaceUri = "urn:schemas-microsoft-com:";

enum class EntryKind : u8 {
    File      = 0,
    Directory = 1,
    Other     = 2,
};

enum class DavDepth : u8 {
    Zero     = 0,
    One      = 1,
    Infinity = 2,
};

enum class LockScope : u8 {
    Exclusive = 0,
    Shared    = 1,
};

// Zero-allocation value-type error combining `keel::ErrorCode`, 3-digit HTTP/WebDAV status code
// (`0` if transport/XML error), and optional OS socket error code.
struct [[nodiscard]] DavError {
    ErrorCode code = ErrorCode::Ok;
    u16 http_status = 0;
    i32 os_error = 0;

    constexpr DavError() noexcept = default;
    constexpr DavError(ErrorCode c, u16 status = 0, i32 os = 0) noexcept
        : code(c), http_status(status), os_error(os) {}
    constexpr DavError(Error err) noexcept : code(err.code), http_status(0), os_error(err.os_error) {}

    [[nodiscard]] static constexpr DavError ok() noexcept { return DavError{}; }
    [[nodiscard]] static DavError from_http_status(u16 status_code) noexcept;

    [[nodiscard]] constexpr bool is_ok() const noexcept { return code == ErrorCode::Ok; }
    [[nodiscard]] constexpr bool is_err() const noexcept { return code != ErrorCode::Ok; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return code == ErrorCode::Ok; }

    [[nodiscard]] constexpr Error to_error() const noexcept { return Error{code, os_error}; }
    [[nodiscard]] constexpr bool operator==(const DavError& other) const noexcept = default;
};

template <typename T = void>
using DavResult = Result<T, DavError>;

// RFC 4918 §4.1 WebDAV property (`{ns_uri, local_name}`) preserving `xml:lang` and structured XML or text value.
struct DavProperty {
    String ns_uri;
    String local_name;
    String xml_lang;
    String value_xml; // Validated inner XML fragment (for plain text, XML-escaped text)

    DavProperty() noexcept = default;
    explicit DavProperty(Allocator* alloc) noexcept
        : ns_uri(alloc), local_name(alloc), xml_lang(alloc), value_xml(alloc) {}

    DavProperty(const DavProperty&) = delete;
    DavProperty& operator=(const DavProperty&) = delete;
    DavProperty(DavProperty&&) noexcept = default;
    DavProperty& operator=(DavProperty&&) noexcept = default;
    ~DavProperty() noexcept = default;

    [[nodiscard]] static DavProperty from_text(StringRef ns, StringRef local, StringRef plain_text,
                                               StringRef lang = {}, Allocator* alloc = nullptr);
    [[nodiscard]] static DavProperty from_xml(StringRef ns, StringRef local, StringRef inner_xml,
                                              StringRef lang = {}, Allocator* alloc = nullptr);

    // Extracts decoded plain text from `value_xml`.
    [[nodiscard]] String plain_text(Allocator* alloc = nullptr) const;

    [[nodiscard]] DavProperty clone(Allocator* alloc = nullptr) const;
};

struct DavPropPatch {
    bool remove = false; // `false` = `<D:set>`, `true` = `<D:remove>`
    DavProperty prop;

    DavPropPatch() noexcept = default;
    explicit DavPropPatch(Allocator* alloc) noexcept : prop(alloc) {}

    DavPropPatch(const DavPropPatch&) = delete;
    DavPropPatch& operator=(const DavPropPatch&) = delete;
    DavPropPatch(DavPropPatch&&) noexcept = default;
    DavPropPatch& operator=(DavPropPatch&&) noexcept = default;
    ~DavPropPatch() noexcept = default;

    [[nodiscard]] static DavPropPatch set_text(StringRef ns, StringRef local, StringRef plain_text,
                                               StringRef lang = {}, Allocator* alloc = nullptr);
    [[nodiscard]] static DavPropPatch set_xml(StringRef ns, StringRef local, StringRef inner_xml,
                                              StringRef lang = {}, Allocator* alloc = nullptr);
    [[nodiscard]] static DavPropPatch remove_prop(StringRef ns, StringRef local, Allocator* alloc = nullptr);
};

struct DirEntry {
    String name;         // Decoded basename (empty or `"/"` when stat'ing root)
    String display_name; // `DAV:displayname` (custom patched label if set, else basename)
    String href;         // Decoded virtual path reported by server
    String etag;         // Entity tag (including quotes if present)
    String content_type; // MIME type (e.g. `"application/octet-stream"`)
    EntryKind kind = EntryKind::File;
    u64 size = 0;
    i64 mtime_ns = 0; // UTC nanoseconds since Unix epoch (0 if unknown)
    i64 ctime_ns = 0; // Creation time in UTC nanoseconds since Unix epoch (0 if unknown)
    Array<DavProperty> dead_props;

    DirEntry() noexcept = default;
    explicit DirEntry(Allocator* alloc) noexcept
        : name(alloc), display_name(alloc), href(alloc), etag(alloc), content_type(alloc), dead_props(alloc) {}

    DirEntry(const DirEntry&) = delete;
    DirEntry& operator=(const DirEntry&) = delete;
    DirEntry(DirEntry&&) noexcept = default;
    DirEntry& operator=(DirEntry&&) noexcept = default;
    ~DirEntry() noexcept = default;

    [[nodiscard]] constexpr bool is_dir() const noexcept { return kind == EntryKind::Directory; }
    [[nodiscard]] constexpr bool is_file() const noexcept { return kind == EntryKind::File; }
    [[nodiscard]] DirEntry clone(Allocator* alloc = nullptr) const;
};

struct DavLockInfo {
    String token; // e.g. `"opaquelocktoken:..."`
    String owner;
    String root_href;
    LockScope scope = LockScope::Exclusive;
    DavDepth depth = DavDepth::Infinity;
    u64 timeout_seconds = 3600; // `Limits<u64>::kMax` for `Infinite`

    DavLockInfo() noexcept = default;
    explicit DavLockInfo(Allocator* alloc) noexcept
        : token(alloc), owner(alloc), root_href(alloc) {}
};

struct ServerCapabilities {
    bool dav_class_1 = false;
    bool dav_class_2 = false;
    bool dav_class_3 = false;
    bool allow_propfind = false;
    bool allow_proppatch = false;
    bool allow_mkcol = false;
    bool allow_copy = false;
    bool allow_move = false;
    bool allow_lock = false;
    bool allow_unlock = false;
    bool accept_byte_ranges = false;
    bool ms_author_via_dav = false;
};

// Return `false` from `ProgressFn` to abort an in-progress transfer (`ErrorCode::Cancelled`).
using ProgressFn = FunctionRef<bool(u64 transferred_bytes, u64 total_bytes)>;

// RFC 9110 §5.6.7 HTTP-date (`Sun, 06 Nov 1994 08:49:37 GMT` + RFC 850 / asctime fallbacks) <-> UTC epoch ns.
[[nodiscard]] Result<i64, ParseError> parse_http_date_ns(StringRef text) noexcept;
[[nodiscard]] FixedString<32> format_http_date(i64 epoch_ns) noexcept;

// RFC 3339 / ISO-8601 (`YYYY-MM-DDTHH:MM:SS[.sss]Z` / `+HH:MM`) <-> UTC epoch ns (for `DAV:creationdate`).
[[nodiscard]] Result<i64, ParseError> parse_rfc3339_ns(StringRef text) noexcept;
[[nodiscard]] FixedString<32> format_rfc3339(i64 epoch_ns) noexcept;

} // namespace keel::webdav

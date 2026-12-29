#pragma once

#include "keel/array.h"
#include "keel/atomic.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/function_ref.h"
#include "keel/io.h"
#include "keel/memory.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/smart_ptr.h"
#include "keel/string.h"
#include "keel/net/addr.h"
#include "keel/net/tls.h"
#include "keel/webdav/types.h"

namespace keel::webdav {

namespace detail {
struct ClientImpl;
} // namespace detail

inline constexpr u64 kUnknownUploadSize = Limits<u64>::kMax;

enum class AuthScheme : u8 {
    None   = 0,
    Auto   = 1, // Negotiates `Digest` (`SHA-256[-sess]` / `MD5[-sess]`) or `Basic` upon `401 Unauthorized`
    Basic  = 2, // Preemptive HTTP `Basic` authentication
    Digest = 3, // RFC 7616 HTTP `Digest` challenge-response (`SHA-256`, `SHA-256-sess`, `MD5`, `MD5-sess`)
    Bearer = 4, // Preemptive `Authorization: Bearer <token>`
};

struct ClientConfig {
    bool use_tls = false;
    net::ResolveFamily family = net::ResolveFamily::Any;
    net::TlsClientConfig tls{};
    AuthScheme auth_scheme = AuthScheme::Auto;
    String username;
    String password;     // Or OAuth2 / API token when `auth_scheme == AuthScheme::Bearer`
    String base_path;    // Base WebDAV prefix on server (default `"/"`, e.g. `"/remote.php/dav/files/user"`)
    String user_agent;   // Default `"keel-webdav/1.0"` if empty
    u64 connect_timeout_ms = 10000;
    u64 io_timeout_ms = 30000;
    usize max_xml_response_bytes = 16u * 1024u * 1024u;
    u32 max_redirects = 5;
    bool follow_redirects = true;
    const Atomic<bool>* cancel_flag = nullptr;

    ClientConfig() noexcept = default;
    explicit ClientConfig(Allocator* alloc) noexcept
        : username(alloc), password(alloc), base_path(alloc), user_agent(alloc) {}
};

struct TransferOptions {
    u64 resume_offset = 0;
    StringRef content_type{};
    StringRef if_match_etag{};
    StringRef lock_token{}; // Emits `If: (<opaquelocktoken:...>)` header when non-empty
    bool overwrite = true;
    bool expect_100_continue = false;
    ProgressFn on_progress{};
};

// Move-only cross-platform RFC 4918 WebDAV Class 1 & Class 2 client over HTTP/1.1 & HTTPS (TLS 1.2/1.3).
class WebDavClient {
public:
    WebDavClient() noexcept = default;
    ~WebDavClient() noexcept;

    WebDavClient(const WebDavClient&) = delete;
    WebDavClient& operator=(const WebDavClient&) = delete;

    WebDavClient(WebDavClient&& other) noexcept;
    WebDavClient& operator=(WebDavClient&& other) noexcept;

    [[nodiscard]] static DavResult<WebDavClient> connect(
        StringRef host,
        u16 port = 0, // `0` selects `443` when `cfg.use_tls == true`, else `80`
        const ClientConfig& cfg = {},
        Allocator* alloc = nullptr
    );

    // Connects from an `http://` or `https://` URL (extracting host, port, `base_path`, and optional userinfo).
    [[nodiscard]] static DavResult<WebDavClient> connect_url(
        StringRef url,
        const ClientConfig& base_cfg = {},
        Allocator* alloc = nullptr
    );

    [[nodiscard]] bool is_open() const noexcept;
    [[nodiscard]] explicit operator bool() const noexcept { return is_open(); }
    [[nodiscard]] bool is_tls() const noexcept;
    [[nodiscard]] u16 last_http_status() const noexcept;
    [[nodiscard]] StringRef base_path() const noexcept KEEL_LIFETIMEBOUND;

    void set_credentials(StringRef user, StringRef password, AuthScheme scheme = AuthScheme::Auto);
    void set_bearer_token(StringRef token);
    void close() noexcept;

    // Capability discovery & metadata
    [[nodiscard]] DavResult<ServerCapabilities> probe_options(StringRef path = "/");
    [[nodiscard]] DavResult<bool> exists(StringRef path);
    [[nodiscard]] DavResult<DirEntry> stat_entry(StringRef path, Allocator* alloc = nullptr);

    // Directory listing (`PROPFIND` Depth: 1).
    // `list_dir_stream` parses chunked `<D:multistatus>` in O(1) memory via streaming `keel::xml::XmlReader`!
    [[nodiscard]] DavResult<> list_dir_stream(
        StringRef path,
        FunctionRef<bool(const DirEntry&)> cb,
        Allocator* alloc = nullptr
    );
    [[nodiscard]] DavResult<Array<DirEntry>> list_dir(StringRef path = "/", Allocator* alloc = nullptr);

    // Collection & namespace operations
    [[nodiscard]] DavResult<> mkdir(StringRef path, StringRef lock_token = {});
    [[nodiscard]] DavResult<> mkdir_all(StringRef path, StringRef lock_token = {});
    [[nodiscard]] DavResult<> remove(StringRef path, StringRef lock_token = {});
    [[nodiscard]] DavResult<> copy(StringRef from_path, StringRef to_path, bool overwrite = true,
                                   DavDepth depth = DavDepth::Infinity, StringRef dst_lock_token = {});
    [[nodiscard]] DavResult<> move(StringRef from_path, StringRef to_path, bool overwrite = true,
                                   StringRef src_lock_token = {}, StringRef dst_lock_token = {});
    [[nodiscard]] DavResult<> rename(StringRef from_path, StringRef to_path, bool overwrite = true) {
        return move(from_path, to_path, overwrite);
    }

    // Dead & live property management (`PROPFIND` / `PROPPATCH`)
    [[nodiscard]] DavResult<Array<DavProperty>> get_props(StringRef path, Allocator* alloc = nullptr);
    [[nodiscard]] DavResult<> patch_props(StringRef path, ArrayRef<DavPropPatch> patches,
                                          StringRef lock_token = {});

    // RFC 4918 Class 2 Locking (`LOCK` / `UNLOCK`)
    [[nodiscard]] DavResult<DavLockInfo> lock(
        StringRef path,
        LockScope scope = LockScope::Exclusive,
        DavDepth depth = DavDepth::Infinity,
        u64 timeout_seconds = 3600,
        StringRef owner = {},
        Allocator* alloc = nullptr
    );
    [[nodiscard]] DavResult<DavLockInfo> refresh_lock(
        StringRef path,
        StringRef lock_token,
        u64 timeout_seconds = 3600,
        Allocator* alloc = nullptr
    );
    [[nodiscard]] DavResult<> unlock(StringRef path, StringRef lock_token);

    // Streaming & buffered downloads (`GET` + `Range` resume)
    [[nodiscard]] DavResult<u64> download_stream(
        StringRef remote_path,
        FunctionRef<Error(ByteRef chunk)> sink,
        const TransferOptions& opts = {}
    );
    [[nodiscard]] DavResult<u64> download_writer(
        StringRef remote_path,
        ByteWriter& writer,
        const TransferOptions& opts = {}
    );
    [[nodiscard]] DavResult<Array<u8>> download_bytes(
        StringRef remote_path,
        const TransferOptions& opts = {},
        Allocator* alloc = nullptr
    );
    [[nodiscard]] DavResult<u64> download_file(
        StringRef remote_path,
        StringRef local_path,
        const TransferOptions& opts = {}
    );

    // Streaming & buffered uploads (`PUT` with `Content-Length` or `Transfer-Encoding: chunked` when `kUnknownUploadSize`)
    [[nodiscard]] DavResult<u64> upload_stream(
        StringRef remote_path,
        FunctionRef<Result<usize>(MutByteRef buf)> source,
        u64 exact_size = kUnknownUploadSize,
        const TransferOptions& opts = {}
    );
    [[nodiscard]] DavResult<u64> upload_reader(
        StringRef remote_path,
        const ByteReader& reader,
        const TransferOptions& opts = {}
    );
    [[nodiscard]] DavResult<u64> upload_bytes(
        StringRef remote_path,
        ByteRef data,
        const TransferOptions& opts = {}
    );
    [[nodiscard]] DavResult<u64> upload_file(
        StringRef remote_path,
        StringRef local_path,
        const TransferOptions& opts = {}
    );

private:
    explicit WebDavClient(UniquePtr<detail::ClientImpl>&& impl) noexcept;

    UniquePtr<detail::ClientImpl> m_impl;
};

[[nodiscard]] DavResult<Array<u8>> url_download_bytes(
    StringRef url,
    const ClientConfig& cfg = {},
    Allocator* alloc = nullptr
);

[[nodiscard]] DavResult<u64> url_upload_bytes(
    StringRef url,
    ByteRef data,
    const ClientConfig& cfg = {}
);

} // namespace keel::webdav

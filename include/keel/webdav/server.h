#pragma once

#include "keel/core.h"
#include "keel/error.h"
#include "keel/function.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/smart_ptr.h"
#include "keel/string.h"
#include "keel/net/addr.h"
#include "keel/net/tls.h"
#include "keel/webdav/types.h"
#include "keel/webdav/vfs.h"

namespace keel::webdav {

namespace detail {
struct ServerImpl;
} // namespace detail

// HTTP Basic authentication callback (`Authorization: Basic ...`).
using AuthCallback = Function<AuthResult(StringRef username, StringRef password)>;

// Bearer token authentication callback (`Authorization: Bearer ...`).
using TokenAuthCallback = Function<AuthResult(StringRef bearer_token)>;

// Password-lookup record returned by `PasswordLookupCallback` for RFC 7616 HTTP `Digest` (`SHA-256` & `MD5`)
// challenge-response verification (and optional fallback for `Basic`).
struct DigestUserRecord {
    bool found = false;
    String password;
    PermFlags permissions = PermFlags::None;

    DigestUserRecord() noexcept = default;
    explicit DigestUserRecord(Allocator* alloc) noexcept : password(alloc) {}

    [[nodiscard]] static DigestUserRecord allow(StringRef cleartext_password,
                                                PermFlags perms = PermFlags::ReadWrite,
                                                Allocator* alloc = nullptr) {
        DigestUserRecord r(alloc);
        r.found = true;
        r.password.assign(cleartext_password);
        r.permissions = perms;
        return r;
    }

    [[nodiscard]] static DigestUserRecord deny() noexcept { return DigestUserRecord{}; }
};

using PasswordLookupCallback = Function<DigestUserRecord(StringRef username)>;

struct ServerConfig {
    net::SocketAddr bind_addr{net::Ipv4Addr::loopback(), 0};
    String base_path;        // Mount prefix (default `"/"`, e.g. `"/dav"`)
    String public_base_url;  // Optional external origin for `Destination:` behind reverse proxies
    String realm;            // `WWW-Authenticate` realm (default `"keel-webdav"`)
    u32 max_clients = 64;
    u64 header_timeout_ms = 15000;          // Slowloris deadline for request headers
    u64 keep_alive_idle_timeout_ms = 60000; // Idle keep-alive timeout between requests
    u64 transfer_timeout_ms = 60000;        // Per-chunk socket I/O deadline
    usize max_xml_body_bytes = 4u * 1024u * 1024u; // `413 Payload Too Large` cap on XML request bodies
    u64 max_upload_bytes = 0;               // `0` = unlimited `PUT` upload stream size
    u64 max_lock_timeout_seconds = 86400;   // Default max Class 2 lock TTL (24 hours)
    bool use_tls = false;
    net::TlsServerConfig tls{};
    PermFlags anonymous_permissions = PermFlags::ReadOnly;
    bool allow_anonymous = false;
    bool enable_locking = true;             // Advertise & enforce WebDAV Class 2 (`DAV: 1, 2`)
    bool enable_digest_auth = true;         // Offer RFC 7616 `Digest` (`SHA-256` & `MD5`) when `PasswordLookupCallback` is set
    bool allow_infinite_propfind = false;   // RFC 4918 §9.1 recommends rejecting `Depth: infinity` PROPFIND with `403`
    bool trust_forwarded_headers = true;    // Honor `X-Forwarded-Proto` / `X-Forwarded-Host` for `Destination:` URLs

    ServerConfig() noexcept = default;
    explicit ServerConfig(Allocator* alloc) noexcept
        : base_path(alloc), public_base_url(alloc), realm(alloc) {}
};

// Embeddable multi-client cross-platform RFC 4918 WebDAV Class 1 & Class 2 server over HTTP/1.1 & HTTPS.
class WebDavServer {
public:
    WebDavServer() noexcept = default;
    ~WebDavServer() noexcept;

    WebDavServer(const WebDavServer&) = delete;
    WebDavServer& operator=(const WebDavServer&) = delete;

    WebDavServer(WebDavServer&& other) noexcept;
    WebDavServer& operator=(WebDavServer&& other) noexcept;

    [[nodiscard]] static Result<WebDavServer> create(
        const ServerConfig& cfg,
        Vfs* borrowed_vfs,
        AuthCallback auth = {},
        Allocator* alloc = nullptr
    );

    [[nodiscard]] static Result<WebDavServer> create_owned_vfs(
        const ServerConfig& cfg,
        SmallPtr<Vfs> owned_vfs,
        AuthCallback auth = {},
        Allocator* alloc = nullptr
    );

    // Optional authentication providers (configure before calling `start()`).
    void set_password_lookup(PasswordLookupCallback lookup);
    void set_token_auth(TokenAuthCallback token_auth);

    [[nodiscard]] Error start();
    void stop() noexcept;

    [[nodiscard]] bool is_running() const noexcept;
    [[nodiscard]] net::SocketAddr listen_addr() const noexcept;
    [[nodiscard]] u16 port() const noexcept { return listen_addr().port; }
    [[nodiscard]] u32 active_clients() const noexcept;
    [[nodiscard]] u64 total_connections() const noexcept;

private:
    explicit WebDavServer(UniquePtr<detail::ServerImpl>&& impl) noexcept;

    UniquePtr<detail::ServerImpl> m_impl;
};

} // namespace keel::webdav

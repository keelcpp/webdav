#pragma once

#include "keel/array.h"
#include "keel/core.h"
#include "keel/error.h"
#include "keel/memory.h"
#include "keel/optional.h"
#include "keel/ref.h"
#include "keel/result.h"
#include "keel/string.h"
#include "keel/net/stream.h"
#include "keel/net/uri.h"
#include "keel/xml/writer.h"
#include "keel/webdav/types.h"
#include "keel/webdav/vfs.h"

namespace keel::webdav::detail {

struct HttpHeader {
    String name;
    String value;

    HttpHeader() noexcept = default;
    explicit HttpHeader(Allocator* alloc) noexcept : name(alloc), value(alloc) {}
    HttpHeader(String&& n, String&& v) noexcept : name(keel::move(n)), value(keel::move(v)) {}

    HttpHeader(const HttpHeader&) = delete;
    HttpHeader& operator=(const HttpHeader&) = delete;
    HttpHeader(HttpHeader&&) noexcept = default;
    HttpHeader& operator=(HttpHeader&&) noexcept = default;
    ~HttpHeader() noexcept = default;
};

struct HttpHeaderList {
    Array<HttpHeader> items;
    Allocator* alloc = nullptr;

    explicit HttpHeaderList(Allocator* a = nullptr) noexcept
        : items(a ? a : default_allocator()), alloc(a ? a : default_allocator()) {}

    void clear() noexcept { items.clear(); }
    void add(StringRef name, StringRef value);
    void set(StringRef name, StringRef value);
    [[nodiscard]] Optional<StringRef> get(StringRef name) const noexcept;
    [[nodiscard]] StringRef get_or(StringRef name, StringRef fallback = {}) const noexcept {
        return get(name).value_or(fallback);
    }
    [[nodiscard]] bool has_token_ci(StringRef name, StringRef token) const noexcept;
};

struct HttpRequestHead {
    String method;
    String target;
    u8 version_major = 1;
    u8 version_minor = 1;
    HttpHeaderList headers;

    explicit HttpRequestHead(Allocator* alloc = nullptr) noexcept
        : method(alloc), target(alloc), headers(alloc) {}

    void clear() noexcept {
        method.clear();
        target.clear();
        version_major = 1;
        version_minor = 1;
        headers.clear();
    }
};

struct HttpResponseHead {
    u16 status = 0;
    String reason;
    u8 version_major = 1;
    u8 version_minor = 1;
    HttpHeaderList headers;

    explicit HttpResponseHead(Allocator* alloc = nullptr) noexcept
        : reason(alloc), headers(alloc) {}

    void clear() noexcept {
        status = 0;
        reason.clear();
        version_major = 1;
        version_minor = 1;
        headers.clear();
    }
};

enum class HttpBodyMode : u8 {
    None        = 0,
    FixedLength = 1,
    Chunked     = 2,
    UntilClose  = 3,
};

struct HttpBodySpec {
    HttpBodyMode mode = HttpBodyMode::None;
    u64 content_length = 0;
    bool keep_alive = true;
};

[[nodiscard]] StringRef trim_http_ows(StringRef s) noexcept;
[[nodiscard]] bool has_ctl_or_crlf(StringRef s) noexcept;
[[nodiscard]] StringRef http_reason_phrase(u16 status) noexcept;

// Reads an HTTP/1.1 request head. Returns `Ok(false)` on clean EOF before the first byte of a request line.
[[nodiscard]] Result<bool> read_http_request_head(
    net::NetStream& stream,
    net::LineReader& lr,
    HttpRequestHead& out,
    usize max_header_bytes = 65536u
);

// Reads an HTTP/1.1 response head (caller may loop past 1xx responses if desired).
[[nodiscard]] Error read_http_response_head(
    net::NetStream& stream,
    net::LineReader& lr,
    HttpResponseHead& out,
    usize max_header_bytes = 65536u
);

[[nodiscard]] Error write_http_request_head(
    net::NetStream& stream,
    StringRef method,
    StringRef target,
    const HttpHeaderList& headers
);

[[nodiscard]] Error write_http_response_head(
    net::NetStream& stream,
    u16 status,
    const HttpHeaderList& headers
);

// Validates `Content-Length` / `Transfer-Encoding` framing (rejects ambiguous CL+TE smuggling).
[[nodiscard]] Result<HttpBodySpec> inspect_request_body(const HttpRequestHead& req) noexcept;
[[nodiscard]] Result<HttpBodySpec> inspect_response_body(StringRef req_method, const HttpResponseHead& resp) noexcept;

// Pull-based HTTP body decoder supporting FixedLength, Chunked (with extensions & trailers), None, and UntilClose.
class HttpBodyReader {
public:
    HttpBodyReader(net::NetStream& stream, net::LineReader& lr, HttpBodySpec spec) noexcept
        : m_stream(&stream), m_lr(&lr), m_spec(spec), m_remaining(spec.content_length) {
        if (spec.mode == HttpBodyMode::None || (spec.mode == HttpBodyMode::FixedLength && spec.content_length == 0u)) {
            m_eof = true;
        }
    }

    [[nodiscard]] Result<usize> read_some(MutByteRef dst);
    [[nodiscard]] bool is_eof() const noexcept { return m_eof; }
    [[nodiscard]] u64 total_read() const noexcept { return m_total_read; }

private:
    net::NetStream* m_stream = nullptr;
    net::LineReader* m_lr = nullptr;
    HttpBodySpec m_spec{};
    u64 m_remaining = 0;
    u64 m_chunk_rem = 0;
    u64 m_total_read = 0;
    bool m_need_chunk_crlf = false;
    bool m_eof = false;
};

// Reads full body into `out` up to `max_bytes`; returns `ErrorCode::Overflow` if larger than `max_bytes`.
[[nodiscard]] Error read_body_bounded(HttpBodyReader& reader, usize max_bytes, Array<u8>& out);

// Drains unread bytes of an HTTP body so the keep-alive connection stays synchronized.
[[nodiscard]] bool drain_body(HttpBodyReader& reader, u64 max_drain_bytes = 1048576u);

// HTTP/1.1 `Transfer-Encoding: chunked` writer with direct `xml::XmlStreamSink` integration.
class ChunkedStreamWriter {
public:
    explicit ChunkedStreamWriter(net::NetStream& stream) noexcept : m_stream(&stream) {}

    [[nodiscard]] Error write_chunk(ByteRef data);
    [[nodiscard]] Error write_str(StringRef s) {
        return write_chunk(ByteRef(reinterpret_cast<const u8*>(s.data()), s.size()));
    }
    [[nodiscard]] Error finish();

    [[nodiscard]] xml::XmlStreamSink as_xml_sink() noexcept {
        return xml::XmlStreamSink{
            this,
            +[](void* ctx, StringRef chunk) -> Error {
                return static_cast<ChunkedStreamWriter*>(ctx)->write_str(chunk);
            }
        };
    }

private:
    net::NetStream* m_stream = nullptr;
    bool m_finished = false;
};

// Base64 & lowercase hex utilities
[[nodiscard]] String base64_encode(ByteRef data, Allocator* alloc = nullptr);
[[nodiscard]] Result<Array<u8>> base64_decode(StringRef text, Allocator* alloc = nullptr);
void hex_lower_encode(ByteRef bytes, MutStringRef out) noexcept;

// HTTP Basic & RFC 7616 Digest (`SHA-256` and `MD5`, `qop="auth"`) authentication
[[nodiscard]] String build_basic_authorization(StringRef user, StringRef password, Allocator* alloc = nullptr);
[[nodiscard]] bool parse_basic_authorization(StringRef auth_header, String& out_user, String& out_password,
                                             Allocator* alloc = nullptr);

enum class DigestAlg : u8 {
    Md5        = 0,
    Md5Sess    = 1,
    Sha256     = 2,
    Sha256Sess = 3,
};

struct DigestChallenge {
    String realm;
    String nonce;
    String opaque;
    DigestAlg alg = DigestAlg::Sha256;
    bool qop_auth = false;
    bool stale = false;

    explicit DigestChallenge(Allocator* alloc = nullptr) noexcept
        : realm(alloc), nonce(alloc), opaque(alloc) {}
};

struct DigestClientParams {
    Allocator* alloc = nullptr;
    String username;
    String realm;
    String nonce;
    String uri;
    String response;
    String qop;
    String nc;
    String cnonce;
    String opaque;
    DigestAlg alg = DigestAlg::Md5;

    explicit DigestClientParams(Allocator* a = nullptr) noexcept
        : alloc(a ? a : default_allocator()),
          username(alloc),
          realm(alloc),
          nonce(alloc),
          uri(alloc),
          response(alloc),
          qop(alloc),
          nc(alloc),
          cnonce(alloc),
          opaque(alloc) {}
};

// Inspects `WWW-Authenticate` headers and selects the strongest supported `Digest` challenge (`SHA-256` > `MD5`).
[[nodiscard]] Optional<DigestChallenge> find_digest_challenge(const HttpHeaderList& headers, Allocator* alloc = nullptr);

[[nodiscard]] String build_digest_authorization(
    const DigestChallenge& challenge,
    StringRef username,
    StringRef password,
    StringRef method,
    StringRef request_uri,
    u32 nonce_count,
    Allocator* alloc = nullptr
);

[[nodiscard]] bool parse_digest_authorization(StringRef auth_header, DigestClientParams& out);

[[nodiscard]] bool verify_digest_authorization(
    const DigestClientParams& params,
    StringRef expected_password,
    StringRef method
) noexcept;

// WebDAV URL / virtual path / header utilities
[[nodiscard]] String normalize_base_path(StringRef base_path, Allocator* alloc = nullptr);
[[nodiscard]] String build_dav_href(StringRef norm_base_path, StringRef vpath, bool is_dir, Allocator* alloc = nullptr);
[[nodiscard]] bool map_request_target_to_vpath(StringRef norm_base_path, StringRef raw_target, String& out_vpath);

[[nodiscard]] Optional<DavDepth> parse_depth_header(StringRef val) noexcept;
[[nodiscard]] u64 parse_timeout_header(StringRef val, u64 default_sec, u64 max_sec) noexcept;

enum class ByteRangeStatus : u8 {
    NotPresent    = 0,
    Valid         = 1,
    Unsatisfiable = 2, // 416 Range Not Satisfiable
    Ignored       = 3, // Unsupported unit or multi-range -> serve 200 full content
};

[[nodiscard]] ByteRangeStatus parse_single_byte_range(
    StringRef range_header,
    u64 total_size,
    u64& out_first,
    u64& out_last
) noexcept;

struct IfCondition {
    String value; // State-token URI or `[entity-tag]` content
    bool is_etag = false;
    bool negated = false;

    explicit IfCondition(Allocator* alloc = nullptr) noexcept : value(alloc) {}
};

struct IfClause {
    String resource_tag; // Raw `<Resource-Tag>` when `has_tag == true`
    Array<IfCondition> conditions;
    bool has_tag = false;

    explicit IfClause(Allocator* alloc = nullptr) noexcept
        : resource_tag(alloc), conditions(alloc) {}
};

// Parses an RFC 4918 §10.4 `If:` header into `out_clauses` (appending to existing clauses across multiple `If` headers).
// Returns `false` on syntactic malformedness (`400 Bad Request`).
[[nodiscard]] bool parse_if_header(StringRef if_header, Array<IfClause>& out_clauses, Allocator* alloc = nullptr);

// Formats a random RFC 4122 v4 `opaquelocktoken:xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`.
[[nodiscard]] FixedString<64> generate_opaque_lock_token() noexcept;

} // namespace keel::webdav::detail

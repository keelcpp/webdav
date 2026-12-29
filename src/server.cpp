#include "keel/webdav/server.h"

#include "http_wire.h"

#include "keel/atomic.h"
#include "keel/crypto/digest.h"
#include "keel/format.h"
#include "keel/number.h"
#include "keel/os_random.h"
#include "keel/small_array.h"
#include "keel/sync.h"
#include "keel/thread.h"
#include "keel/time.h"
#include "keel/utf8.h"
#include "keel/xml/document.h"
#include "keel/xml/reader.h"
#include "keel/xml/writer.h"

namespace keel::webdav {

namespace detail {

struct ActiveLock {
    String token;
    String vpath;
    String owner;
    String principal;
    LockScope scope = LockScope::Exclusive;
    DavDepth depth = DavDepth::Infinity;
    u64 timeout_seconds = 3600;
    u64 expires_mono_ms = 0;

    explicit ActiveLock(Allocator* alloc) noexcept
        : token(alloc), vpath(alloc), owner(alloc), principal(alloc) {}
};

struct SessionSlot {
    ServerImpl* server = nullptr;
    net::TcpStream initial_tcp{};
    Thread worker{};
    Atomic<bool> finished{false};
};

struct ServerImpl {
    Allocator* alloc = nullptr;
    ServerConfig cfg;
    String norm_base_path;
    String realm;
    Vfs* vfs = nullptr;
    SmallPtr<Vfs> owned_vfs{};
    AuthCallback auth_cb{};
    PasswordLookupCallback pwd_lookup_cb{};
    TokenAuthCallback token_auth_cb{};

    net::TlsServerContext tls_ctx{};
    net::TcpListener listener{};
    net::WakePipe wake_pipe{};
    net::SocketAddr bound_addr{};

    Atomic<bool> running{false};
    Atomic<bool> stopping{false};
    Atomic<u32> active_count{0u};
    Atomic<u64> total_conns{0u};

    Thread accept_thread{};
    Mutex slots_mutex;
    Array<UniquePtr<SessionSlot>> slots;

    Mutex lock_mutex;
    Array<ActiveLock> locks;

    u8 nonce_secret[16]{};

    explicit ServerImpl(Allocator* a) noexcept
        : alloc(a),
          cfg(a),
          norm_base_path(a),
          realm(a),
          slots(a),
          locks(a) {
        if (os_random_bytes(MutArrayRef<u8>(nonce_secret, sizeof(nonce_secret))).is_err()) {
            const u64 t1 = as<u64>(wall_clock_ns());
            const u64 t2 = monotonic_ns() ^ 0xA5A5F0F05A5A0F0FULL;
            mem_copy(nonce_secret, &t1, 8u);
            mem_copy(nonce_secret + 8u, &t2, 8u);
        }
    }

    // Stateless cryptographic Digest nonce: `<16-hex-mono-ms><32-hex-mac>`
    [[nodiscard]] FixedString<64> make_digest_nonce() const noexcept {
        const u64 now_ms = monotonic_ms();
        const FixedString<20> ts_hex = format_fixed<20>("{:016x}", now_ms);

        crypto::Sha256 h;
        h.update(ByteRef(nonce_secret, sizeof(nonce_secret)));
        h.update(ts_hex.as_ref());
        h.update(":");
        h.update(realm.as_ref());
        const auto mac = h.finalize();

        char mac_hex[32]{};
        hex_lower_encode(ByteRef(mac.data(), 16u), MutStringRef(mac_hex, sizeof(mac_hex)));

        FixedString<64> out{};
        out.append(ts_hex.as_ref());
        out.append(StringRef(mac_hex, sizeof(mac_hex)));
        return out;
    }

    [[nodiscard]] bool verify_digest_nonce(StringRef nonce, bool& out_stale) const noexcept {
        out_stale = false;
        if (nonce.size() != 48u) return false;
        const StringRef ts_hex = nonce.substr(0u, 16u);
        const StringRef got_mac = nonce.substr(16u, 32u);
        for (usize i = 0u; i < ts_hex.size(); ++i) {
            if (!is_ascii_hex_digit(ts_hex[i])) return false;
        }
        const auto ts_res = parse_u64(ts_hex, 16);
        if (ts_res.is_err()) return false;

        crypto::Sha256 h;
        h.update(ByteRef(nonce_secret, sizeof(nonce_secret)));
        h.update(ts_hex);
        h.update(":");
        h.update(realm.as_ref());
        const auto mac = h.finalize();

        char exp_mac[32]{};
        hex_lower_encode(ByteRef(mac.data(), 16u), MutStringRef(exp_mac, sizeof(exp_mac)));

        u8 diff = 0u;
        for (usize i = 0u; i < 32u; ++i) {
            diff |= as<u8>(to_ascii_lower(got_mac[i])) ^ as<u8>(exp_mac[i]);
        }
        if (diff != 0u) return false;

        const u64 now_ms = monotonic_ms();
        if (now_ms > ts_res.value() && (now_ms - ts_res.value()) > 300000ULL) {
            out_stale = true;
            return false;
        }
        return true;
    }

    void purge_expired_locks_locked(u64 now_ms) noexcept {
        usize i = 0u;
        while (i < locks.size()) {
            if (locks[i].expires_mono_ms != Limits<u64>::kMax && now_ms >= locks[i].expires_mono_ms) {
                locks.swap_remove(i);
            } else {
                ++i;
            }
        }
    }
};

namespace {

[[nodiscard]] bool is_child_vpath(StringRef parent, StringRef candidate) noexcept {
    if (parent == "/") {
        return candidate.size() > 1u && candidate[0] == '/';
    }
    return candidate.size() > parent.size() &&
           candidate.starts_with(parent) &&
           candidate[parent.size()] == '/';
}

[[nodiscard]] bool lock_covers_vpath(const ActiveLock& lk, StringRef target_vpath, bool check_subtree) noexcept {
    if (lk.vpath.as_ref() == target_vpath) return true;
    // Ancestor depth-infinity lock covers all descendants
    if (lk.depth == DavDepth::Infinity && is_child_vpath(lk.vpath.as_ref(), target_vpath)) {
        return true;
    }
    // Subtree operations (DELETE, MOVE, recursive LOCK) are also blocked by locks on any descendant
    if (check_subtree && is_child_vpath(target_vpath, lk.vpath.as_ref())) {
        return true;
    }
    return false;
}

struct ResolvedIfClause {
    const IfClause* clause = nullptr;
    String vpath;
    bool vpath_valid = false;

    explicit ResolvedIfClause(Allocator* alloc = nullptr) noexcept : vpath(alloc) {}
};

[[nodiscard]] bool clauses_submit_token_for_lock(
    ArrayRef<ResolvedIfClause> clauses,
    const ActiveLock& lk,
    StringRef target_vpath,
    bool check_subtree
) noexcept {
    for (usize ci = 0u; ci < clauses.size(); ++ci) {
        const ResolvedIfClause& rc = clauses[ci];
        if (!rc.clause) continue;
        if (rc.clause->has_tag) {
            if (!rc.vpath_valid) continue;
            if (!lock_covers_vpath(lk, rc.vpath.as_ref(), false)) continue;
            const bool applies_to_target = (rc.vpath.as_ref() == lk.vpath.as_ref()) ||
                                           (rc.vpath.as_ref() == target_vpath) ||
                                           (check_subtree && is_child_vpath(target_vpath, rc.vpath.as_ref()));
            if (!applies_to_target) continue;
        }
        for (usize ki = 0u; ki < rc.clause->conditions.size(); ++ki) {
            const IfCondition& cond = rc.clause->conditions[ki];
            if (!cond.is_etag && !cond.negated && cond.value.as_ref() == lk.token.as_ref()) {
                return true;
            }
        }
    }
    return false;
}

[[nodiscard]] bool check_write_locks_satisfied(
    ServerImpl& srv,
    StringRef target_vpath,
    bool check_subtree,
    ArrayRef<ResolvedIfClause> if_clauses
) {
    if (!srv.cfg.enable_locking) return true;
    LockGuard<Mutex> guard(srv.lock_mutex);
    srv.purge_expired_locks_locked(monotonic_ms());

    // Note on shared locks: if multiple shared locks cover `target_vpath`, presenting ANY valid held token
    // covering `target_vpath` satisfies shared locks; exclusive locks require that exact exclusive token.
    bool has_shared_lock = false;
    bool matched_any_shared = false;
    for (usize i = 0u; i < srv.locks.size(); ++i) {
        const ActiveLock& lk = srv.locks[i];
        if (!lock_covers_vpath(lk, target_vpath, check_subtree)) continue;
        if (lk.scope == LockScope::Exclusive) {
            if (!clauses_submit_token_for_lock(if_clauses, lk, target_vpath, check_subtree)) {
                return false;
            }
        } else {
            has_shared_lock = true;
            if (clauses_submit_token_for_lock(if_clauses, lk, target_vpath, check_subtree)) {
                matched_any_shared = true;
            }
        }
    }
    if (has_shared_lock && !matched_any_shared) {
        return false;
    }
    return true;
}

[[nodiscard]] u16 vfs_error_to_http_status(Error err, u16 conflict_or_not_found = 404u) noexcept {
    switch (err.code) {
    case ErrorCode::Ok:
        return 200u;
    case ErrorCode::NotFound:
        return conflict_or_not_found;
    case ErrorCode::AlreadyExists:
        return 405u;
    case ErrorCode::PermissionDenied:
        return 403u;
    case ErrorCode::InvalidArgument:
    case ErrorCode::InvalidData:
        return 400u;
    case ErrorCode::Overflow:
        return 507u;
    case ErrorCode::NotSupported:
        return 501u;
    default:
        return 500u;
    }
}

[[nodiscard]] bool etag_matches_header(StringRef hdr_val, StringRef current_etag) noexcept {
    if (current_etag.empty()) return false;
    const StringRef s = trim_http_ows(hdr_val);
    if (s == "*") return true;
    usize pos = 0u;
    while (pos < s.size()) {
        const usize comma = s.find(',', pos);
        StringRef tok = trim_http_ows(comma == kInvalidIndex ? s.substr(pos) : s.substr(pos, comma - pos));
        if (tok.starts_with("W/")) tok = trim_http_ows(tok.substr(2u));
        StringRef cur = current_etag;
        if (cur.starts_with("W/")) cur = trim_http_ows(cur.substr(2u));
        if (!tok.empty() && tok == cur) return true;
        if (comma == kInvalidIndex) break;
        pos = comma + 1u;
    }
    return false;
}

[[nodiscard]] bool evaluate_if_preconditions(
    ServerImpl& srv,
    ArrayRef<ResolvedIfClause> clauses,
    Allocator* scratch_alloc
) {
    if (clauses.empty()) return true;
    for (usize ci = 0u; ci < clauses.size(); ++ci) {
        const ResolvedIfClause& rc = clauses[ci];
        if (!rc.clause || rc.clause->conditions.empty()) continue;

        bool all_true = true;
        Optional<DirEntry> cached_stat{};
        bool stat_attempted = false;

        for (usize ki = 0u; ki < rc.clause->conditions.size(); ++ki) {
            const IfCondition& cond = rc.clause->conditions[ki];
            bool match = false;

            if (cond.is_etag) {
                if (rc.vpath_valid) {
                    if (!stat_attempted) {
                        stat_attempted = true;
                        auto sr = srv.vfs->stat(rc.vpath.as_ref(), scratch_alloc);
                        if (sr.is_ok()) cached_stat = keel::move(sr.value());
                    }
                    if (cached_stat.has_value()) {
                        match = etag_matches_header(cond.value.as_ref(), cached_stat->etag.as_ref());
                    }
                }
            } else {
                // RFC 4918 §10.4.2: known non-lock token `DAV:no-lock` never matches any active lock state.
                if (rc.vpath_valid &&
                    srv.cfg.enable_locking &&
                    !ascii_equals_ignore_case(cond.value.as_ref(), "DAV:no-lock")) {
                    LockGuard<Mutex> guard(srv.lock_mutex);
                    srv.purge_expired_locks_locked(monotonic_ms());
                    for (usize li = 0u; li < srv.locks.size(); ++li) {
                        const ActiveLock& lk = srv.locks[li];
                        if (lk.token.as_ref() == cond.value.as_ref() &&
                            lock_covers_vpath(lk, rc.vpath.as_ref(), false)) {
                            match = true;
                            break;
                        }
                    }
                }
            }

            const bool cond_ok = cond.negated ? !match : match;
            if (!cond_ok) {
                all_true = false;
                break;
            }
        }

        if (all_true) {
            return true; // Disjunction across `List`s succeeds when at least one `List` evaluates to true
        }
    }
    return false;
}

void write_lockdiscovery_element(xml::XmlWriter& w, ServerImpl& srv, StringRef target_vpath) {
    w.start_element_ns("D", "lockdiscovery", kDavNamespaceUri);
    if (srv.cfg.enable_locking) {
        LockGuard<Mutex> guard(srv.lock_mutex);
        const u64 now_ms = monotonic_ms();
        srv.purge_expired_locks_locked(now_ms);
        for (usize i = 0u; i < srv.locks.size(); ++i) {
            const ActiveLock& lk = srv.locks[i];
            if (!lock_covers_vpath(lk, target_vpath, false)) continue;

            w.start_element_ns("D", "activelock", kDavNamespaceUri);
            w.start_element_ns("D", "locktype", kDavNamespaceUri);
            w.empty_element_ns("D", "write", kDavNamespaceUri);
            w.end_element();

            w.start_element_ns("D", "lockscope", kDavNamespaceUri);
            w.empty_element_ns("D", lk.scope == LockScope::Shared ? "shared" : "exclusive", kDavNamespaceUri);
            w.end_element();

            w.element_text_ns("D", "depth", kDavNamespaceUri, lk.depth == DavDepth::Zero ? "0" : "infinity");
            if (!lk.owner.empty()) {
                w.start_element_ns("D", "owner", kDavNamespaceUri);
                w.element_text_ns("D", "href", kDavNamespaceUri, lk.owner.as_ref());
                w.end_element();
            }

            if (lk.expires_mono_ms == Limits<u64>::kMax) {
                w.element_text_ns("D", "timeout", kDavNamespaceUri, "Infinite");
            } else {
                const u64 rem_sec = (lk.expires_mono_ms > now_ms) ? ((lk.expires_mono_ms - now_ms + 999ULL) / 1000ULL) : 1ULL;
                const FixedString<32> tstr = format_fixed<32>("Second-{}", rem_sec);
                w.element_text_ns("D", "timeout", kDavNamespaceUri, tstr.as_ref());
            }

            w.start_element_ns("D", "locktoken", kDavNamespaceUri);
            w.element_text_ns("D", "href", kDavNamespaceUri, lk.token.as_ref());
            w.end_element();

            ArenaTemp scratch = get_scratch();
            const String root_href = build_dav_href(srv.norm_base_path.as_ref(), lk.vpath.as_ref(), false, scratch.allocator());
            w.start_element_ns("D", "lockroot", kDavNamespaceUri);
            w.element_text_ns("D", "href", kDavNamespaceUri, root_href.as_ref());
            w.end_element();

            w.end_element(); // D:activelock
        }
    }
    w.end_element(); // D:lockdiscovery
}

void write_supportedlock_element(xml::XmlWriter& w, bool enable_locking) {
    w.start_element_ns("D", "supportedlock", kDavNamespaceUri);
    if (enable_locking) {
        for (u32 s = 0u; s < 2u; ++s) {
            w.start_element_ns("D", "lockentry", kDavNamespaceUri);
            w.start_element_ns("D", "lockscope", kDavNamespaceUri);
            w.empty_element_ns("D", s == 0u ? "exclusive" : "shared", kDavNamespaceUri);
            w.end_element();
            w.start_element_ns("D", "locktype", kDavNamespaceUri);
            w.empty_element_ns("D", "write", kDavNamespaceUri);
            w.end_element();
            w.end_element();
        }
    }
    w.end_element();
}

enum class PropFindMode : u8 {
    AllProp  = 0,
    PropName = 1,
    Named    = 2,
};

struct PropNameKey {
    String ns_uri;
    String local_name;

    explicit PropNameKey(Allocator* alloc) noexcept : ns_uri(alloc), local_name(alloc) {}
};

void emit_propfind_response(
    xml::XmlWriter& w,
    ServerImpl& srv,
    const DirEntry& entry,
    PropFindMode mode,
    ArrayRef<PropNameKey> requested
) {
    ArenaTemp scratch = get_scratch();
    const String href = build_dav_href(srv.norm_base_path.as_ref(), entry.href.as_ref(), entry.is_dir(), scratch.allocator());

    w.start_element_ns("D", "response", kDavNamespaceUri);
    w.element_text_ns("D", "href", kDavNamespaceUri, href.as_ref());

    if (mode == PropFindMode::PropName) {
        w.start_element_ns("D", "propstat", kDavNamespaceUri);
        w.start_element_ns("D", "prop", kDavNamespaceUri);
        w.empty_element_ns("D", "resourcetype", kDavNamespaceUri);
        w.empty_element_ns("D", "displayname", kDavNamespaceUri);
        w.empty_element_ns("D", "getlastmodified", kDavNamespaceUri);
        w.empty_element_ns("D", "creationdate", kDavNamespaceUri);
        w.empty_element_ns("D", "getetag", kDavNamespaceUri);
        w.empty_element_ns("D", "supportedlock", kDavNamespaceUri);
        w.empty_element_ns("D", "lockdiscovery", kDavNamespaceUri);
        if (!entry.is_dir()) {
            w.empty_element_ns("D", "getcontentlength", kDavNamespaceUri);
            w.empty_element_ns("D", "getcontenttype", kDavNamespaceUri);
        }
        for (usize i = 0u; i < entry.dead_props.size(); ++i) {
            const DavProperty& dp = entry.dead_props[i];
            if (dp.ns_uri.as_ref() == kDavNamespaceUri && dp.local_name.as_ref() == "displayname") {
                continue;
            }
            if (dp.ns_uri.empty()) {
                w.start_element(dp.local_name.as_ref());
                w.declare_ns("", "");
                w.end_element();
            } else {
                w.empty_element_ns("P", dp.local_name.as_ref(), dp.ns_uri.as_ref());
            }
        }
        w.end_element();
        w.element_text_ns("D", "status", kDavNamespaceUri, "HTTP/1.1 200 OK");
        w.end_element();
        w.end_element(); // D:response
        return;
    }

    auto emit_live_or_dead = [&](StringRef ns, StringRef loc) -> bool {
        if (ns == kDavNamespaceUri) {
            if (loc == "resourcetype") {
                w.start_element_ns("D", "resourcetype", kDavNamespaceUri);
                if (entry.is_dir()) w.empty_element_ns("D", "collection", kDavNamespaceUri);
                w.end_element();
                return true;
            }
            if (loc == "displayname") {
                for (usize i = 0u; i < entry.dead_props.size(); ++i) {
                    const DavProperty& dp = entry.dead_props[i];
                    if (dp.ns_uri.as_ref() == kDavNamespaceUri && dp.local_name.as_ref() == "displayname") {
                        w.start_element_ns("D", "displayname", kDavNamespaceUri);
                        if (!dp.xml_lang.empty()) {
                            w.attr("xml:lang", dp.xml_lang.as_ref());
                        }
                        if (!dp.value_xml.empty()) {
                            w.raw_xml(dp.value_xml.as_ref());
                        }
                        w.end_element();
                        return true;
                    }
                }
                w.element_text_ns("D", "displayname", kDavNamespaceUri,
                                  entry.name.as_ref() == "/" ? StringRef("") : entry.name.as_ref());
                return true;
            }
            if (loc == "getcontentlength") {
                if (entry.is_dir()) return false;
                char sbuf[32]{};
                w.element_text_ns("D", "getcontentlength", kDavNamespaceUri,
                                  format_u64_to(entry.size, MutStringRef(sbuf, sizeof(sbuf))));
                return true;
            }
            if (loc == "getcontenttype") {
                if (entry.is_dir()) return false;
                w.element_text_ns("D", "getcontenttype", kDavNamespaceUri,
                                  entry.content_type.empty() ? StringRef("application/octet-stream") : entry.content_type.as_ref());
                return true;
            }
            if (loc == "getlastmodified") {
                const FixedString<32> hd = format_http_date(entry.mtime_ns);
                w.element_text_ns("D", "getlastmodified", kDavNamespaceUri, hd.as_ref());
                return true;
            }
            if (loc == "creationdate") {
                const FixedString<32> cd = format_rfc3339(entry.ctime_ns != 0 ? entry.ctime_ns : entry.mtime_ns);
                w.element_text_ns("D", "creationdate", kDavNamespaceUri, cd.as_ref());
                return true;
            }
            if (loc == "getetag") {
                if (entry.etag.empty()) return false;
                w.element_text_ns("D", "getetag", kDavNamespaceUri, entry.etag.as_ref());
                return true;
            }
            if (loc == "supportedlock") {
                write_supportedlock_element(w, srv.cfg.enable_locking);
                return true;
            }
            if (loc == "lockdiscovery") {
                write_lockdiscovery_element(w, srv, entry.href.as_ref());
                return true;
            }
        }
        if (ns == kWin32NamespaceUri && loc == "Win32LastModifiedTime") {
            const FixedString<32> hd = format_http_date(entry.mtime_ns);
            w.element_text_ns("M", "Win32LastModifiedTime", kWin32NamespaceUri, hd.as_ref());
            return true;
        }
        for (usize i = 0u; i < entry.dead_props.size(); ++i) {
            const DavProperty& dp = entry.dead_props[i];
            if (dp.ns_uri.as_ref() == ns && dp.local_name.as_ref() == loc) {
                if (ns.empty()) {
                    w.start_element(loc);
                    w.declare_ns("", "");
                } else {
                    w.start_element_ns("P", loc, ns);
                }
                if (!dp.xml_lang.empty()) {
                    w.attr("xml:lang", dp.xml_lang.as_ref());
                }
                if (!dp.value_xml.empty()) {
                    w.raw_xml(dp.value_xml.as_ref());
                }
                w.end_element();
                return true;
            }
        }
        return false;
    };

    if (mode == PropFindMode::AllProp) {
        w.start_element_ns("D", "propstat", kDavNamespaceUri);
        w.start_element_ns("D", "prop", kDavNamespaceUri);
        keel::discard(emit_live_or_dead(kDavNamespaceUri, "resourcetype"));
        keel::discard(emit_live_or_dead(kDavNamespaceUri, "displayname"));
        keel::discard(emit_live_or_dead(kDavNamespaceUri, "getlastmodified"));
        keel::discard(emit_live_or_dead(kDavNamespaceUri, "creationdate"));
        if (!entry.etag.empty()) {
            keel::discard(emit_live_or_dead(kDavNamespaceUri, "getetag"));
        }
        if (!entry.is_dir()) {
            keel::discard(emit_live_or_dead(kDavNamespaceUri, "getcontentlength"));
            keel::discard(emit_live_or_dead(kDavNamespaceUri, "getcontenttype"));
        }
        keel::discard(emit_live_or_dead(kDavNamespaceUri, "supportedlock"));
        keel::discard(emit_live_or_dead(kDavNamespaceUri, "lockdiscovery"));
        for (usize i = 0u; i < entry.dead_props.size(); ++i) {
            const DavProperty& dp = entry.dead_props[i];
            if (dp.ns_uri.as_ref() == kDavNamespaceUri && dp.local_name.as_ref() == "displayname") {
                continue;
            }
            if (dp.ns_uri.empty()) {
                w.start_element(dp.local_name.as_ref());
                w.declare_ns("", "");
            } else {
                w.start_element_ns("P", dp.local_name.as_ref(), dp.ns_uri.as_ref());
            }
            if (!dp.xml_lang.empty()) w.attr("xml:lang", dp.xml_lang.as_ref());
            if (!dp.value_xml.empty()) w.raw_xml(dp.value_xml.as_ref());
            w.end_element();
        }
        w.end_element(); // D:prop
        w.element_text_ns("D", "status", kDavNamespaceUri, "HTTP/1.1 200 OK");
        w.end_element(); // D:propstat
        w.end_element(); // D:response
        return;
    }

    // Named `<D:prop>`: emit 200 propstat for found props, and 404 propstat for missing props per RFC 4918 §9.1!
    Array<usize> missing_indices(scratch.allocator());
    bool any_found = false;

    w.start_element_ns("D", "propstat", kDavNamespaceUri);
    w.start_element_ns("D", "prop", kDavNamespaceUri);
    for (usize i = 0u; i < requested.size(); ++i) {
        if (emit_live_or_dead(requested[i].ns_uri.as_ref(), requested[i].local_name.as_ref())) {
            any_found = true;
        } else {
            missing_indices.push_back(i);
        }
    }
    w.end_element(); // D:prop
    w.element_text_ns("D", "status", kDavNamespaceUri, any_found ? "HTTP/1.1 200 OK" : "HTTP/1.1 404 Not Found");
    w.end_element(); // D:propstat

    if (any_found && !missing_indices.empty()) {
        w.start_element_ns("D", "propstat", kDavNamespaceUri);
        w.start_element_ns("D", "prop", kDavNamespaceUri);
        for (usize m = 0u; m < missing_indices.size(); ++m) {
            const PropNameKey& pk = requested[missing_indices[m]];
            if (pk.ns_uri.empty()) {
                w.start_element(pk.local_name.as_ref());
                w.declare_ns("", "");
                w.end_element();
            } else if (pk.ns_uri.as_ref() == kDavNamespaceUri) {
                w.empty_element_ns("D", pk.local_name.as_ref(), kDavNamespaceUri);
            } else {
                w.empty_element_ns("P", pk.local_name.as_ref(), pk.ns_uri.as_ref());
            }
        }
        w.end_element();
        w.element_text_ns("D", "status", kDavNamespaceUri, "HTTP/1.1 404 Not Found");
        w.end_element();
    }

    w.end_element(); // D:response
}

void emit_propfind_tree_rec(
    xml::XmlWriter& w,
    ServerImpl& srv,
    StringRef vpath,
    DavDepth depth,
    PropFindMode mode,
    ArrayRef<PropNameKey> requested,
    u32 level
) {
    if (level > 64u) return;
    ArenaTemp scratch = get_scratch();
    const auto st = srv.vfs->stat(vpath, scratch.allocator());
    if (st.is_err()) return;

    emit_propfind_response(w, srv, st.value(), mode, requested);
    if (!st.value().is_dir() || depth == DavDepth::Zero) return;

    if (depth == DavDepth::One) {
        // O(1) per-entry streaming directly into `XmlWriter` -> chunked socket!
        keel::discard(srv.vfs->list_dir(
            vpath,
            [&](const DirEntry& child) -> bool {
                emit_propfind_response(w, srv, child, mode, requested);
                return !w.has_error();
            },
            scratch.allocator()
        ));
        return;
    }

    Array<String> sub_dirs(scratch.allocator());
    keel::discard(srv.vfs->list_dir(
        vpath,
        [&](const DirEntry& child) -> bool {
            if (child.is_dir()) {
                sub_dirs.push_back(String::from(child.href.as_ref(), scratch.allocator()));
            } else {
                emit_propfind_response(w, srv, child, mode, requested);
            }
            return !w.has_error();
        },
        scratch.allocator()
    ));

    for (usize i = 0u; i < sub_dirs.size(); ++i) {
        if (w.has_error()) break;
        emit_propfind_tree_rec(w, srv, sub_dirs[i].as_ref(), DavDepth::Infinity, mode, requested, level + 1u);
    }
}

[[nodiscard]] Error send_simple_response(
    net::NetStream& stream,
    u16 status,
    bool keep_alive,
    const HttpHeaderList* extra_headers = nullptr,
    StringRef body = {},
    StringRef content_type = "text/plain; charset=utf-8"
) {
    ArenaTemp scratch = get_scratch();
    HttpHeaderList hdrs(scratch.allocator());
    const FixedString<32> now_hdr = format_http_date(wall_clock_ns());
    hdrs.set("Date", now_hdr.as_ref());
    hdrs.set("Server", "keel-webdav/1.0");
    hdrs.set("Connection", keep_alive ? "keep-alive" : "close");
    if (extra_headers) {
        for (usize i = 0u; i < extra_headers->items.size(); ++i) {
            hdrs.add(extra_headers->items[i].name.as_ref(), extra_headers->items[i].value.as_ref());
        }
    }
    char cl_buf[32]{};
    hdrs.set("Content-Length", format_u64_to(body.size(), MutStringRef(cl_buf, sizeof(cl_buf))));
    if (!body.empty()) {
        hdrs.set("Content-Type", content_type);
    }

    Error err = write_http_response_head(stream, status, hdrs);
    if (err.is_err()) return err;
    if (!body.empty()) {
        err = stream.write_str(body);
    }
    return err;
}

// Resolves `Destination:` URL (including behind reverse proxies via `public_base_url` / `X-Forwarded-*`).
// Returns HTTP status `200` on success, `502` on cross-origin destination, or `400` on malformed destination.
[[nodiscard]] u16 resolve_destination_vpath(
    const ServerImpl& srv,
    const HttpRequestHead& req,
    bool conn_is_tls,
    StringRef raw_dest,
    String& out_vpath
) {
    const StringRef dest = trim_http_ows(raw_dest);
    if (dest.empty()) return 400u;

    if (dest.starts_with("/")) {
        return map_request_target_to_vpath(srv.norm_base_path.as_ref(), dest, out_vpath) ? 200u : 502u;
    }

    const auto d_uri = net::parse_uri(dest);
    if (d_uri.is_err()) return 400u;
    const net::UriView& dv = d_uri.value();
    const bool dest_tls = ascii_equals_ignore_case(dv.scheme, "https");
    const u16 dest_port = dv.effective_port(dest_tls ? 443u : 80u);

    // Determine effective server origin `(expected_tls, expected_host, expected_port)`
    bool exp_tls = conn_is_tls;
    StringRef exp_host{};
    u16 exp_port = srv.bound_addr.port;

    if (!srv.cfg.public_base_url.empty()) {
        const auto pub_u = net::parse_uri(srv.cfg.public_base_url.as_ref());
        if (pub_u.is_ok()) {
            exp_tls = ascii_equals_ignore_case(pub_u.value().scheme, "https");
            exp_host = pub_u.value().host;
            exp_port = pub_u.value().effective_port(exp_tls ? 443u : 80u);
        }
    } else {
        if (srv.cfg.trust_forwarded_headers) {
            const Optional<StringRef> xfp = req.headers.get("X-Forwarded-Proto");
            if (xfp.has_value()) {
                const usize cm = xfp->find(',');
                const StringRef p0 = trim_http_ows(cm == kInvalidIndex ? *xfp : xfp->substr(0u, cm));
                if (ascii_equals_ignore_case(p0, "https")) exp_tls = true;
                else if (ascii_equals_ignore_case(p0, "http")) exp_tls = false;
            }
        }

        Optional<StringRef> host_hdr = srv.cfg.trust_forwarded_headers ? req.headers.get("X-Forwarded-Host") : kNullOpt;
        if (!host_hdr.has_value()) host_hdr = req.headers.get("Host");

        if (host_hdr.has_value()) {
            const usize cm = host_hdr->find(',');
            const StringRef h0 = trim_http_ows(cm == kInvalidIndex ? *host_hdr : host_hdr->substr(0u, cm));
            if (h0.starts_with("[")) {
                const usize rb = h0.find(']');
                if (rb != kInvalidIndex) {
                    exp_host = h0.substr(1u, rb - 1u);
                    if (rb + 2u <= h0.size() && h0[rb + 1u] == ':') {
                        const auto pr = parse_u64(h0.substr(rb + 2u), 10);
                        if (pr.is_ok() && pr.value() <= 65535u) exp_port = as<u16>(pr.value());
                    } else {
                        exp_port = exp_tls ? 443u : 80u;
                    }
                }
            } else {
                const usize colon = h0.find(':');
                if (colon != kInvalidIndex) {
                    exp_host = h0.substr(0u, colon);
                    const auto pr = parse_u64(h0.substr(colon + 1u), 10);
                    if (pr.is_ok() && pr.value() <= 65535u) exp_port = as<u16>(pr.value());
                } else {
                    exp_host = h0;
                    exp_port = exp_tls ? 443u : 80u;
                }
            }
        }
    }

    if (!exp_host.empty()) {
        if (dest_tls != exp_tls || dest_port != exp_port || !ascii_equals_ignore_case(dv.host, exp_host)) {
            return 502u;
        }
    }

    const StringRef dpath = dv.path.empty() ? StringRef("/") : dv.path;
    return map_request_target_to_vpath(srv.norm_base_path.as_ref(), dpath, out_vpath) ? 200u : 502u;
}

[[nodiscard]] AuthResult evaluate_request_auth(
    ServerImpl& srv,
    const HttpRequestHead& req,
    bool& out_stale_nonce
) {
    out_stale_nonce = false;
    const bool has_any_provider = (srv.auth_cb ? true : false) ||
                                  (srv.pwd_lookup_cb ? true : false) ||
                                  (srv.token_auth_cb ? true : false);

    const Optional<StringRef> auth_opt = req.headers.get("Authorization");
    if (auth_opt.has_value() && !auth_opt->empty()) {
        const StringRef ah = trim_http_ows(*auth_opt);

        if (ascii_starts_with_ignore_case(ah, "Bearer ")) {
            const StringRef tok = trim_http_ows(ah.substr(7u));
            if (srv.token_auth_cb && !tok.empty()) {
                return srv.token_auth_cb(tok);
            }
            return AuthResult::deny();
        }

        if (ascii_starts_with_ignore_case(ah, "Basic ")) {
            ArenaTemp scratch = get_scratch();
            String user(scratch.allocator());
            String pass(scratch.allocator());
            if (!parse_basic_authorization(ah, user, pass, scratch.allocator())) {
                return AuthResult::deny();
            }
            if (srv.auth_cb) {
                AuthResult ar = srv.auth_cb(user.as_ref(), pass.as_ref());
                if (ar.granted && ar.principal.empty()) ar.principal.assign(user.as_ref());
                return ar;
            }
            if (srv.pwd_lookup_cb) {
                const DigestUserRecord rec = srv.pwd_lookup_cb(user.as_ref());
                if (rec.found && rec.password.as_ref() == pass.as_ref()) {
                    return AuthResult::allow(rec.permissions, user.as_ref(), srv.alloc);
                }
            }
            return AuthResult::deny();
        }

        if (ascii_starts_with_ignore_case(ah, "Digest ")) {
            if (!srv.cfg.enable_digest_auth || !srv.pwd_lookup_cb) {
                return AuthResult::deny();
            }
            ArenaTemp scratch = get_scratch();
            DigestClientParams params(scratch.allocator());
            if (!parse_digest_authorization(ah, params)) {
                return AuthResult::deny();
            }
            if (params.realm.as_ref() != srv.realm.as_ref()) {
                return AuthResult::deny();
            }
            // Verify URI matches request target (or path portion of absolute-URI target)
            if (params.uri.as_ref() != req.target.as_ref()) {
                String v1(scratch.allocator());
                String v2(scratch.allocator());
                if (!map_request_target_to_vpath(srv.norm_base_path.as_ref(), params.uri.as_ref(), v1) ||
                    !map_request_target_to_vpath(srv.norm_base_path.as_ref(), req.target.as_ref(), v2) ||
                    v1.as_ref() != v2.as_ref()) {
                    return AuthResult::deny();
                }
            }
            bool stale = false;
            if (!srv.verify_digest_nonce(params.nonce.as_ref(), stale)) {
                out_stale_nonce = stale;
                return AuthResult::deny();
            }
            const DigestUserRecord rec = srv.pwd_lookup_cb(params.username.as_ref());
            if (!rec.found) return AuthResult::deny();
            if (!verify_digest_authorization(params, rec.password.as_ref(), req.method.as_ref())) {
                return AuthResult::deny();
            }
            return AuthResult::allow(rec.permissions, params.username.as_ref(), srv.alloc);
        }

        return AuthResult::deny();
    }

    if (!has_any_provider) {
        return AuthResult::allow(
            srv.cfg.allow_anonymous ? srv.cfg.anonymous_permissions : PermFlags::ReadWrite,
            "anonymous",
            srv.alloc
        );
    }
    if (srv.cfg.allow_anonymous) {
        return AuthResult::allow(srv.cfg.anonymous_permissions, "anonymous", srv.alloc);
    }
    return AuthResult::deny();
}

void add_www_authenticate_challenges(const ServerImpl& srv, HttpHeaderList& hdrs, bool stale_nonce) {
    ArenaTemp scratch = get_scratch(hdrs.alloc);
    if (srv.cfg.enable_digest_auth && srv.pwd_lookup_cb) {
        const FixedString<64> nonce = srv.make_digest_nonce();
        for (u32 a = 0u; a < 2u; ++a) {
            String ch(scratch.allocator());
            ch.reserve(192u);
            ch.append("Digest realm=\"");
            ch.append(srv.realm.as_ref());
            ch.append("\", qop=\"auth\", algorithm=");
            ch.append(a == 0u ? "SHA-256" : "MD5");
            ch.append(", nonce=\"");
            ch.append(nonce.as_ref());
            ch.push_back('"');
            if (stale_nonce) {
                ch.append(", stale=true");
            }
            hdrs.add("WWW-Authenticate", ch.as_ref());
        }
    }
    if (srv.auth_cb || (!srv.cfg.enable_digest_auth && srv.pwd_lookup_cb)) {
        String bh(scratch.allocator());
        bh.append("Basic realm=\"");
        bh.append(srv.realm.as_ref());
        bh.append("\", charset=\"UTF-8\"");
        hdrs.add("WWW-Authenticate", bh.as_ref());
    }
    if (srv.token_auth_cb && hdrs.items.empty()) {
        String th(scratch.allocator());
        th.append("Bearer realm=\"");
        th.append(srv.realm.as_ref());
        th.push_back('"');
        hdrs.add("WWW-Authenticate", th.as_ref());
    }
}

[[nodiscard]] PermFlags required_perm_for_method(StringRef method, Optional<DavDepth> depth) noexcept {
    if (ascii_equals_ignore_case(method, "OPTIONS")) return PermFlags::None;
    if (ascii_equals_ignore_case(method, "GET") || ascii_equals_ignore_case(method, "HEAD")) return PermFlags::Read;
    if (ascii_equals_ignore_case(method, "PROPFIND")) {
        return (depth.has_value() && *depth == DavDepth::Zero) ? PermFlags::Read : (PermFlags::Read | PermFlags::List);
    }
    if (ascii_equals_ignore_case(method, "PUT") || ascii_equals_ignore_case(method, "PROPPATCH")) return PermFlags::Write;
    if (ascii_equals_ignore_case(method, "MKCOL")) return PermFlags::CreateDir;
    if (ascii_equals_ignore_case(method, "DELETE")) return PermFlags::Delete;
    if (ascii_equals_ignore_case(method, "COPY")) return PermFlags::Read | PermFlags::MoveCopy | PermFlags::Write;
    if (ascii_equals_ignore_case(method, "MOVE")) return PermFlags::MoveCopy | PermFlags::Delete | PermFlags::Write;
    if (ascii_equals_ignore_case(method, "LOCK") || ascii_equals_ignore_case(method, "UNLOCK")) return PermFlags::Lock;
    return PermFlags::Write;
}

void run_webdav_session(SessionSlot* slot) {
    ServerImpl& srv = *slot->server;
    net::NetStream stream{};

    if (srv.cfg.use_tls) {
        slot->initial_tcp.set_io_timeout_ms(srv.cfg.header_timeout_ms);
        slot->initial_tcp.set_cancel_flag(&srv.stopping);
        auto tls_res = net::TlsStream::upgrade_server(keel::move(slot->initial_tcp), srv.tls_ctx, srv.alloc);
        if (tls_res.is_err()) return;
        stream = net::NetStream(keel::move(tls_res.value()));
    } else {
        stream = net::NetStream(keel::move(slot->initial_tcp));
    }
    stream.set_cancel_flag(&srv.stopping);

    net::LineReader lr(8192u, srv.alloc);
    HttpRequestHead req(srv.alloc);
    Arena req_arena(16384u, srv.alloc);
    bool first_req = true;

    while (!srv.stopping.load(MemoryOrder::Acquire) && stream.is_open()) {
        req_arena.reset();
        // Apply Slowloris / idle keep-alive deadline while reading request headers
        stream.set_io_timeout_ms(first_req ? srv.cfg.header_timeout_ms : srv.cfg.keep_alive_idle_timeout_ms);
        first_req = false;

        const Result<bool> hres = read_http_request_head(stream, lr, req);
        if (hres.is_err()) {
            if (hres.error().code == ErrorCode::InvalidData) {
                keel::discard(send_simple_response(stream, 400u, false, nullptr, "Bad Request\n"));
            } else if (hres.error().code == ErrorCode::Overflow) {
                keel::discard(send_simple_response(stream, 431u, false, nullptr, "Request Header Fields Too Large\n"));
            }
            break;
        }
        if (!hres.value()) {
            break; // Clean idle EOF
        }

        stream.set_io_timeout_ms(srv.cfg.transfer_timeout_ms);

        // HTTP/1.1 requires Host header
        if (req.version_major == 1u && req.version_minor >= 1u && !req.headers.get("Host").has_value()) {
            keel::discard(send_simple_response(stream, 400u, false, nullptr, "Missing Host header\n"));
            break;
        }

        const auto spec_res = inspect_request_body(req);
        if (spec_res.is_err()) {
            const u16 code = (spec_res.error().code == ErrorCode::NotSupported) ? 501u : 400u;
            keel::discard(send_simple_response(stream, code, false, nullptr, "Invalid body framing\n"));
            break;
        }
        const HttpBodySpec body_spec = spec_res.value();
        bool keep_alive = body_spec.keep_alive;
        HttpBodyReader body_reader(stream, lr, body_spec);

        Arena& req_scratch = req_arena;
        const StringRef method = req.method.as_ref();

        // 1. OPTIONS `*` or path (always allowed for capability discovery even before auth for Windows WebClient!)
        if (ascii_equals_ignore_case(method, "OPTIONS")) {
            if (!drain_body(body_reader)) keep_alive = false;
            HttpHeaderList extra(req_scratch.allocator());
            extra.set("DAV", srv.cfg.enable_locking ? "1, 2" : "1");
            extra.set("MS-Author-Via", "DAV");
            extra.set("Accept-Ranges", "bytes");
            extra.set("Allow", srv.cfg.enable_locking
                                   ? "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK"
                                   : "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH");
            if (send_simple_response(stream, 200u, keep_alive, &extra).is_err() || !keep_alive) break;
            continue;
        }

        // 2. Authentication & permission check
        const Optional<StringRef> depth_hdr = req.headers.get("Depth");
        const Optional<DavDepth> parsed_depth = depth_hdr.has_value() ? parse_depth_header(*depth_hdr) : kNullOpt;

        bool stale_nonce = false;
        const AuthResult auth = evaluate_request_auth(srv, req, stale_nonce);
        if (!auth.granted) {
            if (!drain_body(body_reader)) keep_alive = false;
            HttpHeaderList extra(req_scratch.allocator());
            add_www_authenticate_challenges(srv, extra, stale_nonce);
            if (send_simple_response(stream, 401u, keep_alive, &extra, "Unauthorized\n").is_err() || !keep_alive) break;
            continue;
        }

        const PermFlags req_perm = required_perm_for_method(method, parsed_depth);
        if (!has_perm(auth.permissions, req_perm)) {
            // If anonymous was used and lacked write permission, prompt 401 if auth callbacks exist, else 403!
            const bool can_upgrade_auth = !req.headers.get("Authorization").has_value() &&
                                          ((srv.auth_cb ? true : false) ||
                                           (srv.pwd_lookup_cb ? true : false) ||
                                           (srv.token_auth_cb ? true : false));
            if (!drain_body(body_reader)) keep_alive = false;
            HttpHeaderList extra(req_scratch.allocator());
            if (can_upgrade_auth) {
                add_www_authenticate_challenges(srv, extra, false);
                if (send_simple_response(stream, 401u, keep_alive, &extra, "Unauthorized\n").is_err() || !keep_alive) break;
            } else {
                if (send_simple_response(stream, 403u, keep_alive, &extra, "Forbidden\n").is_err() || !keep_alive) break;
            }
            continue;
        }

        // 3. Map request-target into canonicalized VFS virtual path
        String vpath(req_scratch.allocator());
        if (!map_request_target_to_vpath(srv.norm_base_path.as_ref(), req.target.as_ref(), vpath)) {
            if (!drain_body(body_reader)) keep_alive = false;
            if (send_simple_response(stream, 404u, keep_alive, nullptr, "Not Found\n").is_err() || !keep_alive) break;
            continue;
        }

        const bool expect_continue = req.headers.has_token_ci("Expect", "100-continue");

        // Parse & evaluate RFC 4918 §10.4 `If:` preconditions and resolve `<Resource-Tag>` targets
        Array<IfClause> raw_if_clauses(req_scratch.allocator());
        bool if_syntax_ok = true;
        for (usize hi = 0u; hi < req.headers.items.size(); ++hi) {
            if (ascii_equals_ignore_case(req.headers.items[hi].name.as_ref(), "If")) {
                if (!parse_if_header(req.headers.items[hi].value.as_ref(), raw_if_clauses, req_scratch.allocator())) {
                    if_syntax_ok = false;
                    break;
                }
            }
        }
        if (!if_syntax_ok) {
            if (expect_continue) keep_alive = false;
            else if (!drain_body(body_reader)) keep_alive = false;
            if (send_simple_response(stream, 400u, keep_alive, nullptr, "Malformed If header\n").is_err() || !keep_alive) break;
            continue;
        }

        Array<ResolvedIfClause> if_clauses(req_scratch.allocator());
        if_clauses.reserve(raw_if_clauses.size());
        for (usize ci = 0u; ci < raw_if_clauses.size(); ++ci) {
            ResolvedIfClause rc(req_scratch.allocator());
            rc.clause = &raw_if_clauses[ci];
            if (!raw_if_clauses[ci].has_tag) {
                rc.vpath.assign(vpath.as_ref());
                rc.vpath_valid = true;
            } else {
                rc.vpath_valid = (resolve_destination_vpath(
                    srv, req, stream.is_tls(), raw_if_clauses[ci].resource_tag.as_ref(), rc.vpath) == 200u);
            }
            if_clauses.push_back(keel::move(rc));
        }

        if (!if_clauses.empty() && !evaluate_if_preconditions(srv, if_clauses.as_ref(), req_scratch.allocator())) {
            if (expect_continue) keep_alive = false;
            else if (!drain_body(body_reader)) keep_alive = false;
            if (send_simple_response(stream, 412u, keep_alive, nullptr, "Precondition Failed\n").is_err() || !keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // GET / HEAD
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "GET") || ascii_equals_ignore_case(method, "HEAD")) {
            const bool is_head = ascii_equals_ignore_case(method, "HEAD");
            if (!drain_body(body_reader)) keep_alive = false;

            const auto st_res = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (st_res.is_err()) {
                const u16 code = vfs_error_to_http_status(st_res.error(), 404u);
                if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }
            const DirEntry& de = st_res.value();

            HttpHeaderList rheaders(req_scratch.allocator());
            rheaders.set("Accept-Ranges", "bytes");
            if (!de.etag.empty()) rheaders.set("ETag", de.etag.as_ref());
            if (de.mtime_ns != 0) {
                const FixedString<32> lm = format_http_date(de.mtime_ns);
                rheaders.set("Last-Modified", lm.as_ref());
            }

            // Preconditions: `If-Match` & `If-None-Match`
            const Optional<StringRef> if_match = req.headers.get("If-Match");
            if (if_match.has_value() && !etag_matches_header(*if_match, de.etag.as_ref())) {
                if (send_simple_response(stream, 412u, keep_alive, &rheaders).is_err() || !keep_alive) break;
                continue;
            }
            const Optional<StringRef> if_none_match = req.headers.get("If-None-Match");
            if (if_none_match.has_value() && etag_matches_header(*if_none_match, de.etag.as_ref())) {
                if (send_simple_response(stream, 304u, keep_alive, &rheaders).is_err() || !keep_alive) break;
                continue;
            }

            if (de.is_dir()) {
                rheaders.set("Content-Type", "httpd/unix-directory");
                if (send_simple_response(stream, 200u, keep_alive, &rheaders).is_err() || !keep_alive) break;
                continue;
            }

            u64 start_off = 0u;
            u64 end_off = (de.size > 0u) ? (de.size - 1u) : 0u;
            u16 status_code = 200u;

            const Optional<StringRef> rng_hdr = req.headers.get("Range");
            if (rng_hdr.has_value()) {
                const ByteRangeStatus rs = parse_single_byte_range(*rng_hdr, de.size, start_off, end_off);
                if (rs == ByteRangeStatus::Unsatisfiable) {
                    const FixedString<48> cr = format_fixed<48>("bytes */{}", de.size);
                    rheaders.set("Content-Range", cr.as_ref());
                    if (send_simple_response(stream, 416u, keep_alive, &rheaders).is_err() || !keep_alive) break;
                    continue;
                }
                if (rs == ByteRangeStatus::Valid) {
                    status_code = 206u;
                    const FixedString<64> cr = format_fixed<64>("bytes {}-{}/{}", start_off, end_off, de.size);
                    rheaders.set("Content-Range", cr.as_ref());
                }
            }

            const u64 send_len = (de.size == 0u) ? 0u : (end_off - start_off + 1u);
            const FixedString<32> now_hdr = format_http_date(wall_clock_ns());
            rheaders.set("Date", now_hdr.as_ref());
            rheaders.set("Server", "keel-webdav/1.0");
            rheaders.set("Connection", keep_alive ? "keep-alive" : "close");
            rheaders.set("Content-Type", de.content_type.empty() ? guess_mime_type(de.name.as_ref()) : de.content_type.as_ref());
            char cl_buf[32]{};
            rheaders.set("Content-Length", format_u64_to(send_len, MutStringRef(cl_buf, sizeof(cl_buf))));

            if (write_http_response_head(stream, status_code, rheaders).is_err()) break;
            if (!is_head && send_len > 0u) {
                u64 sent = 0u;
                const Error serr = srv.vfs->read_file_stream(
                    vpath.as_ref(),
                    start_off,
                    send_len,
                    [&](ByteRef chunk) -> Error {
                        sent += as<u64>(chunk.size());
                        return stream.write_all(chunk);
                    }
                );
                if (serr.is_err() || sent != send_len) break;
            }
            if (!keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // PUT
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "PUT")) {
            if (!check_write_locks_satisfied(srv, vpath.as_ref(), false, if_clauses.as_ref())) {
                if (expect_continue) keep_alive = false;
                else if (!drain_body(body_reader)) keep_alive = false;
                if (send_simple_response(stream, 423u, keep_alive, nullptr, "Locked\n").is_err() || !keep_alive) break;
                continue;
            }

            if (srv.cfg.max_upload_bytes > 0u &&
                body_spec.mode == HttpBodyMode::FixedLength &&
                body_spec.content_length > srv.cfg.max_upload_bytes) {
                if (expect_continue) keep_alive = false;
                else if (!drain_body(body_reader)) keep_alive = false;
                if (send_simple_response(stream, 413u, keep_alive, nullptr, "Payload Too Large\n").is_err() || !keep_alive) break;
                continue;
            }

            const auto existing = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (existing.is_ok() && existing.value().is_dir()) {
                if (expect_continue) keep_alive = false;
                else if (!drain_body(body_reader)) keep_alive = false;
                if (send_simple_response(stream, 405u, keep_alive, nullptr, "Cannot PUT onto collection\n").is_err() || !keep_alive) break;
                continue;
            }

            // ETag preconditions on PUT (`If-Match` / `If-None-Match: *`)
            const StringRef cur_etag = existing.is_ok() ? existing.value().etag.as_ref() : StringRef{};
            const Optional<StringRef> if_match = req.headers.get("If-Match");
            if (if_match.has_value() && (!existing.is_ok() || !etag_matches_header(*if_match, cur_etag))) {
                if (expect_continue) keep_alive = false;
                else if (!drain_body(body_reader)) keep_alive = false;
                if (send_simple_response(stream, 412u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }
            const Optional<StringRef> if_none = req.headers.get("If-None-Match");
            if (if_none.has_value() && existing.is_ok() && etag_matches_header(*if_none, cur_etag)) {
                if (expect_continue) keep_alive = false;
                else if (!drain_body(body_reader)) keep_alive = false;
                if (send_simple_response(stream, 412u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            // RFC 4918 §9.7.1: PUT into missing parent collection MUST fail with `409 Conflict`!
            const StringRef parent_vp = path_dirname(vpath.as_ref());
            if (!parent_vp.empty() && parent_vp != "/") {
                const auto pst = srv.vfs->stat(parent_vp, req_scratch.allocator());
                if (pst.is_err() || !pst.value().is_dir()) {
                    if (expect_continue) keep_alive = false;
                    else if (!drain_body(body_reader)) keep_alive = false;
                    if (send_simple_response(stream, 409u, keep_alive, nullptr, "Parent collection missing\n").is_err() || !keep_alive) break;
                    continue;
                }
            }

            if (expect_continue) {
                if (stream.write_str("HTTP/1.1 100 Continue\r\n\r\n").is_err()) break;
            }

            bool upload_too_large = false;
            u64 uploaded = 0u;
            const Error werr = srv.vfs->write_file_stream(
                vpath.as_ref(),
                0u,
                true,
                [&](MutByteRef dst) -> Result<usize> {
                    const Result<usize> r = body_reader.read_some(dst);
                    if (r.is_err()) return r.error();
                    uploaded += as<u64>(r.value());
                    if (srv.cfg.max_upload_bytes > 0u && uploaded > srv.cfg.max_upload_bytes) {
                        upload_too_large = true;
                        return Error{ErrorCode::Overflow, 0};
                    }
                    return r.value();
                }
            );

            if (!body_reader.is_eof() && !drain_body(body_reader)) {
                keep_alive = false;
            }

            if (werr.is_err()) {
                if (upload_too_large) {
                    keel::discard(srv.vfs->remove_file(vpath.as_ref()));
                    if (send_simple_response(stream, 413u, keep_alive, nullptr, "Payload Too Large\n").is_err() || !keep_alive) break;
                } else {
                    const u16 code = vfs_error_to_http_status(werr, 409u);
                    if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                }
                continue;
            }

            HttpHeaderList rheaders(req_scratch.allocator());
            const auto after_st = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (after_st.is_ok() && !after_st.value().etag.empty()) {
                rheaders.set("ETag", after_st.value().etag.as_ref());
            }
            const u16 put_status = existing.is_ok() ? 204u : 201u;
            if (send_simple_response(stream, put_status, keep_alive, &rheaders).is_err() || !keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // MKCOL
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "MKCOL")) {
            // RFC 4918 §9.3: MKCOL with a non-empty unsupported request body MUST return `415 Unsupported Media Type`!
            if (body_spec.mode != HttpBodyMode::None) {
                Array<u8> mk_body(req_scratch.allocator());
                const Error berr = read_body_bounded(body_reader, 4096u, mk_body);
                if (berr.is_err() || !mk_body.empty()) {
                    keep_alive = false;
                    keel::discard(send_simple_response(stream, 415u, false, nullptr));
                    break;
                }
            }

            if (!check_write_locks_satisfied(srv, vpath.as_ref(), false, if_clauses.as_ref())) {
                if (send_simple_response(stream, 423u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const Error merr = srv.vfs->make_dir(vpath.as_ref());
            const u16 status = merr.is_ok() ? 201u : vfs_error_to_http_status(merr, 409u);
            if (send_simple_response(stream, status, keep_alive, nullptr).is_err() || !keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // DELETE
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "DELETE")) {
            if (!drain_body(body_reader)) keep_alive = false;

            if (!check_write_locks_satisfied(srv, vpath.as_ref(), true, if_clauses.as_ref())) {
                if (send_simple_response(stream, 423u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const auto st = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (st.is_err()) {
                const u16 code = vfs_error_to_http_status(st.error(), 404u);
                if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const Error derr = st.value().is_dir() ? srv.vfs->remove_dir(vpath.as_ref())
                                                   : srv.vfs->remove_file(vpath.as_ref());
            if (derr.is_err()) {
                const u16 code = vfs_error_to_http_status(derr, 404u);
                if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            // Purge any locks held directly on the deleted subtree
            if (srv.cfg.enable_locking) {
                LockGuard<Mutex> guard(srv.lock_mutex);
                usize li = 0u;
                while (li < srv.locks.size()) {
                    const StringRef lp = srv.locks[li].vpath.as_ref();
                    if (lp == vpath.as_ref() || is_child_vpath(vpath.as_ref(), lp)) {
                        srv.locks.swap_remove(li);
                    } else {
                        ++li;
                    }
                }
            }

            if (send_simple_response(stream, 204u, keep_alive, nullptr).is_err() || !keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // COPY / MOVE
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "COPY") || ascii_equals_ignore_case(method, "MOVE")) {
            const bool is_move = ascii_equals_ignore_case(method, "MOVE");
            if (!drain_body(body_reader)) keep_alive = false;

            const Optional<StringRef> dest_hdr = req.headers.get("Destination");
            if (!dest_hdr.has_value()) {
                if (send_simple_response(stream, 400u, keep_alive, nullptr, "Missing Destination\n").is_err() || !keep_alive) break;
                continue;
            }

            String dst_vpath(req_scratch.allocator());
            const u16 dest_rc = resolve_destination_vpath(srv, req, stream.is_tls(), *dest_hdr, dst_vpath);
            if (dest_rc != 200u) {
                if (send_simple_response(stream, dest_rc, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            if (vpath.as_ref() == dst_vpath.as_ref() || is_child_vpath(vpath.as_ref(), dst_vpath.as_ref())) {
                if (send_simple_response(stream, 403u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const StringRef ow_hdr = trim_http_ows(req.headers.get_or("Overwrite", "T"));
            bool overwrite = true;
            if (ascii_equals_ignore_case(ow_hdr, "F")) overwrite = false;
            else if (!ascii_equals_ignore_case(ow_hdr, "T")) {
                if (send_simple_response(stream, 400u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            if (is_move && !check_write_locks_satisfied(srv, vpath.as_ref(), true, if_clauses.as_ref())) {
                if (send_simple_response(stream, 423u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }
            if (!check_write_locks_satisfied(srv, dst_vpath.as_ref(), true, if_clauses.as_ref())) {
                if (send_simple_response(stream, 423u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const auto src_st = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (src_st.is_err()) {
                const u16 code = vfs_error_to_http_status(src_st.error(), 404u);
                if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const bool dst_existed = srv.vfs->stat(dst_vpath.as_ref(), req_scratch.allocator()).is_ok();
            if (dst_existed && !overwrite) {
                if (send_simple_response(stream, 412u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            Error op_err = Error::ok();
            if (is_move) {
                op_err = srv.vfs->rename(vpath.as_ref(), dst_vpath.as_ref(), overwrite);
            } else {
                const DavDepth cp_depth = parsed_depth.value_or(DavDepth::Infinity);
                op_err = srv.vfs->copy(vpath.as_ref(), dst_vpath.as_ref(), cp_depth, overwrite);
            }

            if (op_err.is_err()) {
                const u16 code = (op_err.code == ErrorCode::AlreadyExists) ? 412u : vfs_error_to_http_status(op_err, 409u);
                if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            if (is_move && srv.cfg.enable_locking) {
                // RFC 4918 §7.6: locks on the moved source DO NOT move with the resource to destination
                LockGuard<Mutex> guard(srv.lock_mutex);
                usize li = 0u;
                while (li < srv.locks.size()) {
                    const StringRef lp = srv.locks[li].vpath.as_ref();
                    if (lp == vpath.as_ref() || is_child_vpath(vpath.as_ref(), lp)) {
                        srv.locks.swap_remove(li);
                    } else {
                        ++li;
                    }
                }
            }

            const u16 status = dst_existed ? 204u : 201u;
            if (send_simple_response(stream, status, keep_alive, nullptr).is_err() || !keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // PROPFIND (O(1) chunked-streaming XML response!)
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "PROPFIND")) {
            if (depth_hdr.has_value() && !parsed_depth.has_value()) {
                if (!drain_body(body_reader)) keep_alive = false;
                if (send_simple_response(stream, 400u, keep_alive, nullptr, "Invalid Depth header\n").is_err() || !keep_alive) break;
                continue;
            }
            const DavDepth depth = parsed_depth.value_or(DavDepth::Infinity);
            if (depth == DavDepth::Infinity && !srv.cfg.allow_infinite_propfind) {
                if (!drain_body(body_reader)) keep_alive = false;
                static constexpr StringRef kFiniteErrXml =
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                    "<D:error xmlns:D=\"DAV:\"><D:propfind-finite-depth/></D:error>";
                if (send_simple_response(stream, 403u, keep_alive, nullptr, kFiniteErrXml,
                                         "application/xml; charset=\"utf-8\"").is_err() || !keep_alive) break;
                continue;
            }

            Array<u8> xml_req(req_scratch.allocator());
            const Error berr = read_body_bounded(body_reader, srv.cfg.max_xml_body_bytes, xml_req);
            if (berr.is_err()) {
                const u16 code = (berr.code == ErrorCode::Overflow) ? 413u : 400u;
                keel::discard(send_simple_response(stream, code, false, nullptr));
                break;
            }

            PropFindMode pf_mode = PropFindMode::AllProp;
            Array<PropNameKey> req_props(req_scratch.allocator());

            const StringRef xml_trimmed = trim_http_ows(
                StringRef(reinterpret_cast<const char*>(xml_req.data()), xml_req.size()));
            if (!xml_trimmed.empty()) {
                xml::ParseOptions xopts{};
                xopts.max_input_bytes = srv.cfg.max_xml_body_bytes;
                const auto doc_res = xml::parse(xml_trimmed, xopts, req_scratch.allocator());
                if (doc_res.is_err()) {
                    if (send_simple_response(stream, 400u, keep_alive, nullptr, "Malformed PROPFIND XML\n").is_err() || !keep_alive) break;
                    continue;
                }
                const xml::NodeView root = doc_res.value().root();
                if (!root.has_name_ns(kDavNamespaceUri, "propfind")) {
                    if (send_simple_response(stream, 422u, keep_alive, nullptr).is_err() || !keep_alive) break;
                    continue;
                }
                if (root.child_ns(kDavNamespaceUri, "propname").exists()) {
                    pf_mode = PropFindMode::PropName;
                } else if (root.child_ns(kDavNamespaceUri, "prop").exists()) {
                    pf_mode = PropFindMode::Named;
                    const xml::NodeView pnode = root.child_ns(kDavNamespaceUri, "prop");
                    for (const xml::NodeView ch : pnode.elements()) {
                        PropNameKey pk(req_scratch.allocator());
                        pk.ns_uri.assign(ch.namespace_uri());
                        pk.local_name.assign(ch.local_name());
                        req_props.push_back(keel::move(pk));
                    }
                } else {
                    pf_mode = PropFindMode::AllProp;
                }
            }

            const auto root_st = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (root_st.is_err()) {
                const u16 code = vfs_error_to_http_status(root_st.error(), 404u);
                if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            // Stream `207 Multi-Status` via HTTP `Transfer-Encoding: chunked` + `XmlWriter(XmlStreamSink)`!
            HttpHeaderList rheaders(req_scratch.allocator());
            const FixedString<32> now_hdr = format_http_date(wall_clock_ns());
            rheaders.set("Date", now_hdr.as_ref());
            rheaders.set("Server", "keel-webdav/1.0");
            rheaders.set("Connection", keep_alive ? "keep-alive" : "close");
            rheaders.set("Content-Type", "application/xml; charset=\"utf-8\"");
            rheaders.set("Transfer-Encoding", "chunked");

            if (write_http_response_head(stream, 207u, rheaders).is_err()) break;

            ChunkedStreamWriter chunk_writer(stream);
            xml::WriteOptions wopts = xml::WriteOptions::compact();
            wopts.write_declaration = true;
            xml::XmlWriter xw(chunk_writer.as_xml_sink(), wopts, req_scratch.allocator());
            xw.start_element_ns("D", "multistatus", kDavNamespaceUri);

            emit_propfind_tree_rec(xw, srv, vpath.as_ref(), depth, pf_mode, req_props.as_ref(), 0u);

            xw.end_element(); // D:multistatus
            if (xw.finish().is_err() || chunk_writer.finish().is_err() || !keep_alive) {
                break;
            }
            continue;
        }

        // --------------------------------------------------------------------
        // PROPPATCH (atomic dead-property XML patches + Win32LastModifiedTime)
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "PROPPATCH")) {
            Array<u8> xml_req(req_scratch.allocator());
            const Error berr = read_body_bounded(body_reader, srv.cfg.max_xml_body_bytes, xml_req);
            if (berr.is_err()) {
                const u16 code = (berr.code == ErrorCode::Overflow) ? 413u : 400u;
                keel::discard(send_simple_response(stream, code, false, nullptr));
                break;
            }

            if (!check_write_locks_satisfied(srv, vpath.as_ref(), false, if_clauses.as_ref())) {
                if (send_simple_response(stream, 423u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const auto st = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (st.is_err()) {
                const u16 code = vfs_error_to_http_status(st.error(), 404u);
                if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            const StringRef xml_str(reinterpret_cast<const char*>(xml_req.data()), xml_req.size());
            xml::ParseOptions xopts{};
            xopts.max_input_bytes = srv.cfg.max_xml_body_bytes;
            xml::XmlReader xr(xml_str, xopts, srv.alloc);

            Array<DavPropPatch> dead_patches(req_scratch.allocator());
            Array<PropNameKey> patched_names(req_scratch.allocator());
            Optional<i64> new_mtime_ns{};
            bool saw_propupdate = false;
            bool protected_prop_error = false;
            bool xml_bad = false;

            for (;;) {
                const auto ev_r = xr.next();
                if (ev_r.is_err()) {
                    xml_bad = true;
                    break;
                }
                const xml::XmlEvent& ev = ev_r.value();
                if (ev.kind == xml::EventKind::Eof) break;
                if (ev.kind != xml::EventKind::StartElement) continue;

                if (ev.depth == 0u) {
                    if (ev.namespace_uri != kDavNamespaceUri || ev.local_name != "propertyupdate") {
                        xml_bad = true;
                        break;
                    }
                    saw_propupdate = true;
                    continue;
                }

                if (ev.depth == 1u && ev.namespace_uri == kDavNamespaceUri &&
                    (ev.local_name == "set" || ev.local_name == "remove")) {
                    const bool is_remove = (ev.local_name == "remove");
                    const u32 action_depth = ev.depth;
                    for (;;) {
                        const auto ae = xr.next();
                        if (ae.is_err()) { xml_bad = true; break; }
                        if (ae.value().kind == xml::EventKind::EndElement && ae.value().depth == action_depth) break;
                        if (ae.value().kind != xml::EventKind::StartElement) continue;
                        if (ae.value().namespace_uri == kDavNamespaceUri && ae.value().local_name == "prop") {
                            const u32 pd = ae.value().depth;
                            for (;;) {
                                const auto pe = xr.next();
                                if (pe.is_err()) { xml_bad = true; break; }
                                if (pe.value().kind == xml::EventKind::EndElement && pe.value().depth == pd) break;
                                if (pe.value().kind != xml::EventKind::StartElement) continue;

                                const String p_ns = String::from(pe.value().namespace_uri, req_scratch.allocator());
                                const String p_loc = String::from(pe.value().local_name, req_scratch.allocator());
                                String p_lang(req_scratch.allocator());
                                for (usize ai = 0u; ai < pe.value().attrs.size(); ++ai) {
                                    if ((pe.value().attrs[ai].namespace_uri == xml::kXmlNamespaceUri &&
                                         pe.value().attrs[ai].local_name == "lang") ||
                                        pe.value().attrs[ai].qname == "xml:lang") {
                                        p_lang.assign(pe.value().attrs[ai].value);
                                        break;
                                    }
                                }
                                auto inner_r = xr.read_inner_xml(req_scratch.allocator());
                                if (inner_r.is_err()) { xml_bad = true; break; }

                                PropNameKey pk(req_scratch.allocator());
                                pk.ns_uri.assign(p_ns.as_ref());
                                pk.local_name.assign(p_loc.as_ref());
                                patched_names.push_back(keel::move(pk));

                                // Reject attempts to mutate protected RFC 4918 live properties (except displayname)
                                if (p_ns.as_ref() == kDavNamespaceUri && p_loc.as_ref() != "displayname") {
                                    protected_prop_error = true;
                                    continue;
                                }

                                // Windows Explorer WebClient timestamp hook!
                                if (p_ns.as_ref() == kWin32NamespaceUri && p_loc.as_ref() == "Win32LastModifiedTime") {
                                    if (!is_remove) {
                                        const DavProperty tmp_p = DavProperty::from_xml(
                                            p_ns.as_ref(), p_loc.as_ref(), inner_r.value().as_ref(),
                                            p_lang.as_ref(), req_scratch.allocator());
                                        const String plain = tmp_p.plain_text(req_scratch.allocator());
                                        const auto dt = parse_http_date_ns(plain.as_ref());
                                        if (dt.is_ok()) new_mtime_ns = dt.value();
                                        else {
                                            const auto r3 = parse_rfc3339_ns(plain.as_ref());
                                            if (r3.is_ok()) new_mtime_ns = r3.value();
                                        }
                                    }
                                    continue;
                                }

                                if (is_remove) {
                                    dead_patches.push_back(DavPropPatch::remove_prop(
                                        p_ns.as_ref(), p_loc.as_ref(), req_scratch.allocator()));
                                } else {
                                    dead_patches.push_back(DavPropPatch::set_xml(
                                        p_ns.as_ref(), p_loc.as_ref(), inner_r.value().as_ref(),
                                        p_lang.as_ref(), req_scratch.allocator()));
                                }
                            }
                            if (xml_bad) break;
                        } else {
                            if (xr.skip_element().is_err()) { xml_bad = true; break; }
                        }
                    }
                    if (xml_bad) break;
                }
            }

            if (xml_bad || !saw_propupdate) {
                if (send_simple_response(stream, 400u, keep_alive, nullptr, "Malformed PROPPATCH XML\n").is_err() || !keep_alive) break;
                continue;
            }

            u16 prop_status = 200u;
            if (protected_prop_error) {
                prop_status = 403u; // Atomic rollback per RFC 4918 §9.2
            } else {
                if (new_mtime_ns.has_value()) {
                    keel::discard(srv.vfs->set_mtime_ns(vpath.as_ref(), *new_mtime_ns));
                }
                if (!dead_patches.empty()) {
                    const Error perr = srv.vfs->patch_dead_props(vpath.as_ref(), dead_patches.as_ref());
                    if (perr.is_err()) {
                        prop_status = vfs_error_to_http_status(perr, 403u);
                    }
                }
            }

            const String href = build_dav_href(
                srv.norm_base_path.as_ref(), vpath.as_ref(), st.value().is_dir(), req_scratch.allocator());
            String resp_xml(req_scratch.allocator());
            {
                xml::WriteOptions wopts = xml::WriteOptions::compact();
                wopts.write_declaration = true;
                xml::XmlWriter w(resp_xml, wopts);
                w.start_element_ns("D", "multistatus", kDavNamespaceUri);
                w.start_element_ns("D", "response", kDavNamespaceUri);
                w.element_text_ns("D", "href", kDavNamespaceUri, href.as_ref());
                w.start_element_ns("D", "propstat", kDavNamespaceUri);
                w.start_element_ns("D", "prop", kDavNamespaceUri);
                for (usize i = 0u; i < patched_names.size(); ++i) {
                    const PropNameKey& pk = patched_names[i];
                    if (pk.ns_uri.empty()) {
                        w.start_element(pk.local_name.as_ref());
                        w.declare_ns("", "");
                        w.end_element();
                    } else if (pk.ns_uri.as_ref() == kDavNamespaceUri) {
                        w.empty_element_ns("D", pk.local_name.as_ref(), kDavNamespaceUri);
                    } else {
                        w.empty_element_ns("P", pk.local_name.as_ref(), pk.ns_uri.as_ref());
                    }
                }
                w.end_element(); // D:prop
                const FixedString<48> st_line = format_fixed<48>("HTTP/1.1 {} {}", prop_status, http_reason_phrase(prop_status));
                w.element_text_ns("D", "status", kDavNamespaceUri, st_line.as_ref());
                w.end_element(); // D:propstat
                w.end_element(); // D:response
                w.end_element(); // D:multistatus
                keel::discard(w.finish());
            }

            if (send_simple_response(stream, 207u, keep_alive, nullptr, resp_xml.as_ref(),
                                     "application/xml; charset=\"utf-8\"").is_err() || !keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // LOCK (create & refresh Class 2 locks + unmapped resource lock reservation)
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "LOCK")) {
            if (!srv.cfg.enable_locking) {
                if (!drain_body(body_reader)) keep_alive = false;
                if (send_simple_response(stream, 405u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            Array<u8> xml_req(req_scratch.allocator());
            const Error berr = read_body_bounded(body_reader, srv.cfg.max_xml_body_bytes, xml_req);
            if (berr.is_err()) {
                const u16 code = (berr.code == ErrorCode::Overflow) ? 413u : 400u;
                keel::discard(send_simple_response(stream, code, false, nullptr));
                break;
            }

            const u64 req_timeout_sec = parse_timeout_header(
                req.headers.get_or("Timeout"),
                3600ULL,
                srv.cfg.max_lock_timeout_seconds
            );

            const StringRef xml_trimmed = trim_http_ows(
                StringRef(reinterpret_cast<const char*>(xml_req.data()), xml_req.size()));

            // Empty body = RFC 4918 §9.10.2 Lock Refresh
            if (xml_trimmed.empty()) {
                if (if_clauses.empty()) {
                    if (send_simple_response(stream, 400u, keep_alive, nullptr, "Missing If token for lock refresh\n").is_err() || !keep_alive) break;
                    continue;
                }
                String refreshed_token(req_scratch.allocator());
                {
                    LockGuard<Mutex> guard(srv.lock_mutex);
                    const u64 now_ms = monotonic_ms();
                    srv.purge_expired_locks_locked(now_ms);
                    for (usize i = 0u; i < srv.locks.size(); ++i) {
                        ActiveLock& lk = srv.locks[i];
                        if (lock_covers_vpath(lk, vpath.as_ref(), false) &&
                            clauses_submit_token_for_lock(if_clauses.as_ref(), lk, vpath.as_ref(), false)) {
                            lk.timeout_seconds = req_timeout_sec;
                            lk.expires_mono_ms = (req_timeout_sec == Limits<u64>::kMax)
                                                     ? Limits<u64>::kMax
                                                     : (now_ms + req_timeout_sec * 1000ULL);
                            refreshed_token.assign(lk.token.as_ref());
                            break;
                        }
                    }
                }
                if (refreshed_token.empty()) {
                    if (send_simple_response(stream, 412u, keep_alive, nullptr, "Lock token not active\n").is_err() || !keep_alive) break;
                    continue;
                }

                String resp_xml(req_scratch.allocator());
                {
                    xml::WriteOptions wopts = xml::WriteOptions::compact();
                    wopts.write_declaration = true;
                    xml::XmlWriter w(resp_xml, wopts);
                    w.start_element_ns("D", "prop", kDavNamespaceUri);
                    write_lockdiscovery_element(w, srv, vpath.as_ref());
                    w.end_element();
                    keel::discard(w.finish());
                }
                if (send_simple_response(stream, 200u, keep_alive, nullptr, resp_xml.as_ref(),
                                         "application/xml; charset=\"utf-8\"").is_err() || !keep_alive) break;
                continue;
            }

            // New Lock creation (`<D:lockinfo>`)
            const DavDepth lk_depth = parsed_depth.value_or(DavDepth::Infinity);
            if (lk_depth == DavDepth::One) {
                // RFC 4918 §9.10.3: values other than 0 or infinity MUST NOT be used with LOCK
                if (send_simple_response(stream, 400u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            xml::ParseOptions xopts{};
            xopts.max_input_bytes = srv.cfg.max_xml_body_bytes;
            const auto doc_res = xml::parse(xml_trimmed, xopts, req_scratch.allocator());
            if (doc_res.is_err()) {
                if (send_simple_response(stream, 400u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }
            const xml::NodeView root = doc_res.value().root();
            if (!root.has_name_ns(kDavNamespaceUri, "lockinfo")) {
                if (send_simple_response(stream, 422u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }
            const LockScope scope = root.child_ns(kDavNamespaceUri, "lockscope").child_ns(kDavNamespaceUri, "shared").exists()
                                        ? LockScope::Shared
                                        : LockScope::Exclusive;
            const xml::NodeView owner_nv = root.child_ns(kDavNamespaceUri, "owner");
            const StringRef owner_str = owner_nv.child_ns(kDavNamespaceUri, "href").exists()
                                            ? owner_nv.child_ns(kDavNamespaceUri, "href").text()
                                            : owner_nv.text();

            // Check if target exists; if unmapped, RFC 4918 §7.3 creates an empty resource (`201 Created`) if parent exists!
            bool created_unmapped = false;
            const auto st = srv.vfs->stat(vpath.as_ref(), req_scratch.allocator());
            if (st.is_err()) {
                if (st.error().code != ErrorCode::NotFound) {
                    const u16 code = vfs_error_to_http_status(st.error(), 404u);
                    if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                    continue;
                }
                const StringRef parent_vp = path_dirname(vpath.as_ref());
                if (!parent_vp.empty() && parent_vp != "/") {
                    const auto pst = srv.vfs->stat(parent_vp, req_scratch.allocator());
                    if (pst.is_err() || !pst.value().is_dir()) {
                        if (send_simple_response(stream, 409u, keep_alive, nullptr, "Parent collection missing\n").is_err() || !keep_alive) break;
                        continue;
                    }
                }
                const Error cerr = srv.vfs->write_file_stream(
                    vpath.as_ref(), 0u, true, [](MutByteRef) -> Result<usize> { return usize{0u}; });
                if (cerr.is_err()) {
                    const u16 code = vfs_error_to_http_status(cerr, 409u);
                    if (send_simple_response(stream, code, keep_alive, nullptr).is_err() || !keep_alive) break;
                    continue;
                }
                created_unmapped = true;
            }

            FixedString<64> new_token{};
            bool conflict = false;
            {
                LockGuard<Mutex> guard(srv.lock_mutex);
                const u64 now_ms = monotonic_ms();
                srv.purge_expired_locks_locked(now_ms);
                const bool check_sub = (lk_depth == DavDepth::Infinity);
                for (usize i = 0u; i < srv.locks.size(); ++i) {
                    const ActiveLock& existing_lk = srv.locks[i];
                    if (!lock_covers_vpath(existing_lk, vpath.as_ref(), check_sub)) continue;
                    // Exclusive conflicts with everything; Shared conflicts with Exclusive
                    if (scope == LockScope::Exclusive || existing_lk.scope == LockScope::Exclusive) {
                        conflict = true;
                        break;
                    }
                }
                if (!conflict) {
                    new_token = generate_opaque_lock_token();
                    ActiveLock nl(srv.alloc);
                    nl.token.assign(new_token.as_ref());
                    nl.vpath.assign(vpath.as_ref());
                    nl.owner.assign(owner_str);
                    nl.principal.assign(auth.principal.as_ref());
                    nl.scope = scope;
                    nl.depth = lk_depth;
                    nl.timeout_seconds = req_timeout_sec;
                    nl.expires_mono_ms = (req_timeout_sec == Limits<u64>::kMax)
                                             ? Limits<u64>::kMax
                                             : (now_ms + req_timeout_sec * 1000ULL);
                    srv.locks.push_back(keel::move(nl));
                }
            }

            if (conflict) {
                if (created_unmapped) {
                    keel::discard(srv.vfs->remove_file(vpath.as_ref()));
                }
                if (send_simple_response(stream, 423u, keep_alive, nullptr, "Locked\n").is_err() || !keep_alive) break;
                continue;
            }

            HttpHeaderList rheaders(req_scratch.allocator());
            String lt_hdr(req_scratch.allocator());
            lt_hdr.reserve(new_token.size() + 2u);
            lt_hdr.push_back('<');
            lt_hdr.append(new_token.as_ref());
            lt_hdr.push_back('>');
            rheaders.set("Lock-Token", lt_hdr.as_ref());

            String resp_xml(req_scratch.allocator());
            {
                xml::WriteOptions wopts = xml::WriteOptions::compact();
                wopts.write_declaration = true;
                xml::XmlWriter w(resp_xml, wopts);
                w.start_element_ns("D", "prop", kDavNamespaceUri);
                write_lockdiscovery_element(w, srv, vpath.as_ref());
                w.end_element();
                keel::discard(w.finish());
            }

            const u16 lk_status = created_unmapped ? 201u : 200u;
            if (send_simple_response(stream, lk_status, keep_alive, &rheaders, resp_xml.as_ref(),
                                     "application/xml; charset=\"utf-8\"").is_err() || !keep_alive) break;
            continue;
        }

        // --------------------------------------------------------------------
        // UNLOCK
        // --------------------------------------------------------------------
        if (ascii_equals_ignore_case(method, "UNLOCK")) {
            if (!drain_body(body_reader)) keep_alive = false;
            if (!srv.cfg.enable_locking) {
                if (send_simple_response(stream, 405u, keep_alive, nullptr).is_err() || !keep_alive) break;
                continue;
            }

            StringRef lt = trim_http_ows(req.headers.get_or("Lock-Token"));
            if (lt.size() >= 2u && lt.starts_with("<") && lt.ends_with(">")) {
                lt = trim_http_ows(lt.substr(1u, lt.size() - 2u));
            }
            if (lt.empty()) {
                if (send_simple_response(stream, 400u, keep_alive, nullptr, "Missing Lock-Token header\n").is_err() || !keep_alive) break;
                continue;
            }

            bool removed = false;
            {
                LockGuard<Mutex> guard(srv.lock_mutex);
                srv.purge_expired_locks_locked(monotonic_ms());
                for (usize i = 0u; i < srv.locks.size(); ++i) {
                    if (srv.locks[i].token.as_ref() == lt &&
                        lock_covers_vpath(srv.locks[i], vpath.as_ref(), false)) {
                        srv.locks.swap_remove(i);
                        removed = true;
                        break;
                    }
                }
            }

            const u16 status = removed ? 204u : 409u;
            if (send_simple_response(stream, status, keep_alive, nullptr).is_err() || !keep_alive) break;
            continue;
        }

        // Unknown / unsupported method
        if (!drain_body(body_reader)) keep_alive = false;
        if (send_simple_response(stream, 405u, keep_alive, nullptr).is_err() || !keep_alive) break;
    }

    keel::discard(stream.close());
}

void reap_finished_slots_locked(ServerImpl& srv) noexcept {
    usize i = 0u;
    while (i < srv.slots.size()) {
        if (srv.slots[i]->finished.load(MemoryOrder::Acquire)) {
            srv.slots[i]->worker.join();
            srv.slots.swap_remove(i);
        } else {
            ++i;
        }
    }
}

void run_accept_loop(ServerImpl* srv) {
    while (!srv->stopping.load(MemoryOrder::Acquire)) {
        auto ares = srv->listener.accept(net::kInfiniteTimeoutMs, &srv->wake_pipe, &srv->stopping);
        if (ares.is_err()) {
            if (srv->stopping.load(MemoryOrder::Acquire) || ares.error().code == ErrorCode::Cancelled) {
                break;
            }
            continue;
        }

        net::TcpStream client_tcp = keel::move(ares.value());

        if (srv->active_count.load(MemoryOrder::Acquire) >= srv->cfg.max_clients) {
            if (!srv->cfg.use_tls) {
                net::NetStream reject_s(keel::move(client_tcp));
                keel::discard(send_simple_response(reject_s, 503u, false, nullptr, "Service Unavailable\n"));
            }
            continue;
        }

        UniquePtr<SessionSlot> slot_owner = make_unique_in<SessionSlot>(srv->alloc);
        SessionSlot* slot_raw = slot_owner.get();
        slot_raw->server = srv;
        slot_raw->initial_tcp = keel::move(client_tcp);

        srv->active_count.fetch_add(1u, MemoryOrder::AcqRel);
        srv->total_conns.fetch_add(1u, MemoryOrder::Relaxed);

        auto tres = Thread::spawn(
            [slot_raw]() {
                run_webdav_session(slot_raw);
                slot_raw->server->active_count.fetch_sub(1u, MemoryOrder::AcqRel);
                slot_raw->finished.store(true, MemoryOrder::Release);
            },
            "keel_dav_sess",
            srv->alloc
        );

        if (tres.is_err()) {
            srv->active_count.fetch_sub(1u, MemoryOrder::AcqRel);
            continue;
        }

        slot_raw->worker = keel::move(tres.value());
        LockGuard<Mutex> guard(srv->slots_mutex);
        reap_finished_slots_locked(*srv);
        srv->slots.push_back(keel::move(slot_owner));
    }
}

[[nodiscard]] Error init_server_impl(
    ServerImpl& impl,
    const ServerConfig& cfg,
    AuthCallback&& auth
) {
    impl.auth_cb = keel::move(auth);
    impl.cfg.bind_addr = cfg.bind_addr;
    impl.cfg.base_path.assign(cfg.base_path.as_ref());
    impl.cfg.public_base_url.assign(cfg.public_base_url.as_ref());
    impl.cfg.realm.assign(cfg.realm.as_ref());
    impl.cfg.max_clients = cfg.max_clients == 0u ? 1u : cfg.max_clients;
    impl.cfg.header_timeout_ms = cfg.header_timeout_ms;
    impl.cfg.keep_alive_idle_timeout_ms = cfg.keep_alive_idle_timeout_ms;
    impl.cfg.transfer_timeout_ms = cfg.transfer_timeout_ms;
    impl.cfg.max_xml_body_bytes = cfg.max_xml_body_bytes;
    impl.cfg.max_upload_bytes = cfg.max_upload_bytes;
    impl.cfg.max_lock_timeout_seconds = cfg.max_lock_timeout_seconds;
    impl.cfg.use_tls = cfg.use_tls;
    impl.cfg.tls = cfg.tls;
    impl.cfg.anonymous_permissions = cfg.anonymous_permissions;
    impl.cfg.allow_anonymous = cfg.allow_anonymous;
    impl.cfg.enable_locking = cfg.enable_locking;
    impl.cfg.enable_digest_auth = cfg.enable_digest_auth;
    impl.cfg.allow_infinite_propfind = cfg.allow_infinite_propfind;
    impl.cfg.trust_forwarded_headers = cfg.trust_forwarded_headers;

    impl.norm_base_path = normalize_base_path(cfg.base_path.as_ref(), impl.alloc);
    impl.realm.assign(cfg.realm.empty() ? StringRef("keel-webdav") : cfg.realm.as_ref());

    if (cfg.use_tls) {
        auto ctx_res = net::TlsServerContext::create(cfg.tls, impl.alloc);
        if (ctx_res.is_err()) return ctx_res.error();
        impl.tls_ctx = keel::move(ctx_res.value());
    }
    return Error::ok();
}

} // namespace
} // namespace detail

WebDavServer::WebDavServer(UniquePtr<detail::ServerImpl>&& impl) noexcept : m_impl(keel::move(impl)) {}
WebDavServer::~WebDavServer() noexcept { stop(); }
WebDavServer::WebDavServer(WebDavServer&& other) noexcept = default;
WebDavServer& WebDavServer::operator=(WebDavServer&& other) noexcept {
    if (this != &other) {
        stop();
        m_impl = keel::move(other.m_impl);
    }
    return *this;
}

Result<WebDavServer> WebDavServer::create(
    const ServerConfig& cfg,
    Vfs* borrowed_vfs,
    AuthCallback auth,
    Allocator* alloc
) {
    if (!borrowed_vfs) return Error{ErrorCode::InvalidArgument, 0};
    Allocator* mr = alloc ? alloc : default_allocator();
    auto impl = make_unique_in<detail::ServerImpl>(mr, mr);
    impl->vfs = borrowed_vfs;
    KEEL_TRY(detail::init_server_impl(*impl, cfg, keel::move(auth)));
    return WebDavServer(keel::move(impl));
}

Result<WebDavServer> WebDavServer::create_owned_vfs(
    const ServerConfig& cfg,
    SmallPtr<Vfs> owned_vfs,
    AuthCallback auth,
    Allocator* alloc
) {
    if (!owned_vfs) return Error{ErrorCode::InvalidArgument, 0};
    Allocator* mr = alloc ? alloc : default_allocator();
    auto impl = make_unique_in<detail::ServerImpl>(mr, mr);
    impl->owned_vfs = keel::move(owned_vfs);
    impl->vfs = impl->owned_vfs.get();
    KEEL_TRY(detail::init_server_impl(*impl, cfg, keel::move(auth)));
    return WebDavServer(keel::move(impl));
}

void WebDavServer::set_password_lookup(PasswordLookupCallback lookup) {
    if (m_impl && !m_impl->running.load(MemoryOrder::Acquire)) {
        m_impl->pwd_lookup_cb = keel::move(lookup);
    }
}

void WebDavServer::set_token_auth(TokenAuthCallback token_auth) {
    if (m_impl && !m_impl->running.load(MemoryOrder::Acquire)) {
        m_impl->token_auth_cb = keel::move(token_auth);
    }
}

Error WebDavServer::start() {
    if (!m_impl) return Error{ErrorCode::InvalidArgument, 0};
    if (m_impl->running.load(MemoryOrder::Acquire)) return Error{ErrorCode::AlreadyExists, 0};

    auto wres = net::WakePipe::create();
    if (wres.is_err()) return wres.error();
    m_impl->wake_pipe = keel::move(wres.value());

    const net::ListenOptions lopts{};
    auto lres = net::TcpListener::bind(m_impl->cfg.bind_addr, lopts);
    if (lres.is_err()) {
        m_impl->wake_pipe.close();
        return lres.error();
    }
    m_impl->listener = keel::move(lres.value());

    const auto la = m_impl->listener.local_addr();
    if (la.is_err()) {
        keel::discard(m_impl->listener.close());
        m_impl->wake_pipe.close();
        return la.error();
    }
    m_impl->bound_addr = la.value();
    m_impl->stopping.store(false, MemoryOrder::Release);
    m_impl->running.store(true, MemoryOrder::Release);

    detail::ServerImpl* raw = m_impl.get();
    auto tres = Thread::spawn(
        [raw]() { detail::run_accept_loop(raw); },
        "keel_dav_accept",
        m_impl->alloc
    );
    if (tres.is_err()) {
        m_impl->running.store(false, MemoryOrder::Release);
        keel::discard(m_impl->listener.close());
        m_impl->wake_pipe.close();
        return tres.error();
    }
    m_impl->accept_thread = keel::move(tres.value());
    return Error::ok();
}

void WebDavServer::stop() noexcept {
    if (!m_impl || !m_impl->running.load(MemoryOrder::Acquire)) return;
    m_impl->stopping.store(true, MemoryOrder::Release);
    keel::discard(m_impl->wake_pipe.notify());
    keel::discard(m_impl->listener.close());

    if (m_impl->accept_thread.joinable()) {
        m_impl->accept_thread.join();
    }

    Array<UniquePtr<detail::SessionSlot>> active_slots(m_impl->alloc);
    {
        LockGuard<Mutex> guard(m_impl->slots_mutex);
        active_slots = keel::move(m_impl->slots);
    }
    for (usize i = 0u; i < active_slots.size(); ++i) {
        if (active_slots[i]->worker.joinable()) {
            active_slots[i]->worker.join();
        }
    }
    m_impl->wake_pipe.close();
    m_impl->running.store(false, MemoryOrder::Release);
}

bool WebDavServer::is_running() const noexcept {
    return m_impl != nullptr && m_impl->running.load(MemoryOrder::Acquire);
}

net::SocketAddr WebDavServer::listen_addr() const noexcept {
    return m_impl ? m_impl->bound_addr : net::SocketAddr{};
}

u32 WebDavServer::active_clients() const noexcept {
    return m_impl ? m_impl->active_count.load(MemoryOrder::Acquire) : 0u;
}

u64 WebDavServer::total_connections() const noexcept {
    return m_impl ? m_impl->total_conns.load(MemoryOrder::Relaxed) : 0u;
}

} // namespace keel::webdav

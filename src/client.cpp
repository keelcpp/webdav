#include "keel/webdav/client.h"

#include "http_wire.h"

#include "keel/format.h"
#include "keel/fs.h"
#include "keel/number.h"
#include "keel/small_array.h"
#include "keel/time.h"
#include "keel/utf8.h"
#include "keel/xml/document.h"
#include "keel/xml/reader.h"
#include "keel/xml/writer.h"

namespace keel::webdav {

namespace detail {

struct ClientImpl {
    Allocator* alloc = nullptr;
    String host;
    u16 port = 80;
    bool use_tls = false;
    String norm_base_path;
    String username;
    String password;
    AuthScheme auth_scheme = AuthScheme::Auto;
    String user_agent;
    ClientConfig cfg;
    net::TlsClientContext tls_ctx{};
    net::NetStream stream{};
    net::LineReader lr;
    Arena op_arena;
    u16 last_status = 0;
    Optional<DigestChallenge> cached_digest{};
    u64 digest_cached_mono_ms = 0;
    u32 digest_nc = 0;
    bool basic_negotiated = false;

    explicit ClientImpl(Allocator* a) noexcept
        : alloc(a),
          host(a),
          norm_base_path(a),
          username(a),
          password(a),
          user_agent(a),
          cfg(a),
          lr(8192u, a),
          op_arena(16384u, a) {}

    void drop_connection() noexcept {
        keel::discard(stream.close());
        lr.clear();
    }

    [[nodiscard]] Error ensure_connected() {
        if (stream.is_open()) return Error::ok();
        lr.clear();

        net::TcpOptions tcp_opts{};
        tcp_opts.connect_timeout_ms = cfg.connect_timeout_ms;
        tcp_opts.io_timeout_ms = cfg.io_timeout_ms;
        tcp_opts.family = cfg.family;
        tcp_opts.cancel_flag = cfg.cancel_flag;

        auto tcp_res = net::TcpStream::connect_host(host.as_ref(), port, tcp_opts);
        if (tcp_res.is_err()) return tcp_res.error();

        if (!use_tls) {
            stream = net::NetStream(keel::move(tcp_res.value()));
            return Error::ok();
        }

        if (!tls_ctx.is_valid()) {
            auto ctx_res = net::TlsClientContext::create(cfg.tls, alloc);
            if (ctx_res.is_err()) return ctx_res.error();
            tls_ctx = keel::move(ctx_res.value());
        }

        auto tls_res = net::TlsStream::upgrade_client_ctx(
            keel::move(tcp_res.value()),
            tls_ctx,
            host.as_ref(),
            nullptr,
            alloc
        );
        if (tls_res.is_err()) return tls_res.error();
        stream = net::NetStream(keel::move(tls_res.value()));
        return Error::ok();
    }

    [[nodiscard]] String make_host_header(Allocator* mr) const {
        const u16 def_port = use_tls ? 443u : 80u;
        const bool ipv6_raw = host.as_ref().find(':') != kInvalidIndex && !host.as_ref().starts_with("[");
        String out(mr);
        out.reserve(host.size() + 12u);
        if (ipv6_raw) out.push_back('[');
        out.append(host.as_ref());
        if (ipv6_raw) out.push_back(']');
        if (port != def_port) {
            out.push_back(':');
            char pbuf[16]{};
            out.append(format_u64_to(port, MutStringRef(pbuf, sizeof(pbuf))));
        }
        return out;
    }

    [[nodiscard]] String make_origin_url(StringRef target_href, Allocator* mr) const {
        const String hh = make_host_header(mr);
        String out(mr);
        out.reserve(10u + hh.size() + target_href.size());
        out.append(use_tls ? "https://" : "http://");
        out.append(hh.as_ref());
        out.append(target_href);
        return out;
    }

    [[nodiscard]] String build_target_href(StringRef user_path, bool trailing_slash, Allocator* mr) const {
        PathBuf canon(mr);
        canonicalize_virtual_path_into("/", user_path.empty() ? StringRef("/") : user_path, canon);
        const bool want_dir_slash = trailing_slash || (canon.as_ref() == "/");
        return build_dav_href(norm_base_path.as_ref(), canon.as_ref(), want_dir_slash, mr);
    }

    void attach_auth_header(HttpHeaderList& headers, StringRef method, StringRef target_uri) {
        if (auth_scheme == AuthScheme::None) return;
        if (auth_scheme == AuthScheme::Bearer) {
            if (!password.empty()) {
                ArenaTemp scratch = get_scratch(headers.alloc);
                String hdr(scratch.allocator());
                hdr.reserve(7u + password.size());
                hdr.append("Bearer ");
                hdr.append(password.as_ref());
                headers.set("Authorization", hdr.as_ref());
            }
            return;
        }
        if (username.empty()) return;

        if (auth_scheme == AuthScheme::Basic || (auth_scheme == AuthScheme::Auto && basic_negotiated && !cached_digest.has_value())) {
            ArenaTemp scratch = get_scratch(headers.alloc);
            const String hdr = build_basic_authorization(username.as_ref(), password.as_ref(), scratch.allocator());
            headers.set("Authorization", hdr.as_ref());
            return;
        }

        if ((auth_scheme == AuthScheme::Digest || auth_scheme == AuthScheme::Auto) && cached_digest.has_value()) {
            ++digest_nc;
            ArenaTemp scratch = get_scratch(headers.alloc);
            const String hdr = build_digest_authorization(
                *cached_digest,
                username.as_ref(),
                password.as_ref(),
                method,
                target_uri,
                digest_nc,
                scratch.allocator()
            );
            headers.set("Authorization", hdr.as_ref());
        }
    }

    [[nodiscard]] bool handle_401_challenge(const HttpResponseHead& resp) {
        if (auth_scheme == AuthScheme::None || auth_scheme == AuthScheme::Bearer || username.empty()) {
            return false;
        }
        // 1. Prefer RFC 7616 Digest challenge (SHA-256 > MD5)
        auto dchal = find_digest_challenge(resp.headers, alloc);
        if (dchal.has_value()) {
            cached_digest = keel::move(dchal);
            digest_cached_mono_ms = monotonic_ms();
            digest_nc = 0u;
            basic_negotiated = false;
            return true;
        }
        // 2. Fallback to Basic when allowed (`AuthScheme::Auto` or `AuthScheme::Basic`)
        if (auth_scheme == AuthScheme::Auto) {
            for (usize i = 0u; i < resp.headers.items.size(); ++i) {
                if (!ascii_equals_ignore_case(resp.headers.items[i].name.as_ref(), "WWW-Authenticate")) continue;
                const StringRef v = trim_http_ows(resp.headers.items[i].value.as_ref());
                if (ascii_starts_with_ignore_case(v, "Basic")) {
                    if (basic_negotiated) return false; // Already tried Basic and got 401
                    basic_negotiated = true;
                    return true;
                }
            }
        }
        return false;
    }

    // Executes an HTTP request with an in-memory body (supports keep-alive reconnect, 401 Digest/Basic retry,
    // and same-origin redirects; leaves response body ready to read via `out_spec` + `stream`/`lr`).
    [[nodiscard]] DavError execute_buffered_request(
        StringRef method,
        StringRef initial_target,
        const HttpHeaderList& extra_headers,
        ByteRef body,
        HttpResponseHead& out_resp,
        HttpBodySpec& out_spec
    ) {
        ArenaTemp scratch = get_scratch(out_resp.headers.alloc);
        String cur_target = String::from(initial_target, scratch.allocator());
        bool retried_auth = false;
        u32 redirects = 0u;

        for (;;) {
            bool was_reused_conn = stream.is_open();
            const Error cerr = ensure_connected();
            if (cerr.is_err()) return DavError(cerr);

            HttpHeaderList req_hdrs(scratch.allocator());
            const String hh = make_host_header(scratch.allocator());
            req_hdrs.set("Host", hh.as_ref());
            req_hdrs.set("User-Agent", user_agent.empty() ? StringRef("keel-webdav/1.0") : user_agent.as_ref());
            req_hdrs.set("Connection", "keep-alive");

            for (usize i = 0u; i < extra_headers.items.size(); ++i) {
                req_hdrs.add(extra_headers.items[i].name.as_ref(), extra_headers.items[i].value.as_ref());
            }

            if (!body.empty() || ascii_equals_ignore_case(method, "PUT") ||
                ascii_equals_ignore_case(method, "PROPFIND") || ascii_equals_ignore_case(method, "PROPPATCH")) {
                char cl_buf[32]{};
                req_hdrs.set("Content-Length", format_u64_to(body.size(), MutStringRef(cl_buf, sizeof(cl_buf))));
            }

            attach_auth_header(req_hdrs, method, cur_target.as_ref());

            Error io_err = write_http_request_head(stream, method, cur_target.as_ref(), req_hdrs);
            if (io_err.is_ok() && !body.empty()) {
                io_err = stream.write_all(body);
            }
            if (io_err.is_ok()) {
                for (;;) {
                    io_err = read_http_response_head(stream, lr, out_resp);
                    if (io_err.is_err()) break;
                    if (out_resp.status >= 100u && out_resp.status < 200u && out_resp.status != 101u) {
                        continue; // Skip 100 Continue / 102 Processing interim responses
                    }
                    break;
                }
            }

            if (io_err.is_err()) {
                drop_connection();
                if (was_reused_conn) {
                    // Stale idle keep-alive socket closed by server; reconnect once transparently
                    continue;
                }
                return DavError(io_err);
            }

            last_status = out_resp.status;
            const auto spec_res = inspect_response_body(method, out_resp);
            if (spec_res.is_err()) {
                drop_connection();
                return DavError(spec_res.error());
            }
            const HttpBodySpec resp_spec = spec_res.value();

            // 1. Automatic 401 Digest / Basic negotiation
            if (out_resp.status == 401u && !retried_auth && handle_401_challenge(out_resp)) {
                HttpBodyReader drain_r(stream, lr, resp_spec);
                if (!resp_spec.keep_alive || !drain_body(drain_r)) {
                    drop_connection();
                }
                retried_auth = true;
                continue;
            }

            // 2. Automatic same-origin 301/302/307/308 redirect handling
            if (cfg.follow_redirects && redirects < cfg.max_redirects &&
                (out_resp.status == 301u || out_resp.status == 302u ||
                 out_resp.status == 307u || out_resp.status == 308u)) {
                const Optional<StringRef> loc_opt = out_resp.headers.get("Location");
                if (loc_opt.has_value() && !loc_opt->empty()) {
                    const StringRef loc = trim_http_ows(*loc_opt);
                    String next_target(scratch.allocator());
                    bool same_origin = false;
                    if (loc.starts_with("/")) {
                        next_target.assign(loc);
                        same_origin = true;
                    } else if (loc.starts_with("http://") || loc.starts_with("https://")) {
                        const auto ures = net::parse_uri(loc);
                        if (ures.is_ok()) {
                            const net::UriView& uv = ures.value();
                            const bool loc_tls = ascii_equals_ignore_case(uv.scheme, "https");
                            const u16 loc_port = uv.effective_port(loc_tls ? 443u : 80u);
                            if (loc_tls == use_tls && loc_port == port &&
                                ascii_equals_ignore_case(uv.host, host.as_ref())) {
                                same_origin = true;
                                next_target.assign(uv.path.empty() ? StringRef("/") : uv.path);
                                if (uv.has_query) {
                                    next_target.push_back('?');
                                    next_target.append(uv.query);
                                }
                            }
                        }
                    }
                    if (same_origin) {
                        HttpBodyReader drain_r(stream, lr, resp_spec);
                        if (!resp_spec.keep_alive || !drain_body(drain_r)) {
                            drop_connection();
                        }
                        cur_target = keel::move(next_target);
                        ++redirects;
                        continue;
                    }
                }
            }

            out_spec = resp_spec;
            return DavError::ok();
        }
    }
};

namespace {

void append_if_token_header(HttpHeaderList& hdrs, StringRef lock_token) {
    if (lock_token.empty()) return;
    ArenaTemp scratch = get_scratch(hdrs.alloc);
    String val(scratch.allocator());
    val.reserve(lock_token.size() + 6u);
    val.append("(<");
    val.append(lock_token);
    val.append(">)");
    hdrs.add("If", val.as_ref());
}

void append_tagged_if_header(HttpHeaderList& hdrs, StringRef href, StringRef lock_token) {
    if (lock_token.empty()) return;
    ArenaTemp scratch = get_scratch(hdrs.alloc);
    String val(scratch.allocator());
    val.reserve(href.size() + lock_token.size() + 10u);
    val.push_back('<');
    val.append(href);
    val.append("> (<");
    val.append(lock_token);
    val.append(">)");
    hdrs.add("If", val.as_ref());
}

[[nodiscard]] u16 parse_dav_status_line_code(StringRef status_text) noexcept {
    const StringRef s = trim_http_ows(status_text);
    const usize sp = s.find(' ');
    if (sp == kInvalidIndex) return 0u;
    const StringRef rest = trim_http_ows(s.substr(sp + 1u));
    if (rest.size() < 3u) return 0u;
    const auto pr = parse_u64(rest.substr(0u, 3u), 10);
    if (pr.is_err() || pr.value() > 999u) return 0u;
    return as<u16>(pr.value());
}

// Parses a single `<D:response>` element (reader is positioned immediately after StartElement `DAV:response` at `resp_depth`).
[[nodiscard]] Result<DirEntry, xml::XmlError> parse_response_from_reader(
    xml::XmlReader& reader,
    u32 resp_depth,
    StringRef norm_base_path,
    Allocator* out_alloc
) {
    Allocator* mr = out_alloc ? out_alloc : default_allocator();
    DirEntry entry(mr);
    String raw_href(mr);

    for (;;) {
        const auto ev_r = reader.next();
        if (ev_r.is_err()) return ev_r.error();
        const xml::XmlEvent& ev = ev_r.value();
        if (ev.kind == xml::EventKind::Eof) {
            return xml::XmlError(xml::XmlErrorCode::UnexpectedEof);
        }
        if (ev.kind == xml::EventKind::EndElement && ev.depth == resp_depth) {
            break;
        }
        if (ev.kind != xml::EventKind::StartElement) continue;

        if (ev.namespace_uri == kDavNamespaceUri && ev.local_name == "href") {
            const u32 hd = ev.depth;
            for (;;) {
                const auto he = reader.next();
                if (he.is_err()) return he.error();
                if (he.value().kind == xml::EventKind::Text || he.value().kind == xml::EventKind::CData) {
                    raw_href.append(he.value().text);
                } else if (he.value().kind == xml::EventKind::EndElement && he.value().depth == hd) {
                    break;
                } else if (he.value().kind == xml::EventKind::Eof) {
                    return xml::XmlError(xml::XmlErrorCode::UnexpectedEof);
                }
            }
            continue;
        }

        if (ev.namespace_uri == kDavNamespaceUri && ev.local_name == "propstat") {
            const u32 psd = ev.depth;
            u16 ps_status = 200u;
            EntryKind ps_kind = entry.kind;
            u64 ps_size = entry.size;
            i64 ps_mtime = entry.mtime_ns;
            i64 ps_ctime = entry.ctime_ns;
            String ps_etag(mr);
            String ps_ctype(mr);
            String ps_display_name(mr);
            bool has_ps_display_name = false;
            Array<DavProperty> ps_dead(mr);

            for (;;) {
                const auto pe = reader.next();
                if (pe.is_err()) return pe.error();
                const xml::XmlEvent& pev = pe.value();
                if (pev.kind == xml::EventKind::Eof) {
                    return xml::XmlError(xml::XmlErrorCode::UnexpectedEof);
                }
                if (pev.kind == xml::EventKind::EndElement && pev.depth == psd) {
                    break;
                }
                if (pev.kind != xml::EventKind::StartElement) continue;

                if (pev.namespace_uri == kDavNamespaceUri && pev.local_name == "status") {
                    const u32 sd = pev.depth;
                    String st_txt(mr);
                    for (;;) {
                        const auto se = reader.next();
                        if (se.is_err()) return se.error();
                        if (se.value().kind == xml::EventKind::Text) st_txt.append(se.value().text);
                        else if (se.value().kind == xml::EventKind::EndElement && se.value().depth == sd) break;
                        else if (se.value().kind == xml::EventKind::Eof) return xml::XmlError(xml::XmlErrorCode::UnexpectedEof);
                    }
                    const u16 code = parse_dav_status_line_code(st_txt.as_ref());
                    if (code != 0u) ps_status = code;
                    continue;
                }

                if (pev.namespace_uri == kDavNamespaceUri && pev.local_name == "prop") {
                    const u32 prop_d = pev.depth;
                    for (;;) {
                        const auto ce = reader.next();
                        if (ce.is_err()) return ce.error();
                        const xml::XmlEvent& cev = ce.value();
                        if (cev.kind == xml::EventKind::Eof) return xml::XmlError(xml::XmlErrorCode::UnexpectedEof);
                        if (cev.kind == xml::EventKind::EndElement && cev.depth == prop_d) break;
                        if (cev.kind != xml::EventKind::StartElement) continue;

                        const String p_ns = String::from(cev.namespace_uri, mr);
                        const String p_loc = String::from(cev.local_name, mr);
                        String p_lang(mr);
                        for (usize ai = 0u; ai < cev.attrs.size(); ++ai) {
                            if ((cev.attrs[ai].namespace_uri == xml::kXmlNamespaceUri && cev.attrs[ai].local_name == "lang") ||
                                cev.attrs[ai].qname == "xml:lang") {
                                p_lang.assign(cev.attrs[ai].value);
                                break;
                            }
                        }

                        if (p_ns.as_ref() == kDavNamespaceUri) {
                            if (p_loc.as_ref() == "resourcetype") {
                                const u32 rtd = cev.depth;
                                for (;;) {
                                    const auto re = reader.next();
                                    if (re.is_err()) return re.error();
                                    if (re.value().kind == xml::EventKind::StartElement &&
                                        re.value().namespace_uri == kDavNamespaceUri &&
                                        re.value().local_name == "collection") {
                                        ps_kind = EntryKind::Directory;
                                    } else if (re.value().kind == xml::EventKind::EndElement && re.value().depth == rtd) {
                                        break;
                                    } else if (re.value().kind == xml::EventKind::Eof) {
                                        return xml::XmlError(xml::XmlErrorCode::UnexpectedEof);
                                    }
                                }
                                continue;
                            }

                            auto inner_res = reader.read_inner_xml(mr);
                            if (inner_res.is_err()) return inner_res.error();
                            const DavProperty tmp_p = DavProperty::from_xml(
                                p_ns.as_ref(), p_loc.as_ref(), inner_res.value().as_ref(), p_lang.as_ref(), mr);
                            const String plain = tmp_p.plain_text(mr);
                            const StringRef pv = trim_http_ows(plain.as_ref());

                            if (p_loc.as_ref() == "getcontentlength") {
                                const auto sz_r = parse_u64(pv, 10);
                                if (sz_r.is_ok()) ps_size = sz_r.value();
                            } else if (p_loc.as_ref() == "getlastmodified") {
                                const auto dt_r = parse_http_date_ns(pv);
                                if (dt_r.is_ok()) ps_mtime = dt_r.value();
                            } else if (p_loc.as_ref() == "creationdate") {
                                const auto cd_r = parse_rfc3339_ns(pv);
                                if (cd_r.is_ok()) ps_ctime = cd_r.value();
                            } else if (p_loc.as_ref() == "getetag") {
                                ps_etag.assign(pv);
                            } else if (p_loc.as_ref() == "getcontenttype") {
                                ps_ctype.assign(pv);
                            } else if (p_loc.as_ref() == "displayname") {
                                ps_display_name.assign(plain.as_ref());
                                has_ps_display_name = true;
                            }
                            continue;
                        }

                        auto inner_res = reader.read_inner_xml(mr);
                        if (inner_res.is_err()) return inner_res.error();

                        if (p_ns.as_ref() == kWin32NamespaceUri && p_loc.as_ref() == "Win32LastModifiedTime") {
                            const DavProperty tmp_p = DavProperty::from_xml(
                                p_ns.as_ref(), p_loc.as_ref(), inner_res.value().as_ref(), p_lang.as_ref(), mr);
                            const String plain = tmp_p.plain_text(mr);
                            const auto dt_r = parse_http_date_ns(plain.as_ref());
                            if (dt_r.is_ok() && ps_mtime == 0) {
                                ps_mtime = dt_r.value();
                            }
                            continue;
                        }

                        ps_dead.push_back(DavProperty::from_xml(
                            p_ns.as_ref(), p_loc.as_ref(), inner_res.value().as_ref(), p_lang.as_ref(), mr));
                    }
                    continue;
                }

                const auto sk = reader.skip_element();
                if (sk.is_err()) return sk.error();
            }

            if (ps_status >= 200u && ps_status < 300u) {
                entry.kind = ps_kind;
                entry.size = (ps_kind == EntryKind::Directory) ? 0u : ps_size;
                if (ps_mtime != 0) entry.mtime_ns = ps_mtime;
                if (ps_ctime != 0) entry.ctime_ns = ps_ctime;
                if (!ps_etag.empty()) entry.etag = keel::move(ps_etag);
                if (!ps_ctype.empty()) entry.content_type = keel::move(ps_ctype);
                if (has_ps_display_name) entry.display_name = keel::move(ps_display_name);
                for (usize di = 0u; di < ps_dead.size(); ++di) {
                    entry.dead_props.push_back(keel::move(ps_dead[di]));
                }
            }
            continue;
        }

        const auto sk = reader.skip_element();
        if (sk.is_err()) return sk.error();
    }

    const StringRef href_trimmed = trim_http_ows(raw_href.as_ref());
    if (href_trimmed.ends_with("/")) {
        entry.kind = EntryKind::Directory;
        entry.size = 0u;
    }

    String mapped_vpath(mr);
    if (map_request_target_to_vpath(norm_base_path, href_trimmed, mapped_vpath)) {
        entry.href = keel::move(mapped_vpath);
    } else {
        auto dec = net::percent_decode(href_trimmed, mr);
        entry.href = dec.is_ok() ? keel::move(dec.value()) : String::from(href_trimmed, mr);
    }

    StringRef hview = entry.href.as_ref();
    while (hview.size() > 1u && hview.ends_with("/")) {
        hview = hview.substr(0u, hview.size() - 1u);
    }
    entry.name.assign(hview == "/" ? StringRef("/") : path_basename(hview));
    if (entry.display_name.empty() && entry.name.as_ref() != "/") {
        entry.display_name.assign(entry.name.as_ref());
    }
    return entry;
}

[[nodiscard]] DavResult<DavLockInfo> parse_lock_discovery_xml(
    ByteRef xml_bytes,
    StringRef header_lock_token,
    Allocator* out_alloc
) {
    Allocator* mr = out_alloc ? out_alloc : default_allocator();
    const StringRef xml_str(reinterpret_cast<const char*>(xml_bytes.data()), xml_bytes.size());
    const auto doc_res = xml::parse(xml_str, xml::ParseOptions{}, mr);
    if (doc_res.is_err()) {
        return DavError(doc_res.error().to_error());
    }

    const xml::NodeView root = doc_res.value().root();
    xml::NodeView lockdisc = root;
    if (!lockdisc.has_name_ns(kDavNamespaceUri, "lockdiscovery")) {
        lockdisc = root.child_ns(kDavNamespaceUri, "lockdiscovery");
    }

    StringRef wanted_tok = trim_http_ows(header_lock_token);
    if (wanted_tok.size() >= 2u && wanted_tok.starts_with("<") && wanted_tok.ends_with(">")) {
        wanted_tok = trim_http_ows(wanted_tok.substr(1u, wanted_tok.size() - 2u));
    }

    xml::NodeView active{};
    if (!wanted_tok.empty()) {
        for (const xml::NodeView cand : lockdisc.elements_ns(kDavNamespaceUri, "activelock")) {
            const StringRef ctok = trim_http_ows(
                cand.child_ns(kDavNamespaceUri, "locktoken").child_ns(kDavNamespaceUri, "href").text());
            if (ctok == wanted_tok) {
                active = cand;
                break;
            }
        }
    }
    if (!active.exists()) {
        active = lockdisc.child_ns(kDavNamespaceUri, "activelock");
    }
    if (!active.exists()) {
        return DavError(Error{ErrorCode::InvalidData, 0});
    }

    DavLockInfo info(mr);
    if (active.child_ns(kDavNamespaceUri, "lockscope").child_ns(kDavNamespaceUri, "shared").exists()) {
        info.scope = LockScope::Shared;
    } else {
        info.scope = LockScope::Exclusive;
    }

    const StringRef depth_s = trim_http_ows(active.child_ns(kDavNamespaceUri, "depth").text());
    if (depth_s == "0") info.depth = DavDepth::Zero;
    else if (depth_s == "1") info.depth = DavDepth::One;
    else info.depth = DavDepth::Infinity;

    const xml::NodeView owner_nv = active.child_ns(kDavNamespaceUri, "owner");
    if (owner_nv.exists()) {
        const xml::NodeView ohref = owner_nv.child_ns(kDavNamespaceUri, "href");
        info.owner.assign(ohref.exists() ? ohref.text() : owner_nv.text());
    }

    const StringRef to_s = trim_http_ows(active.child_ns(kDavNamespaceUri, "timeout").text());
    if (ascii_equals_ignore_case(to_s, "Infinite")) {
        info.timeout_seconds = Limits<u64>::kMax;
    } else if (ascii_starts_with_ignore_case(to_s, "Second-")) {
        const auto pr = parse_u64(to_s.substr(7u), 10);
        if (pr.is_ok()) info.timeout_seconds = pr.value();
    }

    const StringRef xml_tok = trim_http_ows(
        active.child_ns(kDavNamespaceUri, "locktoken").child_ns(kDavNamespaceUri, "href").text());
    if (!wanted_tok.empty()) {
        info.token.assign(wanted_tok);
    } else if (!xml_tok.empty()) {
        info.token.assign(xml_tok);
    }

    const StringRef rhref = trim_http_ows(
        active.child_ns(kDavNamespaceUri, "lockroot").child_ns(kDavNamespaceUri, "href").text());
    info.root_href.assign(rhref);
    return info;
}

} // namespace
} // namespace detail

WebDavClient::WebDavClient(UniquePtr<detail::ClientImpl>&& impl) noexcept : m_impl(keel::move(impl)) {}
WebDavClient::~WebDavClient() noexcept { close(); }
WebDavClient::WebDavClient(WebDavClient&& other) noexcept = default;
WebDavClient& WebDavClient::operator=(WebDavClient&& other) noexcept = default;

DavResult<WebDavClient> WebDavClient::connect(
    StringRef host,
    u16 port,
    const ClientConfig& cfg,
    Allocator* alloc
) {
    if (host.empty()) return DavError(Error{ErrorCode::InvalidArgument, 0});
    Allocator* mr = alloc ? alloc : default_allocator();
    auto impl = make_unique_in<detail::ClientImpl>(mr, mr);
    impl->host.assign(host);
    impl->use_tls = cfg.use_tls;
    impl->port = (port != 0u) ? port : (cfg.use_tls ? 443u : 80u);
    impl->norm_base_path = detail::normalize_base_path(cfg.base_path.as_ref(), mr);
    impl->username.assign(cfg.username.as_ref());
    impl->password.assign(cfg.password.as_ref());
    impl->auth_scheme = cfg.auth_scheme;
    impl->user_agent.assign(cfg.user_agent.as_ref());
    impl->cfg.use_tls = cfg.use_tls;
    impl->cfg.family = cfg.family;
    impl->cfg.tls = cfg.tls;
    impl->cfg.auth_scheme = cfg.auth_scheme;
    impl->cfg.connect_timeout_ms = cfg.connect_timeout_ms;
    impl->cfg.io_timeout_ms = cfg.io_timeout_ms;
    impl->cfg.max_xml_response_bytes = cfg.max_xml_response_bytes;
    impl->cfg.max_redirects = cfg.max_redirects;
    impl->cfg.follow_redirects = cfg.follow_redirects;
    impl->cfg.cancel_flag = cfg.cancel_flag;

    const Error cerr = impl->ensure_connected();
    if (cerr.is_err()) return DavError(cerr);
    return WebDavClient(keel::move(impl));
}

DavResult<WebDavClient> WebDavClient::connect_url(
    StringRef url,
    const ClientConfig& base_cfg,
    Allocator* alloc
) {
    const auto ures = net::parse_uri(url);
    if (ures.is_err()) return DavError(Error{ErrorCode::InvalidArgument, 0});
    const net::UriView& uv = ures.value();

    bool tls = false;
    if (ascii_equals_ignore_case(uv.scheme, "https") || ascii_equals_ignore_case(uv.scheme, "davs")) {
        tls = true;
    } else if (ascii_equals_ignore_case(uv.scheme, "http") || ascii_equals_ignore_case(uv.scheme, "dav")) {
        tls = false;
    } else {
        return DavError(Error{ErrorCode::InvalidArgument, 0});
    }
    if (uv.host.empty()) return DavError(Error{ErrorCode::InvalidArgument, 0});

    Allocator* mr = alloc ? alloc : default_allocator();
    ClientConfig cfg(mr);
    cfg.use_tls = tls;
    cfg.family = base_cfg.family;
    cfg.tls = base_cfg.tls;
    cfg.auth_scheme = base_cfg.auth_scheme;
    cfg.username.assign(base_cfg.username.as_ref());
    cfg.password.assign(base_cfg.password.as_ref());
    cfg.user_agent.assign(base_cfg.user_agent.as_ref());
    cfg.connect_timeout_ms = base_cfg.connect_timeout_ms;
    cfg.io_timeout_ms = base_cfg.io_timeout_ms;
    cfg.max_xml_response_bytes = base_cfg.max_xml_response_bytes;
    cfg.max_redirects = base_cfg.max_redirects;
    cfg.follow_redirects = base_cfg.follow_redirects;
    cfg.cancel_flag = base_cfg.cancel_flag;

    if (uv.has_userinfo) {
        auto du = net::percent_decode(uv.username, mr);
        if (du.is_err()) return DavError(du.error());
        cfg.username = keel::move(du.value());
        if (uv.has_password) {
            auto dp = net::percent_decode(uv.password, mr);
            if (dp.is_err()) return DavError(dp.error());
            cfg.password = keel::move(dp.value());
        }
    }

    if (!uv.path.empty()) {
        auto dp = net::percent_decode(uv.path, mr);
        if (dp.is_err()) return DavError(dp.error());
        cfg.base_path = keel::move(dp.value());
    } else {
        cfg.base_path.assign(base_cfg.base_path.empty() ? StringRef("/") : base_cfg.base_path.as_ref());
    }

    const u16 eff_port = uv.port.has_value() ? *uv.port : (tls ? 443u : 80u);
    return connect(uv.host, eff_port, cfg, mr);
}

bool WebDavClient::is_open() const noexcept {
    return m_impl != nullptr && m_impl->stream.is_open();
}

bool WebDavClient::is_tls() const noexcept {
    return m_impl != nullptr && m_impl->use_tls;
}

u16 WebDavClient::last_http_status() const noexcept {
    return m_impl ? m_impl->last_status : 0u;
}

StringRef WebDavClient::base_path() const noexcept {
    return m_impl ? m_impl->norm_base_path.as_ref() : StringRef{};
}

void WebDavClient::set_credentials(StringRef user, StringRef password, AuthScheme scheme) {
    if (!m_impl) return;
    m_impl->username.assign(user);
    m_impl->password.assign(password);
    m_impl->auth_scheme = scheme;
    m_impl->cached_digest.reset();
    m_impl->digest_cached_mono_ms = 0u;
    m_impl->digest_nc = 0u;
    m_impl->basic_negotiated = false;
}

void WebDavClient::set_bearer_token(StringRef token) {
    if (!m_impl) return;
    m_impl->username.clear();
    m_impl->password.assign(token);
    m_impl->auth_scheme = AuthScheme::Bearer;
    m_impl->cached_digest.reset();
    m_impl->digest_cached_mono_ms = 0u;
    m_impl->digest_nc = 0u;
    m_impl->basic_negotiated = false;
}

void WebDavClient::close() noexcept {
    if (m_impl) {
        m_impl->drop_connection();
    }
}

DavResult<ServerCapabilities> WebDavClient::probe_options(StringRef path) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();
    const String target = m_impl->build_target_href(path, false, oa);
    detail::HttpHeaderList extra(oa);
    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};

    const DavError req_err = m_impl->execute_buffered_request("OPTIONS", target.as_ref(), extra, ByteRef{}, resp, spec);
    if (req_err.is_err()) return req_err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (!spec.keep_alive || !detail::drain_body(br)) {
        m_impl->drop_connection();
    }

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }

    ServerCapabilities caps{};
    caps.dav_class_1        = resp.headers.has_token_ci("DAV", "1");
    caps.dav_class_2        = resp.headers.has_token_ci("DAV", "2");
    caps.dav_class_3        = resp.headers.has_token_ci("DAV", "3");
    caps.allow_propfind     = resp.headers.has_token_ci("Allow", "PROPFIND");
    caps.allow_proppatch    = resp.headers.has_token_ci("Allow", "PROPPATCH");
    caps.allow_mkcol        = resp.headers.has_token_ci("Allow", "MKCOL");
    caps.allow_copy         = resp.headers.has_token_ci("Allow", "COPY");
    caps.allow_move         = resp.headers.has_token_ci("Allow", "MOVE");
    caps.allow_lock         = resp.headers.has_token_ci("Allow", "LOCK");
    caps.allow_unlock       = resp.headers.has_token_ci("Allow", "UNLOCK");
    caps.accept_byte_ranges = resp.headers.has_token_ci("Accept-Ranges", "bytes");
    caps.ms_author_via_dav  = resp.headers.has_token_ci("MS-Author-Via", "DAV");
    return caps;
}

DavResult<bool> WebDavClient::exists(StringRef path) {
    ArenaTemp scratch = get_scratch();
    const auto st = stat_entry(path, scratch.allocator());
    if (st.is_ok()) return true;
    if (st.error().http_status == 404u || st.error().http_status == 410u) return false;
    return st.error();
}

DavResult<DirEntry> WebDavClient::stat_entry(StringRef path, Allocator* alloc) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    Allocator* mr = alloc ? alloc : default_allocator();
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();

    static constexpr StringRef kAllPropXml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>";

    const String target = m_impl->build_target_href(path, false, oa);
    detail::HttpHeaderList extra(oa);
    extra.set("Depth", "0");
    extra.set("Content-Type", "application/xml; charset=\"utf-8\"");

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError req_err = m_impl->execute_buffered_request(
        "PROPFIND",
        target.as_ref(),
        extra,
        ByteRef(reinterpret_cast<const u8*>(kAllPropXml.data()), kAllPropXml.size()),
        resp,
        spec
    );
    if (req_err.is_err()) return req_err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (resp.status != 207u && (resp.status < 200u || resp.status >= 300u)) {
        if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();
        return DavError::from_http_status(resp.status);
    }

    auto pull_fn = [&](MutByteRef dst) -> Result<usize> {
        return br.read_some(dst);
    };
    xml::ParseOptions xopts{};
    xopts.max_input_bytes = m_impl->cfg.max_xml_response_bytes;
    xml::XmlReader xreader{xml::XmlReadSource{pull_fn}, xopts, m_impl->alloc};

    Optional<DirEntry> first_entry{};
    for (;;) {
        const auto ev_r = xreader.next();
        if (ev_r.is_err()) {
            m_impl->drop_connection();
            return DavError(ev_r.error().to_error());
        }
        const xml::XmlEvent& ev = ev_r.value();
        if (ev.kind == xml::EventKind::Eof) break;
        if (ev.kind == xml::EventKind::StartElement &&
            ev.namespace_uri == kDavNamespaceUri && ev.local_name == "response") {
            if (!first_entry.has_value()) {
                auto er = detail::parse_response_from_reader(
                    xreader, ev.depth, m_impl->norm_base_path.as_ref(), mr);
                if (er.is_err()) {
                    m_impl->drop_connection();
                    return DavError(er.error().to_error());
                }
                first_entry = keel::move(er.value());
            } else {
                if (xreader.skip_element().is_err()) {
                    m_impl->drop_connection();
                    return DavError(Error{ErrorCode::InvalidData, 0});
                }
            }
        }
    }

    if (!spec.keep_alive || !detail::drain_body(br)) {
        m_impl->drop_connection();
    }
    if (!first_entry.has_value()) {
        return DavError(Error{ErrorCode::InvalidData, 0});
    }
    return keel::move(*first_entry);
}

DavResult<> WebDavClient::list_dir_stream(
    StringRef path,
    FunctionRef<bool(const DirEntry&)> cb,
    Allocator* alloc
) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    Allocator* item_alloc = alloc ? alloc : default_allocator();
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();

    static constexpr StringRef kAllPropXml =
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        "<D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>";

    PathBuf req_canon(oa);
    canonicalize_virtual_path_into("/", path.empty() ? StringRef("/") : path, req_canon);

    const String target = m_impl->build_target_href(req_canon.as_ref(), true, oa);
    detail::HttpHeaderList extra(oa);
    extra.set("Depth", "1");
    extra.set("Content-Type", "application/xml; charset=\"utf-8\"");

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError req_err = m_impl->execute_buffered_request(
        "PROPFIND",
        target.as_ref(),
        extra,
        ByteRef(reinterpret_cast<const u8*>(kAllPropXml.data()), kAllPropXml.size()),
        resp,
        spec
    );
    if (req_err.is_err()) return req_err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (resp.status != 207u && (resp.status < 200u || resp.status >= 300u)) {
        if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();
        return DavError::from_http_status(resp.status);
    }

    auto pull_fn = [&](MutByteRef dst) -> Result<usize> {
        return br.read_some(dst);
    };
    xml::ParseOptions xopts{};
    xopts.max_input_bytes = m_impl->cfg.max_xml_response_bytes;
    xml::XmlReader xreader{xml::XmlReadSource{pull_fn}, xopts, m_impl->alloc};

    bool stopped_early = false;
    for (;;) {
        const auto ev_r = xreader.next();
        if (ev_r.is_err()) {
            m_impl->drop_connection();
            return DavError(ev_r.error().to_error());
        }
        const xml::XmlEvent& ev = ev_r.value();
        if (ev.kind == xml::EventKind::Eof) break;
        if (ev.kind == xml::EventKind::StartElement &&
            ev.namespace_uri == kDavNamespaceUri && ev.local_name == "response") {
            auto er = detail::parse_response_from_reader(
                xreader, ev.depth, m_impl->norm_base_path.as_ref(), item_alloc);
            if (er.is_err()) {
                m_impl->drop_connection();
                return DavError(er.error().to_error());
            }

            // Skip the collection's own self-entry (`Depth: 1` includes both the directory itself and its children)
            PathBuf entry_canon(oa);
            canonicalize_virtual_path_into("/", er.value().href.as_ref(), entry_canon);
            if (entry_canon.as_ref() == req_canon.as_ref()) {
                continue;
            }
            if (!cb(er.value())) {
                stopped_early = true;
                break;
            }
        }
    }

    if (stopped_early || !spec.keep_alive || !detail::drain_body(br)) {
        m_impl->drop_connection();
    }
    return {};
}

DavResult<Array<DirEntry>> WebDavClient::list_dir(StringRef path, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    Array<DirEntry> out(mr);
    const DavResult<> r = list_dir_stream(
        path,
        [&](const DirEntry& de) -> bool {
            out.push_back(de.clone(mr));
            return true;
        },
        mr
    );
    if (r.is_err()) return r.error();
    return out;
}

DavResult<> WebDavClient::mkdir(StringRef path, StringRef lock_token) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();
    const String target = m_impl->build_target_href(path, true, oa);
    detail::HttpHeaderList extra(oa);
    detail::append_if_token_header(extra, lock_token);

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request("MKCOL", target.as_ref(), extra, ByteRef{}, resp, spec);
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }
    return {};
}

DavResult<> WebDavClient::mkdir_all(StringRef path, StringRef lock_token) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    PathBuf canon;
    canonicalize_virtual_path_into("/", path, canon);
    if (canon.as_ref() == "/") return {};

    const StringRef cp = canon.as_ref();
    usize pos = 1u;
    while (pos <= cp.size()) {
        const usize slash = cp.find('/', pos);
        const StringRef prefix = (slash == kInvalidIndex) ? cp : cp.substr(0u, slash);
        const auto ex = exists(prefix);
        if (ex.is_err()) return ex.error();
        if (!ex.value()) {
            const auto mk = mkdir(prefix, lock_token);
            if (mk.is_err() && mk.error().http_status != 405u) {
                return mk.error();
            }
        }
        if (slash == kInvalidIndex) break;
        pos = slash + 1u;
    }
    return {};
}

DavResult<> WebDavClient::remove(StringRef path, StringRef lock_token) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();
    const String target = m_impl->build_target_href(path, false, oa);
    detail::HttpHeaderList extra(oa);
    detail::append_if_token_header(extra, lock_token);

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request("DELETE", target.as_ref(), extra, ByteRef{}, resp, spec);
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }
    return {};
}

DavResult<> WebDavClient::copy(
    StringRef from_path,
    StringRef to_path,
    bool overwrite,
    DavDepth depth,
    StringRef dst_lock_token
) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();
    const String src_href = m_impl->build_target_href(from_path, false, oa);
    const String dst_href = m_impl->build_target_href(to_path, false, oa);
    const String dst_url = m_impl->make_origin_url(dst_href.as_ref(), oa);

    detail::HttpHeaderList extra(oa);
    extra.set("Destination", dst_url.as_ref());
    extra.set("Overwrite", overwrite ? "T" : "F");
    extra.set("Depth", depth == DavDepth::Zero ? "0" : "infinity");
    detail::append_tagged_if_header(extra, dst_url.as_ref(), dst_lock_token);

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request("COPY", src_href.as_ref(), extra, ByteRef{}, resp, spec);
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }
    return {};
}

DavResult<> WebDavClient::move(
    StringRef from_path,
    StringRef to_path,
    bool overwrite,
    StringRef src_lock_token,
    StringRef dst_lock_token
) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();
    const String src_href = m_impl->build_target_href(from_path, false, oa);
    const String dst_href = m_impl->build_target_href(to_path, false, oa);
    const String src_url = m_impl->make_origin_url(src_href.as_ref(), oa);
    const String dst_url = m_impl->make_origin_url(dst_href.as_ref(), oa);

    detail::HttpHeaderList extra(oa);
    extra.set("Destination", dst_url.as_ref());
    extra.set("Overwrite", overwrite ? "T" : "F");
    if (!src_lock_token.empty() || !dst_lock_token.empty()) {
        String if_val(oa);
        if (!src_lock_token.empty()) {
            if_val.push_back('<');
            if_val.append(src_url.as_ref());
            if_val.append("> (<");
            if_val.append(src_lock_token);
            if_val.append(">)");
        }
        if (!dst_lock_token.empty()) {
            if (!if_val.empty()) if_val.push_back(' ');
            if_val.push_back('<');
            if_val.append(dst_url.as_ref());
            if_val.append("> (<");
            if_val.append(dst_lock_token);
            if_val.append(">)");
        }
        extra.set("If", if_val.as_ref());
    }

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request("MOVE", src_href.as_ref(), extra, ByteRef{}, resp, spec);
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }
    return {};
}

DavResult<Array<DavProperty>> WebDavClient::get_props(StringRef path, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    auto st = stat_entry(path, mr);
    if (st.is_err()) return st.error();
    return keel::move(st.value().dead_props);
}

DavResult<> WebDavClient::patch_props(StringRef path, ArrayRef<DavPropPatch> patches, StringRef lock_token) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    if (patches.empty()) return {};

    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();
    String xml_body(oa);
    {
        xml::XmlWriter w(xml_body, xml::WriteOptions::compact());
        w.write_declaration();
        w.start_element_ns("D", "propertyupdate", kDavNamespaceUri);
        for (usize i = 0u; i < patches.size(); ++i) {
            const DavPropPatch& p = patches[i];
            w.start_element_ns("D", p.remove ? "remove" : "set", kDavNamespaceUri);
            w.start_element_ns("D", "prop", kDavNamespaceUri);

            const StringRef pns = p.prop.ns_uri.as_ref();
            if (pns.empty()) {
                w.start_element(p.prop.local_name.as_ref());
                w.declare_ns("", "");
            } else if (pns == kDavNamespaceUri) {
                w.start_element_ns("D", p.prop.local_name.as_ref(), kDavNamespaceUri);
            } else {
                w.start_element_ns("P", p.prop.local_name.as_ref(), pns);
            }
            if (!p.remove && !p.prop.xml_lang.empty()) {
                w.attr("xml:lang", p.prop.xml_lang.as_ref());
            }
            if (!p.remove && !p.prop.value_xml.empty()) {
                w.raw_xml(p.prop.value_xml.as_ref());
            }
            w.end_element(); // property
            w.end_element(); // D:prop
            w.end_element(); // D:set / D:remove
        }
        w.end_element(); // D:propertyupdate
        const Error fe = w.finish();
        if (fe.is_err()) return DavError(fe);
    }

    const String target = m_impl->build_target_href(path, false, oa);
    detail::HttpHeaderList extra(oa);
    extra.set("Content-Type", "application/xml; charset=\"utf-8\"");
    detail::append_if_token_header(extra, lock_token);

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request(
        "PROPPATCH",
        target.as_ref(),
        extra,
        ByteRef(reinterpret_cast<const u8*>(xml_body.data()), xml_body.size()),
        resp,
        spec
    );
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    Array<u8> resp_bytes(oa);
    const Error rerr = detail::read_body_bounded(br, m_impl->cfg.max_xml_response_bytes, resp_bytes);
    if (rerr.is_err()) {
        m_impl->drop_connection();
        return DavError(rerr);
    }
    if (!spec.keep_alive) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }

    // Check `<D:propstat><D:status>` inside `207 Multi-Status` for per-property failures!
    if (resp.status == 207u && !resp_bytes.empty()) {
        const StringRef rstr(reinterpret_cast<const char*>(resp_bytes.data()), resp_bytes.size());
        const auto doc = xml::parse(rstr, xml::ParseOptions{}, m_impl->alloc);
        if (doc.is_ok()) {
            for (const xml::NodeView rnode : doc.value().root().elements_ns(kDavNamespaceUri, "response")) {
                for (const xml::NodeView ps : rnode.elements_ns(kDavNamespaceUri, "propstat")) {
                    const u16 st = detail::parse_dav_status_line_code(ps.child_ns(kDavNamespaceUri, "status").text());
                    if (st >= 400u && st != 424u) {
                        return DavError::from_http_status(st);
                    }
                }
            }
        }
    }
    return {};
}

DavResult<DavLockInfo> WebDavClient::lock(
    StringRef path,
    LockScope scope,
    DavDepth depth,
    u64 timeout_seconds,
    StringRef owner,
    Allocator* alloc
) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    Allocator* mr = alloc ? alloc : default_allocator();
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();

    String xml_body(oa);
    {
        xml::XmlWriter w(xml_body, xml::WriteOptions::compact());
        w.write_declaration();
        w.start_element_ns("D", "lockinfo", kDavNamespaceUri);
        w.start_element_ns("D", "lockscope", kDavNamespaceUri);
        w.empty_element_ns("D", scope == LockScope::Shared ? "shared" : "exclusive", kDavNamespaceUri);
        w.end_element();
        w.start_element_ns("D", "locktype", kDavNamespaceUri);
        w.empty_element_ns("D", "write", kDavNamespaceUri);
        w.end_element();
        if (!owner.empty()) {
            w.start_element_ns("D", "owner", kDavNamespaceUri);
            w.element_text_ns("D", "href", kDavNamespaceUri, owner);
            w.end_element();
        }
        w.end_element();
        const Error fe = w.finish();
        if (fe.is_err()) return DavError(fe);
    }

    const String target = m_impl->build_target_href(path, false, oa);
    detail::HttpHeaderList extra(oa);
    extra.set("Content-Type", "application/xml; charset=\"utf-8\"");
    extra.set("Depth", depth == DavDepth::Zero ? "0" : "infinity");
    if (timeout_seconds == Limits<u64>::kMax) {
        extra.set("Timeout", "Infinite");
    } else {
        const FixedString<32> tval = format_fixed<32>("Second-{}", timeout_seconds);
        extra.set("Timeout", tval.as_ref());
    }

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request(
        "LOCK",
        target.as_ref(),
        extra,
        ByteRef(reinterpret_cast<const u8*>(xml_body.data()), xml_body.size()),
        resp,
        spec
    );
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    Array<u8> resp_bytes(oa);
    const Error rerr = detail::read_body_bounded(br, m_impl->cfg.max_xml_response_bytes, resp_bytes);
    if (rerr.is_err()) {
        m_impl->drop_connection();
        return DavError(rerr);
    }
    if (!spec.keep_alive) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }

    return detail::parse_lock_discovery_xml(
        resp_bytes.as_ref(),
        resp.headers.get_or("Lock-Token"),
        mr
    );
}

DavResult<DavLockInfo> WebDavClient::refresh_lock(
    StringRef path,
    StringRef lock_token,
    u64 timeout_seconds,
    Allocator* alloc
) {
    if (!m_impl || lock_token.empty()) return DavError(Error{ErrorCode::InvalidArgument, 0});
    Allocator* mr = alloc ? alloc : default_allocator();
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();

    const String target = m_impl->build_target_href(path, false, oa);
    detail::HttpHeaderList extra(oa);
    detail::append_if_token_header(extra, lock_token);
    if (timeout_seconds == Limits<u64>::kMax) {
        extra.set("Timeout", "Infinite");
    } else {
        const FixedString<32> tval = format_fixed<32>("Second-{}", timeout_seconds);
        extra.set("Timeout", tval.as_ref());
    }

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request("LOCK", target.as_ref(), extra, ByteRef{}, resp, spec);
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    Array<u8> resp_bytes(oa);
    const Error rerr = detail::read_body_bounded(br, m_impl->cfg.max_xml_response_bytes, resp_bytes);
    if (rerr.is_err()) {
        m_impl->drop_connection();
        return DavError(rerr);
    }
    if (!spec.keep_alive) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }
    return detail::parse_lock_discovery_xml(resp_bytes.as_ref(), lock_token, mr);
}

DavResult<> WebDavClient::unlock(StringRef path, StringRef lock_token) {
    if (!m_impl || lock_token.empty()) return DavError(Error{ErrorCode::InvalidArgument, 0});
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();

    const String target = m_impl->build_target_href(path, false, oa);
    detail::HttpHeaderList extra(oa);
    String lt_hdr(oa);
    lt_hdr.reserve(lock_token.size() + 2u);
    if (!lock_token.starts_with("<")) lt_hdr.push_back('<');
    lt_hdr.append(lock_token);
    if (!lock_token.ends_with(">")) lt_hdr.push_back('>');
    extra.set("Lock-Token", lt_hdr.as_ref());

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request("UNLOCK", target.as_ref(), extra, ByteRef{}, resp, spec);
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();

    if (resp.status < 200u || resp.status >= 300u) {
        return DavError::from_http_status(resp.status);
    }
    return {};
}

DavResult<u64> WebDavClient::download_stream(
    StringRef remote_path,
    FunctionRef<Error(ByteRef chunk)> sink,
    const TransferOptions& opts
) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});
    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();

    const String target = m_impl->build_target_href(remote_path, false, oa);
    detail::HttpHeaderList extra(oa);
    if (opts.resume_offset > 0u) {
        const FixedString<48> rng = format_fixed<48>("bytes={}-", opts.resume_offset);
        extra.set("Range", rng.as_ref());
    }
    if (!opts.if_match_etag.empty()) {
        extra.set("If-Match", opts.if_match_etag);
    }
    detail::append_if_token_header(extra, opts.lock_token);

    detail::HttpResponseHead resp(oa);
    detail::HttpBodySpec spec{};
    const DavError err = m_impl->execute_buffered_request("GET", target.as_ref(), extra, ByteRef{}, resp, spec);
    if (err.is_err()) return err;

    detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec);
    if (resp.status < 200u || resp.status >= 300u) {
        if (!spec.keep_alive || !detail::drain_body(br)) m_impl->drop_connection();
        return DavError::from_http_status(resp.status);
    }
    if (opts.resume_offset > 0u && resp.status != 206u) {
        m_impl->drop_connection();
        return DavError{ErrorCode::NotSupported, resp.status, 0};
    }

    const u64 total_expected = (spec.mode == detail::HttpBodyMode::FixedLength) ? spec.content_length : 0u;
    u64 transferred = 0u;
    u8 buf[32768];
    for (;;) {
        const Result<usize> r = br.read_some(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) {
            m_impl->drop_connection();
            return DavError(r.error());
        }
        const usize n = r.value();
        if (n == 0u) break;

        const Error se = sink(ByteRef(buf, n));
        if (se.is_err()) {
            m_impl->drop_connection();
            return DavError(se);
        }
        transferred += as<u64>(n);
        if (opts.on_progress && !opts.on_progress(transferred, total_expected)) {
            m_impl->drop_connection();
            return DavError(Error{ErrorCode::Cancelled, 0});
        }
    }

    if (!spec.keep_alive) m_impl->drop_connection();
    return transferred;
}

DavResult<u64> WebDavClient::download_writer(
    StringRef remote_path,
    ByteWriter& writer,
    const TransferOptions& opts
) {
    const auto res = download_stream(
        remote_path,
        [&](ByteRef chunk) -> Error {
            return writer.write(chunk);
        },
        opts
    );
    if (res.is_err()) return res.error();
    const Error fe = writer.flush();
    if (fe.is_err()) return DavError(fe);
    return res.value();
}

DavResult<Array<u8>> WebDavClient::download_bytes(
    StringRef remote_path,
    const TransferOptions& opts,
    Allocator* alloc
) {
    Allocator* mr = alloc ? alloc : default_allocator();
    Array<u8> out(mr);
    MemoryWriter mw(out);
    const auto res = download_writer(remote_path, mw, opts);
    if (res.is_err()) return res.error();
    return out;
}

DavResult<u64> WebDavClient::download_file(
    StringRef remote_path,
    StringRef local_path,
    const TransferOptions& opts
) {
    const FileMode mode = (opts.resume_offset > 0u) ? FileMode::ReadWrite : FileMode::Write;
    auto fres = File::open(local_path, mode);
    if (fres.is_err()) return DavError(fres.error());
    File& f = fres.value();
    if (opts.resume_offset > 0u) {
        const auto sres = f.seek(as<i64>(opts.resume_offset), SeekOrigin::Begin);
        if (sres.is_err()) return DavError(sres.error());
    }

    const auto res = download_stream(
        remote_path,
        [&](ByteRef chunk) -> Error {
            f.write(chunk);
            return f.sticky_error();
        },
        opts
    );
    if (res.is_err()) return res.error();
    const Error ce = f.close();
    if (ce.is_err()) return DavError(ce);
    return res.value();
}

DavResult<u64> WebDavClient::upload_stream(
    StringRef remote_path,
    FunctionRef<Result<usize>(MutByteRef buf)> source,
    u64 exact_size,
    const TransferOptions& opts
) {
    if (!m_impl) return DavError(Error{ErrorCode::InvalidArgument, 0});

    // Pre-prime (or refresh near-expiry >240s) Digest/Basic challenge via lightweight `PROPFIND Depth: 0`,
    // so non-rewindable streaming `source` callbacks succeed on the very first `PUT` even on long-lived sessions!
    if ((m_impl->auth_scheme == AuthScheme::Auto || m_impl->auth_scheme == AuthScheme::Digest) &&
        !m_impl->username.empty()) {
        const bool unprimed = !m_impl->cached_digest.has_value() && !m_impl->basic_negotiated;
        const bool nonce_aging = m_impl->cached_digest.has_value() &&
                                 (m_impl->cached_digest->stale ||
                                  (monotonic_ms() - m_impl->digest_cached_mono_ms >= 240000ULL));
        if (unprimed || nonce_aging) {
            keel::discard(exists(remote_path));
        }
    }

    m_impl->op_arena.reset();
    Allocator* oa = m_impl->op_arena.allocator();
    const String target = m_impl->build_target_href(remote_path, false, oa);

    u64 transferred = 0u;
    bool source_touched = false;

    for (u32 attempt = 0u; attempt < 2u; ++attempt) {
        const bool was_reused = m_impl->stream.is_open();
        const Error cerr = m_impl->ensure_connected();
        if (cerr.is_err()) return DavError(cerr);

        detail::HttpHeaderList req_hdrs(oa);
        const String hh = m_impl->make_host_header(oa);
        req_hdrs.set("Host", hh.as_ref());
        req_hdrs.set("User-Agent", m_impl->user_agent.empty() ? StringRef("keel-webdav/1.0") : m_impl->user_agent.as_ref());
        req_hdrs.set("Connection", "keep-alive");
        req_hdrs.set("Content-Type", opts.content_type.empty() ? guess_mime_type(remote_path) : opts.content_type);

        if (!opts.overwrite) {
            req_hdrs.set("If-None-Match", "*");
        } else if (!opts.if_match_etag.empty()) {
            req_hdrs.set("If-Match", opts.if_match_etag);
        }
        detail::append_if_token_header(req_hdrs, opts.lock_token);

        const bool use_chunked = (exact_size == kUnknownUploadSize);
        if (use_chunked) {
            req_hdrs.set("Transfer-Encoding", "chunked");
        } else {
            char cl_buf[32]{};
            req_hdrs.set("Content-Length", format_u64_to(exact_size, MutStringRef(cl_buf, sizeof(cl_buf))));
        }

        if (opts.expect_100_continue) {
            req_hdrs.set("Expect", "100-continue");
        }

        m_impl->attach_auth_header(req_hdrs, "PUT", target.as_ref());

        Error io_err = detail::write_http_request_head(m_impl->stream, "PUT", target.as_ref(), req_hdrs);
        if (io_err.is_err()) {
            m_impl->drop_connection();
            if (was_reused && !source_touched && attempt == 0u) continue;
            return DavError(io_err);
        }

        detail::HttpResponseHead resp(oa);
        bool got_final_before_body = false;
        if (opts.expect_100_continue) {
            io_err = detail::read_http_response_head(m_impl->stream, m_impl->lr, resp);
            if (io_err.is_err()) {
                m_impl->drop_connection();
                if (was_reused && !source_touched && attempt == 0u) continue;
                return DavError(io_err);
            }
            if (resp.status != 100u) {
                got_final_before_body = true;
            }
        }

        if (!got_final_before_body) {
            detail::ChunkedStreamWriter cw(m_impl->stream);
            u8 buf[32768];
            for (;;) {
                if (!use_chunked && transferred >= exact_size) break;
                const usize max_pull = (!use_chunked && (exact_size - transferred) < sizeof(buf))
                                           ? as<usize>(exact_size - transferred)
                                           : sizeof(buf);
                const Result<usize> sr = source(MutByteRef(buf, max_pull));
                source_touched = true;
                if (sr.is_err()) {
                    m_impl->drop_connection();
                    return DavError(sr.error());
                }
                const usize n = sr.value();
                if (n == 0u) break;

                io_err = use_chunked ? cw.write_chunk(ByteRef(buf, n)) : m_impl->stream.write_all(ByteRef(buf, n));
                if (io_err.is_err()) {
                    m_impl->drop_connection();
                    return DavError(io_err);
                }
                transferred += as<u64>(n);
                if (opts.on_progress && !opts.on_progress(transferred, use_chunked ? 0u : exact_size)) {
                    m_impl->drop_connection();
                    return DavError(Error{ErrorCode::Cancelled, 0});
                }
            }

            if (!use_chunked && transferred != exact_size) {
                m_impl->drop_connection();
                return DavError(Error{ErrorCode::EndOfFile, 0});
            }
            if (use_chunked) {
                io_err = cw.finish();
                if (io_err.is_err()) {
                    m_impl->drop_connection();
                    return DavError(io_err);
                }
            }

            for (;;) {
                io_err = detail::read_http_response_head(m_impl->stream, m_impl->lr, resp);
                if (io_err.is_err()) {
                    m_impl->drop_connection();
                    return DavError(io_err);
                }
                if (resp.status >= 100u && resp.status < 200u && resp.status != 101u) {
                    continue;
                }
                break;
            }
        }

        m_impl->last_status = resp.status;
        const auto spec_res = detail::inspect_response_body("PUT", resp);
        if (spec_res.is_err()) {
            m_impl->drop_connection();
            return DavError(spec_res.error());
        }
        detail::HttpBodyReader br(m_impl->stream, m_impl->lr, spec_res.value());
        if (got_final_before_body) {
            // We did NOT send the request body because server rejected Expect: 100-continue early; close socket cleanly.
            m_impl->drop_connection();
            if (resp.status == 401u && !source_touched && attempt == 0u && m_impl->handle_401_challenge(resp)) {
                continue;
            }
        } else {
            if (!spec_res.value().keep_alive || !detail::drain_body(br)) {
                m_impl->drop_connection();
            }
        }

        if (resp.status < 200u || resp.status >= 300u) {
            return DavError::from_http_status(resp.status);
        }
        return transferred;
    }

    return DavError(Error{ErrorCode::IoError, 0});
}

DavResult<u64> WebDavClient::upload_reader(
    StringRef remote_path,
    const ByteReader& reader,
    const TransferOptions& opts
) {
    const u64 total = reader.size();
    const u64 start = (opts.resume_offset < total) ? opts.resume_offset : total;
    u64 cursor = start;
    return upload_stream(
        remote_path,
        [&](MutByteRef dst) -> Result<usize> {
            const Result<usize> r = reader.read_at(cursor, dst);
            if (r.is_ok()) cursor += as<u64>(r.value());
            return r;
        },
        total - start,
        opts
    );
}

DavResult<u64> WebDavClient::upload_bytes(
    StringRef remote_path,
    ByteRef data,
    const TransferOptions& opts
) {
    MemoryReader mr(data);
    return upload_reader(remote_path, mr, opts);
}

DavResult<u64> WebDavClient::upload_file(
    StringRef remote_path,
    StringRef local_path,
    const TransferOptions& opts
) {
    auto fr = FileReader::open(local_path);
    if (fr.is_err()) return DavError(fr.error());
    return upload_reader(remote_path, fr.value(), opts);
}

DavResult<Array<u8>> url_download_bytes(
    StringRef url,
    const ClientConfig& cfg,
    Allocator* alloc
) {
    Allocator* mr = alloc ? alloc : default_allocator();
    const auto ures = net::parse_uri(url);
    if (ures.is_err()) return DavError(Error{ErrorCode::InvalidArgument, 0});
    ClientConfig root_cfg(mr);
    root_cfg.use_tls = cfg.use_tls;
    root_cfg.family = cfg.family;
    root_cfg.tls = cfg.tls;
    root_cfg.auth_scheme = cfg.auth_scheme;
    root_cfg.username.assign(cfg.username.as_ref());
    root_cfg.password.assign(cfg.password.as_ref());
    root_cfg.user_agent.assign(cfg.user_agent.as_ref());
    root_cfg.connect_timeout_ms = cfg.connect_timeout_ms;
    root_cfg.io_timeout_ms = cfg.io_timeout_ms;
    root_cfg.max_xml_response_bytes = cfg.max_xml_response_bytes;
    root_cfg.max_redirects = cfg.max_redirects;
    root_cfg.follow_redirects = cfg.follow_redirects;
    root_cfg.cancel_flag = cfg.cancel_flag;

    String decoded_path(mr);
    if (!ures.value().path.empty()) {
        auto dp = net::percent_decode(ures.value().path, mr);
        if (dp.is_err()) return DavError(dp.error());
        decoded_path = keel::move(dp.value());
    } else {
        decoded_path.assign("/");
    }

    // Connect with base_path = "/" and request `decoded_path` directly
    const String origin_url = [&]() {
        String s(mr);
        s.append(ures.value().scheme);
        s.append("://");
        if (ures.value().has_userinfo) {
            s.append(ures.value().userinfo);
            s.push_back('@');
        }
        if (ures.value().is_ipv6_literal) s.push_back('[');
        s.append(ures.value().host);
        if (ures.value().is_ipv6_literal) s.push_back(']');
        if (ures.value().port.has_value()) {
            s.push_back(':');
            char pb[16]{};
            s.append(format_u64_to(*ures.value().port, MutStringRef(pb, sizeof(pb))));
        }
        s.push_back('/');
        return s;
    }();

    auto cli = WebDavClient::connect_url(origin_url.as_ref(), root_cfg, mr);
    if (cli.is_err()) return cli.error();
    return cli.value().download_bytes(decoded_path.as_ref(), TransferOptions{}, mr);
}

DavResult<u64> url_upload_bytes(
    StringRef url,
    ByteRef data,
    const ClientConfig& cfg
) {
    Allocator* mr = default_allocator();
    const auto ures = net::parse_uri(url);
    if (ures.is_err()) return DavError(Error{ErrorCode::InvalidArgument, 0});

    ClientConfig root_cfg(mr);
    root_cfg.use_tls = cfg.use_tls;
    root_cfg.family = cfg.family;
    root_cfg.tls = cfg.tls;
    root_cfg.auth_scheme = cfg.auth_scheme;
    root_cfg.username.assign(cfg.username.as_ref());
    root_cfg.password.assign(cfg.password.as_ref());
    root_cfg.user_agent.assign(cfg.user_agent.as_ref());
    root_cfg.connect_timeout_ms = cfg.connect_timeout_ms;
    root_cfg.io_timeout_ms = cfg.io_timeout_ms;
    root_cfg.max_xml_response_bytes = cfg.max_xml_response_bytes;
    root_cfg.max_redirects = cfg.max_redirects;
    root_cfg.follow_redirects = cfg.follow_redirects;
    root_cfg.cancel_flag = cfg.cancel_flag;

    String decoded_path(mr);
    if (!ures.value().path.empty()) {
        auto dp = net::percent_decode(ures.value().path, mr);
        if (dp.is_err()) return DavError(dp.error());
        decoded_path = keel::move(dp.value());
    } else {
        decoded_path.assign("/");
    }

    String origin_url(mr);
    origin_url.append(ures.value().scheme);
    origin_url.append("://");
    if (ures.value().has_userinfo) {
        origin_url.append(ures.value().userinfo);
        origin_url.push_back('@');
    }
    if (ures.value().is_ipv6_literal) origin_url.push_back('[');
    origin_url.append(ures.value().host);
    if (ures.value().is_ipv6_literal) origin_url.push_back(']');
    if (ures.value().port.has_value()) {
        origin_url.push_back(':');
        char pb[16]{};
        origin_url.append(format_u64_to(*ures.value().port, MutStringRef(pb, sizeof(pb))));
    }
    origin_url.push_back('/');

    auto cli = WebDavClient::connect_url(origin_url.as_ref(), root_cfg, mr);
    if (cli.is_err()) return cli.error();
    return cli.value().upload_bytes(decoded_path.as_ref(), data);
}

} // namespace keel::webdav

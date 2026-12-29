#include "keel/webdav.h"

#include "keel/crypto/digest.h"
#include "keel/format.h"
#include "keel/fs.h"
#include "keel/io.h"
#include "keel/memory_diag.h"
#include "keel/net/stream.h"
#include "keel/net/tls.h"
#include "keel/thread.h"
#include "keel/xml/document.h"

namespace {

using namespace keel;
using namespace keel::webdav;

u32 g_passed = 0u;
u32 g_failed = 0u;

void check_impl(bool ok, StringRef expr, i32 line) {
    if (ok) {
        ++g_passed;
    } else {
        ++g_failed;
        eprintln("[FAIL] test_webdav.cpp:{}: {}", line, expr);
    }
}

#define TEST_CHECK(expr) check_impl((expr) ? true : false, StringRef(#expr), __LINE__)

void test_dates_and_properties() {
    // 1. IMF-fixdate, RFC 850, and ANSI C asctime HTTP-date parsing
    const auto d1 = parse_http_date_ns("Sun, 06 Nov 1994 08:49:37 GMT");
    const auto d2 = parse_http_date_ns("Sunday, 06-Nov-94 08:49:37 GMT");
    const auto d3 = parse_http_date_ns("Sun Nov  6 08:49:37 1994");
    TEST_CHECK(d1.is_ok() && d2.is_ok() && d3.is_ok());
    if (d1.is_ok() && d2.is_ok() && d3.is_ok()) {
        TEST_CHECK(d1.value() == 784111777000000000LL);
        TEST_CHECK(d2.value() == d1.value());
        TEST_CHECK(d3.value() == d1.value());
        TEST_CHECK(format_http_date(d1.value()).as_ref() == "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    // 2. RFC 3339 timestamps
    const auto r1 = parse_rfc3339_ns("2026-12-29T20:30:45Z");
    const auto r2 = parse_rfc3339_ns("2026-12-29T23:30:45.250+03:00");
    TEST_CHECK(r1.is_ok() && r2.is_ok());
    if (r1.is_ok() && r2.is_ok()) {
        TEST_CHECK(r2.value() - r1.value() == 250000000LL);
        TEST_CHECK(format_rfc3339(r1.value()).as_ref() == "2026-12-29T20:30:45Z");
    }

    // 3. DavProperty XML & plain-text helpers
    const DavProperty p_txt = DavProperty::from_text("urn:test", "title", "A & B <C>", "en");
    TEST_CHECK(p_txt.value_xml.as_ref() == "A &amp; B &lt;C&gt;");
    TEST_CHECK(p_txt.plain_text().as_ref() == "A & B <C>");

    const DavProperty p_xml = DavProperty::from_xml("urn:test", "nested", "<item>hello</item><item> world</item>");
    TEST_CHECK(p_xml.plain_text().as_ref() == "hello world");

    // 4. Path canonicalization & MIME lookup
    TEST_CHECK(canonicalize_virtual_path("/a/b", "../c/./d/").as_ref() == "/a/c/d");
    TEST_CHECK(canonicalize_virtual_path("/", "../../../../etc/passwd").as_ref() == "/etc/passwd");
    TEST_CHECK(guess_mime_type("doc.PDF") == "application/pdf");
    TEST_CHECK(guess_mime_type("unknown.xyz") == "application/octet-stream");
}

void test_local_vfs_sandbox() {
    auto tmp_res = fs_create_temp_dir("keel_dav_vfs_");
    TEST_CHECK(tmp_res.is_ok());
    if (tmp_res.is_err()) return;
    const String root = keel::move(tmp_res.value());

    {
        auto vfs_res = LocalFsVfs::open(root.as_ref());
        TEST_CHECK(vfs_res.is_ok());
        if (vfs_res.is_ok()) {
            LocalFsVfs vfs = keel::move(vfs_res.value());
            TEST_CHECK(vfs.make_dir("/sub").is_ok());

            static constexpr StringRef kData = "local vfs payload";
            usize pos = 0u;
            TEST_CHECK(vfs.write_file_stream("/sub/test.txt", 0u, true, [&](MutByteRef dst) -> Result<usize> {
                if (pos >= kData.size()) return usize{0u};
                const usize n = kData.size() - pos < dst.size() ? (kData.size() - pos) : dst.size();
                mem_copy(dst.data(), kData.data() + pos, n);
                pos += n;
                return n;
            }).is_ok());

            // Verify traversal clamping stays strictly inside sandbox root
            const auto clamped_st = vfs.stat("/../../../sub/test.txt");
            TEST_CHECK(clamped_st.is_ok() && clamped_st.value().size == kData.size());

            // Verify `set_mtime_ns` updates OS file modification time
            const i64 target_mtime = 1700000000000000000LL;
            TEST_CHECK(vfs.set_mtime_ns("/sub/test.txt", target_mtime).is_ok());
            const auto after_mtime = vfs.stat("/sub/test.txt");
            TEST_CHECK(after_mtime.is_ok() && after_mtime.value().mtime_ns == target_mtime);

            // If OS allows creating a symlink inside root pointing outside root, verify VFS denies access!
            const String outside_file = path_join(path_dirname(root.as_ref()), "keel_dav_outside_secret.txt");
            keel::discard(fs_write_text(outside_file.as_ref(), "secret"));
            const String link_os_path = path_join(root.as_ref(), "escape_link.txt");
            if (fs_create_symlink(outside_file.as_ref(), link_os_path.as_ref()).is_ok()) {
                const auto esc_st = vfs.stat("/escape_link.txt");
                TEST_CHECK(esc_st.is_err() && esc_st.error().code == ErrorCode::PermissionDenied);
            }
            keel::discard(fs_remove(outside_file.as_ref()));
        }
    }

    keel::discard(fs_remove_all(root.as_ref()));
}

void test_webdav_core_and_utf8_streaming() {
    auto mem_vfs = make_small_ptr<MemoryVfs>();

    ServerConfig scfg{};
    scfg.base_path.assign("/dav");
    scfg.realm.assign("keel-core");

    auto srv_res = WebDavServer::create_owned_vfs(
        scfg,
        keel::move(mem_vfs),
        [](StringRef u, StringRef p) -> AuthResult {
            if (u == "alice" && p == "wonderland") {
                return AuthResult::allow(PermFlags::ReadWrite, u);
            }
            return AuthResult::deny();
        }
    );
    TEST_CHECK(srv_res.is_ok());
    if (srv_res.is_err()) return;

    WebDavServer srv = keel::move(srv_res.value());
    TEST_CHECK(srv.start().is_ok());

    const FixedString<128> url = format_fixed<128>("http://alice:wonderland@127.0.0.1:{}/dav", as<u32>(srv.port()));
    auto cli_res = WebDavClient::connect_url(url.as_ref());
    TEST_CHECK(cli_res.is_ok());
    if (cli_res.is_ok()) {
        WebDavClient& cli = cli_res.value();

        // 1. OPTIONS capabilities
        const auto caps = cli.probe_options();
        TEST_CHECK(caps.is_ok());
        if (caps.is_ok()) {
            TEST_CHECK(caps.value().dav_class_1 && caps.value().dav_class_2);
            TEST_CHECK(caps.value().allow_propfind && caps.value().allow_lock);
            TEST_CHECK(caps.value().accept_byte_ranges && caps.value().ms_author_via_dav);
        }

        // 2. UTF-8 Cyrillic + spaces nested collections
        TEST_CHECK(cli.mkdir_all("/проекты/2026 релиз/отчёты").is_ok());
        TEST_CHECK(cli.exists("/проекты/2026 релиз/отчёты").value_or(false));

        // 3. Multi-chunk unknown-size streaming upload (`Transfer-Encoding: chunked` + `Expect: 100-continue`)
        Array<u8> big_data;
        big_data.resize(300u * 1024u + 137u);
        for (usize i = 0u; i < big_data.size(); ++i) {
            big_data[i] = as<u8>((i * 73u + 19u) & 0xFFu);
        }

        usize stream_pos = 0u;
        u32 progress_calls = 0u;
        TransferOptions uopts{};
        uopts.expect_100_continue = true;
        uopts.content_type = "application/x-keel-test";
        auto prog_cb = [&](u64 done, u64) -> bool {
            ++progress_calls;
            return done <= big_data.size();
        };
        uopts.on_progress = prog_cb;

        const auto up_res = cli.upload_stream(
            "/проекты/2026 релиз/отчёты/данные тест.bin",
            [&](MutByteRef dst) -> Result<usize> {
                if (stream_pos >= big_data.size()) return usize{0u};
                const usize rem = big_data.size() - stream_pos;
                const usize chunk = rem < 11113u ? rem : (dst.size() < 11113u ? dst.size() : 11113u);
                mem_copy(dst.data(), big_data.data() + stream_pos, chunk);
                stream_pos += chunk;
                return chunk;
            },
            kUnknownUploadSize,
            uopts
        );
        TEST_CHECK(up_res.is_ok() && up_res.value() == big_data.size());
        TEST_CHECK(progress_calls > 0u);

        // 4. `overwrite = false` (`If-None-Match: *`) rejects overwriting existing file with 412
        TransferOptions no_ow{};
        no_ow.overwrite = false;
        const auto ow_err = cli.upload_bytes("/проекты/2026 релиз/отчёты/данные тест.bin", big_data.as_ref(), no_ow);
        TEST_CHECK(ow_err.is_err() && ow_err.error().http_status == 412u);

        // 5. Full download via `ByteWriter` + resumed `Range` download
        Array<u8> dl_full;
        MemoryWriter mw(dl_full);
        const auto dl_res = cli.download_writer("/проекты/2026 релиз/отчёты/данные тест.bin", mw);
        TEST_CHECK(dl_res.is_ok() && dl_full.size() == big_data.size());
        if (dl_full.size() == big_data.size()) {
            TEST_CHECK(mem_cmp(dl_full.data(), big_data.data(), big_data.size()) == 0);
        }

        TransferOptions resume_opts{};
        resume_opts.resume_offset = 123456u;
        const auto part_res = cli.download_bytes("/проекты/2026 релиз/отчёты/данные тест.bin", resume_opts);
        TEST_CHECK(part_res.is_ok() && part_res.value().size() == big_data.size() - 123456u);
        if (part_res.is_ok() && part_res.value().size() == big_data.size() - 123456u) {
            TEST_CHECK(mem_cmp(part_res.value().data(), big_data.data() + 123456u, part_res.value().size()) == 0);
        }

        // 6. Structured XML dead properties + Windows Explorer `Win32LastModifiedTime` PROPPATCH
        Array<DavPropPatch> patches;
        patches.push_back(DavPropPatch::set_xml(
            "urn:keel:meta",
            "manifest",
            "<author>Иван</author><version major=\"1\" minor=\"2\"/>",
            "ru"
        ));
        patches.push_back(DavPropPatch::set_text(
            kWin32NamespaceUri,
            "Win32LastModifiedTime",
            "Sun, 06 Nov 1994 08:49:37 GMT"
        ));
        TEST_CHECK(cli.patch_props("/проекты/2026 релиз/отчёты/данные тест.bin", patches.as_ref()).is_ok());

        const auto st = cli.stat_entry("/проекты/2026 релиз/отчёты/данные тест.bin");
        TEST_CHECK(st.is_ok());
        if (st.is_ok()) {
            TEST_CHECK(st.value().size == big_data.size());
            TEST_CHECK(st.value().mtime_ns == 784111777000000000LL);
            TEST_CHECK(st.value().dead_props.size() == 1u);
            if (!st.value().dead_props.empty()) {
                const DavProperty& dp = st.value().dead_props[0];
                TEST_CHECK(dp.ns_uri.as_ref() == "urn:keel:meta" && dp.local_name.as_ref() == "manifest");
                TEST_CHECK(dp.xml_lang.as_ref() == "ru");
                TEST_CHECK(dp.value_xml.as_ref().contains("<author>Иван</author>"));
                TEST_CHECK(dp.plain_text().as_ref() == "Иван");
            }
        }

        // 7. Recursive `COPY` and `MOVE` (including `Overwrite: F` 412 check)
        TEST_CHECK(cli.copy("/проекты/2026 релиз", "/проекты/копия").is_ok());
        TEST_CHECK(cli.copy("/проекты/2026 релиз", "/проекты/копия", false).error().http_status == 412u);
        const auto copied_props = cli.get_props("/проекты/копия/отчёты/данные тест.bin");
        TEST_CHECK(copied_props.is_ok() && copied_props.value().size() == 1u);

        TEST_CHECK(cli.move("/проекты/копия", "/проекты/архив").is_ok());
        TEST_CHECK(!cli.exists("/проекты/копия").value_or(true));
        TEST_CHECK(cli.exists("/проекты/архив/отчёты/данные тест.bin").value_or(false));

        // Remove dead property
        Array<DavPropPatch> rem_p;
        rem_p.push_back(DavPropPatch::remove_prop("urn:keel:meta", "manifest"));
        TEST_CHECK(cli.patch_props("/проекты/архив/отчёты/данные тест.bin", rem_p.as_ref()).is_ok());
        TEST_CHECK(cli.get_props("/проекты/архив/отчёты/данные тест.bin").value().empty());

        TEST_CHECK(cli.remove("/проекты").is_ok());
        TEST_CHECK(!cli.exists("/проекты").value_or(true));
    }

    srv.stop();
}

void test_o1_propfind_1100_entries() {
    MemoryVfs vfs;
    static constexpr u8 kByte = 0x42u;
    for (u32 i = 0u; i < 1100u; ++i) {
        const FixedString<64> p = format_fixed<64>("/bulk/file_{:04u}.dat", i);
        TEST_CHECK(vfs.put_file(p.as_ref(), ByteRef(&kByte, 1u)).is_ok());
    }

    ServerConfig scfg{};
    auto srv_res = WebDavServer::create(scfg, &vfs);
    TEST_CHECK(srv_res.is_ok());
    if (srv_res.is_err()) return;
    WebDavServer srv = keel::move(srv_res.value());
    TEST_CHECK(srv.start().is_ok());

    auto cli_res = WebDavClient::connect("127.0.0.1", srv.port());
    TEST_CHECK(cli_res.is_ok());
    if (cli_res.is_ok()) {
        WebDavClient& cli = cli_res.value();
        u32 streamed_count = 0u;
        const auto ls_res = cli.list_dir_stream("/bulk", [&](const webdav::DirEntry& de) -> bool {
            if (de.is_file() && de.size == 1u) {
                ++streamed_count;
            }
            return true;
        });
        TEST_CHECK(ls_res.is_ok() && streamed_count == 1100u);

        // Early stop after 15 items and verify client reconnects seamlessly on next request
        u32 early_count = 0u;
        TEST_CHECK(cli.list_dir_stream("/bulk", [&](const webdav::DirEntry&) -> bool {
            return ++early_count < 15u;
        }).is_ok());
        TEST_CHECK(early_count == 15u);
        TEST_CHECK(cli.exists("/bulk/file_0001.dat").value_or(false));
    }

    srv.stop();
}

void test_auth_matrix_digest_and_bearer() {
    MemoryVfs vfs;
    static constexpr StringRef kHello = "digest-protected";
    TEST_CHECK(vfs.put_file("/secret.txt", ByteRef(reinterpret_cast<const u8*>(kHello.data()), kHello.size())).is_ok());

    ServerConfig scfg{};
    scfg.realm.assign("digest-realm");
    scfg.enable_digest_auth = true;
    scfg.allow_anonymous = true;
    scfg.anonymous_permissions = PermFlags::ReadOnly;

    auto srv_res = WebDavServer::create(scfg, &vfs);
    TEST_CHECK(srv_res.is_ok());
    if (srv_res.is_err()) return;
    WebDavServer srv = keel::move(srv_res.value());

    srv.set_password_lookup([](StringRef user) -> DigestUserRecord {
        if (user == "digest_admin") {
            return DigestUserRecord::allow("S3cr3t!Pass", PermFlags::ReadWrite);
        }
        return DigestUserRecord::deny();
    });
    srv.set_token_auth([](StringRef tok) -> AuthResult {
        if (tok == "tok_live_999") {
            return AuthResult::allow(PermFlags::ReadWrite, "oauth_client");
        }
        return AuthResult::deny();
    });

    TEST_CHECK(srv.start().is_ok());

    // 1. Anonymous read works, anonymous write triggers 401
    {
        ClientConfig anon_cfg{};
        anon_cfg.auth_scheme = AuthScheme::None;
        auto anon = WebDavClient::connect("127.0.0.1", srv.port(), anon_cfg);
        TEST_CHECK(anon.is_ok());
        if (anon.is_ok()) {
            const auto rd = anon.value().download_bytes("/secret.txt");
            TEST_CHECK(rd.is_ok() && rd.value().size() == kHello.size());
            const auto mk = anon.value().mkdir("/forbidden_for_anon");
            TEST_CHECK(mk.is_err() && mk.error().http_status == 401u);
        }
    }

    // 2. RFC 7616 Digest SHA-256 negotiation (`AuthScheme::Digest`)
    {
        ClientConfig dcfg{};
        dcfg.auth_scheme = AuthScheme::Digest;
        dcfg.username.assign("digest_admin");
        dcfg.password.assign("WrongPassword");
        auto bad_cli = WebDavClient::connect("127.0.0.1", srv.port(), dcfg);
        TEST_CHECK(bad_cli.is_ok());
        if (bad_cli.is_ok()) {
            TEST_CHECK(bad_cli.value().mkdir("/digest_dir").error().http_status == 401u);
            // Update to valid password and verify Digest SHA-256 challenge-response succeeds!
            bad_cli.value().set_credentials("digest_admin", "S3cr3t!Pass", AuthScheme::Digest);
            TEST_CHECK(bad_cli.value().mkdir("/digest_dir").is_ok());
            TEST_CHECK(bad_cli.value().upload_bytes("/digest_dir/a.txt",
                                                    ByteRef(reinterpret_cast<const u8*>(kHello.data()), kHello.size())).is_ok());
        }
    }

    // 3. Bearer token auth
    {
        auto bcli = WebDavClient::connect("127.0.0.1", srv.port());
        TEST_CHECK(bcli.is_ok());
        if (bcli.is_ok()) {
            bcli.value().set_bearer_token("tok_live_999");
            TEST_CHECK(bcli.value().mkdir("/bearer_dir").is_ok());
        }
    }

    srv.stop();
}

void test_class2_locks_and_explorer_flow() {
    MemoryVfs vfs;
    ServerConfig scfg{};
    scfg.enable_locking = true;
    auto srv_res = WebDavServer::create(scfg, &vfs);
    TEST_CHECK(srv_res.is_ok());
    if (srv_res.is_err()) return;
    WebDavServer srv = keel::move(srv_res.value());
    TEST_CHECK(srv.start().is_ok());

    auto c1_res = WebDavClient::connect("127.0.0.1", srv.port());
    auto c2_res = WebDavClient::connect("127.0.0.1", srv.port());
    TEST_CHECK(c1_res.is_ok() && c2_res.is_ok());
    if (c1_res.is_ok() && c2_res.is_ok()) {
        WebDavClient& c1 = c1_res.value();
        WebDavClient& c2 = c2_res.value();

        TEST_CHECK(c1.mkdir("/locked_dir").is_ok());

        // 1. Windows Explorer flow: LOCK unmapped file (creates 0-byte reservation) -> PUT -> PROPPATCH -> UNLOCK
        const auto lk = c1.lock("/locked_dir/doc.docx", LockScope::Exclusive, DavDepth::Zero, 600u, "alice@keel");
        TEST_CHECK(lk.is_ok() && lk.value().token.as_ref().starts_with("opaquelocktoken:"));
        if (lk.is_ok()) {
            const StringRef tok = lk.value().token.as_ref();

            // Client 2 cannot PUT, PROPPATCH, DELETE file, or DELETE parent dir without token (`423 Locked` -> `WouldBlock`)
            static constexpr StringRef kBody = "locked content";
            const ByteRef body_bytes(reinterpret_cast<const u8*>(kBody.data()), kBody.size());
            const auto fail_put = c2.upload_bytes("/locked_dir/doc.docx", body_bytes);
            TEST_CHECK(fail_put.is_err() && fail_put.error().http_status == 423u &&
                       fail_put.error().code == ErrorCode::WouldBlock);
            TEST_CHECK(c2.remove("/locked_dir").error().http_status == 423u);
            TEST_CHECK(c2.lock("/locked_dir/doc.docx").error().http_status == 423u);

            // Client 1 with `lock_token` succeeds on PUT, PROPPATCH, and refresh_lock
            TransferOptions topts{};
            topts.lock_token = tok;
            TEST_CHECK(c1.upload_bytes("/locked_dir/doc.docx", body_bytes, topts).is_ok());

            Array<DavPropPatch> pp;
            pp.push_back(DavPropPatch::set_text("urn:keel", "editor", "Word"));
            TEST_CHECK(c1.patch_props("/locked_dir/doc.docx", pp.as_ref()).error().http_status == 423u);
            TEST_CHECK(c1.patch_props("/locked_dir/doc.docx", pp.as_ref(), tok).is_ok());

            const auto ref_lk = c1.refresh_lock("/locked_dir/doc.docx", tok, 1200u);
            TEST_CHECK(ref_lk.is_ok() && ref_lk.value().token.as_ref() == tok);

            TEST_CHECK(c1.unlock("/locked_dir/doc.docx", tok).is_ok());
            // Now Client 2 can overwrite freely
            TEST_CHECK(c2.upload_bytes("/locked_dir/doc.docx", body_bytes).is_ok());
        }

        // 2. Shared lock compatibility: two shared locks coexist, exclusive lock is blocked
        const auto sl1 = c1.lock("/locked_dir/doc.docx", LockScope::Shared, DavDepth::Zero, 300u, "reader1");
        const auto sl2 = c2.lock("/locked_dir/doc.docx", LockScope::Shared, DavDepth::Zero, 300u, "reader2");
        TEST_CHECK(sl1.is_ok() && sl2.is_ok());
        TEST_CHECK(c1.lock("/locked_dir/doc.docx", LockScope::Exclusive, DavDepth::Zero).error().http_status == 423u);
        if (sl1.is_ok()) TEST_CHECK(c1.unlock("/locked_dir/doc.docx", sl1.value().token.as_ref()).is_ok());
        if (sl2.is_ok()) TEST_CHECK(c2.unlock("/locked_dir/doc.docx", sl2.value().token.as_ref()).is_ok());
    }

    srv.stop();
}

void test_tls_reverse_proxy_and_xxe_security() {
    auto cert_res = net::generate_self_signed_cert("localhost");
    TEST_CHECK(cert_res.is_ok());
    if (cert_res.is_err()) return;
    const net::SelfSignedCert& cert = cert_res.value();

    MemoryVfs vfs;
    ServerConfig scfg{};
    scfg.base_path.assign("/dav");
    scfg.use_tls = true;
    scfg.tls.cert_chain_pem = cert.cert_pem.as_ref();
    scfg.tls.private_key_pem = cert.private_key_pem.as_ref();
    scfg.tls.pkcs12_der = cert.pkcs12_der.as_ref();
    scfg.trust_forwarded_headers = true;

    auto srv_res = WebDavServer::create(scfg, &vfs);
    TEST_CHECK(srv_res.is_ok());
    if (srv_res.is_err()) return;
    WebDavServer srv = keel::move(srv_res.value());
    TEST_CHECK(srv.start().is_ok());

    // 1. One-shot `url_upload_bytes` and `url_download_bytes` over verified TLS 1.2/1.3!
    ClientConfig ccfg{};
    ccfg.use_tls = true;
    ccfg.tls.verify_mode = net::TlsVerifyMode::Peer;
    ccfg.tls.ca_cert_pem = cert.cert_pem.as_ref();

    static constexpr StringRef kPayload = "encrypted-webdav-payload";
    const FixedString<128> file_url = format_fixed<128>("https://localhost:{}/dav/tls_doc.txt", as<u32>(srv.port()));
    const auto ures = url_upload_bytes(
        file_url.as_ref(),
        ByteRef(reinterpret_cast<const u8*>(kPayload.data()), kPayload.size()),
        ccfg
    );
    TEST_CHECK(ures.is_ok() && ures.value() == kPayload.size());

    const auto dres = url_download_bytes(file_url.as_ref(), ccfg);
    TEST_CHECK(dres.is_ok() && dres.value().size() == kPayload.size());

    // 2. Raw TLS socket tests: Reverse-proxy `X-Forwarded-Proto`/`X-Forwarded-Host` `Destination:` & XXE rejection
    auto raw_tls = net::TlsStream::connect("localhost", srv.port(), ccfg.tls);
    TEST_CHECK(raw_tls.is_ok());
    if (raw_tls.is_ok()) {
        net::NetStream ns(keel::move(raw_tls.value()));
        net::LineReader lr(4096u);
        String line;

        // 2a. Reverse-proxy `COPY` with external `Destination: https://dav.corp.example/dav/proxied.txt` -> 201 Created!
        static constexpr StringRef kProxyCopyReq =
            "COPY /dav/tls_doc.txt HTTP/1.1\r\n"
            "Host: internal-backend:8080\r\n"
            "X-Forwarded-Proto: https\r\n"
            "X-Forwarded-Host: dav.corp.example\r\n"
            "Destination: https://dav.corp.example/dav/proxied.txt\r\n"
            "Content-Length: 0\r\n\r\n";
        TEST_CHECK(ns.write_str(kProxyCopyReq).is_ok());
        TEST_CHECK(lr.read_line(ns, line).value_or(false) && line.as_ref().contains("201"));
        while (lr.read_line(ns, line).value_or(false) && !line.empty()) {}

        // 2b. Foreign host `Destination:` -> 502 Bad Gateway
        static constexpr StringRef kBadDestReq =
            "COPY /dav/tls_doc.txt HTTP/1.1\r\n"
            "Host: internal-backend:8080\r\n"
            "X-Forwarded-Proto: https\r\n"
            "X-Forwarded-Host: dav.corp.example\r\n"
            "Destination: https://attacker.example/dav/stolen.txt\r\n"
            "Content-Length: 0\r\n\r\n";
        TEST_CHECK(ns.write_str(kBadDestReq).is_ok());
        TEST_CHECK(lr.read_line(ns, line).value_or(false) && line.as_ref().contains("502"));
        while (lr.read_line(ns, line).value_or(false) && !line.empty()) {}

        // 2c. XXE / Billion Laughs DOCTYPE inside `PROPFIND` -> 400 Bad Request
        static constexpr StringRef kXxeBody =
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"
            "<D:propfind xmlns:D=\"DAV:\"><D:prop>&xxe;</D:prop></D:propfind>";
        String xxe_req;
        format_into(
            xxe_req,
            "PROPFIND /dav/tls_doc.txt HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Depth: 0\r\n"
            "Content-Type: application/xml\r\n"
            "Content-Length: {}\r\n"
            "Connection: close\r\n\r\n{}",
            kXxeBody.size(),
            kXxeBody
        );
        TEST_CHECK(ns.write_str(xxe_req.as_ref()).is_ok());
        TEST_CHECK(lr.read_line(ns, line).value_or(false) && line.as_ref().contains("400"));
    }

    srv.stop();
}

void hex_encode_test(ByteRef bytes, MutStringRef out) noexcept {
    static constexpr char kHex[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    for (usize i = 0u; i < bytes.size(); ++i) {
        out[i * 2u]      = kHex[(bytes[i] >> 4u) & 0xFu];
        out[i * 2u + 1u] = kHex[bytes[i] & 0xFu];
    }
}

void test_hardened_rfc4918_and_digest_sess() {
    // 1. LocalFsVfs::copy (recursive OS copy + dead properties + overwrite=false) & MemoryVfs overflow guard
    {
        MemoryVfs mvfs;
        const Error ovf_err = mvfs.write_file_stream(
            "/ovf.bin",
            Limits<u64>::kMax,
            false,
            [](MutByteRef) -> Result<usize> { return usize{0u}; }
        );
        TEST_CHECK(ovf_err.code == ErrorCode::Overflow);

        auto tmp_res = fs_create_temp_dir("keel_dav_cp_");
        TEST_CHECK(tmp_res.is_ok());
        if (tmp_res.is_ok()) {
            const String root = keel::move(tmp_res.value());
            auto lv_res = LocalFsVfs::open(root.as_ref());
            TEST_CHECK(lv_res.is_ok());
            if (lv_res.is_ok()) {
                LocalFsVfs& lv = lv_res.value();
                TEST_CHECK(lv.make_dir("/tree").is_ok());
                TEST_CHECK(lv.make_dir("/tree/sub").is_ok());
                static constexpr StringRef kPayload = "fast-os-copy-payload-0123456789";
                usize pos = 0u;
                TEST_CHECK(lv.write_file_stream("/tree/sub/item.txt", 0u, true, [&](MutByteRef dst) -> Result<usize> {
                    if (pos >= kPayload.size()) return usize{0u};
                    const usize n = (kPayload.size() - pos) < dst.size() ? (kPayload.size() - pos) : dst.size();
                    mem_copy(dst.data(), kPayload.data() + pos, n);
                    pos += n;
                    return n;
                }).is_ok());

                Array<DavPropPatch> pp;
                pp.push_back(DavPropPatch::set_text("urn:cp", "tag", "copied-meta"));
                TEST_CHECK(lv.patch_dead_props("/tree/sub/item.txt", pp.as_ref()).is_ok());

                // Recursive Infinity copy
                TEST_CHECK(lv.copy("/tree", "/tree_copy", DavDepth::Infinity, false).is_ok());
                TEST_CHECK(lv.copy("/tree", "/tree_copy", DavDepth::Infinity, false).code == ErrorCode::AlreadyExists);

                const auto copied_st = lv.stat("/tree_copy/sub/item.txt");
                TEST_CHECK(copied_st.is_ok() && copied_st.value().size == kPayload.size());
                if (copied_st.is_ok()) {
                    TEST_CHECK(copied_st.value().dead_props.size() == 1u &&
                               copied_st.value().dead_props[0].plain_text().as_ref() == "copied-meta");
                }

                // Shallow Depth: 0 directory copy copies collection + dead props without children
                TEST_CHECK(lv.patch_dead_props("/tree", pp.as_ref()).is_ok());
                TEST_CHECK(lv.copy("/tree", "/tree_shallow", DavDepth::Zero, false).is_ok());
                TEST_CHECK(lv.stat("/tree_shallow").is_ok());
                TEST_CHECK(lv.stat("/tree_shallow/sub").is_err());
            }
            keel::discard(fs_remove_all(root.as_ref()));
        }
    }

    // 2. RFC 4918 §10.4 `If:` grammar (`Not`, `<DAV:no-lock>`, `[ETag]`, `<Resource-Tag>` lock scoping)
    //    AND `DAV:displayname` override without duplicate `<D:displayname>` elements
    {
        MemoryVfs vfs;
        static constexpr StringRef kInit = "initial-v1";
        TEST_CHECK(vfs.put_file("/target.txt", ByteRef(reinterpret_cast<const u8*>(kInit.data()), kInit.size())).is_ok());
        TEST_CHECK(vfs.put_file("/other.txt", ByteRef(reinterpret_cast<const u8*>(kInit.data()), kInit.size())).is_ok());

        ServerConfig scfg{};
        scfg.base_path.assign("/dav");
        scfg.enable_locking = true;
        auto srv_res = WebDavServer::create(scfg, &vfs);
        TEST_CHECK(srv_res.is_ok());
        if (srv_res.is_err()) return;
        WebDavServer srv = keel::move(srv_res.value());
        TEST_CHECK(srv.start().is_ok());

        String url;
        format_into(url, "http://127.0.0.1:{}/dav", as<u32>(srv.port()));
        auto cres = WebDavClient::connect_url(url.as_ref());
        TEST_CHECK(cres.is_ok());
        WebDavClient& c = cres.value();

        // 2a. Patch `DAV:displayname`, verify `stat_entry().display_name` AND single `<D:displayname>` in `allprop` XML
        {
            Array<DavPropPatch> patches;
            patches.push_back(DavPropPatch::set_text(kDavNamespaceUri, "displayname", "Красивое Имя", "ru"));
            TEST_CHECK(c.patch_props("/target.txt", patches.as_ref()).is_ok());

            const auto st = c.stat_entry("/target.txt");
            TEST_CHECK(st.is_ok());
            if (st.is_ok()) {
                TEST_CHECK(st.value().name.as_ref() == "target.txt");
                TEST_CHECK(st.value().display_name.as_ref() == "Красивое Имя");
            }

            // Raw PROPFIND (allprop) -> parse XML and count `<D:displayname>` occurrences
            auto tcp_r = net::TcpStream::connect_host("127.0.0.1", srv.port());
            TEST_CHECK(tcp_r.is_ok());
            if (tcp_r.is_ok()) {
                net::NetStream ns(keel::move(tcp_r.value()));
                net::LineReader lr(8192u);
                static constexpr StringRef kPfReq =
                    "PROPFIND /dav/target.txt HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Depth: 0\r\n"
                    "Content-Length: 0\r\n"
                    "Connection: close\r\n\r\n";
                TEST_CHECK(ns.write_str(kPfReq).is_ok());
                String line;
                TEST_CHECK(lr.read_line(ns, line).value_or(false) && line.as_ref().contains("207"));
                while (lr.read_line(ns, line).value_or(false) && !line.empty()) {}

                // Decode HTTP chunked XML body
                String xml_chunks;
                for (;;) {
                    if (!lr.read_line(ns, line).value_or(false)) break;
                    usize csz = 0u;
                    for (usize hi = 0u; hi < line.size(); ++hi) {
                        const char ch = line[hi];
                        if (ch == ';') break;
                        const u32 nib = (ch >= '0' && ch <= '9') ? as<u32>(ch - '0')
                                      : (ch >= 'a' && ch <= 'f') ? as<u32>(ch - 'a' + 10)
                                      : (ch >= 'A' && ch <= 'F') ? as<u32>(ch - 'A' + 10)
                                                                 : 99u;
                        if (nib <= 15u) csz = (csz << 4u) | as<usize>(nib);
                    }
                    if (csz == 0u) break;
                    Array<u8> cbuf;
                    cbuf.resize(csz);
                    usize got = 0u;
                    while (got < csz) {
                        const auto rr = lr.read_some(ns, MutByteRef(cbuf.data() + got, csz - got));
                        if (rr.is_err() || rr.value() == 0u) break;
                        got += rr.value();
                    }
                    xml_chunks.append(StringRef(reinterpret_cast<const char*>(cbuf.data()), got));
                    keel::discard(lr.read_line(ns, line)); // trailing chunk CRLF
                }
                const auto doc = xml::parse(xml_chunks.as_ref());
                TEST_CHECK(doc.is_ok());
                if (doc.is_ok()) {
                    const xml::NodeView prop = doc.value().root()
                                                   .child_ns(kDavNamespaceUri, "response")
                                                   .child_ns(kDavNamespaceUri, "propstat")
                                                   .child_ns(kDavNamespaceUri, "prop");
                    u32 dn_count = 0u;
                    for (const xml::NodeView dn : prop.elements_ns(kDavNamespaceUri, "displayname")) {
                        ++dn_count;
                        TEST_CHECK(dn.text() == "Красивое Имя");
                    }
                    TEST_CHECK(dn_count == 1u);
                }
            }

            // Remove custom `DAV:displayname` -> falls back to `target.txt`
            Array<DavPropPatch> rm;
            rm.push_back(DavPropPatch::remove_prop(kDavNamespaceUri, "displayname"));
            TEST_CHECK(c.patch_props("/target.txt", rm.as_ref()).is_ok());
            const auto st2 = c.stat_entry("/target.txt");
            TEST_CHECK(st2.is_ok() && st2.value().display_name.as_ref() == "target.txt");
        }

        // 2b. RFC 4918 §10.4 `If:` header conditions & tagged lock scoping
        const auto st_cur = c.stat_entry("/target.txt");
        TEST_CHECK(st_cur.is_ok());
        const String cur_etag = st_cur.is_ok() ? st_cur.value().etag.clone() : String{};

        const auto lk = c.lock("/target.txt", LockScope::Exclusive, DavDepth::Zero, 300u, "tester");
        TEST_CHECK(lk.is_ok());
        const String tok = lk.is_ok() ? lk.value().token.clone() : String{};

        auto send_raw_status = [&](StringRef raw_req) -> u16 {
            auto tr = net::TcpStream::connect_host("127.0.0.1", srv.port());
            if (tr.is_err()) return 0u;
            net::NetStream ns(keel::move(tr.value()));
            net::LineReader lr(4096u);
            if (ns.write_str(raw_req).is_err()) return 0u;
            String status_line;
            if (!lr.read_line(ns, status_line).value_or(false)) return 0u;
            const usize sp1 = status_line.as_ref().find(' ');
            if (sp1 == kInvalidIndex) return 0u;
            const StringRef rest = status_line.as_ref().substr(sp1 + 1u);
            if (rest.size() < 3u) return 0u;
            return as<u16>((rest[0] - '0') * 100 + (rest[1] - '0') * 10 + (rest[2] - '0'));
        };

        // Malformed `If: ()` -> 400 Bad Request
        TEST_CHECK(send_raw_status(
            "GET /dav/other.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nIf: ()\r\nConnection: close\r\n\r\n") == 400u);

        // `If: (<DAV:no-lock>)` -> 412 Precondition Failed
        TEST_CHECK(send_raw_status(
            "GET /dav/other.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nIf: (<DAV:no-lock>)\r\nConnection: close\r\n\r\n") == 412u);

        // `If: (Not <DAV:no-lock>)` -> 200 OK
        TEST_CHECK(send_raw_status(
            "GET /dav/other.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nIf: (Not <DAV:no-lock>)\r\nConnection: close\r\n\r\n") == 200u);

        // `If: (["wrong-etag"])` -> 412, whereas `If: ([cur_etag])` -> 200
        TEST_CHECK(send_raw_status(
            "GET /dav/target.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nIf: ([\"wrong-etag\"])\r\nConnection: close\r\n\r\n") == 412u);
        {
            String ok_etag_req;
            format_into(ok_etag_req,
                "GET /dav/target.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nIf: ([{}])\r\nConnection: close\r\n\r\n",
                cur_etag.as_ref());
            TEST_CHECK(send_raw_status(ok_etag_req.as_ref()) == 200u);
        }

        // Cross-resource tag spoofing: `PUT /dav/target.txt` with `If: </dav/other.txt> (<tok>) (Not <DAV:no-lock>)` -> 423 Locked!
        {
            String spoof_req;
            format_into(spoof_req,
                "PUT /dav/target.txt HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "If: </dav/other.txt> (<{}>) (Not <DAV:no-lock>)\r\n"
                "Content-Length: 2\r\n"
                "Connection: close\r\n\r\nhi",
                tok.as_ref());
            TEST_CHECK(send_raw_status(spoof_req.as_ref()) == 423u);
        }

        // Correctly tagged `If: </dav/target.txt> (<tok>)` -> 204 No Content!
        {
            String valid_tagged_req;
            format_into(valid_tagged_req,
                "PUT /dav/target.txt HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "If: </dav/target.txt> (<{}>)\r\n"
                "Content-Length: 2\r\n"
                "Connection: close\r\n\r\nok",
                tok.as_ref());
            TEST_CHECK(send_raw_status(valid_tagged_req.as_ref()) == 204u);
        }

        // Dual-locked MOVE using both `src_lock_token` and `dst_lock_token`
        const auto lk_other = c.lock("/other.txt", LockScope::Exclusive, DavDepth::Zero, 300u, "tester2");
        TEST_CHECK(lk_other.is_ok());
        if (lk_other.is_ok()) {
            // Missing dst lock token -> 423 Locked
            const auto fail_mv = c.move("/target.txt", "/other.txt", true, tok.as_ref(), {});
            TEST_CHECK(fail_mv.is_err() && fail_mv.error().http_status == 423u);

            // Providing both tagged lock tokens -> 204 succeeds!
            TEST_CHECK(c.move("/target.txt", "/other.txt", true, tok.as_ref(), lk_other.value().token.as_ref()).is_ok());
            TEST_CHECK(c.unlock("/other.txt", lk_other.value().token.as_ref()).is_ok());
        }

        srv.stop();
    }

    // 3. RFC 7616 `SHA-256-sess` & `MD5-sess` Digest Authentication (Server verification + Client negotiation)
    {
        // 3a. Server accepts valid `SHA-256-sess` and `MD5-sess` Authorization headers
        MemoryVfs vfs;
        static constexpr StringRef kSec = "sess-secret";
        TEST_CHECK(vfs.put_file("/s.txt", ByteRef(reinterpret_cast<const u8*>(kSec.data()), kSec.size())).is_ok());

        ServerConfig scfg{};
        scfg.base_path.assign("/dav");
        scfg.realm.assign("sess-realm");
        scfg.enable_digest_auth = true;
        auto srv_res = WebDavServer::create(scfg, &vfs);
        TEST_CHECK(srv_res.is_ok());
        WebDavServer srv = keel::move(srv_res.value());
        srv.set_password_lookup([](StringRef u) -> DigestUserRecord {
            if (u == "alice") return DigestUserRecord::allow("wonderland", PermFlags::ReadWrite);
            return DigestUserRecord::deny();
        });
        TEST_CHECK(srv.start().is_ok());

        // Obtain live server nonce from initial 401
        String server_nonce;
        {
            auto tr = net::TcpStream::connect_host("127.0.0.1", srv.port());
            TEST_CHECK(tr.is_ok());
            if (tr.is_ok()) {
                net::NetStream ns(keel::move(tr.value()));
                net::LineReader lr(4096u);
                TEST_CHECK(ns.write_str("GET /dav/s.txt HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").is_ok());
                String line;
                while (lr.read_line(ns, line).value_or(false) && !line.empty()) {
                    const usize np = line.as_ref().find("nonce=\"");
                    if (np != kInvalidIndex && server_nonce.empty()) {
                        const StringRef after = line.as_ref().substr(np + 7u);
                        const usize eq = after.find('"');
                        if (eq != kInvalidIndex) server_nonce.assign(after.substr(0u, eq));
                    }
                }
            }
        }
        TEST_CHECK(!server_nonce.empty());

        // Verify `SHA-256-sess` against WebDavServer
        if (!server_nonce.empty()) {
            static constexpr StringRef kCnonce = "0123456789abcdef";
            static constexpr StringRef kNc = "00000001";

            auto sha256_hex = [](StringRef s) -> FixedString<68> {
                crypto::Sha256 h;
                h.update(s);
                const auto d = h.finalize();
                char buf[64]{};
                hex_encode_test(d.as_ref(), MutStringRef(buf, sizeof(buf)));
                return FixedString<68>(StringRef(buf, sizeof(buf)));
            };

            const FixedString<68> ha1_base = sha256_hex("alice:sess-realm:wonderland");
            String ha1_sess_in;
            format_into(ha1_sess_in, "{}:{}:{}", ha1_base.as_ref(), server_nonce.as_ref(), kCnonce);
            const FixedString<68> ha1_sess = sha256_hex(ha1_sess_in.as_ref());
            const FixedString<68> ha2 = sha256_hex("GET:/dav/s.txt");
            String kd_in;
            format_into(kd_in, "{}:{}:{}:{}:auth:{}", ha1_sess.as_ref(), server_nonce.as_ref(), kNc, kCnonce, ha2.as_ref());
            const FixedString<68> resp_hex = sha256_hex(kd_in.as_ref());

            String req;
            format_into(
                req,
                "GET /dav/s.txt HTTP/1.1\r\n"
                "Host: 127.0.0.1\r\n"
                "Authorization: Digest username=\"alice\", realm=\"sess-realm\", nonce=\"{}\", "
                "uri=\"/dav/s.txt\", algorithm=SHA-256-sess, qop=auth, nc={}, cnonce=\"{}\", response=\"{}\"\r\n"
                "Connection: close\r\n\r\n",
                server_nonce.as_ref(), kNc, kCnonce, resp_hex.as_ref()
            );

            auto tr = net::TcpStream::connect_host("127.0.0.1", srv.port());
            TEST_CHECK(tr.is_ok());
            if (tr.is_ok()) {
                net::NetStream ns(keel::move(tr.value()));
                net::LineReader lr(4096u);
                TEST_CHECK(ns.write_str(req.as_ref()).is_ok());
                String status_line;
                TEST_CHECK(lr.read_line(ns, status_line).value_or(false) && status_line.as_ref().contains("200"));
            }
        }
        srv.stop();

        // 3b. Client negotiates `SHA-256-sess` when challenged by an external server
        auto lres = net::TcpListener::bind(net::SocketAddr{net::Ipv4Addr::loopback(), 0});
        TEST_CHECK(lres.is_ok());
        if (lres.is_ok()) {
            net::TcpListener listener = keel::move(lres.value());
            const u16 mock_port = listener.local_addr().value().port;
            bool saw_sha256_sess_auth = false;

            auto worker = Thread::spawn([&]() {
                auto ar = listener.accept(5000u);
                if (ar.is_err()) return;
                net::NetStream ns(keel::move(ar.value()));
                net::LineReader lr(4096u);
                String line;

                // Request 1: unauthenticated -> challenge with `algorithm=SHA-256-sess`
                while (lr.read_line(ns, line).value_or(false) && !line.empty()) {}
                static constexpr StringRef kChal =
                    "HTTP/1.1 401 Unauthorized\r\n"
                    "WWW-Authenticate: Digest realm=\"ext-sess\", qop=\"auth\", algorithm=SHA-256-sess, nonce=\"abcdef0123456789\"\r\n"
                    "Content-Length: 0\r\n"
                    "Connection: keep-alive\r\n\r\n";
                if (ns.write_str(kChal).is_err()) return;

                // Request 2: authenticated with `algorithm=SHA-256-sess`
                while (lr.read_line(ns, line).value_or(false) && !line.empty()) {
                    if (line.as_ref().contains("Authorization:") && line.as_ref().contains("SHA-256-sess")) {
                        saw_sha256_sess_auth = true;
                    }
                }
                static constexpr StringRef kOk =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Length: 5\r\n"
                    "Connection: close\r\n\r\nhello";
                keel::discard(ns.write_str(kOk));
            }, "mock_sess_srv");
            TEST_CHECK(worker.is_ok());

            ClientConfig ccfg{};
            ccfg.auth_scheme = AuthScheme::Digest;
            ccfg.username.assign("alice");
            ccfg.password.assign("wonderland");
            String murl;
            format_into(murl, "http://127.0.0.1:{}/dav", as<u32>(mock_port));
            auto mc = WebDavClient::connect_url(murl.as_ref(), ccfg);
            TEST_CHECK(mc.is_ok());
            if (mc.is_ok()) {
                const auto dl = mc.value().download_bytes("/file.txt");
                TEST_CHECK(dl.is_ok() && dl.value().size() == 5u);
            }
            if (worker.is_ok()) worker.value().join();
            TEST_CHECK(saw_sha256_sess_auth);
        }
    }
}

i32 run_cli_serve(StringRef mode, StringRef root_dir, StringRef cert_file, StringRef port_file) {
    auto vfs_res = LocalFsVfs::open(root_dir);
    if (vfs_res.is_err()) return 2;
    LocalFsVfs vfs = keel::move(vfs_res.value());

    ServerConfig cfg{};
    cfg.base_path.assign("/dav");
    cfg.realm.assign("keel-ref-dav");
    cfg.enable_digest_auth = true;
    cfg.enable_locking = true;

    net::SelfSignedCert cert;
    if (mode == "--serve-https") {
        auto cres = net::generate_self_signed_cert("localhost");
        if (cres.is_err()) return 3;
        cert = keel::move(cres.value());
        if (fs_write_text_atomic(cert_file, cert.cert_pem.as_ref()).is_err()) return 4;
        cfg.use_tls = true;
        cfg.tls.cert_chain_pem = cert.cert_pem.as_ref();
        cfg.tls.private_key_pem = cert.private_key_pem.as_ref();
        cfg.tls.pkcs12_der = cert.pkcs12_der.as_ref();
    }

    auto srv_res = WebDavServer::create(cfg, &vfs, [](StringRef u, StringRef p) -> AuthResult {
        if (u == "keeluser" && p == "keelpass") {
            return AuthResult::allow(PermFlags::ReadWrite, u);
        }
        return AuthResult::deny();
    });
    if (srv_res.is_err()) return 5;
    WebDavServer srv = keel::move(srv_res.value());
    srv.set_password_lookup([](StringRef u) -> DigestUserRecord {
        if (u == "keeluser") {
            return DigestUserRecord::allow("keelpass", PermFlags::ReadWrite);
        }
        return DigestUserRecord::deny();
    });

    if (srv.start().is_err()) return 6;

    String port_text;
    format_into(port_text, "{}\n", as<u32>(srv.port()));
    if (fs_write_text_atomic(port_file, port_text.as_ref()).is_err()) return 7;

    u8 tmp[16]{};
    while (stdin_read(MutByteRef(tmp, sizeof(tmp))).value_or(0u) > 0u) {
    }
    srv.stop();
    return 0;
}

i32 run_cli_client_check(StringRef url, StringRef ca_file) {
    ClientConfig cfg{};
    if (!ca_file.empty() && ca_file != "none") {
        cfg.tls.verify_mode = net::TlsVerifyMode::Peer;
        cfg.tls.ca_cert_file = ca_file;
    }

    auto cres = WebDavClient::connect_url(url, cfg);
    if (cres.is_err()) {
        eprintln("connect_url failed: status={}", as<u32>(cres.error().http_status));
        return 10;
    }
    WebDavClient& c = cres.value();

    const auto caps = c.probe_options();
    if (caps.is_err() || !caps.value().dav_class_1) return 11;

    if (c.mkdir("/кириллица").is_err()) return 12;

    Array<u8> data;
    data.resize(140u * 1024u);
    for (usize i = 0u; i < data.size(); ++i) {
        data[i] = as<u8>((i * 47u + 11u) & 0xFFu);
    }

    if (c.upload_bytes("/кириллица/тест файл.bin", data.as_ref()).is_err()) return 13;

    const auto st = c.stat_entry("/кириллица/тест файл.bin");
    if (st.is_err() || st.value().size != data.size()) return 14;

    const auto ls = c.list_dir("/кириллица");
    if (ls.is_err() || ls.value().size() != 1u || ls.value()[0].name.as_ref() != "тест файл.bin") return 15;

    TransferOptions ropts{};
    ropts.resume_offset = 40000u;
    const auto part = c.download_bytes("/кириллица/тест файл.bin", ropts);
    if (part.is_err() || part.value().size() != data.size() - 40000u) return 16;
    if (mem_cmp(part.value().data(), data.data() + 40000u, part.value().size()) != 0) return 17;

    Array<DavPropPatch> pp;
    pp.push_back(DavPropPatch::set_text("urn:ref", "note", "hello-ref"));
    if (c.patch_props("/кириллица/тест файл.bin", pp.as_ref()).is_err()) return 18;

    const auto lk = c.lock("/кириллица/тест файл.bin");
    if (lk.is_err()) return 19;
    if (c.unlock("/кириллица/тест файл.bin", lk.value().token.as_ref()).is_err()) return 20;

    if (c.move("/кириллица/тест файл.bin", "/кириллица/готово.bin").is_err()) return 21;
    if (c.remove("/кириллица/готово.bin").is_err()) return 22;
    if (c.remove("/кириллица").is_err()) return 23;
    return 0;
}

} // namespace

int main(int argc, char** argv) { // keel-lint: ignore
    if (argc >= 2) {
        const StringRef mode(argv[1]);
        if (mode == "--serve-plain" && argc == 4) {
            return run_cli_serve(mode, StringRef(argv[2]), {}, StringRef(argv[3]));
        }
        if (mode == "--serve-https" && argc == 5) {
            return run_cli_serve(mode, StringRef(argv[2]), StringRef(argv[3]), StringRef(argv[4]));
        }
        if (mode == "--client-check" && argc == 4) {
            return run_cli_client_check(StringRef(argv[2]), StringRef(argv[3]));
        }
        eprintln("Invalid CLI arguments");
        return 1;
    }

    {
        LeakCheckScope leak_check;
        test_dates_and_properties();
        test_local_vfs_sandbox();
        test_webdav_core_and_utf8_streaming();
        test_o1_propfind_1100_entries();
        test_auth_matrix_digest_and_bearer();
        test_class2_locks_and_explorer_flow();
        test_tls_reverse_proxy_and_xxe_security();
        test_hardened_rfc4918_and_digest_sess();
    }

    if (g_failed != 0u) {
        eprintln("[test_webdav] FAILED ({} failed, {} passed)", g_failed, g_passed);
        return 1;
    }
    println("[test_webdav] ALL PASSED ({} assertions)", g_passed);
    return 0;
}

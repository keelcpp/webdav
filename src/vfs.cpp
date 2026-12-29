#include "keel/webdav/vfs.h"

#include "keel/format.h"
#include "keel/hash.h"
#include "keel/small_array.h"
#include "keel/time.h"
#include "keel/utf8.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#endif

namespace keel::webdav {

void canonicalize_virtual_path_into(StringRef base, StringRef input_path, PathBuf& out) {
    SmallArray<StringRef, 32> segs;

    auto push_segments = [&segs](StringRef raw) {
        usize i = 0u;
        while (i < raw.size()) {
            while (i < raw.size() && (raw[i] == '/' || raw[i] == '\\')) {
                ++i;
            }
            if (i >= raw.size()) break;
            const usize start = i;
            while (i < raw.size() && raw[i] != '/' && raw[i] != '\\') {
                ++i;
            }
            const StringRef seg = raw.substr(start, i - start);
            if (seg.empty() || seg == ".") {
                continue;
            }
            if (seg == "..") {
                if (!segs.empty()) {
                    segs.pop_back();
                }
                continue;
            }
            segs.push_back(seg);
        }
    };

    const bool is_abs = !input_path.empty() && (input_path[0] == '/' || input_path[0] == '\\');
    if (!is_abs) {
        push_segments(base);
    }
    push_segments(input_path);

    out.clear();
    if (segs.empty()) {
        out.push_back('/');
        return;
    }
    for (usize i = 0u; i < segs.size(); ++i) {
        out.push_back('/');
        out.append(segs[i]);
    }
}

String canonicalize_virtual_path(StringRef base, StringRef input_path, Allocator* alloc) {
    PathBuf buf(alloc);
    canonicalize_virtual_path_into(base, input_path, buf);
    return String::from(buf.as_ref(), alloc);
}

StringRef guess_mime_type(StringRef path) noexcept {
    const StringRef ext = path_extension(path);
    if (ext.empty()) return "application/octet-stream";
    if (ascii_equals_ignore_case(ext, ".txt") || ascii_equals_ignore_case(ext, ".log")) return "text/plain; charset=utf-8";
    if (ascii_equals_ignore_case(ext, ".html") || ascii_equals_ignore_case(ext, ".htm")) return "text/html; charset=utf-8";
    if (ascii_equals_ignore_case(ext, ".css")) return "text/css; charset=utf-8";
    if (ascii_equals_ignore_case(ext, ".csv")) return "text/csv; charset=utf-8";
    if (ascii_equals_ignore_case(ext, ".md")) return "text/markdown; charset=utf-8";
    if (ascii_equals_ignore_case(ext, ".xml")) return "application/xml";
    if (ascii_equals_ignore_case(ext, ".json")) return "application/json";
    if (ascii_equals_ignore_case(ext, ".js") || ascii_equals_ignore_case(ext, ".mjs")) return "application/javascript";
    if (ascii_equals_ignore_case(ext, ".pdf")) return "application/pdf";
    if (ascii_equals_ignore_case(ext, ".zip")) return "application/zip";
    if (ascii_equals_ignore_case(ext, ".gz")) return "application/gzip";
    if (ascii_equals_ignore_case(ext, ".wasm")) return "application/wasm";
    if (ascii_equals_ignore_case(ext, ".png")) return "image/png";
    if (ascii_equals_ignore_case(ext, ".jpg") || ascii_equals_ignore_case(ext, ".jpeg")) return "image/jpeg";
    if (ascii_equals_ignore_case(ext, ".gif")) return "image/gif";
    if (ascii_equals_ignore_case(ext, ".webp")) return "image/webp";
    if (ascii_equals_ignore_case(ext, ".svg")) return "image/svg+xml";
    if (ascii_equals_ignore_case(ext, ".wav")) return "audio/wav";
    if (ascii_equals_ignore_case(ext, ".mp3")) return "audio/mpeg";
    if (ascii_equals_ignore_case(ext, ".flac")) return "audio/flac";
    if (ascii_equals_ignore_case(ext, ".ogg")) return "audio/ogg";
    if (ascii_equals_ignore_case(ext, ".mp4")) return "video/mp4";
    return "application/octet-stream";
}

namespace {

[[nodiscard]] FixedString<48> make_strong_etag(u64 size, i64 mtime_ns, u64 rev = 0u) noexcept {
    const u64 u_mtime = as<u64>(mtime_ns);
    if (rev != 0u) {
        return format_fixed<48>("\"{:x}-{:x}-{:x}\"", size, u_mtime, rev);
    }
    return format_fixed<48>("\"{:x}-{:x}\"", size, u_mtime);
}

void apply_prop_patches_to_array(Array<DavProperty>& props, ArrayRef<DavPropPatch> patches, Allocator* alloc) {
    for (usize p = 0u; p < patches.size(); ++p) {
        const DavPropPatch& patch = patches[p];
        isize found = -1;
        for (usize i = 0u; i < props.size(); ++i) {
            if (props[i].ns_uri.as_ref() == patch.prop.ns_uri.as_ref() &&
                props[i].local_name.as_ref() == patch.prop.local_name.as_ref()) {
                found = as<isize>(i);
                break;
            }
        }
        if (patch.remove) {
            if (found >= 0) {
                props.remove_at(as<usize>(found));
            }
        } else {
            if (found >= 0) {
                props[as<usize>(found)] = patch.prop.clone(alloc);
            } else {
                props.push_back(patch.prop.clone(alloc));
            }
        }
    }
}

[[nodiscard]] bool is_strict_child_vpath(StringRef parent, StringRef candidate) noexcept {
    if (parent == "/") {
        return candidate.size() > 1u && candidate[0] == '/';
    }
    return candidate.size() > parent.size() &&
           candidate.starts_with(parent) &&
           candidate[parent.size()] == '/';
}

[[nodiscard]] Error copy_single_file_via_vfs(Vfs& vfs, StringRef src_vpath, StringRef dst_vpath) {
    // O(1) memory 64 KiB windowed copy via `read_file_stream` / `write_file_stream`
    static constexpr usize kWindowBytes = 65536u;
    ArenaTemp scratch = get_scratch();
    u8* win = scratch.arena().alloc_array<u8>(kWindowBytes);

    u64 offset = 0u;
    bool wrote_any = false;
    for (;;) {
        usize got = 0u;
        const Error rerr = vfs.read_file_stream(src_vpath, offset, kWindowBytes, [&](ByteRef chunk) -> Error {
            const usize space = kWindowBytes - got;
            const usize take = chunk.size() < space ? chunk.size() : space;
            if (take > 0u) {
                mem_copy(win + got, chunk.data(), take);
                got += take;
            }
            return Error::ok();
        });
        if (rerr.is_err()) return rerr;

        if (got == 0u) {
            if (!wrote_any) {
                const Error werr = vfs.write_file_stream(dst_vpath, 0u, true, [](MutByteRef) -> Result<usize> {
                    return usize{0u};
                });
                if (werr.is_err()) return werr;
            }
            break;
        }

        usize cursor = 0u;
        const Error werr = vfs.write_file_stream(dst_vpath, offset, !wrote_any, [&](MutByteRef dst) -> Result<usize> {
            if (cursor >= got) return usize{0u};
            const usize rem = got - cursor;
            const usize take = rem < dst.size() ? rem : dst.size();
            mem_copy(dst.data(), win + cursor, take);
            cursor += take;
            return take;
        });
        if (werr.is_err()) return werr;

        wrote_any = true;
        offset += as<u64>(got);
        if (got < kWindowBytes) break;
    }

    // Preserve dead properties if supported
    const auto dp = vfs.get_dead_props(src_vpath, scratch.allocator());
    if (dp.is_ok() && !dp.value().empty()) {
        Array<DavPropPatch> patches(scratch.allocator());
        patches.reserve(dp.value().size());
        for (usize i = 0u; i < dp.value().size(); ++i) {
            DavPropPatch pp(scratch.allocator());
            pp.remove = false;
            pp.prop = dp.value()[i].clone(scratch.allocator());
            patches.push_back(keel::move(pp));
        }
        keel::discard(vfs.patch_dead_props(dst_vpath, patches.as_ref()));
    }
    return Error::ok();
}

[[nodiscard]] Error remove_tree_via_vfs(Vfs& vfs, StringRef vpath) {
    ArenaTemp scratch = get_scratch();
    const auto st = vfs.stat(vpath, scratch.allocator());
    if (st.is_err()) return st.error();
    if (!st.value().is_dir()) {
        return vfs.remove_file(vpath);
    }
    Array<String> children(scratch.allocator());
    Array<bool> child_is_dir(scratch.allocator());
    const Error lerr = vfs.list_dir(
        vpath,
        [&](const DirEntry& de) -> bool {
            children.push_back(canonicalize_virtual_path(vpath, de.name.as_ref(), scratch.allocator()));
            child_is_dir.push_back(de.is_dir());
            return true;
        },
        scratch.allocator()
    );
    if (lerr.is_err()) return lerr;
    for (usize i = 0u; i < children.size(); ++i) {
        if (child_is_dir[i]) {
            const Error e = remove_tree_via_vfs(vfs, children[i].as_ref());
            if (e.is_err()) return e;
        } else {
            const Error e = vfs.remove_file(children[i].as_ref());
            if (e.is_err()) return e;
        }
    }
    return vfs.remove_dir(vpath);
}

[[nodiscard]] Error copy_tree_via_vfs_rec(Vfs& vfs, StringRef src, StringRef dst, DavDepth depth, u32 level) {
    if (level > 128u) return Error{ErrorCode::Overflow, 0};
    ArenaTemp scratch = get_scratch();
    const auto st = vfs.stat(src, scratch.allocator());
    if (st.is_err()) return st.error();

    if (!st.value().is_dir()) {
        return copy_single_file_via_vfs(vfs, src, dst);
    }

    const Error merr = vfs.make_dir(dst);
    if (merr.is_err() && merr.code != ErrorCode::AlreadyExists) return merr;

    // Copy collection dead properties
    const auto dp = vfs.get_dead_props(src, scratch.allocator());
    if (dp.is_ok() && !dp.value().empty()) {
        Array<DavPropPatch> patches(scratch.allocator());
        for (usize i = 0u; i < dp.value().size(); ++i) {
            DavPropPatch pp(scratch.allocator());
            pp.remove = false;
            pp.prop = dp.value()[i].clone(scratch.allocator());
            patches.push_back(keel::move(pp));
        }
        keel::discard(vfs.patch_dead_props(dst, patches.as_ref()));
    }

    if (depth == DavDepth::Zero) return Error::ok();

    Array<String> child_names(scratch.allocator());
    const Error lerr = vfs.list_dir(
        src,
        [&](const DirEntry& de) -> bool {
            child_names.push_back(String::from(de.name.as_ref(), scratch.allocator()));
            return true;
        },
        scratch.allocator()
    );
    if (lerr.is_err()) return lerr;

    for (usize i = 0u; i < child_names.size(); ++i) {
        const String c_src = canonicalize_virtual_path(src, child_names[i].as_ref(), scratch.allocator());
        const String c_dst = canonicalize_virtual_path(dst, child_names[i].as_ref(), scratch.allocator());
        const Error ce = copy_tree_via_vfs_rec(
            vfs,
            c_src.as_ref(),
            c_dst.as_ref(),
            depth == DavDepth::One ? DavDepth::Zero : DavDepth::Infinity,
            level + 1u
        );
        if (ce.is_err()) return ce;
    }
    return Error::ok();
}

} // namespace

Error Vfs::copy(StringRef from_vpath, StringRef to_vpath, DavDepth depth, bool overwrite) {
    PathBuf src_c;
    PathBuf dst_c;
    canonicalize_virtual_path_into("/", from_vpath, src_c);
    canonicalize_virtual_path_into("/", to_vpath, dst_c);
    if (src_c.as_ref() == dst_c.as_ref() || is_strict_child_vpath(src_c.as_ref(), dst_c.as_ref())) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    ArenaTemp scratch = get_scratch();
    const auto src_st = stat(src_c.as_ref(), scratch.allocator());
    if (src_st.is_err()) return src_st.error();

    const auto dst_st = stat(dst_c.as_ref(), scratch.allocator());
    if (dst_st.is_ok()) {
        if (!overwrite) return Error{ErrorCode::AlreadyExists, 0};
        const Error rem_e = remove_tree_via_vfs(*this, dst_c.as_ref());
        if (rem_e.is_err()) return rem_e;
    } else if (dst_st.error().code != ErrorCode::NotFound) {
        return dst_st.error();
    }

    // Ensure destination parent exists per RFC 4918 §9.8.5 (`409 Conflict` when missing)
    const StringRef dst_parent = path_dirname(dst_c.as_ref());
    if (!dst_parent.empty() && dst_parent != "/") {
        const auto pst = stat(dst_parent, scratch.allocator());
        if (pst.is_err() || !pst.value().is_dir()) {
            return Error{ErrorCode::NotFound, 0};
        }
    }

    return copy_tree_via_vfs_rec(*this, src_c.as_ref(), dst_c.as_ref(), depth, 0u);
}

Error Vfs::set_mtime_ns(StringRef vpath, i64 mtime_ns) {
    keel::unused(vpath, mtime_ns);
    return Error{ErrorCode::NotSupported, 0};
}

Result<Array<DavProperty>> Vfs::get_dead_props(StringRef vpath, Allocator* alloc) {
    keel::unused(vpath);
    return Array<DavProperty>(alloc ? alloc : default_allocator());
}

Error Vfs::patch_dead_props(StringRef vpath, ArrayRef<DavPropPatch> patches) {
    keel::unused(vpath, patches);
    return Error{ErrorCode::NotSupported, 0};
}

// ============================================================================
// LocalFsVfs
// ============================================================================

struct LocalFsVfs::DeadEntry {
    String path;
    Array<DavProperty> props;

    explicit DeadEntry(Allocator* alloc) noexcept : path(alloc), props(alloc) {}
};

struct LocalFsVfs::State {
    Allocator* alloc = nullptr;
    String root_real;
    Mutex prop_mutex;
    Array<DeadEntry> dead_table;

    explicit State(Allocator* a, String&& real_root) noexcept
        : alloc(a), root_real(keel::move(real_root)), dead_table(a) {}
};

LocalFsVfs::LocalFsVfs() noexcept = default;
LocalFsVfs::~LocalFsVfs() noexcept = default;
LocalFsVfs::LocalFsVfs(LocalFsVfs&&) noexcept = default;
LocalFsVfs& LocalFsVfs::operator=(LocalFsVfs&&) noexcept = default;

namespace {

[[nodiscard]] bool is_within_root(StringRef real_candidate, StringRef real_root) noexcept {
    if (real_root == "/") {
        return real_candidate.starts_with("/");
    }
    if (real_candidate == real_root) {
        return true;
    }
    return real_candidate.size() > real_root.size() &&
           real_candidate.starts_with(real_root) &&
           (real_candidate[real_root.size()] == '/' || real_candidate[real_root.size()] == '\\');
}

[[nodiscard]] Error set_os_file_mtime_ns(StringRef os_path, i64 mtime_ns) noexcept {
#if defined(_WIN32)
    ArenaTemp scratch = get_scratch();
    const i32 wlen = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, os_path.data(), as<i32>(os_path.size()), nullptr, 0);
    if (wlen <= 0) return Error{ErrorCode::InvalidArgument, 0};
    WCHAR* wbuf = scratch.arena().alloc_array<WCHAR>(as<usize>(wlen) + 1u);
    if (MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, os_path.data(), as<i32>(os_path.size()), wbuf, wlen) <= 0) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    wbuf[wlen] = L'\0';

    const HANDLE h = CreateFileW(
        wbuf,
        FILE_WRITE_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        return Error{ErrorCode::IoError, as<i32>(GetLastError())};
    }

    // Windows FILETIME is 100-ns ticks since 1601-01-01 (11644473600 seconds before 1970-01-01).
    // Even for `Limits<i64>::kMin` (~year 1677), `ticks` stays strictly positive (> 1601).
    static constexpr i64 kTicksBetween1601And1970 = 116444736000000000LL;
    const u64 uticks = as<u64>(kTicksBetween1601And1970 + (mtime_ns / 100LL));
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(uticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>((uticks >> 32u) & 0xFFFFFFFFULL);

    const BOOL ok = SetFileTime(h, nullptr, nullptr, &ft);
    const DWORD werr = ok ? 0u : GetLastError();
    CloseHandle(h);
    return ok ? Error::ok() : Error{ErrorCode::IoError, as<i32>(werr)};
#else
    ArenaTemp scratch = get_scratch();
    const StringRef cpath = scratch.arena().alloc_string(os_path);
    struct timespec ts[2]{};
    ts[0].tv_nsec = UTIME_OMIT;
    i64 sec = mtime_ns / 1000000000LL;
    i64 nsec = mtime_ns % 1000000000LL;
    if (nsec < 0) {
        nsec += 1000000000LL;
        --sec;
    }
    ts[1].tv_sec = static_cast<decltype(ts[1].tv_sec)>(sec);
    ts[1].tv_nsec = static_cast<decltype(ts[1].tv_nsec)>(nsec);
    if (::utimensat(AT_FDCWD, cpath.data(), ts, AT_SYMLINK_NOFOLLOW) != 0) {
        return Error{ErrorCode::IoError, 0};
    }
    return Error::ok();
#endif
}

} // namespace

Result<LocalFsVfs> LocalFsVfs::open(StringRef root_dir, Allocator* alloc) {
    if (root_dir.empty() || !fs_is_dir(root_dir)) {
        return Error{ErrorCode::NotFound, 0};
    }
    Allocator* a = alloc ? alloc : default_allocator();
    auto real_res = fs_realpath(root_dir, a);
    if (real_res.is_err()) return real_res.error();

    String root = keel::move(real_res.value());
    while (root.size() > 1u && (root.back() == '/' || root.back() == '\\')) {
        root.pop_back();
    }
    return LocalFsVfs(make_unique_in<State>(a, a, keel::move(root)));
}

StringRef LocalFsVfs::root_dir() const noexcept {
    return m_state ? m_state->root_real.as_ref() : StringRef{};
}

Error LocalFsVfs::resolve_sandboxed(StringRef vpath, bool must_exist, PathBuf& out_os_path) const {
    if (!m_state || m_state->root_real.empty()) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    for (usize i = 0u; i < vpath.size(); ++i) {
        if (vpath[i] == '\0') return Error{ErrorCode::InvalidArgument, 0};
    }
    if (!utf8_validate(vpath)) {
        return Error{ErrorCode::InvalidData, 0};
    }

    const StringRef root = m_state->root_real.as_ref();
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") {
        out_os_path.assign(root);
        return Error::ok();
    }

    path_join_into(root, canon.as_ref().substr(1u), out_os_path);

    if (fs_is_symlink(out_os_path.as_ref())) {
        return Error{ErrorCode::PermissionDenied, 0};
    }

    if (must_exist) {
        if (!fs_exists(out_os_path.as_ref())) {
            return Error{ErrorCode::NotFound, 0};
        }
        auto real_res = fs_realpath(out_os_path.as_ref());
        if (real_res.is_err()) return real_res.error();
        if (!is_within_root(real_res.value().as_ref(), root)) {
            return Error{ErrorCode::PermissionDenied, 0};
        }
        return Error::ok();
    }

    const StringRef parent = path_dirname(out_os_path.as_ref());
    if (!fs_exists(parent)) {
        return Error{ErrorCode::NotFound, 0};
    }
    auto parent_real = fs_realpath(parent);
    if (parent_real.is_err()) return parent_real.error();
    if (!is_within_root(parent_real.value().as_ref(), root)) {
        return Error{ErrorCode::PermissionDenied, 0};
    }

    if (fs_exists(out_os_path.as_ref())) {
        auto real_res = fs_realpath(out_os_path.as_ref());
        if (real_res.is_err()) return real_res.error();
        if (!is_within_root(real_res.value().as_ref(), root)) {
            return Error{ErrorCode::PermissionDenied, 0};
        }
    }
    return Error::ok();
}

Result<DirEntry> LocalFsVfs::stat(StringRef vpath, Allocator* alloc) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    const auto st_res = fs_stat(os_path.as_ref());
    if (st_res.is_err()) return st_res.error();

    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    const StringRef base = (canon.as_ref() == "/") ? StringRef("/") : path_basename(canon.as_ref());

    Allocator* mr = alloc ? alloc : default_allocator();
    DirEntry out(mr);
    out.name.assign(base);
    out.href.assign(canon.as_ref());
    out.kind = st_res.value().is_dir ? EntryKind::Directory : EntryKind::File;
    out.size = st_res.value().is_dir ? 0u : st_res.value().size;
    out.mtime_ns = st_res.value().mtime_ns;
    out.ctime_ns = st_res.value().mtime_ns;
    if (!st_res.value().is_dir) {
        out.content_type.assign(guess_mime_type(base));
    }
    out.etag.assign(make_strong_etag(out.size, out.mtime_ns).as_ref());

    auto dp = get_dead_props(canon.as_ref(), mr);
    if (dp.is_ok()) {
        out.dead_props = keel::move(dp.value());
    }
    for (usize i = 0u; i < out.dead_props.size(); ++i) {
        if (out.dead_props[i].ns_uri.as_ref() == kDavNamespaceUri &&
            out.dead_props[i].local_name.as_ref() == "displayname") {
            out.display_name = out.dead_props[i].plain_text(mr);
            return out;
        }
    }
    if (base != "/") out.display_name.assign(base);
    return out;
}

Error LocalFsVfs::list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb, Allocator* alloc) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    if (!fs_is_dir(os_path.as_ref())) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    PathBuf canon_dir;
    canonicalize_virtual_path_into("/", vpath, canon_dir);
    Allocator* mr = alloc ? alloc : default_allocator();

    return fs_read_dir(os_path.as_ref(), [&](const keel::DirEntry& de) -> bool {
        if (fs_is_symlink(de.full_path)) {
            return true;
        }
        const auto st = fs_stat(de.full_path);
        if (st.is_err()) return true;

        DirEntry item(mr);
        item.name.assign(de.name);
        item.href = canonicalize_virtual_path(canon_dir.as_ref(), de.name, mr);
        item.kind = st.value().is_dir ? EntryKind::Directory : EntryKind::File;
        item.size = st.value().is_dir ? 0u : st.value().size;
        item.mtime_ns = st.value().mtime_ns;
        item.ctime_ns = st.value().mtime_ns;
        if (!st.value().is_dir) {
            item.content_type.assign(guess_mime_type(de.name));
        }
        item.etag.assign(make_strong_etag(item.size, item.mtime_ns).as_ref());
        auto dp = get_dead_props(item.href.as_ref(), mr);
        if (dp.is_ok()) {
            item.dead_props = keel::move(dp.value());
        }
        bool custom_dn = false;
        for (usize i = 0u; i < item.dead_props.size(); ++i) {
            if (item.dead_props[i].ns_uri.as_ref() == kDavNamespaceUri &&
                item.dead_props[i].local_name.as_ref() == "displayname") {
                item.display_name = item.dead_props[i].plain_text(mr);
                custom_dn = true;
                break;
            }
        }
        if (!custom_dn) item.display_name.assign(de.name);
        return cb(item);
    });
}

Error LocalFsVfs::make_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::AlreadyExists, 0};

    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(canon.as_ref(), false, os_path));
    if (fs_exists(os_path.as_ref())) return Error{ErrorCode::AlreadyExists, 0};
    return fs_create_dir(os_path.as_ref());
}

Error LocalFsVfs::remove_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};

    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(canon.as_ref(), true, os_path));
    if (!fs_is_dir(os_path.as_ref())) return Error{ErrorCode::NotFound, 0};
    const Error e = fs_remove_all(os_path.as_ref());
    if (e.is_err()) return e;

    LockGuard<Mutex> lk(m_state->prop_mutex);
    usize i = 0u;
    while (i < m_state->dead_table.size()) {
        const StringRef dp = m_state->dead_table[i].path.as_ref();
        if (dp == canon.as_ref() || is_strict_child_vpath(canon.as_ref(), dp)) {
            m_state->dead_table.swap_remove(i);
        } else {
            ++i;
        }
    }
    return Error::ok();
}

Error LocalFsVfs::remove_file(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(canon.as_ref(), true, os_path));
    if (!fs_is_file(os_path.as_ref())) return Error{ErrorCode::NotFound, 0};
    const Error e = fs_remove(os_path.as_ref());
    if (e.is_err()) return e;

    LockGuard<Mutex> lk(m_state->prop_mutex);
    for (usize i = 0u; i < m_state->dead_table.size(); ++i) {
        if (m_state->dead_table[i].path.as_ref() == canon.as_ref()) {
            m_state->dead_table.swap_remove(i);
            break;
        }
    }
    return Error::ok();
}

Error LocalFsVfs::rename(StringRef from_vpath, StringRef to_vpath, bool overwrite) {
    PathBuf from_c;
    PathBuf to_c;
    canonicalize_virtual_path_into("/", from_vpath, from_c);
    canonicalize_virtual_path_into("/", to_vpath, to_c);
    if (from_c.as_ref() == "/" || to_c.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};
    if (from_c.as_ref() == to_c.as_ref() || is_strict_child_vpath(from_c.as_ref(), to_c.as_ref())) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    PathBuf from_os;
    PathBuf to_os;
    KEEL_TRY(resolve_sandboxed(from_c.as_ref(), true, from_os));
    KEEL_TRY(resolve_sandboxed(to_c.as_ref(), false, to_os));

    if (fs_exists(to_os.as_ref())) {
        if (!overwrite) return Error{ErrorCode::AlreadyExists, 0};
        KEEL_TRY(fs_remove_all(to_os.as_ref()));
    }
    KEEL_TRY(fs_rename(from_os.as_ref(), to_os.as_ref()));

    LockGuard<Mutex> lk(m_state->prop_mutex);
    // Drop destination dead props and relocate source dead props
    usize i = 0u;
    while (i < m_state->dead_table.size()) {
        const StringRef dp = m_state->dead_table[i].path.as_ref();
        if (dp == to_c.as_ref() || is_strict_child_vpath(to_c.as_ref(), dp)) {
            m_state->dead_table.swap_remove(i);
        } else {
            ++i;
        }
    }
    for (usize j = 0u; j < m_state->dead_table.size(); ++j) {
        const StringRef dp = m_state->dead_table[j].path.as_ref();
        if (dp == from_c.as_ref()) {
            m_state->dead_table[j].path.assign(to_c.as_ref());
        } else if (is_strict_child_vpath(from_c.as_ref(), dp)) {
            String updated(m_state->alloc);
            updated.assign(to_c.as_ref());
            updated.append(dp.substr(from_c.size()));
            m_state->dead_table[j].path = keel::move(updated);
        }
    }
    return Error::ok();
}

namespace {

[[nodiscard]] Error copy_local_os_tree_rec(StringRef src_os, StringRef dst_os, DavDepth depth, u32 level) {
    if (level > 128u) return Error{ErrorCode::Overflow, 0};
    if (fs_is_symlink(src_os)) return Error{ErrorCode::PermissionDenied, 0};

    if (!fs_is_dir(src_os)) {
        return fs_copy_file(src_os, dst_os);
    }

    const Error merr = fs_create_dir(dst_os);
    if (merr.is_err() && merr.code != ErrorCode::AlreadyExists) return merr;
    if (depth == DavDepth::Zero) return Error::ok();

    Error step_err = Error::ok();
    const Error rerr = fs_read_dir(src_os, [&](const keel::DirEntry& de) -> bool {
        if (fs_is_symlink(de.full_path)) {
            return true; // Never copy symlinks out of sandbox
        }
        PathBuf child_dst;
        path_join_into(dst_os, de.name, child_dst);
        if (de.is_dir) {
            if (depth == DavDepth::One) {
                const Error e = fs_create_dir(child_dst.as_ref());
                if (e.is_err() && e.code != ErrorCode::AlreadyExists) {
                    step_err = e;
                    return false;
                }
            } else {
                const Error e = copy_local_os_tree_rec(de.full_path, child_dst.as_ref(), DavDepth::Infinity, level + 1u);
                if (e.is_err()) {
                    step_err = e;
                    return false;
                }
            }
        } else {
            const Error e = fs_copy_file(de.full_path, child_dst.as_ref());
            if (e.is_err()) {
                step_err = e;
                return false;
            }
        }
        return true;
    });
    return step_err.is_err() ? step_err : rerr;
}

} // namespace

Error LocalFsVfs::copy(StringRef from_vpath, StringRef to_vpath, DavDepth depth, bool overwrite) {
    PathBuf from_c;
    PathBuf to_c;
    canonicalize_virtual_path_into("/", from_vpath, from_c);
    canonicalize_virtual_path_into("/", to_vpath, to_c);
    if (from_c.as_ref() == to_c.as_ref() || is_strict_child_vpath(from_c.as_ref(), to_c.as_ref())) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    PathBuf from_os;
    PathBuf to_os;
    KEEL_TRY(resolve_sandboxed(from_c.as_ref(), true, from_os));
    KEEL_TRY(resolve_sandboxed(to_c.as_ref(), false, to_os));

    if (fs_exists(to_os.as_ref())) {
        if (!overwrite) return Error{ErrorCode::AlreadyExists, 0};
        KEEL_TRY(fs_remove_all(to_os.as_ref()));
    }

    // Kernel/OS-level O(1) memory file/tree copy without loading large files into user RAM!
    KEEL_TRY(copy_local_os_tree_rec(from_os.as_ref(), to_os.as_ref(), depth, 0u));

    LockGuard<Mutex> lk(m_state->prop_mutex);
    usize i = 0u;
    while (i < m_state->dead_table.size()) {
        const StringRef dp = m_state->dead_table[i].path.as_ref();
        if (dp == to_c.as_ref() || is_strict_child_vpath(to_c.as_ref(), dp)) {
            m_state->dead_table.swap_remove(i);
        } else {
            ++i;
        }
    }

    const usize existing_n = m_state->dead_table.size();
    for (usize j = 0u; j < existing_n; ++j) {
        const StringRef dp = m_state->dead_table[j].path.as_ref();
        String new_path(m_state->alloc);
        if (dp == from_c.as_ref()) {
            new_path.assign(to_c.as_ref());
        } else if (depth != DavDepth::Zero && is_strict_child_vpath(from_c.as_ref(), dp)) {
            const StringRef rel = dp.substr(from_c.size() + 1u);
            if (depth == DavDepth::One && rel.find('/') != kInvalidIndex) {
                continue;
            }
            new_path.assign(to_c.as_ref());
            new_path.append(dp.substr(from_c.size()));
        } else {
            continue;
        }

        DeadEntry cloned(m_state->alloc);
        cloned.path = keel::move(new_path);
        cloned.props.reserve(m_state->dead_table[j].props.size());
        for (usize k = 0u; k < m_state->dead_table[j].props.size(); ++k) {
            cloned.props.push_back(m_state->dead_table[j].props[k].clone(m_state->alloc));
        }
        m_state->dead_table.push_back(keel::move(cloned));
    }
    return Error::ok();
}

Error LocalFsVfs::set_mtime_ns(StringRef vpath, i64 mtime_ns) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    return set_os_file_mtime_ns(os_path.as_ref(), mtime_ns);
}

Error LocalFsVfs::read_file_stream(
    StringRef vpath,
    u64 offset,
    u64 max_bytes,
    FunctionRef<Error(ByteRef chunk)> sink
) {
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(vpath, true, os_path));
    if (!fs_is_file(os_path.as_ref())) return Error{ErrorCode::InvalidArgument, 0};

    auto fres = File::open(os_path.as_ref(), FileMode::Read);
    if (fres.is_err()) return fres.error();
    File& f = fres.value();

    if (offset > 0u) {
        const auto sres = f.seek(as<i64>(offset), SeekOrigin::Begin);
        if (sres.is_err()) return sres.error();
    }

    u8 buf[32768];
    u64 remaining = max_bytes;
    while (remaining > 0u) {
        const usize want = remaining < sizeof(buf) ? as<usize>(remaining) : sizeof(buf);
        const Result<usize> r = f.read(MutByteRef(buf, want));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) break;
        remaining -= as<u64>(r.value());
        const Error se = sink(ByteRef(buf, r.value()));
        if (se.is_err()) return se;
    }
    return Error::ok();
}

Error LocalFsVfs::write_file_stream(
    StringRef vpath,
    u64 offset,
    bool truncate,
    FunctionRef<Result<usize>(MutByteRef buf)> source
) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};

    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(canon.as_ref(), false, os_path));
    if (fs_is_dir(os_path.as_ref())) return Error{ErrorCode::InvalidArgument, 0};

    const FileMode mode = (truncate && offset == 0u) ? FileMode::Write : FileMode::ReadWrite;
    auto fres = File::open(os_path.as_ref(), mode);
    if (fres.is_err()) return fres.error();
    File& f = fres.value();

    if (offset > 0u) {
        const auto sres = f.seek(as<i64>(offset), SeekOrigin::Begin);
        if (sres.is_err()) return sres.error();
    }

    u8 buf[32768];
    u64 total_written = 0u;
    for (;;) {
        const Result<usize> r = source(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) return r.error();
        const usize n = r.value();
        if (n == 0u) break;
        f.write(ByteRef(buf, n));
        if (f.sticky_error().is_err()) return f.sticky_error();
        total_written += as<u64>(n);
    }

    if (truncate && offset > 0u) {
        KEEL_TRY(f.resize(offset + total_written));
    }
    return f.close();
}

Result<Array<DavProperty>> LocalFsVfs::get_dead_props(StringRef vpath, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    LockGuard<Mutex> lk(m_state->prop_mutex);
    Array<DavProperty> out(mr);
    for (usize i = 0u; i < m_state->dead_table.size(); ++i) {
        if (m_state->dead_table[i].path.as_ref() == canon.as_ref()) {
            const Array<DavProperty>& src = m_state->dead_table[i].props;
            out.reserve(src.size());
            for (usize k = 0u; k < src.size(); ++k) {
                out.push_back(src[k].clone(mr));
            }
            break;
        }
    }
    return out;
}

Error LocalFsVfs::patch_dead_props(StringRef vpath, ArrayRef<DavPropPatch> patches) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    PathBuf os_path;
    KEEL_TRY(resolve_sandboxed(canon.as_ref(), true, os_path));

    LockGuard<Mutex> lk(m_state->prop_mutex);
    for (usize i = 0u; i < m_state->dead_table.size(); ++i) {
        if (m_state->dead_table[i].path.as_ref() == canon.as_ref()) {
            apply_prop_patches_to_array(m_state->dead_table[i].props, patches, m_state->alloc);
            return Error::ok();
        }
    }
    DeadEntry de(m_state->alloc);
    de.path.assign(canon.as_ref());
    apply_prop_patches_to_array(de.props, patches, m_state->alloc);
    if (!de.props.empty()) {
        m_state->dead_table.push_back(keel::move(de));
    }
    return Error::ok();
}

// ============================================================================
// MemoryVfs
// ============================================================================

struct MemoryVfs::State {
    struct Node {
        String path;
        String content_type;
        Array<u8> content;
        Array<DavProperty> dead_props;
        i64 mtime_ns = 0;
        i64 ctime_ns = 0;
        u64 rev = 1;
        bool is_dir = false;

        explicit Node(Allocator* alloc) noexcept
            : path(alloc), content_type(alloc), content(alloc), dead_props(alloc) {}
    };

    Allocator* alloc = nullptr;
    SharedMutex mutex;
    Array<Node> nodes;

    explicit State(Allocator* a) noexcept : alloc(a), nodes(a) {
        Node root(a);
        root.path.assign("/");
        root.is_dir = true;
        root.mtime_ns = wall_clock_ns();
        root.ctime_ns = root.mtime_ns;
        nodes.push_back(keel::move(root));
    }

    [[nodiscard]] isize find_unlocked(StringRef vpath) const noexcept {
        for (usize i = 0u; i < nodes.size(); ++i) {
            if (nodes[i].path.as_ref() == vpath) return as<isize>(i);
        }
        return -1;
    }

    [[nodiscard]] DirEntry to_dir_entry_unlocked(const Node& n, Allocator* out_alloc) const {
        DirEntry de(out_alloc);
        const StringRef p = n.path.as_ref();
        de.name.assign(p == "/" ? StringRef("/") : path_basename(p));
        de.href.assign(p);
        de.kind = n.is_dir ? EntryKind::Directory : EntryKind::File;
        de.size = n.is_dir ? 0u : as<u64>(n.content.size());
        de.mtime_ns = n.mtime_ns;
        de.ctime_ns = n.ctime_ns;
        if (!n.is_dir) {
            de.content_type.assign(n.content_type.empty() ? guess_mime_type(de.name.as_ref()) : n.content_type.as_ref());
        }
        de.etag.assign(make_strong_etag(de.size, de.mtime_ns, n.rev).as_ref());
        de.dead_props.reserve(n.dead_props.size());
        bool custom_dn = false;
        for (usize i = 0u; i < n.dead_props.size(); ++i) {
            de.dead_props.push_back(n.dead_props[i].clone(out_alloc));
            if (!custom_dn &&
                n.dead_props[i].ns_uri.as_ref() == kDavNamespaceUri &&
                n.dead_props[i].local_name.as_ref() == "displayname") {
                de.display_name = n.dead_props[i].plain_text(out_alloc);
                custom_dn = true;
            }
        }
        if (!custom_dn && p != "/") {
            de.display_name.assign(de.name.as_ref());
        }
        return de;
    }
};

MemoryVfs::MemoryVfs(Allocator* alloc)
    : m_state(make_unique_in<State>(alloc ? alloc : default_allocator(), alloc ? alloc : default_allocator())) {}

MemoryVfs::~MemoryVfs() noexcept = default;
MemoryVfs::MemoryVfs(MemoryVfs&&) noexcept = default;
MemoryVfs& MemoryVfs::operator=(MemoryVfs&&) noexcept = default;

Error MemoryVfs::put_file(StringRef vpath, ByteRef data, StringRef content_type) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::InvalidArgument, 0};

    // Auto-create ancestor directories for convenience in setup/tests
    SmallArray<usize, 16> slash_positions;
    const StringRef cp = canon.as_ref();
    for (usize i = 1u; i < cp.size(); ++i) {
        if (cp[i] == '/') slash_positions.push_back(i);
    }

    LockGuard<SharedMutex> lk(m_state->mutex);
    const i64 now = wall_clock_ns();
    for (usize s = 0u; s < slash_positions.size(); ++s) {
        const StringRef anc = cp.substr(0u, slash_positions[s]);
        const isize aidx = m_state->find_unlocked(anc);
        if (aidx < 0) {
            State::Node dn(m_state->alloc);
            dn.path.assign(anc);
            dn.is_dir = true;
            dn.mtime_ns = now;
            dn.ctime_ns = now;
            m_state->nodes.push_back(keel::move(dn));
        } else if (!m_state->nodes[as<usize>(aidx)].is_dir) {
            return Error{ErrorCode::InvalidArgument, 0};
        }
    }

    const isize idx = m_state->find_unlocked(cp);
    if (idx >= 0) {
        State::Node& existing = m_state->nodes[as<usize>(idx)];
        if (existing.is_dir) return Error{ErrorCode::InvalidArgument, 0};
        existing.content.clear();
        existing.content.append(data);
        if (!content_type.empty()) existing.content_type.assign(content_type);
        existing.mtime_ns = now;
        ++existing.rev;
        return Error::ok();
    }

    State::Node fn(m_state->alloc);
    fn.path.assign(cp);
    fn.is_dir = false;
    fn.content.append(data);
    fn.content_type.assign(content_type.empty() ? guess_mime_type(cp) : content_type);
    fn.mtime_ns = now;
    fn.ctime_ns = now;
    m_state->nodes.push_back(keel::move(fn));
    return Error::ok();
}

Result<Array<u8>> MemoryVfs::get_file(StringRef vpath, Allocator* alloc) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    Allocator* mr = alloc ? alloc : default_allocator();

    SharedLock<SharedMutex> lk(m_state->mutex);
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0) return Error{ErrorCode::NotFound, 0};
    const State::Node& n = m_state->nodes[as<usize>(idx)];
    if (n.is_dir) return Error{ErrorCode::InvalidArgument, 0};
    return n.content.clone(mr);
}

Result<DirEntry> MemoryVfs::stat(StringRef vpath, Allocator* alloc) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    Allocator* mr = alloc ? alloc : default_allocator();

    SharedLock<SharedMutex> lk(m_state->mutex);
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0) return Error{ErrorCode::NotFound, 0};
    return m_state->to_dir_entry_unlocked(m_state->nodes[as<usize>(idx)], mr);
}

Error MemoryVfs::list_dir(StringRef vpath, FunctionRef<bool(const DirEntry&)> cb, Allocator* alloc) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    Allocator* mr = alloc ? alloc : default_allocator();

    // Snapshot matching immediate children under shared lock so callbacks can safely call Vfs methods without deadlock
    Array<DirEntry> items(mr);
    {
        SharedLock<SharedMutex> lk(m_state->mutex);
        const isize idx = m_state->find_unlocked(canon.as_ref());
        if (idx < 0) return Error{ErrorCode::NotFound, 0};
        if (!m_state->nodes[as<usize>(idx)].is_dir) return Error{ErrorCode::InvalidArgument, 0};

        const StringRef dir_p = canon.as_ref();
        for (usize i = 0u; i < m_state->nodes.size(); ++i) {
            const StringRef np = m_state->nodes[i].path.as_ref();
            if (np == dir_p) continue;
            if (!is_strict_child_vpath(dir_p, np)) continue;
            const StringRef rel = (dir_p == "/") ? np.substr(1u) : np.substr(dir_p.size() + 1u);
            if (rel.find('/') != kInvalidIndex) continue;
            items.push_back(m_state->to_dir_entry_unlocked(m_state->nodes[i], mr));
        }
    }

    for (usize i = 0u; i < items.size(); ++i) {
        if (!cb(items[i])) break;
    }
    return Error::ok();
}

Error MemoryVfs::make_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::AlreadyExists, 0};

    const StringRef parent = path_dirname(canon.as_ref());
    LockGuard<SharedMutex> lk(m_state->mutex);
    if (m_state->find_unlocked(canon.as_ref()) >= 0) {
        return Error{ErrorCode::AlreadyExists, 0};
    }
    const isize pidx = m_state->find_unlocked(parent.empty() ? StringRef("/") : parent);
    if (pidx < 0 || !m_state->nodes[as<usize>(pidx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    const i64 now = wall_clock_ns();
    State::Node dn(m_state->alloc);
    dn.path.assign(canon.as_ref());
    dn.is_dir = true;
    dn.mtime_ns = now;
    dn.ctime_ns = now;
    m_state->nodes.push_back(keel::move(dn));
    return Error::ok();
}

Error MemoryVfs::remove_dir(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};

    LockGuard<SharedMutex> lk(m_state->mutex);
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0 || !m_state->nodes[as<usize>(idx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    usize i = 0u;
    while (i < m_state->nodes.size()) {
        const StringRef np = m_state->nodes[i].path.as_ref();
        if (np == canon.as_ref() || is_strict_child_vpath(canon.as_ref(), np)) {
            m_state->nodes.swap_remove(i);
        } else {
            ++i;
        }
    }
    return Error::ok();
}

Error MemoryVfs::remove_file(StringRef vpath) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    LockGuard<SharedMutex> lk(m_state->mutex);
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0 || m_state->nodes[as<usize>(idx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }
    m_state->nodes.swap_remove(as<usize>(idx));
    return Error::ok();
}

Error MemoryVfs::rename(StringRef from_vpath, StringRef to_vpath, bool overwrite) {
    PathBuf from_c;
    PathBuf to_c;
    canonicalize_virtual_path_into("/", from_vpath, from_c);
    canonicalize_virtual_path_into("/", to_vpath, to_c);
    if (from_c.as_ref() == "/" || to_c.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};
    if (from_c.as_ref() == to_c.as_ref() || is_strict_child_vpath(from_c.as_ref(), to_c.as_ref())) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    LockGuard<SharedMutex> lk(m_state->mutex);
    const isize sidx = m_state->find_unlocked(from_c.as_ref());
    if (sidx < 0) return Error{ErrorCode::NotFound, 0};

    const StringRef dst_parent = path_dirname(to_c.as_ref());
    const isize pidx = m_state->find_unlocked(dst_parent.empty() ? StringRef("/") : dst_parent);
    if (pidx < 0 || !m_state->nodes[as<usize>(pidx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    const isize didx = m_state->find_unlocked(to_c.as_ref());
    if (didx >= 0) {
        if (!overwrite) return Error{ErrorCode::AlreadyExists, 0};
        usize i = 0u;
        while (i < m_state->nodes.size()) {
            const StringRef np = m_state->nodes[i].path.as_ref();
            if (np == to_c.as_ref() || is_strict_child_vpath(to_c.as_ref(), np)) {
                m_state->nodes.swap_remove(i);
            } else {
                ++i;
            }
        }
    }

    for (usize i = 0u; i < m_state->nodes.size(); ++i) {
        const StringRef np = m_state->nodes[i].path.as_ref();
        if (np == from_c.as_ref()) {
            m_state->nodes[i].path.assign(to_c.as_ref());
            if (!m_state->nodes[i].is_dir) {
                m_state->nodes[i].content_type.assign(guess_mime_type(to_c.as_ref()));
            }
            ++m_state->nodes[i].rev;
        } else if (is_strict_child_vpath(from_c.as_ref(), np)) {
            String updated(m_state->alloc);
            updated.assign(to_c.as_ref());
            updated.append(np.substr(from_c.size()));
            m_state->nodes[i].path = keel::move(updated);
            ++m_state->nodes[i].rev;
        }
    }
    return Error::ok();
}

Error MemoryVfs::copy(StringRef from_vpath, StringRef to_vpath, DavDepth depth, bool overwrite) {
    PathBuf from_c;
    PathBuf to_c;
    canonicalize_virtual_path_into("/", from_vpath, from_c);
    canonicalize_virtual_path_into("/", to_vpath, to_c);
    if (from_c.as_ref() == to_c.as_ref() || is_strict_child_vpath(from_c.as_ref(), to_c.as_ref())) {
        return Error{ErrorCode::InvalidArgument, 0};
    }

    LockGuard<SharedMutex> lk(m_state->mutex);
    const isize sidx = m_state->find_unlocked(from_c.as_ref());
    if (sidx < 0) return Error{ErrorCode::NotFound, 0};

    const StringRef dst_parent = path_dirname(to_c.as_ref());
    const isize pidx = m_state->find_unlocked(dst_parent.empty() ? StringRef("/") : dst_parent);
    if (pidx < 0 || !m_state->nodes[as<usize>(pidx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    const isize didx = m_state->find_unlocked(to_c.as_ref());
    if (didx >= 0) {
        if (!overwrite) return Error{ErrorCode::AlreadyExists, 0};
        usize i = 0u;
        while (i < m_state->nodes.size()) {
            const StringRef np = m_state->nodes[i].path.as_ref();
            if (np == to_c.as_ref() || is_strict_child_vpath(to_c.as_ref(), np)) {
                m_state->nodes.swap_remove(i);
            } else {
                ++i;
            }
        }
    }

    const i64 now = wall_clock_ns();
    const usize orig_count = m_state->nodes.size();
    for (usize i = 0u; i < orig_count; ++i) {
        const StringRef np = m_state->nodes[i].path.as_ref();
        String new_path(m_state->alloc);
        if (np == from_c.as_ref()) {
            new_path.assign(to_c.as_ref());
        } else if (depth != DavDepth::Zero && is_strict_child_vpath(from_c.as_ref(), np)) {
            const StringRef rel = (from_c.as_ref() == "/") ? np.substr(1u) : np.substr(from_c.size() + 1u);
            if (depth == DavDepth::One && rel.find('/') != kInvalidIndex) {
                continue;
            }
            new_path.assign(to_c.as_ref());
            new_path.append((from_c.as_ref() == "/") ? np : np.substr(from_c.size()));
        } else {
            continue;
        }

        const State::Node& src_n = m_state->nodes[i];
        State::Node dst_n(m_state->alloc);
        dst_n.path = keel::move(new_path);
        dst_n.is_dir = src_n.is_dir;
        if (!src_n.is_dir) {
            dst_n.content_type.assign(src_n.content_type.empty() ? guess_mime_type(dst_n.path.as_ref())
                                                                 : src_n.content_type.as_ref());
            dst_n.content = src_n.content.clone(m_state->alloc);
        }
        dst_n.mtime_ns = now;
        dst_n.ctime_ns = now;
        dst_n.dead_props.reserve(src_n.dead_props.size());
        for (usize k = 0u; k < src_n.dead_props.size(); ++k) {
            dst_n.dead_props.push_back(src_n.dead_props[k].clone(m_state->alloc));
        }
        m_state->nodes.push_back(keel::move(dst_n));
    }
    return Error::ok();
}

Error MemoryVfs::set_mtime_ns(StringRef vpath, i64 mtime_ns) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    LockGuard<SharedMutex> lk(m_state->mutex);
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0) return Error{ErrorCode::NotFound, 0};
    m_state->nodes[as<usize>(idx)].mtime_ns = mtime_ns;
    ++m_state->nodes[as<usize>(idx)].rev;
    return Error::ok();
}

Error MemoryVfs::read_file_stream(
    StringRef vpath,
    u64 offset,
    u64 max_bytes,
    FunctionRef<Error(ByteRef chunk)> sink
) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    Array<u8> slice_copy(default_allocator());
    {
        SharedLock<SharedMutex> lk(m_state->mutex);
        const isize idx = m_state->find_unlocked(canon.as_ref());
        if (idx < 0) return Error{ErrorCode::NotFound, 0};
        const State::Node& n = m_state->nodes[as<usize>(idx)];
        if (n.is_dir) return Error{ErrorCode::InvalidArgument, 0};
        if (offset >= as<u64>(n.content.size()) || max_bytes == 0u) return Error::ok();
        const u64 avail = as<u64>(n.content.size()) - offset;
        const usize take = as<usize>(avail < max_bytes ? avail : max_bytes);
        slice_copy.append(ByteRef(n.content.data() + as<usize>(offset), take));
    }

    usize pos = 0u;
    while (pos < slice_copy.size()) {
        const usize rem = slice_copy.size() - pos;
        const usize step = rem < 32768u ? rem : 32768u;
        const Error se = sink(ByteRef(slice_copy.data() + pos, step));
        if (se.is_err()) return se;
        pos += step;
    }
    return Error::ok();
}

Error MemoryVfs::write_file_stream(
    StringRef vpath,
    u64 offset,
    bool truncate,
    FunctionRef<Result<usize>(MutByteRef buf)> source
) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    if (canon.as_ref() == "/") return Error{ErrorCode::PermissionDenied, 0};
    if (offset > as<u64>(Limits<isize>::kMax)) {
        return Error{ErrorCode::Overflow, 0};
    }

    // Pull incoming network stream outside the mutex so slow network uploads don't block readers!
    Array<u8> incoming(m_state->alloc);
    u8 buf[32768];
    for (;;) {
        const Result<usize> r = source(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) break;
        if (r.value() > as<usize>(Limits<isize>::kMax) - incoming.size()) {
            return Error{ErrorCode::Overflow, 0};
        }
        incoming.append(ByteRef(buf, r.value()));
    }

    if (incoming.size() > as<usize>(Limits<isize>::kMax) - as<usize>(offset)) {
        return Error{ErrorCode::Overflow, 0};
    }

    const StringRef parent = path_dirname(canon.as_ref());
    LockGuard<SharedMutex> lk(m_state->mutex);
    const isize pidx = m_state->find_unlocked(parent.empty() ? StringRef("/") : parent);
    if (pidx < 0 || !m_state->nodes[as<usize>(pidx)].is_dir) {
        return Error{ErrorCode::NotFound, 0};
    }

    const i64 now = wall_clock_ns();
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0) {
        State::Node fn(m_state->alloc);
        fn.path.assign(canon.as_ref());
        fn.is_dir = false;
        fn.content_type.assign(guess_mime_type(canon.as_ref()));
        if (offset > 0u) {
            fn.content.resize(as<usize>(offset));
        }
        fn.content.append(incoming.as_ref());
        fn.mtime_ns = now;
        fn.ctime_ns = now;
        m_state->nodes.push_back(keel::move(fn));
        return Error::ok();
    }

    State::Node& existing = m_state->nodes[as<usize>(idx)];
    if (existing.is_dir) return Error{ErrorCode::InvalidArgument, 0};
    if (truncate && offset == 0u) {
        existing.content = keel::move(incoming);
    } else {
        const usize end_pos = as<usize>(offset) + incoming.size();
        if (truncate || existing.content.size() < end_pos) {
            existing.content.resize(end_pos);
        }
        if (!incoming.empty()) {
            mem_copy(existing.content.data() + as<usize>(offset), incoming.data(), incoming.size());
        }
    }
    existing.mtime_ns = now;
    ++existing.rev;
    return Error::ok();
}

Result<Array<DavProperty>> MemoryVfs::get_dead_props(StringRef vpath, Allocator* alloc) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);
    Allocator* mr = alloc ? alloc : default_allocator();

    SharedLock<SharedMutex> lk(m_state->mutex);
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0) return Error{ErrorCode::NotFound, 0};
    const Array<DavProperty>& src = m_state->nodes[as<usize>(idx)].dead_props;
    Array<DavProperty> out(mr);
    out.reserve(src.size());
    for (usize i = 0u; i < src.size(); ++i) {
        out.push_back(src[i].clone(mr));
    }
    return out;
}

Error MemoryVfs::patch_dead_props(StringRef vpath, ArrayRef<DavPropPatch> patches) {
    PathBuf canon;
    canonicalize_virtual_path_into("/", vpath, canon);

    LockGuard<SharedMutex> lk(m_state->mutex);
    const isize idx = m_state->find_unlocked(canon.as_ref());
    if (idx < 0) return Error{ErrorCode::NotFound, 0};
    apply_prop_patches_to_array(m_state->nodes[as<usize>(idx)].dead_props, patches, m_state->alloc);
    ++m_state->nodes[as<usize>(idx)].rev;
    return Error::ok();
}

} // namespace keel::webdav

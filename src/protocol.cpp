#include "http_wire.h"

#include "keel/calendar.h"
#include "keel/crypto/digest.h"
#include "keel/format.h"
#include "keel/number.h"
#include "keel/os_random.h"
#include "keel/utf8.h"
#include "keel/xml/document.h"
#include "keel/xml/writer.h"

namespace keel::webdav {

namespace {

[[nodiscard]] constexpr i32 parse_month_3(StringRef m) noexcept {
    if (m.size() != 3u) return 0;
    if (ascii_equals_ignore_case(m, "Jan")) return 1;
    if (ascii_equals_ignore_case(m, "Feb")) return 2;
    if (ascii_equals_ignore_case(m, "Mar")) return 3;
    if (ascii_equals_ignore_case(m, "Apr")) return 4;
    if (ascii_equals_ignore_case(m, "May")) return 5;
    if (ascii_equals_ignore_case(m, "Jun")) return 6;
    if (ascii_equals_ignore_case(m, "Jul")) return 7;
    if (ascii_equals_ignore_case(m, "Aug")) return 8;
    if (ascii_equals_ignore_case(m, "Sep")) return 9;
    if (ascii_equals_ignore_case(m, "Oct")) return 10;
    if (ascii_equals_ignore_case(m, "Nov")) return 11;
    if (ascii_equals_ignore_case(m, "Dec")) return 12;
    return 0;
}

[[nodiscard]] constexpr bool parse_fixed_uint(StringRef s, u32& out) noexcept {
    if (s.empty()) return false;
    u32 v = 0u;
    for (usize i = 0u; i < s.size(); ++i) {
        if (!is_ascii_digit(s[i])) return false;
        v = v * 10u + as<u32>(s[i] - '0');
    }
    out = v;
    return true;
}

[[nodiscard]] constexpr bool parse_hms(StringRef hms, u32& hh, u32& mm, u32& ss) noexcept {
    if (hms.size() != 8u || hms[2] != ':' || hms[5] != ':') return false;
    if (!parse_fixed_uint(hms.substr(0u, 2u), hh)) return false;
    if (!parse_fixed_uint(hms.substr(3u, 2u), mm)) return false;
    if (!parse_fixed_uint(hms.substr(6u, 2u), ss)) return false;
    return hh <= 23u && mm <= 59u && ss <= 60u;
}

[[nodiscard]] Result<i64, ParseError> civil_utc_to_ns(
    i32 year, i32 month, i32 day, u32 hh, u32 mm, u32 ss, i64 extra_ns = 0, i64 tz_offset_sec = 0
) noexcept {
    if (month < 1 || month > 12 || day < 1) return ParseError{ErrorCode::InvalidData, 0};
    const i32 max_d = days_in_month(year, month);
    if (day > max_d) return ParseError{ErrorCode::InvalidData, 0};
    const u32 clamped_ss = (ss == 60u) ? 59u : ss;
    const i64 days = days_from_civil(year, month, day);
    const i64 secs = days * 86400LL + as<i64>(hh) * 3600LL + as<i64>(mm) * 60LL + as<i64>(clamped_ss) - tz_offset_sec;
    if (secs > (Limits<i64>::kMax / 1000000000LL) - 2LL || secs < (Limits<i64>::kMin / 1000000000LL) + 2LL) {
        return ParseError{ErrorCode::Overflow, 0};
    }
    return secs * 1000000000LL + extra_ns;
}

void epoch_ns_to_civil_utc(
    i64 epoch_ns,
    i32& year, u32& month, u32& day,
    u32& hh, u32& mm, u32& ss, u32& millis, u32& wday
) noexcept {
    i64 total_sec = epoch_ns / 1000000000LL;
    i64 rem_ns = epoch_ns % 1000000000LL;
    if (rem_ns < 0) {
        rem_ns += 1000000000LL;
        --total_sec;
    }
    millis = as<u32>(rem_ns / 1000000LL);

    i64 days = total_sec / 86400LL;
    i64 sod = total_sec % 86400LL;
    if (sod < 0) {
        sod += 86400LL;
        --days;
    }
    i64 cy = 1970;
    i32 cm = 1;
    i32 cd = 1;
    civil_from_days(days, cy, cm, cd);
    year = as<i32>(cy);
    month = as<u32>(cm);
    day = as<u32>(cd);
    hh = as<u32>(sod / 3600LL);
    mm = as<u32>((sod % 3600LL) / 60LL);
    ss = as<u32>(sod % 60LL);

    // 1970-01-01 was Thursday (4)
    i64 wd = (days + 4LL) % 7LL;
    if (wd < 0) wd += 7LL;
    wday = as<u32>(wd);
}

} // namespace

DavError DavError::from_http_status(u16 status_code) noexcept {
    if (status_code >= 200u && status_code < 300u) return DavError::ok();
    ErrorCode ec = ErrorCode::IoError;
    switch (status_code) {
    case 400u:
    case 405u:
    case 411u:
    case 415u:
    case 422u:
        ec = ErrorCode::InvalidArgument;
        break;
    case 401u:
    case 403u:
        ec = ErrorCode::PermissionDenied;
        break;
    case 404u:
    case 410u:
        ec = ErrorCode::NotFound;
        break;
    case 408u:
    case 504u:
        ec = ErrorCode::TimedOut;
        break;
    case 409u:
    case 412u:
        ec = ErrorCode::AlreadyExists;
        break;
    case 413u:
    case 507u:
        ec = ErrorCode::Overflow;
        break;
    case 416u:
        ec = ErrorCode::OutOfRange;
        break;
    case 423u:
        ec = ErrorCode::WouldBlock;
        break;
    case 501u:
        ec = ErrorCode::NotSupported;
        break;
    default:
        ec = ErrorCode::IoError;
        break;
    }
    return DavError{ec, status_code, 0};
}

DavProperty DavProperty::from_text(StringRef ns, StringRef local, StringRef plain_text,
                                   StringRef lang, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    DavProperty p(mr);
    p.ns_uri.assign(ns);
    p.local_name.assign(local);
    p.xml_lang.assign(lang);
    xml::escape_xml_text_into(plain_text, p.value_xml);
    return p;
}

DavProperty DavProperty::from_xml(StringRef ns, StringRef local, StringRef inner_xml,
                                  StringRef lang, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    DavProperty p(mr);
    p.ns_uri.assign(ns);
    p.local_name.assign(local);
    p.xml_lang.assign(lang);
    p.value_xml.assign(inner_xml);
    return p;
}

String DavProperty::plain_text(Allocator* alloc) const {
    Allocator* mr = alloc ? alloc : default_allocator();
    if (value_xml.empty()) return String(mr);
    ArenaTemp scratch = get_scratch(mr);
    String wrapped(scratch.allocator());
    wrapped.reserve(value_xml.size() + 16u);
    wrapped.append("<w>");
    wrapped.append(value_xml.as_ref());
    wrapped.append("</w>");
    xml::ParseOptions opts{};
    opts.resolve_namespaces = false;
    opts.preserve_whitespace = true;
    const auto parsed = xml::parse_into(scratch.arena(), wrapped.as_ref(), opts);
    if (parsed.is_err()) {
        return String::from(value_xml.as_ref(), mr);
    }
    return String::from(parsed.value().inner_text(scratch.arena()), mr);
}

DavProperty DavProperty::clone(Allocator* alloc) const {
    DavProperty out(alloc);
    out.ns_uri = ns_uri.clone(alloc);
    out.local_name = local_name.clone(alloc);
    out.xml_lang = xml_lang.clone(alloc);
    out.value_xml = value_xml.clone(alloc);
    return out;
}

DavPropPatch DavPropPatch::set_text(StringRef ns, StringRef local, StringRef plain_text,
                                    StringRef lang, Allocator* alloc) {
    DavPropPatch p(alloc);
    p.remove = false;
    p.prop = DavProperty::from_text(ns, local, plain_text, lang, alloc);
    return p;
}

DavPropPatch DavPropPatch::set_xml(StringRef ns, StringRef local, StringRef inner_xml,
                                   StringRef lang, Allocator* alloc) {
    DavPropPatch p(alloc);
    p.remove = false;
    p.prop = DavProperty::from_xml(ns, local, inner_xml, lang, alloc);
    return p;
}

DavPropPatch DavPropPatch::remove_prop(StringRef ns, StringRef local, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    DavPropPatch p(mr);
    p.remove = true;
    p.prop.ns_uri.assign(ns);
    p.prop.local_name.assign(local);
    return p;
}

DirEntry DirEntry::clone(Allocator* alloc) const {
    Allocator* mr = alloc ? alloc : default_allocator();
    DirEntry out(mr);
    out.name = name.clone(mr);
    out.display_name = display_name.clone(mr);
    out.href = href.clone(mr);
    out.etag = etag.clone(mr);
    out.content_type = content_type.clone(mr);
    out.kind = kind;
    out.size = size;
    out.mtime_ns = mtime_ns;
    out.ctime_ns = ctime_ns;
    out.dead_props.reserve(dead_props.size());
    for (usize i = 0u; i < dead_props.size(); ++i) {
        out.dead_props.push_back(dead_props[i].clone(mr));
    }
    return out;
}

Result<i64, ParseError> parse_http_date_ns(StringRef text) noexcept {
    StringRef s = detail::trim_http_ows(text);
    if (s.empty()) return ParseError{ErrorCode::InvalidData, 0};

    // 1. IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) or RFC 850 (`Sunday, 06-Nov-94 08:49:37 GMT`)
    const usize comma = s.find(',');
    if (comma != kInvalidIndex) {
        StringRef rest = detail::trim_http_ows(s.substr(comma + 1u));
        // RFC 850 has hyphens (`06-Nov-94 08:49:37 GMT`)
        if (rest.size() >= 18u && rest[2] == '-' && rest[6] == '-') {
            u32 d = 0u;
            u32 yy = 0u;
            u32 hh = 0u;
            u32 mm = 0u;
            u32 ss = 0u;
            const i32 mon = parse_month_3(rest.substr(3u, 3u));
            if (mon == 0 || !parse_fixed_uint(rest.substr(0u, 2u), d) || !parse_fixed_uint(rest.substr(7u, 2u), yy)) {
                return ParseError{ErrorCode::InvalidData, 0};
            }
            if (rest.size() < 18u || rest[9] != ' ' || !parse_hms(rest.substr(10u, 8u), hh, mm, ss)) {
                return ParseError{ErrorCode::InvalidData, 0};
            }
            const StringRef tz = detail::trim_http_ows(rest.substr(18u));
            if (!ascii_equals_ignore_case(tz, "GMT") && !ascii_equals_ignore_case(tz, "UTC")) {
                return ParseError{ErrorCode::InvalidData, 0};
            }
            const i32 full_year = (yy >= 70u) ? (1900 + as<i32>(yy)) : (2000 + as<i32>(yy));
            return civil_utc_to_ns(full_year, mon, as<i32>(d), hh, mm, ss);
        }

        // IMF-fixdate: `06 Nov 1994 08:49:37 GMT` (also tolerate 1-digit day `6 Nov 1994 ...`)
        const usize sp1 = rest.find(' ');
        if (sp1 == kInvalidIndex) return ParseError{ErrorCode::InvalidData, 0};
        u32 d = 0u;
        if (!parse_fixed_uint(rest.substr(0u, sp1), d)) return ParseError{ErrorCode::InvalidData, 0};
        rest = detail::trim_http_ows(rest.substr(sp1 + 1u));
        if (rest.size() < 18u || rest[3] != ' ' || rest[8] != ' ') return ParseError{ErrorCode::InvalidData, 0};
        const i32 mon = parse_month_3(rest.substr(0u, 3u));
        u32 yyyy = 0u;
        u32 hh = 0u;
        u32 mm = 0u;
        u32 ss = 0u;
        if (mon == 0 || !parse_fixed_uint(rest.substr(4u, 4u), yyyy) || !parse_hms(rest.substr(9u, 8u), hh, mm, ss)) {
            return ParseError{ErrorCode::InvalidData, 0};
        }
        const StringRef tz = detail::trim_http_ows(rest.substr(17u));
        if (!ascii_equals_ignore_case(tz, "GMT") && !ascii_equals_ignore_case(tz, "UTC")) {
            return ParseError{ErrorCode::InvalidData, 0};
        }
        return civil_utc_to_ns(as<i32>(yyyy), mon, as<i32>(d), hh, mm, ss);
    }

    // 2. ANSI C asctime (`Sun Nov  6 08:49:37 1994`)
    if (s.size() >= 24u && s[3] == ' ' && s[7] == ' ') {
        const i32 mon = parse_month_3(s.substr(4u, 3u));
        const StringRef day_s = detail::trim_http_ows(s.substr(8u, 2u));
        u32 d = 0u;
        u32 hh = 0u;
        u32 mm = 0u;
        u32 ss = 0u;
        u32 yyyy = 0u;
        if (mon == 0 || !parse_fixed_uint(day_s, d)) return ParseError{ErrorCode::InvalidData, 0};
        if (s[10] != ' ' || !parse_hms(s.substr(11u, 8u), hh, mm, ss) || s[19] != ' ') {
            return ParseError{ErrorCode::InvalidData, 0};
        }
        if (!parse_fixed_uint(detail::trim_http_ows(s.substr(20u)), yyyy)) {
            return ParseError{ErrorCode::InvalidData, 0};
        }
        return civil_utc_to_ns(as<i32>(yyyy), mon, as<i32>(d), hh, mm, ss);
    }

    return ParseError{ErrorCode::InvalidData, 0};
}

FixedString<32> format_http_date(i64 epoch_ns) noexcept {
    static constexpr StringRef kWdays[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr StringRef kMonths[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    i32 year = 1970;
    u32 month = 1u;
    u32 day = 1u;
    u32 hh = 0u;
    u32 mm = 0u;
    u32 ss = 0u;
    u32 millis = 0u;
    u32 wday = 4u;
    epoch_ns_to_civil_utc(epoch_ns, year, month, day, hh, mm, ss, millis, wday);
    const i32 clamped_year = year < 0 ? 0 : (year > 9999 ? 9999 : year);
    return format_fixed<32>("{}, {:02u} {} {:04d} {:02u}:{:02u}:{:02u} GMT",
                            kWdays[wday % 7u], day, kMonths[(month - 1u) % 12u], clamped_year, hh, mm, ss);
}

Result<i64, ParseError> parse_rfc3339_ns(StringRef text) noexcept {
    const StringRef s = detail::trim_http_ows(text);
    // Minimum `YYYY-MM-DDTHH:MM:SSZ` = 20 chars
    if (s.size() < 20u) return ParseError{ErrorCode::InvalidData, 0};
    if (s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't' && s[10] != ' ')) {
        return ParseError{ErrorCode::InvalidData, 0};
    }
    u32 yyyy = 0u;
    u32 mon = 0u;
    u32 dd = 0u;
    u32 hh = 0u;
    u32 mm = 0u;
    u32 ss = 0u;
    if (!parse_fixed_uint(s.substr(0u, 4u), yyyy) ||
        !parse_fixed_uint(s.substr(5u, 2u), mon) ||
        !parse_fixed_uint(s.substr(8u, 2u), dd) ||
        !parse_hms(s.substr(11u, 8u), hh, mm, ss)) {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    usize pos = 19u;
    i64 frac_ns = 0;
    if (pos < s.size() && (s[pos] == '.' || s[pos] == ',')) {
        ++pos;
        const usize f_start = pos;
        i64 scale = 100000000LL;
        while (pos < s.size() && is_ascii_digit(s[pos])) {
            if (scale > 0) {
                frac_ns += as<i64>(s[pos] - '0') * scale;
                scale /= 10LL;
            }
            ++pos;
        }
        if (pos == f_start) return ParseError{ErrorCode::InvalidData, 0};
    }

    if (pos >= s.size()) return ParseError{ErrorCode::InvalidData, 0};
    i64 tz_sec = 0;
    if (s[pos] == 'Z' || s[pos] == 'z') {
        if (pos + 1u != s.size()) return ParseError{ErrorCode::InvalidData, 0};
    } else if (s[pos] == '+' || s[pos] == '-') {
        const i64 sign = (s[pos] == '-') ? -1LL : 1LL;
        ++pos;
        if (s.size() - pos != 5u || s[pos + 2u] != ':') return ParseError{ErrorCode::InvalidData, 0};
        u32 tzh = 0u;
        u32 tzm = 0u;
        if (!parse_fixed_uint(s.substr(pos, 2u), tzh) || !parse_fixed_uint(s.substr(pos + 3u, 2u), tzm)) {
            return ParseError{ErrorCode::InvalidData, 0};
        }
        if (tzh > 23u || tzm > 59u) return ParseError{ErrorCode::InvalidData, 0};
        tz_sec = sign * (as<i64>(tzh) * 3600LL + as<i64>(tzm) * 60LL);
    } else {
        return ParseError{ErrorCode::InvalidData, 0};
    }

    return civil_utc_to_ns(as<i32>(yyyy), as<i32>(mon), as<i32>(dd), hh, mm, ss, frac_ns, tz_sec);
}

FixedString<32> format_rfc3339(i64 epoch_ns) noexcept {
    i32 year = 1970;
    u32 month = 1u;
    u32 day = 1u;
    u32 hh = 0u;
    u32 mm = 0u;
    u32 ss = 0u;
    u32 millis = 0u;
    u32 wday = 4u;
    epoch_ns_to_civil_utc(epoch_ns, year, month, day, hh, mm, ss, millis, wday);
    const i32 clamped_year = year < 0 ? 0 : (year > 9999 ? 9999 : year);
    return format_fixed<32>("{:04d}-{:02u}-{:02u}T{:02u}:{:02u}:{:02u}Z",
                            clamped_year, month, day, hh, mm, ss);
}

namespace detail {

StringRef trim_http_ows(StringRef s) noexcept {
    usize start = 0u;
    while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
        ++start;
    }
    usize end = s.size();
    while (end > start && (s[end - 1u] == ' ' || s[end - 1u] == '\t' || s[end - 1u] == '\r' || s[end - 1u] == '\n')) {
        --end;
    }
    return s.substr(start, end - start);
}

bool has_ctl_or_crlf(StringRef s) noexcept {
    for (usize i = 0u; i < s.size(); ++i) {
        const u8 b = as<u8>(s[i]);
        if ((b < 0x20u && b != 0x09u) || b == 0x7Fu) return true;
    }
    return false;
}

StringRef http_reason_phrase(u16 status) noexcept {
    switch (status) {
    case 100u: return "Continue";
    case 200u: return "OK";
    case 201u: return "Created";
    case 204u: return "No Content";
    case 206u: return "Partial Content";
    case 207u: return "Multi-Status";
    case 301u: return "Moved Permanently";
    case 302u: return "Found";
    case 304u: return "Not Modified";
    case 307u: return "Temporary Redirect";
    case 308u: return "Permanent Redirect";
    case 400u: return "Bad Request";
    case 401u: return "Unauthorized";
    case 403u: return "Forbidden";
    case 404u: return "Not Found";
    case 405u: return "Method Not Allowed";
    case 408u: return "Request Timeout";
    case 409u: return "Conflict";
    case 411u: return "Length Required";
    case 412u: return "Precondition Failed";
    case 413u: return "Payload Too Large";
    case 414u: return "URI Too Long";
    case 415u: return "Unsupported Media Type";
    case 416u: return "Range Not Satisfiable";
    case 422u: return "Unprocessable Content";
    case 423u: return "Locked";
    case 424u: return "Failed Dependency";
    case 431u: return "Request Header Fields Too Large";
    case 500u: return "Internal Server Error";
    case 501u: return "Not Implemented";
    case 503u: return "Service Unavailable";
    case 507u: return "Insufficient Storage";
    default:   return "Status";
    }
}

void HttpHeaderList::add(StringRef name, StringRef value) {
    items.push_back(HttpHeader(String::from(name, alloc), String::from(value, alloc)));
}

void HttpHeaderList::set(StringRef name, StringRef value) {
    for (usize i = 0u; i < items.size(); ++i) {
        if (ascii_equals_ignore_case(items[i].name.as_ref(), name)) {
            items[i].value.assign(value);
            // Remove any extra duplicate occurrences
            usize j = i + 1u;
            while (j < items.size()) {
                if (ascii_equals_ignore_case(items[j].name.as_ref(), name)) {
                    items.remove_at(j);
                } else {
                    ++j;
                }
            }
            return;
        }
    }
    add(name, value);
}

Optional<StringRef> HttpHeaderList::get(StringRef name) const noexcept {
    for (usize i = 0u; i < items.size(); ++i) {
        if (ascii_equals_ignore_case(items[i].name.as_ref(), name)) {
            return items[i].value.as_ref();
        }
    }
    return kNullOpt;
}

bool HttpHeaderList::has_token_ci(StringRef name, StringRef token) const noexcept {
    for (usize i = 0u; i < items.size(); ++i) {
        if (!ascii_equals_ignore_case(items[i].name.as_ref(), name)) continue;
        const StringRef val = items[i].value.as_ref();
        usize pos = 0u;
        while (pos < val.size()) {
            const usize comma = val.find(',', pos);
            const StringRef item = trim_http_ows(
                comma == kInvalidIndex ? val.substr(pos) : val.substr(pos, comma - pos));
            if (ascii_equals_ignore_case(item, token)) return true;
            if (comma == kInvalidIndex) break;
            pos = comma + 1u;
        }
    }
    return false;
}

namespace {

[[nodiscard]] bool is_valid_header_token(StringRef name) noexcept {
    if (name.empty()) return false;
    for (usize i = 0u; i < name.size(); ++i) {
        const char c = name[i];
        if (is_ascii_alnum(c)) continue;
        switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
        case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            break;
        default:
            return false;
        }
    }
    return true;
}

[[nodiscard]] Error read_header_lines(
    net::NetStream& stream,
    net::LineReader& lr,
    HttpHeaderList& out,
    String& line_buf,
    usize& io_total_bytes,
    usize max_header_bytes
) {
    u32 count = 0u;
    for (;;) {
        const Result<bool> lres = lr.read_line(stream, line_buf, 16384u);
        if (lres.is_err()) return lres.error();
        if (!lres.value()) return Error{ErrorCode::EndOfFile, 0};
        if (line_buf.empty()) return Error::ok();

        io_total_bytes += line_buf.size() + 2u;
        if (io_total_bytes > max_header_bytes || ++count > 256u) {
            return Error{ErrorCode::Overflow, 0};
        }

        // RFC 9112 §5.2: obsolete obs-fold (`SP`/`HTAB` continuation) is rejected with 400
        if (line_buf[0] == ' ' || line_buf[0] == '\t') {
            return Error{ErrorCode::InvalidData, 0};
        }
        const usize colon = line_buf.as_ref().find(':');
        if (colon == kInvalidIndex || colon == 0u) {
            return Error{ErrorCode::InvalidData, 0};
        }
        const StringRef hname = line_buf.as_ref().substr(0u, colon);
        if (!is_valid_header_token(hname)) {
            return Error{ErrorCode::InvalidData, 0};
        }
        const StringRef hval = trim_http_ows(line_buf.as_ref().substr(colon + 1u));
        if (has_ctl_or_crlf(hval)) {
            return Error{ErrorCode::InvalidData, 0};
        }
        out.add(hname, hval);
    }
}

} // namespace

Result<bool> read_http_request_head(
    net::NetStream& stream,
    net::LineReader& lr,
    HttpRequestHead& out,
    usize max_header_bytes
) {
    out.clear();
    String line(out.headers.alloc);
    const Result<bool> first = lr.read_line(stream, line, 16384u);
    if (first.is_err()) return first.error();
    if (!first.value()) return false;

    // RFC 9112 §2.2: tolerate at most one leading empty CRLF before request-line
    if (line.empty()) {
        const Result<bool> second = lr.read_line(stream, line, 16384u);
        if (second.is_err()) return second.error();
        if (!second.value()) return false;
        if (line.empty()) return Error{ErrorCode::InvalidData, 0};
    }

    const StringRef req_line = line.as_ref();
    const usize sp1 = req_line.find(' ');
    if (sp1 == kInvalidIndex || sp1 == 0u) return Error{ErrorCode::InvalidData, 0};
    const usize sp2 = req_line.find(' ', sp1 + 1u);
    if (sp2 == kInvalidIndex || sp2 == sp1 + 1u) return Error{ErrorCode::InvalidData, 0};

    const StringRef method = req_line.substr(0u, sp1);
    const StringRef target = req_line.substr(sp1 + 1u, sp2 - (sp1 + 1u));
    const StringRef ver = req_line.substr(sp2 + 1u);

    if (!is_valid_header_token(method) || has_ctl_or_crlf(target)) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (ver.size() != 8u || !ver.starts_with("HTTP/") || ver[6] != '.' ||
        !is_ascii_digit(ver[5]) || !is_ascii_digit(ver[7])) {
        return Error{ErrorCode::InvalidData, 0};
    }

    out.method.assign(method);
    out.target.assign(target);
    out.version_major = as<u8>(ver[5] - '0');
    out.version_minor = as<u8>(ver[7] - '0');

    usize total_bytes = line.size() + 2u;
    const Error herr = read_header_lines(stream, lr, out.headers, line, total_bytes, max_header_bytes);
    if (herr.is_err()) return herr;
    return true;
}

Error read_http_response_head(
    net::NetStream& stream,
    net::LineReader& lr,
    HttpResponseHead& out,
    usize max_header_bytes
) {
    out.clear();
    String line(out.headers.alloc);
    const Result<bool> first = lr.read_line(stream, line, 16384u);
    if (first.is_err()) return first.error();
    if (!first.value()) return Error{ErrorCode::EndOfFile, 0};

    const StringRef st_line = line.as_ref();
    if (st_line.size() < 12u || !st_line.starts_with("HTTP/") || st_line[6] != '.' ||
        !is_ascii_digit(st_line[5]) || !is_ascii_digit(st_line[7]) || st_line[8] != ' ') {
        return Error{ErrorCode::InvalidData, 0};
    }
    u32 code32 = 0u;
    if (!parse_fixed_uint(st_line.substr(9u, 3u), code32) || code32 < 100u || code32 > 999u) {
        return Error{ErrorCode::InvalidData, 0};
    }
    if (st_line.size() > 12u && st_line[12] != ' ') {
        return Error{ErrorCode::InvalidData, 0};
    }

    out.version_major = as<u8>(st_line[5] - '0');
    out.version_minor = as<u8>(st_line[7] - '0');
    out.status = as<u16>(code32);
    if (st_line.size() > 13u) {
        out.reason.assign(trim_http_ows(st_line.substr(13u)));
    }

    usize total_bytes = line.size() + 2u;
    return read_header_lines(stream, lr, out.headers, line, total_bytes, max_header_bytes);
}

Error write_http_request_head(
    net::NetStream& stream,
    StringRef method,
    StringRef target,
    const HttpHeaderList& headers
) {
    if (has_ctl_or_crlf(method) || has_ctl_or_crlf(target)) {
        return Error{ErrorCode::InvalidArgument, 0};
    }
    ArenaTemp scratch = get_scratch(headers.alloc);
    String buf(scratch.allocator());
    buf.reserve(512u);
    buf.append(method);
    buf.push_back(' ');
    buf.append(target);
    buf.append(" HTTP/1.1\r\n");
    for (usize i = 0u; i < headers.items.size(); ++i) {
        const StringRef hn = headers.items[i].name.as_ref();
        const StringRef hv = headers.items[i].value.as_ref();
        if (has_ctl_or_crlf(hn) || has_ctl_or_crlf(hv)) {
            return Error{ErrorCode::InvalidArgument, 0};
        }
        buf.append(hn);
        buf.append(": ");
        buf.append(hv);
        buf.append("\r\n");
    }
    buf.append("\r\n");
    return stream.write_str(buf.as_ref());
}

Error write_http_response_head(
    net::NetStream& stream,
    u16 status,
    const HttpHeaderList& headers
) {
    ArenaTemp scratch = get_scratch(headers.alloc);
    String buf(scratch.allocator());
    buf.reserve(512u);
    buf.append("HTTP/1.1 ");
    char cbuf[16]{};
    buf.append(format_u64_to(status, MutStringRef(cbuf, sizeof(cbuf))));
    buf.push_back(' ');
    buf.append(http_reason_phrase(status));
    buf.append("\r\n");
    for (usize i = 0u; i < headers.items.size(); ++i) {
        const StringRef hn = headers.items[i].name.as_ref();
        const StringRef hv = headers.items[i].value.as_ref();
        if (has_ctl_or_crlf(hn) || has_ctl_or_crlf(hv)) {
            return Error{ErrorCode::InvalidArgument, 0};
        }
        buf.append(hn);
        buf.append(": ");
        buf.append(hv);
        buf.append("\r\n");
    }
    buf.append("\r\n");
    return stream.write_str(buf.as_ref());
}

namespace {

[[nodiscard]] Result<Optional<u64>> parse_single_content_length(const HttpHeaderList& headers) noexcept {
    bool found = false;
    u64 val = 0u;
    for (usize i = 0u; i < headers.items.size(); ++i) {
        if (!ascii_equals_ignore_case(headers.items[i].name.as_ref(), "Content-Length")) continue;
        const StringRef s = trim_http_ows(headers.items[i].value.as_ref());
        if (s.empty()) return Error{ErrorCode::InvalidData, 0};
        for (usize k = 0u; k < s.size(); ++k) {
            if (!is_ascii_digit(s[k])) return Error{ErrorCode::InvalidData, 0};
        }
        const auto pr = parse_u64(s, 10);
        if (pr.is_err()) return Error{ErrorCode::InvalidData, 0};
        if (found && pr.value() != val) {
            return Error{ErrorCode::InvalidData, 0};
        }
        found = true;
        val = pr.value();
    }
    if (!found) return Optional<u64>(kNullOpt);
    return Optional<u64>(val);
}

[[nodiscard]] bool compute_keep_alive(u8 major, u8 minor, const HttpHeaderList& headers) noexcept {
    if (headers.has_token_ci("Connection", "close")) return false;
    if (major > 1u || (major == 1u && minor >= 1u)) return true;
    return headers.has_token_ci("Connection", "keep-alive");
}

} // namespace

Result<HttpBodySpec> inspect_request_body(const HttpRequestHead& req) noexcept {
    HttpBodySpec spec{};
    spec.keep_alive = compute_keep_alive(req.version_major, req.version_minor, req.headers);

    const bool has_te = req.headers.get("Transfer-Encoding").has_value();
    const auto cl_res = parse_single_content_length(req.headers);
    if (cl_res.is_err()) return cl_res.error();

    if (has_te) {
        // RFC 9112 §6.1: Reject request with both Transfer-Encoding and Content-Length to prevent smuggling!
        if (cl_res.value().has_value()) {
            return Error{ErrorCode::InvalidData, 0};
        }
        if (!req.headers.has_token_ci("Transfer-Encoding", "chunked")) {
            return Error{ErrorCode::NotSupported, 0};
        }
        spec.mode = HttpBodyMode::Chunked;
        return spec;
    }

    if (cl_res.value().has_value()) {
        spec.content_length = *cl_res.value();
        spec.mode = (spec.content_length == 0u) ? HttpBodyMode::None : HttpBodyMode::FixedLength;
        return spec;
    }

    spec.mode = HttpBodyMode::None;
    return spec;
}

Result<HttpBodySpec> inspect_response_body(StringRef req_method, const HttpResponseHead& resp) noexcept {
    HttpBodySpec spec{};
    spec.keep_alive = compute_keep_alive(resp.version_major, resp.version_minor, resp.headers);

    if (ascii_equals_ignore_case(req_method, "HEAD") ||
        (resp.status >= 100u && resp.status < 200u) ||
        resp.status == 204u || resp.status == 304u) {
        spec.mode = HttpBodyMode::None;
        return spec;
    }

    const bool has_te = resp.headers.get("Transfer-Encoding").has_value();
    const auto cl_res = parse_single_content_length(resp.headers);
    if (cl_res.is_err()) return cl_res.error();

    if (has_te) {
        if (cl_res.value().has_value()) {
            return Error{ErrorCode::InvalidData, 0};
        }
        if (!resp.headers.has_token_ci("Transfer-Encoding", "chunked")) {
            return Error{ErrorCode::NotSupported, 0};
        }
        spec.mode = HttpBodyMode::Chunked;
        return spec;
    }

    if (cl_res.value().has_value()) {
        spec.content_length = *cl_res.value();
        spec.mode = (spec.content_length == 0u) ? HttpBodyMode::None : HttpBodyMode::FixedLength;
        return spec;
    }

    spec.mode = HttpBodyMode::UntilClose;
    spec.keep_alive = false;
    return spec;
}

Result<usize> HttpBodyReader::read_some(MutByteRef dst) {
    if (m_eof || dst.empty()) return usize{0u};

    switch (m_spec.mode) {
    case HttpBodyMode::None:
        m_eof = true;
        return usize{0u};

    case HttpBodyMode::FixedLength: {
        if (m_remaining == 0u) {
            m_eof = true;
            return usize{0u};
        }
        const usize want = (as<u64>(dst.size()) < m_remaining) ? dst.size() : as<usize>(m_remaining);
        const Result<usize> r = m_lr->read_some(*m_stream, MutByteRef(dst.data(), want));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) return Error{ErrorCode::EndOfFile, 0};
        m_remaining -= as<u64>(r.value());
        m_total_read += as<u64>(r.value());
        if (m_remaining == 0u) m_eof = true;
        return r.value();
    }

    case HttpBodyMode::UntilClose: {
        const Result<usize> r = m_lr->read_some(*m_stream, dst);
        if (r.is_err()) return r.error();
        if (r.value() == 0u) {
            m_eof = true;
            return usize{0u};
        }
        m_total_read += as<u64>(r.value());
        return r.value();
    }

    case HttpBodyMode::Chunked: {
        while (m_chunk_rem == 0u) {
            ArenaTemp scratch = get_scratch();
            String line(scratch.allocator());
            if (m_need_chunk_crlf) {
                const Result<bool> crlf_res = m_lr->read_line(*m_stream, line, 64u);
                if (crlf_res.is_err()) return crlf_res.error();
                if (!crlf_res.value() || !line.empty()) return Error{ErrorCode::InvalidData, 0};
                m_need_chunk_crlf = false;
            }

            const Result<bool> sz_line = m_lr->read_line(*m_stream, line, 4096u);
            if (sz_line.is_err()) return sz_line.error();
            if (!sz_line.value()) return Error{ErrorCode::EndOfFile, 0};

            StringRef sz_tok = line.as_ref();
            const usize semi = sz_tok.find(';');
            if (semi != kInvalidIndex) {
                sz_tok = sz_tok.substr(0u, semi);
            }
            sz_tok = trim_http_ows(sz_tok);
            if (sz_tok.empty()) return Error{ErrorCode::InvalidData, 0};
            for (usize k = 0u; k < sz_tok.size(); ++k) {
                if (!is_ascii_hex_digit(sz_tok[k])) return Error{ErrorCode::InvalidData, 0};
            }
            const auto csz = parse_u64(sz_tok, 16);
            if (csz.is_err()) return Error{ErrorCode::InvalidData, 0};

            if (csz.value() == 0u) {
                // Consume optional trailer section up to empty CRLF
                u32 trailer_lines = 0u;
                for (;;) {
                    const Result<bool> tr = m_lr->read_line(*m_stream, line, 16384u);
                    if (tr.is_err()) return tr.error();
                    if (!tr.value()) return Error{ErrorCode::EndOfFile, 0};
                    if (line.empty()) break;
                    if (++trailer_lines > 64u) return Error{ErrorCode::Overflow, 0};
                }
                m_eof = true;
                return usize{0u};
            }
            m_chunk_rem = csz.value();
            m_need_chunk_crlf = true;
        }

        const usize want = (as<u64>(dst.size()) < m_chunk_rem) ? dst.size() : as<usize>(m_chunk_rem);
        const Result<usize> r = m_lr->read_some(*m_stream, MutByteRef(dst.data(), want));
        if (r.is_err()) return r.error();
        if (r.value() == 0u) return Error{ErrorCode::EndOfFile, 0};
        m_chunk_rem -= as<u64>(r.value());
        m_total_read += as<u64>(r.value());
        return r.value();
    }
    }
    return usize{0u};
}

Error read_body_bounded(HttpBodyReader& reader, usize max_bytes, Array<u8>& out) {
    out.clear();
    u8 buf[8192];
    for (;;) {
        const Result<usize> r = reader.read_some(MutByteRef(buf, sizeof(buf)));
        if (r.is_err()) return r.error();
        const usize n = r.value();
        if (n == 0u) return Error::ok();
        if (n > max_bytes || out.size() > max_bytes - n) {
            return Error{ErrorCode::Overflow, 0};
        }
        out.append(ByteRef(buf, n));
    }
}

bool drain_body(HttpBodyReader& reader, u64 max_drain_bytes) {
    u8 scratch[4096];
    u64 drained = 0u;
    while (!reader.is_eof()) {
        if (drained >= max_drain_bytes) return false;
        const Result<usize> r = reader.read_some(MutByteRef(scratch, sizeof(scratch)));
        if (r.is_err()) return false;
        if (r.value() == 0u) break;
        drained += as<u64>(r.value());
    }
    return reader.is_eof();
}

Error ChunkedStreamWriter::write_chunk(ByteRef data) {
    if (m_finished) return Error{ErrorCode::InvalidArgument, 0};
    if (data.empty()) return Error::ok();

    static constexpr char kHex[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    char hdr[24]{};
    usize len = data.size();
    char rev[16]{};
    usize digits = 0u;
    while (len > 0u) {
        rev[digits++] = kHex[len & 0xFu];
        len >>= 4u;
    }
    usize p = 0u;
    for (usize i = digits; i > 0u; --i) {
        hdr[p++] = rev[i - 1u];
    }
    hdr[p++] = '\r';
    hdr[p++] = '\n';

    Error err = m_stream->write_str(StringRef(hdr, p));
    if (err.is_err()) return err;
    err = m_stream->write_all(data);
    if (err.is_err()) return err;
    return m_stream->write_str("\r\n");
}

Error ChunkedStreamWriter::finish() {
    if (m_finished) return Error::ok();
    m_finished = true;
    return m_stream->write_str("0\r\n\r\n");
}

String base64_encode(ByteRef data, Allocator* alloc) {
    static constexpr char kTable[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    Allocator* mr = alloc ? alloc : default_allocator();
    String out(mr);
    if (data.empty()) return out;
    out.reserve(((data.size() + 2u) / 3u) * 4u);

    usize i = 0u;
    while (i + 3u <= data.size()) {
        const u32 v = (as<u32>(data[i]) << 16u) | (as<u32>(data[i + 1u]) << 8u) | as<u32>(data[i + 2u]);
        out.push_back(kTable[(v >> 18u) & 0x3Fu]);
        out.push_back(kTable[(v >> 12u) & 0x3Fu]);
        out.push_back(kTable[(v >> 6u) & 0x3Fu]);
        out.push_back(kTable[v & 0x3Fu]);
        i += 3u;
    }
    const usize rem = data.size() - i;
    if (rem == 1u) {
        const u32 v = as<u32>(data[i]) << 16u;
        out.push_back(kTable[(v >> 18u) & 0x3Fu]);
        out.push_back(kTable[(v >> 12u) & 0x3Fu]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2u) {
        const u32 v = (as<u32>(data[i]) << 16u) | (as<u32>(data[i + 1u]) << 8u);
        out.push_back(kTable[(v >> 18u) & 0x3Fu]);
        out.push_back(kTable[(v >> 12u) & 0x3Fu]);
        out.push_back(kTable[(v >> 6u) & 0x3Fu]);
        out.push_back('=');
    }
    return out;
}

namespace {

[[nodiscard]] constexpr i32 b64_val(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return as<i32>(c - 'A');
    if (c >= 'a' && c <= 'z') return as<i32>(c - 'a') + 26;
    if (c >= '0' && c <= '9') return as<i32>(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

} // namespace

Result<Array<u8>> base64_decode(StringRef text, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    const StringRef s = trim_http_ows(text);
    Array<u8> out(mr);
    if (s.empty()) return out;
    if ((s.size() & 3u) != 0u) return Error{ErrorCode::InvalidData, 0};

    out.reserve((s.size() / 4u) * 3u);
    for (usize i = 0u; i < s.size(); i += 4u) {
        const i32 a = b64_val(s[i]);
        const i32 b = b64_val(s[i + 1u]);
        if (a < 0 || b < 0) return Error{ErrorCode::InvalidData, 0};

        const bool pad2 = (s[i + 2u] == '=');
        const bool pad3 = (s[i + 3u] == '=');
        if ((pad2 || pad3) && (i + 4u != s.size())) {
            return Error{ErrorCode::InvalidData, 0};
        }
        if (pad2 && !pad3) return Error{ErrorCode::InvalidData, 0};

        const i32 c = pad2 ? 0 : b64_val(s[i + 2u]);
        const i32 d = pad3 ? 0 : b64_val(s[i + 3u]);
        if (c < 0 || d < 0) return Error{ErrorCode::InvalidData, 0};

        const u32 v = (as<u32>(a) << 18u) | (as<u32>(b) << 12u) | (as<u32>(c) << 6u) | as<u32>(d);
        out.push_back(as<u8>((v >> 16u) & 0xFFu));
        if (!pad2) out.push_back(as<u8>((v >> 8u) & 0xFFu));
        if (!pad3) out.push_back(as<u8>(v & 0xFFu));
    }
    return out;
}

void hex_lower_encode(ByteRef bytes, MutStringRef out) noexcept {
    static constexpr char kHex[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'
    };
    KEEL_BOUNDS_ASSERT(out.size() >= bytes.size() * 2u);
    for (usize i = 0u; i < bytes.size(); ++i) {
        out[i * 2u]      = kHex[(bytes[i] >> 4u) & 0xFu];
        out[i * 2u + 1u] = kHex[bytes[i] & 0xFu];
    }
}

String build_basic_authorization(StringRef user, StringRef password, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(mr);
    String raw(scratch.allocator());
    raw.reserve(user.size() + 1u + password.size());
    raw.append(user);
    raw.push_back(':');
    raw.append(password);
    const String b64 = base64_encode(ByteRef(reinterpret_cast<const u8*>(raw.data()), raw.size()), scratch.allocator());

    String out(mr);
    out.reserve(6u + b64.size());
    out.append("Basic ");
    out.append(b64.as_ref());
    return out;
}

bool parse_basic_authorization(StringRef auth_header, String& out_user, String& out_password, Allocator* alloc) {
    const StringRef s = trim_http_ows(auth_header);
    if (!ascii_starts_with_ignore_case(s, "Basic ")) return false;
    Allocator* mr = alloc ? alloc : out_user.allocator();
    ArenaTemp scratch = get_scratch(mr);
    const auto dec = base64_decode(s.substr(6u), scratch.allocator());
    if (dec.is_err()) return false;
    const StringRef cred(reinterpret_cast<const char*>(dec.value().data()), dec.value().size());
    if (!utf8_validate(cred)) return false;
    const usize colon = cred.find(':');
    if (colon == kInvalidIndex) return false;
    out_user.assign(cred.substr(0u, colon));
    out_password.assign(cred.substr(colon + 1u));
    return true;
}

namespace {

[[nodiscard]] constexpr bool is_sha256_alg(DigestAlg alg) noexcept {
    return alg == DigestAlg::Sha256 || alg == DigestAlg::Sha256Sess;
}

[[nodiscard]] constexpr bool is_sess_alg(DigestAlg alg) noexcept {
    return alg == DigestAlg::Md5Sess || alg == DigestAlg::Sha256Sess;
}

[[nodiscard]] constexpr StringRef digest_alg_wire_name(DigestAlg alg) noexcept {
    switch (alg) {
    case DigestAlg::Md5:        return "MD5";
    case DigestAlg::Md5Sess:    return "MD5-sess";
    case DigestAlg::Sha256:     return "SHA-256";
    case DigestAlg::Sha256Sess: return "SHA-256-sess";
    }
    return "MD5";
}

[[nodiscard]] constexpr u8 digest_alg_strength(DigestAlg alg) noexcept {
    switch (alg) {
    case DigestAlg::Sha256:     return 4u;
    case DigestAlg::Sha256Sess: return 3u;
    case DigestAlg::Md5:        return 2u;
    case DigestAlg::Md5Sess:    return 1u;
    }
    return 0u;
}

[[nodiscard]] FixedString<68> digest_hex_3parts(DigestAlg alg, StringRef p1, StringRef p2, StringRef p3) noexcept {
    FixedString<68> out{};
    if (is_sha256_alg(alg)) {
        crypto::Sha256 h;
        h.update(p1);
        h.update(":");
        h.update(p2);
        h.update(":");
        h.update(p3);
        const auto d = h.finalize();
        char hex[64]{};
        hex_lower_encode(d.as_ref(), MutStringRef(hex, sizeof(hex)));
        out.assign(StringRef(hex, sizeof(hex)));
    } else {
        crypto::Md5 h;
        h.update(p1);
        h.update(":");
        h.update(p2);
        h.update(":");
        h.update(p3);
        const auto d = h.finalize();
        char hex[32]{};
        hex_lower_encode(d.as_ref(), MutStringRef(hex, sizeof(hex)));
        out.assign(StringRef(hex, sizeof(hex)));
    }
    return out;
}

[[nodiscard]] FixedString<68> digest_hex_2parts(DigestAlg alg, StringRef p1, StringRef p2) noexcept {
    FixedString<68> out{};
    if (is_sha256_alg(alg)) {
        crypto::Sha256 h;
        h.update(p1);
        h.update(":");
        h.update(p2);
        const auto d = h.finalize();
        char hex[64]{};
        hex_lower_encode(d.as_ref(), MutStringRef(hex, sizeof(hex)));
        out.assign(StringRef(hex, sizeof(hex)));
    } else {
        crypto::Md5 h;
        h.update(p1);
        h.update(":");
        h.update(p2);
        const auto d = h.finalize();
        char hex[32]{};
        hex_lower_encode(d.as_ref(), MutStringRef(hex, sizeof(hex)));
        out.assign(StringRef(hex, sizeof(hex)));
    }
    return out;
}

[[nodiscard]] FixedString<68> compute_digest_response_hex(
    DigestAlg alg,
    StringRef username,
    StringRef realm,
    StringRef password,
    StringRef method,
    StringRef uri,
    StringRef nonce,
    bool has_qop_auth,
    StringRef nc,
    StringRef cnonce
) noexcept {
    FixedString<68> ha1 = digest_hex_3parts(alg, username, realm, password);
    if (is_sess_alg(alg)) {
        ha1 = digest_hex_3parts(alg, ha1.as_ref(), nonce, cnonce);
    }
    const FixedString<68> ha2 = digest_hex_2parts(alg, method, uri);
    if (!has_qop_auth) {
        return digest_hex_3parts(alg, ha1.as_ref(), nonce, ha2.as_ref());
    }
    FixedString<68> out{};
    if (is_sha256_alg(alg)) {
        crypto::Sha256 h;
        h.update(ha1.as_ref());
        h.update(":");
        h.update(nonce);
        h.update(":");
        h.update(nc);
        h.update(":");
        h.update(cnonce);
        h.update(":auth:");
        h.update(ha2.as_ref());
        const auto d = h.finalize();
        char hex[64]{};
        hex_lower_encode(d.as_ref(), MutStringRef(hex, sizeof(hex)));
        out.assign(StringRef(hex, sizeof(hex)));
    } else {
        crypto::Md5 h;
        h.update(ha1.as_ref());
        h.update(":");
        h.update(nonce);
        h.update(":");
        h.update(nc);
        h.update(":");
        h.update(cnonce);
        h.update(":auth:");
        h.update(ha2.as_ref());
        const auto d = h.finalize();
        char hex[32]{};
        hex_lower_encode(d.as_ref(), MutStringRef(hex, sizeof(hex)));
        out.assign(StringRef(hex, sizeof(hex)));
    }
    return out;
}

// Parses comma-separated `key=val` or `key="quoted\"val"` auth parameters.
template <typename Fn>
bool parse_auth_kv_params(StringRef params_str, Allocator* scratch_alloc, Fn&& on_kv) {
    usize pos = 0u;
    while (pos < params_str.size()) {
        while (pos < params_str.size() && (params_str[pos] == ' ' || params_str[pos] == '\t' || params_str[pos] == ',')) {
            ++pos;
        }
        if (pos >= params_str.size()) break;
        const usize k_start = pos;
        while (pos < params_str.size() && params_str[pos] != '=' && params_str[pos] != ',' &&
               params_str[pos] != ' ' && params_str[pos] != '\t') {
            ++pos;
        }
        const StringRef key = params_str.substr(k_start, pos - k_start);
        while (pos < params_str.size() && (params_str[pos] == ' ' || params_str[pos] == '\t')) {
            ++pos;
        }
        if (key.empty() || pos >= params_str.size() || params_str[pos] != '=') {
            return false;
        }
        ++pos;
        while (pos < params_str.size() && (params_str[pos] == ' ' || params_str[pos] == '\t')) {
            ++pos;
        }
        if (pos >= params_str.size()) return false;

        if (params_str[pos] == '"') {
            ++pos;
            String unquoted(scratch_alloc);
            bool closed = false;
            while (pos < params_str.size()) {
                const char c = params_str[pos++];
                if (c == '"') {
                    closed = true;
                    break;
                }
                if (c == '\\') {
                    if (pos >= params_str.size()) return false;
                    unquoted.push_back(params_str[pos++]);
                } else {
                    unquoted.push_back(c);
                }
            }
            if (!closed) return false;
            on_kv(key, unquoted.as_ref());
        } else {
            const usize v_start = pos;
            while (pos < params_str.size() && params_str[pos] != ',' && params_str[pos] != ' ' && params_str[pos] != '\t') {
                ++pos;
            }
            on_kv(key, params_str.substr(v_start, pos - v_start));
        }
    }
    return true;
}

void append_quoted_param(String& out, StringRef key, StringRef val, bool leading_comma) {
    if (leading_comma) out.append(", ");
    out.append(key);
    out.append("=\"");
    for (usize i = 0u; i < val.size(); ++i) {
        if (val[i] == '"' || val[i] == '\\') out.push_back('\\');
        out.push_back(val[i]);
    }
    out.push_back('"');
}

} // namespace

Optional<DigestChallenge> find_digest_challenge(const HttpHeaderList& headers, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(mr);

    bool found_any = false;
    DigestChallenge best(mr);

    for (usize i = 0u; i < headers.items.size(); ++i) {
        if (!ascii_equals_ignore_case(headers.items[i].name.as_ref(), "WWW-Authenticate")) continue;
        const StringRef v = trim_http_ows(headers.items[i].value.as_ref());
        if (!ascii_starts_with_ignore_case(v, "Digest ")) continue;

        DigestChallenge cand(mr);
        cand.alg = DigestAlg::Md5; // RFC 7616 §3.3 default when algorithm omitted is MD5
        bool supported_alg = true;

        const bool ok = parse_auth_kv_params(v.substr(7u), scratch.allocator(), [&](StringRef k, StringRef val) {
            if (ascii_equals_ignore_case(k, "realm")) {
                cand.realm.assign(val);
            } else if (ascii_equals_ignore_case(k, "nonce")) {
                cand.nonce.assign(val);
            } else if (ascii_equals_ignore_case(k, "opaque")) {
                cand.opaque.assign(val);
            } else if (ascii_equals_ignore_case(k, "stale")) {
                cand.stale = ascii_equals_ignore_case(val, "true");
            } else if (ascii_equals_ignore_case(k, "algorithm")) {
                if (ascii_equals_ignore_case(val, "SHA-256")) {
                    cand.alg = DigestAlg::Sha256;
                } else if (ascii_equals_ignore_case(val, "SHA-256-sess")) {
                    cand.alg = DigestAlg::Sha256Sess;
                } else if (ascii_equals_ignore_case(val, "MD5")) {
                    cand.alg = DigestAlg::Md5;
                } else if (ascii_equals_ignore_case(val, "MD5-sess")) {
                    cand.alg = DigestAlg::Md5Sess;
                } else {
                    supported_alg = false;
                }
            } else if (ascii_equals_ignore_case(k, "qop")) {
                usize p = 0u;
                while (p < val.size()) {
                    const usize cm = val.find(',', p);
                    const StringRef qt = trim_http_ows(cm == kInvalidIndex ? val.substr(p) : val.substr(p, cm - p));
                    if (ascii_equals_ignore_case(qt, "auth")) cand.qop_auth = true;
                    if (cm == kInvalidIndex) break;
                    p = cm + 1u;
                }
            }
        });

        if (!ok || !supported_alg || cand.nonce.empty()) continue;
        if (!found_any || digest_alg_strength(cand.alg) > digest_alg_strength(best.alg)) {
            best = keel::move(cand);
            found_any = true;
        }
    }

    if (!found_any) return kNullOpt;
    return Optional<DigestChallenge>(keel::move(best));
}

String build_digest_authorization(
    const DigestChallenge& challenge,
    StringRef username,
    StringRef password,
    StringRef method,
    StringRef request_uri,
    u32 nonce_count,
    Allocator* alloc
) {
    Allocator* mr = alloc ? alloc : default_allocator();
    u8 rnd[8]{};
    if (os_random_bytes(MutArrayRef<u8>(rnd, sizeof(rnd))).is_err()) {
        const u64 fallback = as<u64>(nonce_count) ^ 0x9E3779B97F4A7C15ULL;
        mem_copy(rnd, &fallback, sizeof(rnd));
    }
    char cnonce_buf[16]{};
    hex_lower_encode(ByteRef(rnd, sizeof(rnd)), MutStringRef(cnonce_buf, sizeof(cnonce_buf)));
    const StringRef cnonce(cnonce_buf, sizeof(cnonce_buf));

    const FixedString<12> nc_str = format_fixed<12>("{:08x}", nonce_count == 0u ? 1u : nonce_count);

    const FixedString<68> resp = compute_digest_response_hex(
        challenge.alg,
        username,
        challenge.realm.as_ref(),
        password,
        method,
        request_uri,
        challenge.nonce.as_ref(),
        challenge.qop_auth,
        nc_str.as_ref(),
        cnonce
    );

    String out(mr);
    out.reserve(256u);
    out.append("Digest ");
    append_quoted_param(out, "username", username, false);
    append_quoted_param(out, "realm", challenge.realm.as_ref(), true);
    append_quoted_param(out, "nonce", challenge.nonce.as_ref(), true);
    append_quoted_param(out, "uri", request_uri, true);
    out.append(", algorithm=");
    out.append(digest_alg_wire_name(challenge.alg));
    append_quoted_param(out, "response", resp.as_ref(), true);
    if (!challenge.opaque.empty()) {
        append_quoted_param(out, "opaque", challenge.opaque.as_ref(), true);
    }
    if (challenge.qop_auth) {
        out.append(", qop=auth, nc=");
        out.append(nc_str.as_ref());
        append_quoted_param(out, "cnonce", cnonce, true);
    } else if (is_sess_alg(challenge.alg)) {
        append_quoted_param(out, "cnonce", cnonce, true);
    }
    return out;
}

bool parse_digest_authorization(StringRef auth_header, DigestClientParams& out) {
    const StringRef s = trim_http_ows(auth_header);
    if (!ascii_starts_with_ignore_case(s, "Digest ")) return false;
    ArenaTemp scratch = get_scratch(out.alloc);
    bool alg_ok = true;
    out.alg = DigestAlg::Md5;

    const bool ok = parse_auth_kv_params(s.substr(7u), scratch.allocator(), [&](StringRef k, StringRef val) {
        if (ascii_equals_ignore_case(k, "username")) out.username.assign(val);
        else if (ascii_equals_ignore_case(k, "realm")) out.realm.assign(val);
        else if (ascii_equals_ignore_case(k, "nonce")) out.nonce.assign(val);
        else if (ascii_equals_ignore_case(k, "uri")) out.uri.assign(val);
        else if (ascii_equals_ignore_case(k, "response")) out.response.assign(val);
        else if (ascii_equals_ignore_case(k, "qop")) out.qop.assign(val);
        else if (ascii_equals_ignore_case(k, "nc")) out.nc.assign(val);
        else if (ascii_equals_ignore_case(k, "cnonce")) out.cnonce.assign(val);
        else if (ascii_equals_ignore_case(k, "opaque")) out.opaque.assign(val);
        else if (ascii_equals_ignore_case(k, "algorithm")) {
            if (ascii_equals_ignore_case(val, "SHA-256")) out.alg = DigestAlg::Sha256;
            else if (ascii_equals_ignore_case(val, "SHA-256-sess")) out.alg = DigestAlg::Sha256Sess;
            else if (ascii_equals_ignore_case(val, "MD5")) out.alg = DigestAlg::Md5;
            else if (ascii_equals_ignore_case(val, "MD5-sess")) out.alg = DigestAlg::Md5Sess;
            else alg_ok = false;
        }
    });

    if (!ok || !alg_ok || out.username.empty() || out.nonce.empty() || out.uri.empty() || out.response.empty()) {
        return false;
    }
    if (is_sess_alg(out.alg) && out.cnonce.empty()) {
        return false;
    }
    if (!out.qop.empty()) {
        if (!ascii_equals_ignore_case(out.qop.as_ref(), "auth") || out.nc.empty() || out.cnonce.empty()) {
            return false;
        }
    }
    return true;
}

bool verify_digest_authorization(
    const DigestClientParams& params,
    StringRef expected_password,
    StringRef method
) noexcept {
    const bool has_qop = !params.qop.empty();
    const FixedString<68> expected = compute_digest_response_hex(
        params.alg,
        params.username.as_ref(),
        params.realm.as_ref(),
        expected_password,
        method,
        params.uri.as_ref(),
        params.nonce.as_ref(),
        has_qop,
        params.nc.as_ref(),
        params.cnonce.as_ref()
    );
    const StringRef got = params.response.as_ref();
    const StringRef exp = expected.as_ref();
    if (got.size() != exp.size()) return false;
    u8 diff = 0u;
    for (usize i = 0u; i < exp.size(); ++i) {
        diff |= as<u8>(to_ascii_lower(got[i])) ^ as<u8>(exp[i]);
    }
    return diff == 0u;
}

String normalize_base_path(StringRef base_path, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    if (base_path.empty() || base_path == "/") {
        return String::from("/", mr);
    }
    return canonicalize_virtual_path("/", base_path, mr);
}

String build_dav_href(StringRef norm_base_path, StringRef vpath, bool is_dir, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    ArenaTemp scratch = get_scratch(mr);
    String joined(scratch.allocator());
    if (norm_base_path.empty() || norm_base_path == "/") {
        joined.assign(vpath.empty() ? StringRef("/") : vpath);
    } else {
        joined.assign(norm_base_path);
        if (!vpath.empty() && vpath != "/") {
            if (!vpath.starts_with("/")) joined.push_back('/');
            joined.append(vpath);
        }
    }
    String encoded = net::percent_encode(joined.as_ref(), false, mr);
    if (is_dir && !encoded.as_ref().ends_with("/")) {
        encoded.push_back('/');
    }
    return encoded;
}

bool map_request_target_to_vpath(StringRef norm_base_path, StringRef raw_target, String& out_vpath) {
    StringRef path_part = raw_target;
    if (raw_target.starts_with("http://") || raw_target.starts_with("https://")) {
        const auto uri = net::parse_uri(raw_target);
        if (uri.is_err()) return false;
        path_part = uri.value().path.empty() ? StringRef("/") : uri.value().path;
    } else {
        const usize qpos = path_part.find('?');
        if (qpos != kInvalidIndex) path_part = path_part.substr(0u, qpos);
        const usize fpos = path_part.find('#');
        if (fpos != kInvalidIndex) path_part = path_part.substr(0u, fpos);
    }
    if (path_part.empty() || path_part[0] != '/') return false;

    ArenaTemp scratch = get_scratch(out_vpath.allocator());
    const auto dec_res = net::percent_decode(path_part, scratch.allocator());
    if (dec_res.is_err()) return false;
    const StringRef decoded = dec_res.value().as_ref();

    // Reject embedded NUL bytes or Invalid UTF-8
    for (usize i = 0u; i < decoded.size(); ++i) {
        if (decoded[i] == '\0') return false;
    }
    if (!utf8_validate(decoded)) return false;

    PathBuf canon(scratch.allocator());
    canonicalize_virtual_path_into("/", decoded, canon);
    const StringRef cp = canon.as_ref();

    if (norm_base_path.empty() || norm_base_path == "/") {
        out_vpath.assign(cp);
        return true;
    }
    if (cp == norm_base_path) {
        out_vpath.assign("/");
        return true;
    }
    if (cp.starts_with(norm_base_path) && cp.size() > norm_base_path.size() && cp[norm_base_path.size()] == '/') {
        out_vpath.assign(cp.substr(norm_base_path.size()));
        return true;
    }
    return false;
}

Optional<DavDepth> parse_depth_header(StringRef val) noexcept {
    const StringRef s = trim_http_ows(val);
    if (s == "0") return DavDepth::Zero;
    if (s == "1") return DavDepth::One;
    if (ascii_equals_ignore_case(s, "infinity") || ascii_starts_with_ignore_case(s, "1,noroot")) {
        return ascii_equals_ignore_case(s, "infinity") ? DavDepth::Infinity : DavDepth::One;
    }
    return kNullOpt;
}

u64 parse_timeout_header(StringRef val, u64 default_sec, u64 max_sec) noexcept {
    const StringRef s = trim_http_ows(val);
    if (s.empty()) return default_sec;

    usize pos = 0u;
    while (pos < s.size()) {
        const usize comma = s.find(',', pos);
        const StringRef tok = trim_http_ows(comma == kInvalidIndex ? s.substr(pos) : s.substr(pos, comma - pos));
        if (ascii_equals_ignore_case(tok, "Infinite")) {
            return max_sec;
        }
        if (ascii_starts_with_ignore_case(tok, "Second-")) {
            const auto pr = parse_u64(tok.substr(7u), 10);
            if (pr.is_ok()) {
                const u64 req = pr.value() == 0u ? 1u : pr.value();
                return (max_sec > 0u && req > max_sec) ? max_sec : req;
            }
        }
        if (comma == kInvalidIndex) break;
        pos = comma + 1u;
    }
    return default_sec;
}

ByteRangeStatus parse_single_byte_range(
    StringRef range_header,
    u64 total_size,
    u64& out_first,
    u64& out_last
) noexcept {
    const StringRef s = trim_http_ows(range_header);
    if (s.empty()) return ByteRangeStatus::NotPresent;
    if (!ascii_starts_with_ignore_case(s, "bytes=")) return ByteRangeStatus::Ignored;
    const StringRef spec = trim_http_ows(s.substr(6u));
    // Multi-range requests are ignored (server falls back to standard 200 OK full entity).
    if (spec.find(',') != kInvalidIndex) return ByteRangeStatus::Ignored;
    const usize dash = spec.find('-');
    if (dash == kInvalidIndex) return ByteRangeStatus::Ignored;

    const StringRef left = trim_http_ows(spec.substr(0u, dash));
    const StringRef right = trim_http_ows(spec.substr(dash + 1u));
    if (left.empty() && right.empty()) return ByteRangeStatus::Ignored;

    if (total_size == 0u) {
        return ByteRangeStatus::Unsatisfiable;
    }

    if (left.empty()) {
        // Suffix range `bytes=-N`
        const auto suflen = parse_u64(right, 10);
        if (suflen.is_err()) return ByteRangeStatus::Ignored;
        if (suflen.value() == 0u) return ByteRangeStatus::Unsatisfiable;
        out_first = (suflen.value() >= total_size) ? 0u : (total_size - suflen.value());
        out_last = total_size - 1u;
        return ByteRangeStatus::Valid;
    }

    const auto first_r = parse_u64(left, 10);
    if (first_r.is_err()) return ByteRangeStatus::Ignored;
    if (first_r.value() >= total_size) return ByteRangeStatus::Unsatisfiable;
    out_first = first_r.value();

    if (right.empty()) {
        out_last = total_size - 1u;
        return ByteRangeStatus::Valid;
    }

    const auto last_r = parse_u64(right, 10);
    if (last_r.is_err() || last_r.value() < out_first) return ByteRangeStatus::Ignored;
    out_last = (last_r.value() >= total_size) ? (total_size - 1u) : last_r.value();
    return ByteRangeStatus::Valid;
}

bool parse_if_header(StringRef if_header, Array<IfClause>& out_clauses, Allocator* alloc) {
    Allocator* mr = alloc ? alloc : default_allocator();
    const StringRef s = trim_http_ows(if_header);
    if (s.empty()) return false;

    const usize initial_count = out_clauses.size();
    bool saw_untagged = false;
    bool saw_tagged = false;
    for (usize k = 0u; k < initial_count; ++k) {
        if (out_clauses[k].has_tag) saw_tagged = true;
        else saw_untagged = true;
    }
    bool has_cur_tag = false;
    StringRef cur_tag{};
    bool tag_used_by_list = true;

    usize i = 0u;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
            ++i;
        }
        if (i >= s.size()) break;

        // `<Resource-Tag>` outside `(...)` starts a Tagged-list group
        if (s[i] == '<') {
            if (saw_untagged || !tag_used_by_list) {
                return false; // RFC 4918 §10.4.2: cannot mix No-tag-list with Tagged-list or leave dangling tag
            }
            const usize close_a = s.find('>', i + 1u);
            if (close_a == kInvalidIndex) return false;
            cur_tag = trim_http_ows(s.substr(i + 1u, close_a - (i + 1u)));
            if (cur_tag.empty()) return false;
            has_cur_tag = true;
            saw_tagged = true;
            tag_used_by_list = false;
            i = close_a + 1u;
            continue;
        }

        if (s[i] != '(') {
            return false;
        }
        ++i; // consume '('

        if (!has_cur_tag) {
            if (saw_tagged) {
                return false; // Cannot mix Tagged-list and No-tag-list across `If:` headers
            }
            saw_untagged = true;
        } else {
            tag_used_by_list = true;
        }

        IfClause clause(mr);
        clause.has_tag = has_cur_tag;
        if (has_cur_tag) {
            clause.resource_tag.assign(cur_tag);
        }

        bool closed_paren = false;
        while (i < s.size()) {
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
                ++i;
            }
            if (i >= s.size()) return false;
            if (s[i] == ')') {
                ++i;
                closed_paren = true;
                break;
            }

            bool neg = false;
            if (s.size() - i >= 3u && ascii_equals_ignore_case(s.substr(i, 3u), "Not")) {
                const usize after_not = i + 3u;
                if (after_not < s.size() &&
                    (s[after_not] == ' ' || s[after_not] == '\t' || s[after_not] == '<' || s[after_not] == '[')) {
                    neg = true;
                    i = after_not;
                    while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) {
                        ++i;
                    }
                }
            }
            if (i >= s.size()) return false;

            if (s[i] == '<') {
                const usize close_a = s.find('>', i + 1u);
                if (close_a == kInvalidIndex) return false;
                const StringRef tok = trim_http_ows(s.substr(i + 1u, close_a - (i + 1u)));
                if (tok.empty()) return false;
                IfCondition cond(mr);
                cond.is_etag = false;
                cond.negated = neg;
                cond.value.assign(tok);
                clause.conditions.push_back(keel::move(cond));
                i = close_a + 1u;
            } else if (s[i] == '[') {
                usize p = i + 1u;
                bool in_quotes = false;
                usize close_b = kInvalidIndex;
                while (p < s.size()) {
                    const char ch = s[p];
                    if (in_quotes) {
                        if (ch == '\\') {
                            ++p;
                            if (p >= s.size()) return false;
                        } else if (ch == '"') {
                            in_quotes = false;
                        }
                    } else if (ch == '"') {
                        in_quotes = true;
                    } else if (ch == ']') {
                        close_b = p;
                        break;
                    }
                    ++p;
                }
                if (close_b == kInvalidIndex) return false;
                const StringRef et = trim_http_ows(s.substr(i + 1u, close_b - (i + 1u)));
                if (et.empty()) return false;
                IfCondition cond(mr);
                cond.is_etag = true;
                cond.negated = neg;
                cond.value.assign(et);
                clause.conditions.push_back(keel::move(cond));
                i = close_b + 1u;
            } else {
                return false;
            }
        }

        if (!closed_paren || clause.conditions.empty()) {
            return false; // Empty `()` list is invalid per RFC 4918 `List = "(" 1*Condition ")"`
        }
        out_clauses.push_back(keel::move(clause));
    }

    return tag_used_by_list && (out_clauses.size() > initial_count);
}

FixedString<64> generate_opaque_lock_token() noexcept {
    u8 rnd[16]{};
    if (os_random_bytes(MutArrayRef<u8>(rnd, sizeof(rnd))).is_err()) {
        const u64 t = as<u64>(wall_clock_ns());
        mem_copy(rnd, &t, sizeof(t));
        const u64 m = monotonic_ns();
        mem_copy(rnd + 8u, &m, sizeof(m));
    }
    // RFC 4122 UUIDv4 version & variant bits
    rnd[6] = as<u8>((rnd[6] & 0x0Fu) | 0x40u);
    rnd[8] = as<u8>((rnd[8] & 0x3Fu) | 0x80u);

    char hex[32]{};
    hex_lower_encode(ByteRef(rnd, sizeof(rnd)), MutStringRef(hex, sizeof(hex)));

    FixedString<64> out("opaquelocktoken:");
    out.append(StringRef(hex + 0u, 8u));
    out.push_back('-');
    out.append(StringRef(hex + 8u, 4u));
    out.push_back('-');
    out.append(StringRef(hex + 12u, 4u));
    out.push_back('-');
    out.append(StringRef(hex + 16u, 4u));
    out.push_back('-');
    out.append(StringRef(hex + 20u, 12u));
    return out;
}

} // namespace detail
} // namespace keel::webdav

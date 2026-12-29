#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <sddl.h>
#include <objbase.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {
constexpr const char* BEGIN = "# BEGIN FOCUSGUARD MANAGED BLOCK";
constexpr const char* END = "# END FOCUSGUARD MANAGED BLOCK";
constexpr const char* POLICY_HEADER = "FOCUSGUARD-POLICY-V1";
constexpr const char* APP_HEADER = "FOCUSGUARD-APP-RULES-V1";
constexpr size_t kMaxHostsBytes = 16 * 1024 * 1024;
constexpr size_t kMaxPolicyBytes = 8 * 1024 * 1024;
constexpr size_t kMaxAuditBytes = 4 * 1024 * 1024;
constexpr size_t kMaxAuditRead = 16 * 1024 * 1024;
constexpr size_t kMaxAppRules = 10000;
constexpr size_t kMaxDomains = 200000;
constexpr size_t kMaxImportBytes = 4 * 1024 * 1024;

enum class ReadStatus { Ok, Missing, Error };
enum class StoreState { Ok, Missing, Corrupt, Error };

std::string Trim(const std::string& s) {
    const char* ws = " \t\r\n";
    size_t a = s.find_first_not_of(ws);
    if (a == std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(ws) - a + 1);
}

bool NormalizeAscii(const std::string& in, std::string& out) {
    if (in.empty() || in.size() > 253) return false;
    std::string s;
    s.reserve(in.size());
    for (unsigned char uc : in) {
        if (uc > 127) return false;
        char c = static_cast<char>(uc);
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        s.push_back(c);
    }
    while (!s.empty() && s.back() == '.') s.pop_back();
    if (s.empty() || s.find('.') == std::string::npos) return false;
    size_t a = 0;
    size_t lastLabelStart = 0;
    size_t lastLabelLen = 0;
    while (a < s.size()) {
        size_t b = s.find('.', a);
        if (b == std::string::npos) b = s.size();
        size_t n = b - a;
        if (!n || n > 63 || s[a] == '-' || s[b - 1] == '-') return false;
        for (size_t i = a; i < b; i++) {
            char c = s[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
        }
        lastLabelStart = a;
        lastLabelLen = n;
        a = b + 1;
    }
    // Reject numeric/IP-like final labels and require a plausible TLD.
    if (lastLabelLen < 2) return false;
    bool tldHasAlpha = false;
    for (size_t i = lastLabelStart; i < lastLabelStart + lastLabelLen; i++) {
        if (s[i] >= 'a' && s[i] <= 'z') tldHasAlpha = true;
    }
    if (!tldHasAlpha) return false;
    out = s;
    return true;
}

bool Normalize(const std::wstring& in, std::string& out) {
    if (in.empty()) return false;
    std::string ascii;
    ascii.reserve(in.size());
    for (wchar_t wc : in) {
        if (wc > 127) return false;
        ascii.push_back(static_cast<char>(wc));
    }
    return NormalizeAscii(ascii, out);
}

bool Sha256Hex(const std::string& data, std::string& hex) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
    DWORD objLen = 0, cb = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen),
                          sizeof(objLen), &cb, 0) < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    std::vector<UCHAR> obj(objLen);
    if (BCryptCreateHash(alg, &hash, obj.data(), static_cast<ULONG>(obj.size()), nullptr, 0, 0) < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    bool ok = true;
    if (!data.empty()) {
        ok = BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                            static_cast<ULONG>(data.size()), 0) >= 0;
    }
    UCHAR digest[32]{};
    if (ok) ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0;
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!ok) return false;
    static const char* digits = "0123456789abcdef";
    hex.resize(64);
    for (size_t i = 0; i < 32; i++) {
        hex[i * 2] = digits[digest[i] >> 4];
        hex[i * 2 + 1] = digits[digest[i] & 0x0f];
    }
    return true;
}

bool RandomHex(size_t bytes, std::string& out) {
    if (bytes == 0 || bytes > 64) return false;
    std::vector<UCHAR> buf(bytes);
    if (BCryptGenRandom(nullptr, buf.data(), static_cast<ULONG>(buf.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return false;
    static const char* digits = "0123456789abcdef";
    out.clear();
    for (UCHAR b : buf) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0f]);
    }
    return true;
}

bool IsHexHash(const std::string& s, bool requireLower) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                  (!requireLower && c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

bool IsReparse(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

ReadStatus ReadFileBytes(const std::wstring& p, size_t maxBytes, std::string& out) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND ||
            e == ERROR_INVALID_NAME) return ReadStatus::Missing;
        return ReadStatus::Error;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        CloseHandle(h);
        return ReadStatus::Error;
    }
    LARGE_INTEGER z{};
    if (!GetFileSizeEx(h, &z) || z.QuadPart < 0 ||
        static_cast<unsigned long long>(z.QuadPart) > maxBytes) {
        CloseHandle(h);
        return ReadStatus::Error;
    }
    out.assign(static_cast<size_t>(z.QuadPart), '\0');
    size_t pos = 0;
    while (pos < out.size()) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(out.size() - pos, 1024 * 1024));
        DWORD got = 0;
        if (!ReadFile(h, &out[pos], want, &got, nullptr) || got == 0) {
            CloseHandle(h);
            return ReadStatus::Error;
        }
        pos += got;
    }
    CloseHandle(h);
    return ReadStatus::Ok;
}

bool SetProtectedAcl(const std::wstring& path, bool directory) {
    const wchar_t* sddl = directory
        ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
        : L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present) {
        std::vector<wchar_t> buf(path.begin(), path.end());
        buf.push_back(L'\0');
        DWORD err = SetNamedSecurityInfoW(
            buf.data(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr);
        ok = (err == ERROR_SUCCESS);
    }
    LocalFree(sd);
    return ok;
}

bool WriteAllAndFlush(HANDLE h, const std::string& data) {
    size_t pos = 0;
    while (pos < data.size()) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(data.size() - pos, 1024 * 1024));
        DWORD wrote = 0;
        if (!WriteFile(h, data.data() + pos, want, &wrote, nullptr) || wrote != want) return false;
        pos += wrote;
    }
    return FlushFileBuffers(h) != FALSE;
}

// Atomically replaces p with data. If backupPath is non-null and p exists, the previous
// p is passed to ReplaceFileW as an atomically created backup.
bool AtomicWriteRaw(const std::wstring& p, const std::string& data,
                    const std::wstring* backupPath, bool secureAcl) {
    if (IsReparse(p)) return false;
    if (backupPath && IsReparse(*backupPath)) return false;
    size_t slash = p.find_last_of(L"\\/");
    std::wstring dir = (slash == std::wstring::npos) ? L"." : p.substr(0, slash);
    std::wstring temp;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 8; attempt++) {
        std::string rnd;
        if (!RandomHex(8, rnd)) rnd = std::to_string(GetCurrentProcessId()) + "_" +
                                              std::to_string(GetTickCount64());
        temp = dir + L"\\.focusguard-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
               std::wstring(rnd.begin(), rnd.end()) + L".tmp";
        h = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_WRITE_THROUGH, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_FILE_EXISTS) return false;
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = WriteAllAndFlush(h, data);
    CloseHandle(h);
    if (ok && secureAcl) ok = SetProtectedAcl(temp, false);
    if (!ok) {
        DeleteFileW(temp.c_str());
        return false;
    }
    DWORD attrs = GetFileAttributesW(p.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES) {
        std::wstring backup = backupPath ? *backupPath : L"";
        if (!ReplaceFileW(p.c_str(), temp.c_str(),
                          backupPath ? backup.c_str() : nullptr,
                          0, nullptr, nullptr)) {
            DeleteFileW(temp.c_str());
            return false;
        }
        if (secureAcl) {
            if (!SetProtectedAcl(p, false)) return false;
            if (backupPath && !SetProtectedAcl(*backupPath, false)) return false;
        }
    } else {
        if (!MoveFileExW(temp.c_str(), p.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            DeleteFileW(temp.c_str());
            return false;
        }
        if (secureAcl && !SetProtectedAcl(p, false)) return false;
    }
    return true;
}

std::wstring ProgramDataDirectory() {
    PWSTR raw = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &raw)) && raw) {
        std::wstring result(raw);
        CoTaskMemFree(raw);
        return result;
    }
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) return std::wstring(buf, n);
    return L"";
}

std::wstring DataDirectory() {
    std::wstring base = ProgramDataDirectory();
    if (base.empty()) return L"";
    return base + L"\\FocusGuard";
}

std::wstring DataFile(const wchar_t* leaf) {
    std::wstring dir = DataDirectory();
    if (dir.empty()) return L"";
    return dir + L"\\" + leaf;
}

bool EnsureDataDirectory() {
    std::wstring dir = DataDirectory();
    if (dir.empty()) return false;
    DWORD a = GetFileAttributesW(dir.c_str());
    if (a != INVALID_FILE_ATTRIBUTES) {
        if ((a & FILE_ATTRIBUTE_DIRECTORY) == 0 || (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            return false;
    } else {
        if (!CreateDirectoryW(dir.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
            return false;
        a = GetFileAttributesW(dir.c_str());
        if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    }
    return SetProtectedAcl(dir, true);
}

bool WriteSecureFile(const std::wstring& p, const std::string& data,
                     const wchar_t* backupLeaf = nullptr) {
    if (!EnsureDataDirectory()) return false;
    if (backupLeaf) {
        std::wstring backup = DataFile(backupLeaf);
        if (backup.empty()) return false;
        return AtomicWriteRaw(p, data, &backup, true);
    }
    return AtomicWriteRaw(p, data, nullptr, true);
}

class NamedMutex {
public:
    explicit NamedMutex(const wchar_t* name) {
        h_ = CreateMutexW(nullptr, FALSE, name);
        if (h_) {
            DWORD w = WaitForSingleObject(h_, 15000);
            if (w == WAIT_OBJECT_0 || w == WAIT_ABANDONED) acquired_ = true;
        }
    }
    ~NamedMutex() {
        if (h_) {
            if (acquired_) ReleaseMutex(h_);
            CloseHandle(h_);
        }
    }
    NamedMutex(const NamedMutex&) = delete;
    NamedMutex& operator=(const NamedMutex&) = delete;
    bool ok() const { return acquired_; }
private:
    HANDLE h_ = nullptr;
    bool acquired_ = false;
};

bool ParseHashedStore(const std::string& raw, const char* header, std::string& body) {
    size_t n1 = raw.find('\n');
    if (n1 == std::string::npos || raw.compare(0, n1, header) != 0) return false;
    size_t l2 = n1 + 1;
    size_t n2 = raw.find('\n', l2);
    if (n2 == std::string::npos) return false;
    std::string hashLine = raw.substr(l2, n2 - l2);
    if (hashLine.size() != 7 + 64 || hashLine.compare(0, 7, "SHA256 ") != 0) return false;
    std::string expected = hashLine.substr(7);
    if (!IsHexHash(expected, true)) return false;
    body = raw.substr(n2 + 1);
    std::string actual;
    if (!Sha256Hex(body, actual) || actual != expected) return false;
    return true;
}

std::string SerializePolicy(const std::set<std::string>& ds) {
    std::string body;
    body.reserve(ds.size() * 24);
    for (const auto& d : ds) {
        body += d;
        body.push_back('\n');
    }
    std::string hex;
    if (!Sha256Hex(body, hex)) return "";
    return std::string(POLICY_HEADER) + "\nSHA256 " + hex + "\n" + body;
}

bool ParsePolicyStore(const std::string& raw, std::set<std::string>& ds) {
    std::string body;
    if (!ParseHashedStore(raw, POLICY_HEADER, body)) return false;
    ds.clear();
    if (body.empty()) return true;
    if (body.back() != '\n') return false;
    size_t start = 0;
    while (start < body.size()) {
        size_t nl = body.find('\n', start);
        if (nl == std::string::npos) return false;
        std::string line = body.substr(start, nl - start);
        if (line.empty()) return false;
        std::string canon;
        if (!NormalizeAscii(line, canon) || canon != line) return false;
        if (!ds.insert(line).second) return false;
        if (ds.size() > kMaxDomains) return false;
        start = nl + 1;
    }
    return true;
}

bool IsGuidLike(const std::string& s) {
    if (s.size() != 36) return false;
    for (size_t i = 0; i < s.size(); i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else {
            char c = s[i];
            bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) return false;
        }
    }
    return true;
}

bool ParseAppRulesStore(const std::string& raw, size_t* count) {
    std::string body;
    if (!ParseHashedStore(raw, APP_HEADER, body)) return false;
    size_t n = 0;
    std::set<std::string> ids;
    if (!body.empty()) {
        if (body.back() != '\n') return false;
        size_t start = 0;
        while (start < body.size()) {
            size_t nl = body.find('\n', start);
            if (nl == std::string::npos) return false;
            std::string line = body.substr(start, nl - start);
            std::vector<std::string> parts;
            size_t p = 0;
            while (true) {
                size_t q = line.find('|', p);
                if (q == std::string::npos) {
                    parts.push_back(line.substr(p));
                    break;
                }
                parts.push_back(line.substr(p, q - p));
                p = q + 1;
            }
            if (parts.size() != 3) return false;
            if (!IsGuidLike(parts[0]) || !IsHexHash(parts[1], true)) return false;
            if (!ids.insert(parts[0]).second) return false;
            if (parts[2].empty() || parts[2].size() > 2048) return false;
            for (unsigned char c : parts[2]) {
                bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '%' || c == '.' || c == '_' ||
                          c == '~' || c == '-';
                if (!ok) return false;
            }
            if (++n > kMaxAppRules) return false;
            start = nl + 1;
        }
    }
    if (count) *count = n;
    return true;
}

std::string SanitizeToken(const std::string& in, size_t maxLen = 160) {
    std::string out;
    out.reserve(std::min(in.size(), maxLen));
    for (unsigned char c : in) {
        if (out.size() >= maxLen) break;
        bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' ||
                  c == ':' || c == '%' || c == '~';
        out.push_back(ok ? static_cast<char>(c) : '_');
    }
    if (out.empty()) out = "-";
    return out;
}

std::string CurrentActor() {
    wchar_t buf[256]{};
    DWORD sz = 256;
    std::string raw;
    if (GetUserNameW(buf, &sz)) {
        for (DWORD i = 0; i < sz && buf[i] != L'\0'; i++) {
            wchar_t wc = buf[i];
            raw.push_back((wc > 0 && wc < 128) ? static_cast<char>(wc) : '_');
        }
    }
    return SanitizeToken(raw, 64);
}

std::string UtcNow() {
    SYSTEMTIME st{};
    GetSystemTime(&st);
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02uZ",
                  static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wDay), static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond));
    return std::string(buf);
}

std::string AuditPrefix(unsigned long long seq, const std::string& utc, const std::string& actor,
                        const std::string& action, const std::string& target,
                        const std::string& result, const std::string& prev) {
    return std::to_string(seq) + "|" + utc + "|" + actor + "|" + action + "|" +
           target + "|" + result + "|" + prev;
}

bool BuildAuditLine(unsigned long long seq, const std::string& utc, const std::string& actor,
                    const std::string& action, const std::string& target,
                    const std::string& result, const std::string& prev, std::string& line) {
    std::string prefix = AuditPrefix(seq, utc, actor, action, target, result, prev);
    std::string hash;
    if (!Sha256Hex(prefix, hash)) return false;
    line = prefix + "|" + hash;
    return true;
}

bool ParseAuditLine(const std::string& line, unsigned long long& seq, std::string& prev,
                    std::string& hash) {
    std::vector<std::string> fields;
    size_t p = 0;
    while (true) {
        size_t q = line.find('|', p);
        if (q == std::string::npos) {
            fields.push_back(line.substr(p));
            break;
        }
        fields.push_back(line.substr(p, q - p));
        p = q + 1;
    }
    if (fields.size() != 8) return false;
    for (size_t i = 0; i < 7; i++) {
        if (fields[i].empty()) return false;
    }
    if (!IsHexHash(fields[6], true) || !IsHexHash(fields[7], true)) return false;
    char* end = nullptr;
    unsigned long long n = std::strtoull(fields[0].c_str(), &end, 10);
    if (!end || *end != '\0' || n == 0) return false;
    std::string prefix = fields[0] + "|" + fields[1] + "|" + fields[2] + "|" + fields[3] +
                         "|" + fields[4] + "|" + fields[5] + "|" + fields[6];
    std::string computed;
    if (!Sha256Hex(prefix, computed) || computed != fields[7]) return false;
    seq = n;
    prev = fields[6];
    hash = fields[7];
    return true;
}

bool VerifyAuditContent(const std::string& content, const std::string& expectedFirstPrev,
                        bool requireFirstPrev, size_t& count, std::string& lastHash,
                        std::string& error) {
    count = 0;
    std::string runningPrev(64, '0');
    lastHash.clear();
    if (content.empty()) return true;
    if (content.back() != '\n') {
        error = "missing trailing newline";
        return false;
    }
    size_t start = 0;
    size_t lineNo = 0;
    while (start < content.size()) {
        size_t nl = content.find('\n', start);
        if (nl == std::string::npos) {
            error = "unterminated record";
            return false;
        }
        std::string line = content.substr(start, nl - start);
        if (line.empty() || line.find('\r') != std::string::npos) {
            error = "empty or invalid line at record " + std::to_string(lineNo + 1);
            return false;
        }
        unsigned long long seq = 0;
        std::string prev, hash;
        if (!ParseAuditLine(line, seq, prev, hash)) {
            error = "hash/format mismatch at record " + std::to_string(lineNo + 1);
            return false;
        }
        if (seq != static_cast<unsigned long long>(count) + 1) {
            error = "sequence gap at record " + std::to_string(lineNo + 1);
            return false;
        }
        if (requireFirstPrev && lineNo == 0 && prev != expectedFirstPrev) {
            error = "first-record linkage mismatch";
            return false;
        }
        if (lineNo > 0 && prev != runningPrev) {
            error = "previous-hash link mismatch at record " + std::to_string(lineNo + 1);
            return false;
        }
        runningPrev = hash;
        lastHash = hash;
        count++;
        lineNo++;
        start = nl + 1;
    }
    return true;
}

bool AppendAudit(const std::string& action, const std::string& target, const std::string& result) {
    if (!EnsureDataDirectory()) return false;
    NamedMutex lock(L"Global\\FocusGuardAuditMutex");
    if (!lock.ok()) return false;
    std::wstring logPath = DataFile(L"audit.log");
    std::wstring oldPath = DataFile(L"audit.old.log");
    if (logPath.empty() || oldPath.empty()) return false;

    std::string oldContent;
    ReadStatus ors = ReadFileBytes(oldPath, kMaxAuditRead, oldContent);
    if (ors == ReadStatus::Error) return false;
    std::string oldLastHash;
    if (ors == ReadStatus::Ok && !oldContent.empty()) {
        size_t oldCount = 0;
        std::string oldErr;
        if (!VerifyAuditContent(oldContent, "", false, oldCount, oldLastHash, oldErr)) return false;
    }
    const std::string genesis(64, '0');
    const std::string expectedFirst = oldLastHash.empty() ? genesis : oldLastHash;

    std::string content;
    ReadStatus rs = ReadFileBytes(logPath, kMaxAuditRead, content);
    if (rs == ReadStatus::Error) return false;
    if (rs == ReadStatus::Missing) content.clear();

    std::string prev = expectedFirst;
    unsigned long long seq = 1;
    bool rotate = false;
    if (!content.empty()) {
        size_t count = 0;
        std::string lastHash, err;
        if (!VerifyAuditContent(content, expectedFirst, true, count, lastHash, err)) return false;
        prev = lastHash;
        if (content.size() > kMaxAuditBytes) {
            rotate = true;
        } else {
            seq = static_cast<unsigned long long>(count) + 1;
        }
    }
    if (rotate) {
        if (!WriteSecureFile(oldPath, content)) return false;
        if (!DeleteFileW(logPath.c_str()) && GetLastError() != ERROR_FILE_NOT_FOUND) return false;
    }

    std::string line;
    if (!BuildAuditLine(seq, UtcNow(), CurrentActor(), SanitizeToken(action, 32),
                        SanitizeToken(target), SanitizeToken(result, 16), prev, line)) return false;
    HANDLE h = CreateFileW(logPath.c_str(), FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        CloseHandle(h);
        return false;
    }
    std::string payload = line + "\n";
    bool ok = WriteAllAndFlush(h, payload);
    CloseHandle(h);
    if (!ok) return false;
    return SetProtectedAcl(logPath, false);
}

std::wstring HostsPath() {
    wchar_t win[MAX_PATH]{};
    UINT n = GetWindowsDirectoryW(win, MAX_PATH);
    if (!n || n >= MAX_PATH) return L"";
    return std::wstring(win) + L"\\System32\\drivers\\etc\\hosts";
}

bool Parse(const std::string& s, std::set<std::string>& ds, std::string& pre,
           std::string& post, bool& found) {
    if (s.find('\0') != std::string::npos) return false;
    size_t b = s.find(BEGIN);
    size_t e = s.find(END);
    found = (b != std::string::npos);
    if (!found) {
        pre = s;
        post.clear();
        return e == std::string::npos;
    }
    if (e == std::string::npos || e < b ||
        s.find(BEGIN, b + std::strlen(BEGIN)) != std::string::npos ||
        s.find(END, e + std::strlen(END)) != std::string::npos) return false;
    if ((b > 0 && s[b - 1] != '\n') ||
        (e + std::strlen(END) < s.size() && s[e + std::strlen(END)] != '\r' &&
         s[e + std::strlen(END)] != '\n')) return false;
    if (e > 0 && s[e - 1] != '\n') return false;
    size_t nl = s.rfind('\n', b);
    size_t start = (nl == std::string::npos) ? 0 : nl + 1;
    size_t finish = e + std::strlen(END);
    size_t next = s.find('\n', finish);
    if (next != std::string::npos) finish = next + 1;
    pre = s.substr(0, start);
    post = s.substr(finish);
    std::map<std::string, int> flags;
    std::istringstream lines(s.substr(b + std::strlen(BEGIN), e - (b + std::strlen(BEGIN))));
    std::string line;
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        line = Trim(line);
        if (line.empty()) continue;
        std::istringstream p(line);
        std::string ip, d, extra;
        if (!(p >> ip >> d) || (p >> extra)) return false;
        std::string canon;
        if (!NormalizeAscii(d, canon) || canon != d) return false;
        int bit = 0;
        if (ip == "0.0.0.0") bit = 1;
        else if (ip == "::") bit = 2;
        else return false;
        int& f = flags[d];
        if (f & bit) return false;
        f |= bit;
    }
    for (const auto& kv : flags) {
        if (kv.second != 3) return false;
        if (!ds.insert(kv.first).second) return false;
        if (ds.size() > kMaxDomains) return false;
    }
    return true;
}

bool LoadHostsDomains(std::set<std::string>& ds, bool& found) {
    std::wstring p = HostsPath();
    if (p.empty()) return false;
    std::string s;
    if (ReadFileBytes(p, kMaxHostsBytes, s) != ReadStatus::Ok) return false;
    ds.clear();
    std::string pre, post;
    found = false;
    return Parse(s, ds, pre, post, found);
}

bool SaveHosts(const std::set<std::string>& ds) {
    std::wstring p = HostsPath();
    if (p.empty() || IsReparse(p)) return false;
    if (ds.size() > kMaxDomains) return false;
    std::string s;
    if (ReadFileBytes(p, kMaxHostsBytes, s) != ReadStatus::Ok) return false;
    std::set<std::string> existing;
    std::string pre, post;
    bool found = false;
    if (!Parse(s, existing, pre, post, found)) {
        std::cerr << "Malformed or tampered FocusGuard markers in hosts; refusing to edit.\n";
        return false;
    }
    std::string out = pre + post;
    if (!ds.empty()) {
        if (!out.empty() && out.back() != '\n') out += "\r\n";
        out += BEGIN;
        out += "\r\n";
        for (const auto& d : ds) {
            out += "0.0.0.0 ";
            out += d;
            out += "\r\n:: ";
            out += d;
            out += "\r\n";
        }
        out += END;
        out += "\r\n";
    }
    if (!AtomicWriteRaw(p, out, nullptr, false)) {
        std::cerr << "Hosts-file update failed. Run as Administrator.\n";
        return false;
    }
    HMODULE m = LoadLibraryW(L"dnsapi.dll");
    if (m) {
        using Fn = BOOL(WINAPI*)();
        auto f = reinterpret_cast<Fn>(GetProcAddress(m, "DnsFlushResolverCache"));
        if (f) f();
        FreeLibrary(m);
    }
    return true;
}

StoreState LoadPolicyFile(std::set<std::string>& ds) {
    std::wstring path = DataFile(L"policy.dat");
    if (path.empty()) return StoreState::Error;
    std::string raw;
    ReadStatus rs = ReadFileBytes(path, kMaxPolicyBytes, raw);
    if (rs == ReadStatus::Missing) return StoreState::Missing;
    if (rs == ReadStatus::Error) return StoreState::Error;
    return ParsePolicyStore(raw, ds) ? StoreState::Ok : StoreState::Corrupt;
}

bool SavePolicyStore(const std::set<std::string>& ds) {
    std::string serialized = SerializePolicy(ds);
    if (serialized.empty()) return false;
    std::wstring path = DataFile(L"policy.dat");
    if (path.empty()) return false;
    return WriteSecureFile(path, serialized, L"policy.bak");
}

bool Admin() {
    BOOL yes = FALSE;
    PSID sid = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &sid)) {
        CheckTokenMembership(nullptr, sid, &yes);
        FreeSid(sid);
    }
    return yes != FALSE;
}

bool VerifyAuditFiles(size_t& count, std::string& error, bool& oldPresent) {
    oldPresent = false;
    count = 0;
    error.clear();
    std::wstring oldPath = DataFile(L"audit.old.log");
    std::wstring logPath = DataFile(L"audit.log");
    if (oldPath.empty() || logPath.empty()) {
        error = "cannot resolve data path";
        return false;
    }
    std::string oldContent;
    ReadStatus ors = ReadFileBytes(oldPath, kMaxAuditRead, oldContent);
    std::string expectedFirst(64, '0');
    if (ors == ReadStatus::Ok) {
        oldPresent = true;
        size_t oldCount = 0;
        std::string oldLast, oldErr;
        if (!oldContent.empty() &&
            !VerifyAuditContent(oldContent, "", false, oldCount, oldLast, oldErr)) {
            error = "audit.old.log: " + oldErr;
            return false;
        }
        if (!oldLast.empty()) expectedFirst = oldLast;
    } else if (ors == ReadStatus::Error) {
        error = "cannot read audit.old.log";
        return false;
    }
    std::string content;
    ReadStatus rs = ReadFileBytes(logPath, kMaxAuditRead, content);
    if (rs == ReadStatus::Missing) {
        if (oldPresent) {
            error = "audit.log missing while audit.old.log exists";
            return false;
        }
        return true;
    }
    if (rs == ReadStatus::Error) {
        error = "cannot read audit.log";
        return false;
    }
    std::string last;
    if (!VerifyAuditContent(content, expectedFirst, true, count, last, error)) return false;
    return true;
}

void AuditOrWarn(const std::string& action, const std::string& target,
                 const std::string& result = "OK") {
    if (!AppendAudit(action, target, result)) {
        std::cerr << "Warning: could not append to the audit log.\n";
    }
}

bool GetWritablePolicy(std::set<std::string>& ds, bool& hadStore) {
    StoreState st = LoadPolicyFile(ds);
    if (st == StoreState::Ok) {
        hadStore = true;
        return true;
    }
    if (st == StoreState::Corrupt) {
        std::cerr << "Policy store integrity check failed. Refusing to modify. "
                     "Run 'verify' and, if needed, 'restore' as Administrator.\n";
        return false;
    }
    if (st == StoreState::Error) {
        std::cerr << "Cannot read the policy store.\n";
        return false;
    }
    hadStore = false;
    bool found = false;
    if (!LoadHostsDomains(ds, found)) {
        std::cerr << "Cannot read or parse the hosts file for migration.\n";
        return false;
    }
    return true;
}

bool SavePolicyAndHosts(const std::set<std::string>& ds,
                        const std::set<std::string>& original, bool hadStore) {
    std::wstring policyPath = DataFile(L"policy.dat");
    std::wstring backupPath = DataFile(L"policy.bak");
    if (policyPath.empty() || backupPath.empty()) return false;
    std::string oldPolicyRaw, oldBackupRaw;
    bool hadPolicyRaw = ReadFileBytes(policyPath, kMaxPolicyBytes, oldPolicyRaw) == ReadStatus::Ok;
    bool hadBackupRaw = ReadFileBytes(backupPath, kMaxPolicyBytes, oldBackupRaw) == ReadStatus::Ok;

    if (!SavePolicyStore(ds)) {
        std::cerr << "Policy store update failed.\n";
        return false;
    }
    if (!SaveHosts(ds)) {
        bool rolled = true;
        if (hadStore) {
            if (hadPolicyRaw) {
                rolled = AtomicWriteRaw(policyPath, oldPolicyRaw, nullptr, true);
            } else {
                std::string raw = SerializePolicy(original);
                rolled = !raw.empty() && AtomicWriteRaw(policyPath, raw, nullptr, true);
            }
            if (rolled) {
                if (hadBackupRaw) {
                    rolled = AtomicWriteRaw(backupPath, oldBackupRaw, nullptr, true);
                } else if (!DeleteFileW(backupPath.c_str()) &&
                           GetLastError() != ERROR_FILE_NOT_FOUND) {
                    rolled = false;
                }
            }
        } else {
            rolled = (DeleteFileW(policyPath.c_str()) != FALSE ||
                      GetLastError() == ERROR_FILE_NOT_FOUND);
        }
        std::cerr << (rolled ? "Policy store rolled back after hosts update failure.\n"
                             : "Warning: policy store rollback failed; run 'verify'.\n");
        return false;
    }
    return true;
}

int CmdList() {
    std::set<std::string> ds;
    StoreState st = LoadPolicyFile(ds);
    if (st == StoreState::Corrupt) {
        std::cerr << "Policy store integrity check failed. Run 'verify' as Administrator.\n";
        return 2;
    }
    if (st == StoreState::Error) {
        std::cerr << "Cannot read the policy store.\n";
        return 2;
    }
    if (st == StoreState::Missing) {
        bool found = false;
        if (!LoadHostsDomains(ds, found)) {
            std::cerr << "Cannot read or parse hosts file.\n";
            return 2;
        }
    }
    std::cout << "Managed domains: " << ds.size() << "\n";
    for (const auto& d : ds) std::cout << "  " << d << "\n";
    return 0;
}

int CmdVerify() {
    bool healthy = true;
    std::set<std::string> policy;
    StoreState ps = LoadPolicyFile(policy);
    if (ps == StoreState::Ok) {
        std::cout << "Policy store: OK (" << policy.size() << " domains)\n";
    } else if (ps == StoreState::Missing) {
        std::cout << "Policy store: MISSING (no policy.dat yet)\n";
    } else if (ps == StoreState::Corrupt) {
        std::cout << "Policy store: CORRUPT (checksum or format failure)\n";
        healthy = false;
    } else {
        std::cout << "Policy store: ERROR (unreadable)\n";
        healthy = false;
    }

    {
        std::wstring backupPath = DataFile(L"policy.bak");
        std::string raw;
        ReadStatus rs = backupPath.empty() ? ReadStatus::Error
                                           : ReadFileBytes(backupPath, kMaxPolicyBytes, raw);
        std::set<std::string> bds;
        if (rs == ReadStatus::Missing) std::cout << "Policy backup: missing (no prior version)\n";
        else if (rs == ReadStatus::Ok && ParsePolicyStore(raw, bds))
            std::cout << "Policy backup: OK (" << bds.size() << " domains)\n";
        else {
            std::cout << "Policy backup: CORRUPT/UNREADABLE\n";
            healthy = false;
        }
    }

    std::wstring hostsPath = HostsPath();
    std::string hostsRaw;
    ReadStatus hrs = hostsPath.empty() ? ReadStatus::Error
                                       : ReadFileBytes(hostsPath, kMaxHostsBytes, hostsRaw);
    if (hrs != ReadStatus::Ok) {
        std::cout << "Hosts file: UNREADABLE\n";
        healthy = false;
    } else {
        std::set<std::string> hds;
        std::string pre, post;
        bool found = false;
        if (!Parse(hostsRaw, hds, pre, post, found)) {
            std::cout << "Hosts block: MALFORMED (markers or entries invalid)\n";
            healthy = false;
        } else if (ps == StoreState::Ok) {
            bool matches = found ? (hds == policy) : policy.empty();
            if (matches) {
                std::cout << "Hosts block: OK (" << hds.size() << " domains, matches store)\n";
            } else {
                std::cout << "Hosts block: MISMATCH (hosts " << hds.size() << ", store "
                          << policy.size() << "); run 'sync' as Administrator\n";
                healthy = false;
            }
        } else if (found) {
            std::cout << "Hosts block: present (" << hds.size()
                      << " domains) but policy store is not healthy\n";
            healthy = false;
        } else {
            std::cout << "Hosts block: absent\n";
        }
    }

    {
        std::wstring appPath = DataFile(L"app-rules.dat");
        std::string raw;
        ReadStatus rs = appPath.empty() ? ReadStatus::Error
                                        : ReadFileBytes(appPath, kMaxPolicyBytes, raw);
        size_t count = 0;
        if (rs == ReadStatus::Missing) {
            std::cout << "App rule store: not present (0 rules)\n";
        } else if (rs == ReadStatus::Ok && ParseAppRulesStore(raw, &count)) {
            std::cout << "App rule store: OK (" << count << " rules)\n";
        } else {
            std::cout << "App rule store: CORRUPT/UNREADABLE\n";
            healthy = false;
        }
        std::wstring appBackupPath = DataFile(L"app-rules.bak");
        std::string backupRaw;
        ReadStatus brs = appBackupPath.empty() ? ReadStatus::Error
                                               : ReadFileBytes(appBackupPath, kMaxPolicyBytes, backupRaw);
        size_t backupCount = 0;
        if (brs == ReadStatus::Missing) {
            std::cout << "App rule backup: missing (no prior version)\n";
        } else if (brs == ReadStatus::Ok && ParseAppRulesStore(backupRaw, &backupCount)) {
            std::cout << "App rule backup: OK (" << backupCount << " rules)\n";
        } else {
            std::cout << "App rule backup: CORRUPT/UNREADABLE\n";
            healthy = false;
        }
    }

    {
        size_t count = 0;
        std::string err;
        bool oldPresent = false;
        if (VerifyAuditFiles(count, err, oldPresent)) {
            if (count == 0 && !oldPresent) std::cout << "Audit log: not present (0 records)\n";
            else std::cout << "Audit log: OK (" << count << " records"
                           << (oldPresent ? ", older archive present" : "") << ")\n";
        } else {
            std::cout << "Audit log: CORRUPT (" << err << ")\n";
            healthy = false;
        }
    }

    std::cout << (healthy ? "Result: HEALTHY\n" : "Result: ISSUES FOUND\n");
    return healthy ? 0 : 1;
}

int CmdSync() {
    if (!Admin()) {
        std::wcerr << L"Administrator rights required.\n";
        return 5;
    }
    NamedMutex lock(L"Global\\FocusGuardPolicyMutex");
    if (!lock.ok()) {
        std::cerr << "Could not acquire policy lock.\n";
        return 3;
    }
    std::set<std::string> ds;
    StoreState st = LoadPolicyFile(ds);
    bool migrated = false;
    if (st == StoreState::Corrupt) {
        std::cerr << "Policy store integrity check failed. Use 'restore' or inspect with 'verify'.\n";
        return 2;
    }
    if (st == StoreState::Error) {
        std::cerr << "Cannot read policy store.\n";
        return 2;
    }
    if (st == StoreState::Missing) {
        bool found = false;
        if (!LoadHostsDomains(ds, found)) {
            std::cerr << "Cannot read or parse hosts file.\n";
            return 2;
        }
        if (!SavePolicyStore(ds)) {
            std::cerr << "Could not initialize policy store.\n";
            return 3;
        }
        migrated = true;
    }
    if (!SaveHosts(ds)) return 3;
    AuditOrWarn("SYNC_HOSTS", migrated ? "migrated" : std::to_string(ds.size()));
    std::cout << "Hosts synchronized with policy store. Managed domains: " << ds.size() << "\n";
    return 0;
}

int CmdRestore() {
    if (!Admin()) {
        std::wcerr << L"Administrator rights required.\n";
        return 5;
    }
    NamedMutex lock(L"Global\\FocusGuardPolicyMutex");
    if (!lock.ok()) {
        std::cerr << "Could not acquire policy lock.\n";
        return 3;
    }
    std::wstring backupPath = DataFile(L"policy.bak");
    std::string raw;
    if (backupPath.empty() || ReadFileBytes(backupPath, kMaxPolicyBytes, raw) != ReadStatus::Ok) {
        std::cerr << "No readable policy backup exists.\n";
        return 2;
    }
    std::set<std::string> ds;
    if (!ParsePolicyStore(raw, ds)) {
        std::cerr << "Policy backup failed integrity verification; refusing restore.\n";
        return 2;
    }
    std::wstring policyPath = DataFile(L"policy.dat");
    std::string current;
    if (!policyPath.empty() && ReadFileBytes(policyPath, kMaxPolicyBytes, current) == ReadStatus::Ok) {
        std::set<std::string> tmp;
        if (!ParsePolicyStore(current, tmp)) {
            std::wstring quarantine = DataFile(L"policy.corrupt.dat");
            if (!quarantine.empty()) (void)WriteSecureFile(quarantine, current);
        }
    }
    if (!WriteSecureFile(policyPath, raw, nullptr)) {
        std::cerr << "Could not write restored policy store.\n";
        return 3;
    }
    if (!SaveHosts(ds)) {
        std::cerr << "Policy restored, but hosts synchronization failed. Run 'sync'.\n";
        return 3;
    }
    AuditOrWarn("RESTORE_POLICY", "policy.bak");
    std::cout << "Policy restored from backup. Managed domains: " << ds.size() << "\n";
    return 0;
}

int CmdHistory(int argc, wchar_t** argv) {
    unsigned long limit = 20;
    if (argc >= 3) {
        wchar_t* end = nullptr;
        unsigned long v = std::wcstoul(argv[2], &end, 10);
        if (!end || *end != L'\0' || v == 0 || v > 200) {
            std::wcerr << L"Usage: FocusGuard.exe history [1..200]\n";
            return 2;
        }
        limit = v;
    }
    std::wstring logPath = DataFile(L"audit.log");
    std::wstring oldPath = DataFile(L"audit.old.log");
    std::string content, oldContent;
    ReadStatus rs = logPath.empty() ? ReadStatus::Error
                                    : ReadFileBytes(logPath, kMaxAuditRead, content);
    ReadStatus ors = oldPath.empty() ? ReadStatus::Error
                                     : ReadFileBytes(oldPath, kMaxAuditRead, oldContent);
    if (rs == ReadStatus::Error || ors == ReadStatus::Error) {
        std::cerr << "Cannot read the audit log.\n";
        return 2;
    }
    size_t count = 0;
    std::string err;
    bool oldPresent = false;
    if (!VerifyAuditFiles(count, err, oldPresent)) {
        std::cerr << "Warning: audit chain verification failed: " << err << "\n";
    }
    std::vector<std::string> lines;
    auto appendLines = [&lines](const std::string& text) {
        std::istringstream in(text);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) lines.push_back(line);
        }
    };
    if (ors == ReadStatus::Ok) appendLines(oldContent);
    if (rs == ReadStatus::Ok) appendLines(content);
    if (lines.empty()) {
        std::cout << "No audit log records found.\n";
        return 0;
    }
    size_t start = lines.size() > limit ? lines.size() - limit : 0;
    for (size_t i = start; i < lines.size(); i++) std::cout << lines[i] << "\n";
    return 0;
}

int CmdImport(const std::wstring& file) {
    if (!Admin()) {
        std::wcerr << L"Administrator rights required.\n";
        return 5;
    }
    std::string raw;
    if (ReadFileBytes(file, kMaxImportBytes, raw) != ReadStatus::Ok) {
        std::cerr << "Cannot read import file (must be a regular non-reparse file <= 4 MiB).\n";
        return 2;
    }
    std::set<std::string> incoming;
    std::istringstream in(raw);
    std::string line;
    size_t lineNo = 0;
    while (std::getline(in, line)) {
        lineNo++;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        line = Trim(line);
        if (line.empty() || line[0] == '#') continue;
        std::string canon;
        if (!NormalizeAscii(line, canon)) {
            std::cerr << "Invalid hostname at import line " << lineNo << ": " << line << "\n";
            return 2;
        }
        incoming.insert(canon);
        if (incoming.size() > kMaxDomains) {
            std::cerr << "Import exceeds maximum domain count.\n";
            return 2;
        }
    }
    if (incoming.empty()) {
        std::cerr << "Import file contains no hostnames.\n";
        return 2;
    }
    NamedMutex lock(L"Global\\FocusGuardPolicyMutex");
    if (!lock.ok()) {
        std::cerr << "Could not acquire policy lock.\n";
        return 3;
    }
    std::set<std::string> ds;
    bool hadStore = false;
    if (!GetWritablePolicy(ds, hadStore)) return 2;
    std::set<std::string> original = ds;
    size_t added = 0;
    for (const auto& d : incoming) {
        if (ds.insert(d).second) added++;
    }
    if (ds.size() > kMaxDomains) {
        std::cerr << "Policy exceeds maximum domain count.\n";
        return 2;
    }
    if (!SavePolicyAndHosts(ds, original, hadStore)) return 3;
    AuditOrWarn("IMPORT_DOMAINS", std::to_string(added));
    std::cout << "Imported " << added << " new domains. Managed domains: " << ds.size() << "\n";
    return 0;
}

void Help() {
    std::wcout << L"FocusGuard native MVP\n"
               << L"  FocusGuard.exe status | list\n"
               << L"  FocusGuard.exe add example.com [www.example.com ...]\n"
               << L"  FocusGuard.exe remove example.com [other.example ...]\n"
               << L"  FocusGuard.exe clear\n"
               << L"  FocusGuard.exe import <hostname-list.txt>\n"
               << L"  FocusGuard.exe sync       (apply stored policy to hosts)\n"
               << L"  FocusGuard.exe restore    (restore last-known-good policy backup)\n"
               << L"  FocusGuard.exe verify     (check stores, hosts, audit chain)\n"
               << L"  FocusGuard.exe history [1..200]\n"
               << L"  FocusGuard.exe self-test\n"
               << L"Changes require an elevated Terminal. Add subdomains explicitly.\n"
               << L"Data is stored in %ProgramData%\\FocusGuard with a protected ACL.\n";
}

int Test() {
    std::string d;
    if (!Normalize(L"Example.COM", d) || d != "example.com") return 1;
    if (Normalize(L"*.example.com", d) || Normalize(L"bad name.com", d) ||
        Normalize(L"-bad.example", d) || Normalize(L"a..b.com", d) ||
        Normalize(L"1.2.3.4", d) || Normalize(L"example", d)) return 2;

    std::string abcHash;
    if (!Sha256Hex("abc", abcHash) ||
        abcHash != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") return 4;

    std::set<std::string> ds;
    std::string pre, post;
    bool f = false;
    std::string sample =
        "127.0.0.1 localhost\r\n# BEGIN FOCUSGUARD MANAGED BLOCK\r\n"
        "0.0.0.0 example.com\r\n:: example.com\r\n"
        "# END FOCUSGUARD MANAGED BLOCK\r\n";
    if (!Parse(sample, ds, pre, post, f) || !f || !ds.count("example.com") ||
        pre.find("localhost") == std::string::npos || !post.empty()) return 3;

    std::set<std::string> bad;
    if (Parse("# BEGIN FOCUSGUARD MANAGED BLOCK\r\n0.0.0.0 example.com\r\n"
              "# END FOCUSGUARD MANAGED BLOCK\r\n", bad, pre, post, f)) return 5;
    if (Parse("# BEGIN FOCUSGUARD MANAGED BLOCK\r\n0.0.0.0 example.com extra\r\n:: example.com\r\n"
              "# END FOCUSGUARD MANAGED BLOCK\r\n", bad, pre, post, f)) return 6;
    if (Parse("# BEGIN FOCUSGUARD MANAGED BLOCK\r\n0.0.0.0 example.com\r\n:: example.com\r\n"
              "# END FOCUSGUARD MANAGED BLOCK\r\n# BEGIN FOCUSGUARD MANAGED BLOCK\r\n", bad, pre, post, f)) return 7;

    std::string policyRaw = SerializePolicy({"alpha.example", "beta.example"});
    std::set<std::string> parsed;
    if (policyRaw.empty() || !ParsePolicyStore(policyRaw, parsed) || parsed.size() != 2) return 8;
    std::string tampered = policyRaw;
    tampered[0] = (tampered[0] == 'X') ? 'Y' : 'X';
    if (ParsePolicyStore(tampered, parsed)) return 9;
    std::string emptyRaw = SerializePolicy({});
    if (emptyRaw.empty() || !ParsePolicyStore(emptyRaw, parsed) || !parsed.empty()) return 10;

    auto wrap = [](const char* header, const std::string& body, std::string& out) -> bool {
        std::string h;
        if (!Sha256Hex(body, h)) return false;
        out = std::string(header) + "\nSHA256 " + h + "\n" + body;
        return true;
    };
    std::string appBody = "8b70e699-5ad9-4b26-a555-1e9dbf5e15cb|" + std::string(64, 'a') +
                          "|sample.exe\n";
    std::string appRaw;
    size_t appCount = 0;
    if (!wrap(APP_HEADER, appBody, appRaw) || !ParseAppRulesStore(appRaw, &appCount) ||
        appCount != 1) return 11;
    std::string badApp = appRaw + "x";
    if (ParseAppRulesStore(badApp, &appCount)) return 12;
    std::string dupBody = appBody + appBody;
    std::string dupRaw;
    if (!wrap(APP_HEADER, dupBody, dupRaw) || ParseAppRulesStore(dupRaw, &appCount)) return 18;
    if (Parse(std::string(sample) + '\0', bad, pre, post, f)) return 19;

    std::string line1, line2;
    std::string genesis(64, '0');
    if (!BuildAuditLine(1, "2026-01-01T00:00:00Z", "tester", "ADD_DOMAIN",
                        "example.com", "OK", genesis, line1)) return 13;
    std::string h1;
    std::string parsedPrev;
    unsigned long long parsedSeq = 0;
    if (!ParseAuditLine(line1, parsedSeq, parsedPrev, h1) || parsedSeq != 1 ||
        parsedPrev != genesis || h1.size() != 64) return 14;
    if (!BuildAuditLine(2, "2026-01-01T00:00:01Z", "tester", "REMOVE_DOMAIN",
                        "example.com", "OK", h1, line2)) return 15;
    std::string chain = line1 + "\n" + line2 + "\n";
    size_t count = 0;
    std::string last, err;
    if (!VerifyAuditContent(chain, genesis, true, count, last, err) || count != 2) return 16;
    std::string badChain = chain;
    size_t pos = badChain.find("tester");
    if (pos != std::string::npos) badChain[pos] = 'X';
    if (VerifyAuditContent(badChain, genesis, true, count, last, err)) return 17;

    std::cout << "Self-test passed.\n";
    return 0;
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        Help();
        return 0;
    }
    std::wstring cmd = argv[1];
    if (cmd == L"help" || cmd == L"--help" || cmd == L"-h") {
        Help();
        return 0;
    }
    if (cmd == L"self-test") return Test();
    if (cmd == L"memprobe") {
        std::cout << "Idle memory probe running for 15 seconds.\n";
        Sleep(15000);
        return 0;
    }
    if (cmd == L"status" || cmd == L"list") return CmdList();
    if (cmd == L"verify") return CmdVerify();
    if (cmd == L"history") return CmdHistory(argc, argv);

    if (cmd != L"add" && cmd != L"remove" && cmd != L"clear" && cmd != L"import" &&
        cmd != L"sync" && cmd != L"restore") {
        std::wcerr << L"Unknown command. Try help.\n";
        return 2;
    }
    if (cmd == L"sync") return CmdSync();
    if (cmd == L"restore") return CmdRestore();
    if (cmd == L"import") {
        if (argc != 3) {
            Help();
            return 2;
        }
        return CmdImport(argv[2]);
    }
    if (!Admin()) {
        std::wcerr << L"Administrator rights required. Reopen Windows Terminal using Run as administrator.\n";
        return 5;
    }
    if (cmd != L"clear" && argc < 3) {
        Help();
        return 2;
    }
    std::vector<std::string> args;
    if (cmd != L"clear") {
        for (int i = 2; i < argc; i++) {
            std::string d;
            if (!Normalize(argv[i], d)) {
                std::wcerr << L"Invalid hostname: " << argv[i]
                           << L" (ASCII/punycode only; no wildcard or URL path).\n";
                return 2;
            }
            args.push_back(d);
        }
    }
    NamedMutex lock(L"Global\\FocusGuardPolicyMutex");
    if (!lock.ok()) {
        std::cerr << "Could not acquire policy lock.\n";
        return 3;
    }
    std::set<std::string> ds;
    bool hadStore = false;
    if (!GetWritablePolicy(ds, hadStore)) return 2;
    std::set<std::string> original = ds;
    std::vector<std::pair<std::string, bool>> changed;
    if (cmd == L"clear") {
        ds.clear();
    } else if (cmd == L"add") {
        for (const auto& d : args) changed.push_back({d, ds.insert(d).second});
    } else {
        for (const auto& d : args) changed.push_back({d, ds.erase(d) != 0});
    }
    if (ds.size() > kMaxDomains) {
        std::cerr << "Policy exceeds maximum domain count.\n";
        return 2;
    }
    if (!SavePolicyAndHosts(ds, original, hadStore)) return 3;
    if (cmd == L"clear") {
        AuditOrWarn("CLEAR_DOMAINS", "*");
    } else {
        const char* action = (cmd == L"add") ? "ADD_DOMAIN" : "REMOVE_DOMAIN";
        for (const auto& c : changed) AuditOrWarn(action, c.first, c.second ? "OK" : "NOCHANGE");
    }
    std::cout << "Hosts file updated and blocking data stored. Managed domains: " << ds.size() << "\n";
    return 0;
}

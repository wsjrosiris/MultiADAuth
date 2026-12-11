#include "ServiceIpcClient.h"
#include <aclapi.h>

namespace
{
    bool TryWideToUtf8(const std::wstring& w, std::string& out)
    {
        out.clear();
        if (w.empty()) return true;
        int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
        if (len <= 0) return false;
        out.resize(static_cast<size_t>(len));
        int written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
        if (written <= 0)
        {
            ZeroAndClear(out);
            return false;
        }
        return true;
    }

    bool TryUtf8ToWide(const std::string& s, std::wstring& out)
    {
        out.clear();
        if (s.empty()) return true;
        int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (len <= 0) return false;
        out.resize(static_cast<size_t>(len));
        int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), out.data(), len);
        if (written <= 0)
        {
            ZeroAndClear(out);
            return false;
        }
        return true;
    }

    std::string EscapeJson(const std::string& input)
    {
        std::string out;
        out.reserve(input.size() * 2 + 8);
        for (unsigned char c : input)
        {
            switch (c)
            {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20)
                {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                }
                break;
            }
        }
        return out;
    }

    bool ParseHex4(const std::string& s, size_t pos, unsigned int& value)
    {
        if (pos + 4 > s.size()) return false;
        value = 0;
        for (size_t i = 0; i < 4; ++i)
        {
            unsigned char ch = static_cast<unsigned char>(s[pos + i]);
            value <<= 4;
            if (ch >= '0' && ch <= '9') value |= static_cast<unsigned int>(ch - '0');
            else if (ch >= 'a' && ch <= 'f') value |= static_cast<unsigned int>(ch - 'a' + 10);
            else if (ch >= 'A' && ch <= 'F') value |= static_cast<unsigned int>(ch - 'A' + 10);
            else return false;
        }
        return true;
    }

    void AppendUtf8CodePoint(std::string& out, unsigned int cp)
    {
        if (cp <= 0x7F)
        {
            out.push_back(static_cast<char>(cp));
        }
        else if (cp <= 0x7FF)
        {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
        else if (cp <= 0xFFFF)
        {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
        else if (cp <= 0x10FFFF)
        {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }

    void SkipWhitespace(const std::string& s, size_t& pos)
    {
        while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n'))
            ++pos;
    }

    bool ReadJsonStringRaw(const std::string& json, size_t& pos, std::string& outDecoded)
    {
        outDecoded.clear();
        if (pos >= json.size() || json[pos] != '\"') return false;
        ++pos;

        while (pos < json.size())
        {
            char c = json[pos++];
            if (c == '\"') return true;
            if (c == '\\')
            {
                if (pos >= json.size()) return false;
                char esc = json[pos++];
                switch (esc)
                {
                case '\"': outDecoded.push_back('\"'); break;
                case '\\': outDecoded.push_back('\\'); break;
                case '/':  outDecoded.push_back('/'); break;
                case 'b':  outDecoded.push_back('\b'); break;
                case 'f':  outDecoded.push_back('\f'); break;
                case 'n':  outDecoded.push_back('\n'); break;
                case 'r':  outDecoded.push_back('\r'); break;
                case 't':  outDecoded.push_back('\t'); break;
                case 'u':
                {
                    unsigned int code = 0;
                    if (!ParseHex4(json, pos, code))
                        return false;
                    pos += 4;
                    if (code >= 0xD800 && code <= 0xDBFF)
                    {
                        if (pos + 6 <= json.size() && json[pos] == '\\' && json[pos + 1] == 'u')
                        {
                            unsigned int low = 0;
                            if (ParseHex4(json, pos + 2, low) && low >= 0xDC00 && low <= 0xDFFF)
                            {
                                pos += 6;
                                unsigned int fullCp = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                                AppendUtf8CodePoint(outDecoded, fullCp);
                                break;
                            }
                        }
                        AppendUtf8CodePoint(outDecoded, 0xFFFD);
                    }
                    else
                    {
                        AppendUtf8CodePoint(outDecoded, code);
                    }
                    break;
                }
                default: return false;
                }
            }
            else
            {
                outDecoded.push_back(c);
            }
        }
        return false;
    }

    bool SkipJsonValue(const std::string& json, size_t& pos)
    {
        SkipWhitespace(json, pos);
        if (pos >= json.size()) return false;

        char c = json[pos];
        if (c == '\"')
        {
            ++pos;
            while (pos < json.size())
            {
                char sc = json[pos++];
                if (sc == '\"') return true;
                if (sc == '\\' && pos < json.size()) ++pos;
            }
            return false;
        }
        if (c == '{' || c == '[')
        {
            char open = c;
            char close = (open == '{') ? '}' : ']';
            int depth = 1;
            ++pos;
            while (pos < json.size() && depth > 0)
            {
                char sc = json[pos++];
                if (sc == '\"')
                {
                    while (pos < json.size())
                    {
                        char q = json[pos++];
                        if (q == '\"') break;
                        if (q == '\\' && pos < json.size()) ++pos;
                    }
                }
                else if (sc == open) ++depth;
                else if (sc == close) --depth;
            }
            return depth == 0;
        }

        while (pos < json.size() && json[pos] != ',' && json[pos] != '}' && json[pos] != ']' &&
               json[pos] != ' ' && json[pos] != '\t' && json[pos] != '\r' && json[pos] != '\n')
        {
            ++pos;
        }
        return true;
    }

    // Finds a direct property inside the JSON object at objectStartPos (must point to '{')
    bool FindDirectObjectProperty(const std::string& json, size_t objectStartPos, const char* targetKey, size_t& outValuePos)
    {
        size_t pos = objectStartPos;
        SkipWhitespace(json, pos);
        if (pos >= json.size() || json[pos] != '{') return false;
        ++pos;

        std::string key;
        while (pos < json.size())
        {
            SkipWhitespace(json, pos);
            if (pos >= json.size() || json[pos] == '}') return false;
            if (json[pos] == ',') { ++pos; continue; }

            if (!ReadJsonStringRaw(json, pos, key))
                return false;

            SkipWhitespace(json, pos);
            if (pos >= json.size() || json[pos] != ':')
                return false;
            ++pos;
            SkipWhitespace(json, pos);

            if (key == targetKey)
            {
                outValuePos = pos;
                return true;
            }

            if (!SkipJsonValue(json, pos))
                return false;
        }
        return false;
    }

    bool ExtractObjectBool(const std::string& json, size_t objectStartPos, const char* key, bool defaultVal)
    {
        size_t valPos = 0;
        if (!FindDirectObjectProperty(json, objectStartPos, key, valPos)) return defaultVal;
        if (json.compare(valPos, 4, "true") == 0) return true;
        if (json.compare(valPos, 5, "false") == 0) return false;
        return defaultVal;
    }

    bool ExtractObjectString(const std::string& json, size_t objectStartPos, const char* key, std::string& outVal)
    {
        outVal.clear();
        size_t valPos = 0;
        if (!FindDirectObjectProperty(json, objectStartPos, key, valPos)) return false;
        return ReadJsonStringRaw(json, valPos, outVal);
    }

    bool VerifyPipeServerSystemOwner(HANDLE hPipe)
    {
        PSID pOwnerSid = nullptr;
        PSECURITY_DESCRIPTOR pSecDesc = nullptr;
        DWORD secErr = GetSecurityInfo(
            hPipe,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &pOwnerSid,
            nullptr,
            nullptr,
            nullptr,
            &pSecDesc);

        if (secErr != ERROR_SUCCESS || !pOwnerSid)
        {
            if (pSecDesc) LocalFree(pSecDesc);
            return false;
        }

        BYTE sysSidBuf[SECURITY_MAX_SID_SIZE] = {};
        DWORD sysSidSize = sizeof(sysSidBuf);
        BYTE adminSidBuf[SECURITY_MAX_SID_SIZE] = {};
        DWORD adminSidSize = sizeof(adminSidBuf);

        bool trusted = false;
        if (CreateWellKnownSid(WinLocalSystemSid, nullptr, sysSidBuf, &sysSidSize) &&
            EqualSid(pOwnerSid, sysSidBuf))
        {
            trusted = true;
        }
        else if (CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminSidBuf, &adminSidSize) &&
                 EqualSid(pOwnerSid, adminSidBuf))
        {
            trusted = true;
        }

        LocalFree(pSecDesc);
        return trusted;
    }
}

bool ServiceIpcClient::IsGermanLanguage()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\MultiAdAuth\\Lockscreen", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS)
    {
        wchar_t langBuf[16] = {};
        DWORD cb = sizeof(langBuf) - sizeof(wchar_t);
        DWORD type = 0;
        if (RegQueryValueExW(hKey, L"Language", nullptr, &type, reinterpret_cast<LPBYTE>(langBuf), &cb) == ERROR_SUCCESS && type == REG_SZ)
        {
            langBuf[15] = L'\0';
            RegCloseKey(hKey);
            if (_wcsicmp(langBuf, L"de") == 0) return true;
            if (_wcsicmp(langBuf, L"en") == 0) return false;
        }
        else
        {
            RegCloseKey(hKey);
        }
    }

    LANGID uiLang = GetUserDefaultUILanguage();
    if (uiLang == 0)
        uiLang = GetSystemDefaultUILanguage();
    return PRIMARYLANGID(uiLang) == LANG_GERMAN;
}

std::vector<std::wstring> ServiceIpcClient::ReadConfiguredDomains(bool& outEnabled)
{
    outEnabled = true;
    std::vector<std::wstring> domains;

    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\MultiAdAuth\\Lockscreen", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS)
    {
        DWORD enabled = 1;
        DWORD cbEnabled = sizeof(enabled);
        DWORD type = 0;
        if (RegQueryValueExW(hKey, L"Enabled", nullptr, &type, reinterpret_cast<LPBYTE>(&enabled), &cbEnabled) == ERROR_SUCCESS && type == REG_DWORD)
        {
            outEnabled = (enabled != 0);
        }

        DWORD cbData = 0;
        if (RegQueryValueExW(hKey, L"Domains", nullptr, &type, nullptr, &cbData) == ERROR_SUCCESS &&
            type == REG_MULTI_SZ && cbData > sizeof(wchar_t))
        {
            std::vector<wchar_t> buf(cbData / sizeof(wchar_t) + 2, L'\0');
            if (RegQueryValueExW(hKey, L"Domains", nullptr, &type, reinterpret_cast<LPBYTE>(buf.data()), &cbData) == ERROR_SUCCESS)
            {
                const wchar_t* p = buf.data();
                while (*p != L'\0')
                {
                    domains.emplace_back(p);
                    p += wcslen(p) + 1;
                }
            }
        }
        RegCloseKey(hKey);
    }

    return domains;
}

ServiceLogonResponse ServiceIpcClient::AuthenticateForLogon(
    const std::wstring& domain,
    const std::wstring& username,
    const std::wstring& password,
    bool isUnlock)
{
    ServiceLogonResponse resp;
    const bool isDe = IsGermanLanguage();

    std::string u8Domain;
    std::string u8User;
    std::string u8Pass;
    if (!TryWideToUtf8(domain, u8Domain) || !TryWideToUtf8(username, u8User) || !TryWideToUtf8(password, u8Pass))
    {
        ZeroAndClear(u8Pass);
        resp.message = isDe
            ? L"Ungültige Zeichen in Benutzername oder Passwort."
            : L"Invalid Unicode characters in credentials.";
        return resp;
    }

    const wchar_t* pipeName = L"\\\\.\\pipe\\MultiAdAuth.Service.Pipe";
    if (!WaitNamedPipeW(pipeName, 3000))
    {
        ZeroAndClear(u8Pass);
        resp.message = isDe
            ? L"MultiAdAuth.Service ist nicht gestartet (Named Pipe nicht erreichbar)."
            : L"MultiAdAuth.Service is not running (Named Pipe unreachable).";
        return resp;
    }

    HANDLE hPipe = CreateFileW(
        pipeName,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        nullptr);

    if (hPipe == INVALID_HANDLE_VALUE)
    {
        ZeroAndClear(u8Pass);
        resp.message = isDe
            ? L"Verbindung zum MultiAdAuth.Service fehlgeschlagen."
            : L"Failed to connect to MultiAdAuth.Service.";
        return resp;
    }

    if (!VerifyPipeServerSystemOwner(hPipe))
    {
        CloseHandle(hPipe);
        ZeroAndClear(u8Pass);
        resp.message = isDe
            ? L"Sicherheitsprüfung für Named-Pipe-Server fehlgeschlagen (nicht SYSTEM/Administrator)."
            : L"Named pipe server identity verification failed.";
        return resp;
    }

    std::string escapedPass = EscapeJson(u8Pass);
    ZeroAndClear(u8Pass);

    std::string jsonReq;
    jsonReq.reserve(u8Domain.size() + u8User.size() + escapedPass.size() + 128);
    jsonReq = "{\"command\":\"AuthenticateForLogon\",\"lockscreenAuth\":{\"domain\":\"";
    jsonReq += EscapeJson(u8Domain);
    jsonReq += "\",\"username\":\"";
    jsonReq += EscapeJson(u8User);
    jsonReq += "\",\"password\":\"";
    jsonReq += escapedPass;
    jsonReq += "\",\"isUnlock\":";
    jsonReq += (isUnlock ? "true" : "false");
    jsonReq += "}}\n";
    ZeroAndClear(escapedPass);

    DWORD written = 0;
    BOOL writeOk = WriteFile(hPipe, jsonReq.data(), static_cast<DWORD>(jsonReq.size()), &written, nullptr);
    ZeroAndClear(jsonReq);

    if (!writeOk)
    {
        CloseHandle(hPipe);
        resp.message = isDe
            ? L"Fehler beim Senden der Anmeldedaten an MultiAdAuth.Service."
            : L"Failed to send credentials to MultiAdAuth.Service.";
        return resp;
    }

    std::string responseLine;
    responseLine.reserve(4096);
    char buffer[4096];
    DWORD bytesRead = 0;
    while (ReadFile(hPipe, buffer, sizeof(buffer), &bytesRead, nullptr) && bytesRead > 0)
    {
        if (responseLine.size() + bytesRead > 1048576)
            break;
        responseLine.append(buffer, bytesRead);
        if (responseLine.find('\n') != std::string::npos)
            break;
    }
    SecureZeroMemory(buffer, sizeof(buffer));
    CloseHandle(hPipe);

    if (responseLine.empty())
    {
        resp.message = isDe
            ? L"Leere Antwort vom MultiAdAuth.Service erhalten."
            : L"Received empty response from MultiAdAuth.Service.";
        return resp;
    }

    size_t rootPos = 0;
    SkipWhitespace(responseLine, rootPos);
    if (rootPos < responseLine.size() && responseLine[rootPos] == '{')
    {
        resp.success = ExtractObjectBool(responseLine, rootPos, "success", false);
        std::string msgUtf8;
        if (ExtractObjectString(responseLine, rootPos, "message", msgUtf8))
            TryUtf8ToWide(msgUtf8, resp.message);

        size_t authResultPos = 0;
        if (resp.success && FindDirectObjectProperty(responseLine, rootPos, "lockscreenAuthResult", authResultPos) &&
            authResultPos < responseLine.size() && responseLine[authResultPos] == '{')
        {
            std::string tmpUtf8;
            if (ExtractObjectString(responseLine, authResultPos, "localDomain", tmpUtf8))
                TryUtf8ToWide(tmpUtf8, resp.localDomain);
            if (ExtractObjectString(responseLine, authResultPos, "localUsername", tmpUtf8))
                TryUtf8ToWide(tmpUtf8, resp.localUsername);
            if (ExtractObjectString(responseLine, authResultPos, "localPassword", tmpUtf8))
            {
                if (!TryUtf8ToWide(tmpUtf8, resp.localPassword))
                    resp.success = false;
                ZeroAndClear(tmpUtf8);
            }
            if (ExtractObjectString(responseLine, authResultPos, "localUserSid", tmpUtf8))
                TryUtf8ToWide(tmpUtf8, resp.localUserSid);
        }
    }

    ZeroAndClear(responseLine);
    return resp;
}

#include "ServiceIpcClient.h"

namespace
{
    std::string WideToUtf8(const std::wstring& w)
    {
        if (w.empty()) return {};
        int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
        if (len <= 0) return {};
        std::string out(static_cast<size_t>(len), '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
        return out;
    }

    std::wstring Utf8ToWide(const std::string& s)
    {
        if (s.empty()) return {};
        int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (len <= 0) return {};
        std::wstring out(static_cast<size_t>(len), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len);
        return out;
    }

    std::string EscapeJson(const std::string& input)
    {
        std::string out;
        out.reserve(input.size() + 8);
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

    bool ExtractJsonBool(const std::string& json, const char* key, bool defaultVal = false)
    {
        std::string pattern = std::string("\"") + key + "\":";
        auto pos = json.find(pattern);
        if (pos == std::string::npos) return defaultVal;
        pos += pattern.size();
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
        if (json.compare(pos, 4, "true") == 0) return true;
        if (json.compare(pos, 5, "false") == 0) return false;
        return defaultVal;
    }

    std::string ExtractJsonString(const std::string& json, const char* key)
    {
        std::string pattern = std::string("\"") + key + "\":";
        auto pos = json.find(pattern);
        if (pos == std::string::npos) return {};
        pos += pattern.size();
        while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
        if (pos >= json.size() || json[pos] != '\"') return {};
        ++pos;

        std::string result;
        while (pos < json.size())
        {
            char c = json[pos++];
            if (c == '\"') break;
            if (c == '\\' && pos < json.size())
            {
                char esc = json[pos++];
                switch (esc)
                {
                case '\"': result.push_back('\"'); break;
                case '\\': result.push_back('\\'); break;
                case '/':  result.push_back('/'); break;
                case 'b':  result.push_back('\b'); break;
                case 'f':  result.push_back('\f'); break;
                case 'n':  result.push_back('\n'); break;
                case 'r':  result.push_back('\r'); break;
                case 't':  result.push_back('\t'); break;
                case 'u':
                    if (pos + 4 <= json.size())
                    {
                        unsigned int code = 0;
                        if (sscanf_s(json.substr(pos, 4).c_str(), "%4x", &code) == 1)
                        {
                            if (code < 0x80)
                            {
                                result.push_back(static_cast<char>(code));
                            }
                            else if (code < 0x800)
                            {
                                result.push_back(static_cast<char>(0xC0 | (code >> 6)));
                                result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                            }
                            else
                            {
                                result.push_back(static_cast<char>(0xE0 | (code >> 12)));
                                result.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                                result.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                            }
                        }
                        pos += 4;
                    }
                    break;
                default: result.push_back(esc); break;
                }
            }
            else
            {
                result.push_back(c);
            }
        }
        return result;
    }
}

bool ServiceIpcClient::IsGermanLanguage()
{
    HKEY hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\MultiAdAuth\\Lockscreen", 0, KEY_READ | KEY_WOW64_64KEY, &hKey) == ERROR_SUCCESS)
    {
        wchar_t langBuf[16] = {};
        DWORD cb = sizeof(langBuf);
        DWORD type = 0;
        if (RegQueryValueExW(hKey, L"Language", nullptr, &type, reinterpret_cast<LPBYTE>(langBuf), &cb) == ERROR_SUCCESS && type == REG_SZ)
        {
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

    const wchar_t* pipeName = L"\\\\.\\pipe\\MultiAdAuth.Service.Pipe";
    if (!WaitNamedPipeW(pipeName, 3000))
    {
        resp.message = IsGermanLanguage()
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
        0,
        nullptr);

    if (hPipe == INVALID_HANDLE_VALUE)
    {
        resp.message = IsGermanLanguage()
            ? L"Verbindung zum MultiAdAuth.Service fehlgeschlagen."
            : L"Failed to connect to MultiAdAuth.Service.";
        return resp;
    }

    std::string u8Domain = WideToUtf8(domain);
    std::string u8User = WideToUtf8(username);
    std::string u8Pass = WideToUtf8(password);

    std::string jsonReq = std::string("{\"command\":\"AuthenticateForLogon\",\"lockscreenAuth\":{\"domain\":\"") +
        EscapeJson(u8Domain) + "\",\"username\":\"" +
        EscapeJson(u8User) + "\",\"password\":\"" +
        EscapeJson(u8Pass) + "\",\"isUnlock\":" +
        (isUnlock ? "true" : "false") + "}}\n";

    if (!u8Pass.empty())
        SecureZeroMemory(u8Pass.data(), u8Pass.size());

    DWORD written = 0;
    BOOL writeOk = WriteFile(hPipe, jsonReq.data(), static_cast<DWORD>(jsonReq.size()), &written, nullptr);
    SecureZeroMemory(jsonReq.data(), jsonReq.size());

    if (!writeOk)
    {
        CloseHandle(hPipe);
        resp.message = IsGermanLanguage()
            ? L"Fehler beim Senden der Anmeldedaten an MultiAdAuth.Service."
            : L"Failed to send credentials to MultiAdAuth.Service.";
        return resp;
    }

    std::string responseLine;
    char buffer[4096];
    DWORD bytesRead = 0;
    while (ReadFile(hPipe, buffer, sizeof(buffer), &bytesRead, nullptr) && bytesRead > 0)
    {
        responseLine.append(buffer, bytesRead);
        if (responseLine.find('\n') != std::string::npos)
            break;
    }
    CloseHandle(hPipe);

    if (responseLine.empty())
    {
        resp.message = IsGermanLanguage()
            ? L"Leere Antwort vom MultiAdAuth.Service erhalten."
            : L"Received empty response from MultiAdAuth.Service.";
        return resp;
    }

    resp.success = ExtractJsonBool(responseLine, "success", false);
    resp.message = Utf8ToWide(ExtractJsonString(responseLine, "message"));
    if (resp.success)
    {
        resp.localDomain = Utf8ToWide(ExtractJsonString(responseLine, "localDomain"));
        resp.localUsername = Utf8ToWide(ExtractJsonString(responseLine, "localUsername"));
        resp.localPassword = Utf8ToWide(ExtractJsonString(responseLine, "localPassword"));
        resp.localUserSid = Utf8ToWide(ExtractJsonString(responseLine, "localUserSid"));
    }

    SecureZeroMemory(responseLine.data(), responseLine.size());
    return resp;
}

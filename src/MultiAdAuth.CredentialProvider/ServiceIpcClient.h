#pragma once
#include "Common.h"

struct ServiceLogonResponse
{
    bool success = false;
    std::wstring message;
    std::wstring localDomain;
    std::wstring localUsername;
    std::wstring localPassword;
    std::wstring localUserSid;
};

class ServiceIpcClient
{
public:
    static bool IsGermanLanguage();
    static std::vector<std::wstring> ReadConfiguredDomains(bool& outEnabled);
    static ServiceLogonResponse AuthenticateForLogon(
        const std::wstring& domain,
        const std::wstring& username,
        const std::wstring& password,
        bool isUnlock);
};

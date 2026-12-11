#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <ole2.h>
#include <cguid.h>
#include <ShlGuid.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <string>
#include <vector>

void DllAddRef();
void DllRelease();

inline void ZeroAndClear(std::string& s)
{
    if (!s.empty())
    {
        s.resize(s.capacity(), '\0');
        SecureZeroMemory(s.data(), s.size());
    }
    s.clear();
}

inline void ZeroAndClear(std::wstring& s)
{
    if (!s.empty())
    {
        s.resize(s.capacity(), L'\0');
        SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    }
    s.clear();
}

enum MULTIAD_FIELD_ID
{
    FID_TILEIMAGE = 0,
    FID_LARGE_TEXT = 1,
    FID_SMALL_TEXT = 2,
    FID_DOMAIN_COMBO = 3,
    FID_CUSTOM_DOMAIN = 4,
    FID_USERNAME = 5,
    FID_PASSWORD = 6,
    FID_SUBMIT = 7,
    FID_NUM_FIELDS = 8
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgCredProvFieldDescriptors[FID_NUM_FIELDS] =
{
    { FID_TILEIMAGE,     CPFT_TILE_IMAGE,    const_cast<LPWSTR>(L"Multi-AD"),                    CPFG_CREDENTIAL_PROVIDER_LOGO },
    { FID_LARGE_TEXT,    CPFT_LARGE_TEXT,    const_cast<LPWSTR>(L"Multi-AD Sign-in"),            GUID_NULL },
    { FID_SMALL_TEXT,    CPFT_SMALL_TEXT,    const_cast<LPWSTR>(L"Select AD domain"),            GUID_NULL },
    { FID_DOMAIN_COMBO,  CPFT_COMBOBOX,      const_cast<LPWSTR>(L"Active Directory Domain"),     GUID_NULL },
    { FID_CUSTOM_DOMAIN, CPFT_EDIT_TEXT,     const_cast<LPWSTR>(L"Domain (e.g. corp-b.local)"),  GUID_NULL },
    { FID_USERNAME,      CPFT_EDIT_TEXT,     const_cast<LPWSTR>(L"Username or UPN"),             CPFG_LOGON_USERNAME },
    { FID_PASSWORD,      CPFT_PASSWORD_TEXT, const_cast<LPWSTR>(L"Password"),                    CPFG_LOGON_PASSWORD },
    { FID_SUBMIT,        CPFT_SUBMIT_BUTTON, const_cast<LPWSTR>(L"Sign in"),                     GUID_NULL }
};

inline const wchar_t* GetLocalizedFieldLabel(DWORD fieldId, bool isGerman)
{
    switch (fieldId)
    {
    case FID_TILEIMAGE:     return L"Multi-AD";
    case FID_LARGE_TEXT:    return isGerman ? L"Multi-AD Anmeldung" : L"Multi-AD Sign-in";
    case FID_SMALL_TEXT:    return isGerman ? L"AD-Domäne auswählen" : L"Select AD domain";
    case FID_DOMAIN_COMBO:  return isGerman ? L"Active Directory Domäne" : L"Active Directory Domain";
    case FID_CUSTOM_DOMAIN: return isGerman ? L"Domäne (z. B. corp-b.local)" : L"Domain (e.g. corp-b.local)";
    case FID_USERNAME:      return isGerman ? L"Benutzername oder UPN" : L"Username or UPN";
    case FID_PASSWORD:      return isGerman ? L"Passwort" : L"Password";
    case FID_SUBMIT:        return isGerman ? L"Anmelden" : L"Sign in";
    default:                return L"";
    }
}

inline const wchar_t* GetOtherDomainLabel(bool isGerman)
{
    return isGerman
        ? L"Andere Domäne (manuell eingeben)..."
        : L"Other domain (enter manually)...";
}

inline HRESULT DupCoTaskString(const wchar_t* src, LPWSTR* ppDst)
{
    if (!ppDst) return E_POINTER;
    *ppDst = nullptr;
    if (!src) src = L"";
    size_t len = wcslen(src) + 1;
    LPWSTR p = static_cast<LPWSTR>(CoTaskMemAlloc(len * sizeof(wchar_t)));
    if (!p) return E_OUTOFMEMORY;
    wcscpy_s(p, len, src);
    *ppDst = p;
    return S_OK;
}

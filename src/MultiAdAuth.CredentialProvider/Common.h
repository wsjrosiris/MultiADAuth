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

struct FIELD_STATE_PAIR
{
    CREDENTIAL_PROVIDER_FIELD_STATE cpfs;
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE cpfis;
};

static const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgCredProvFieldDescriptors[FID_NUM_FIELDS] =
{
    { FID_TILEIMAGE,     CPFT_TILE_IMAGE,    const_cast<LPWSTR>(L"Multi-AD"),                   CPFG_CREDENTIAL_PROVIDER_LOGO },
    { FID_LARGE_TEXT,    CPFT_LARGE_TEXT,    const_cast<LPWSTR>(L"Multi-AD Anmeldung"),         GUID_NULL },
    { FID_SMALL_TEXT,    CPFT_SMALL_TEXT,    const_cast<LPWSTR>(L"AD-Domäne auswählen"),        GUID_NULL },
    { FID_DOMAIN_COMBO,  CPFT_COMBOBOX,      const_cast<LPWSTR>(L"Active Directory Domäne"),    GUID_NULL },
    { FID_CUSTOM_DOMAIN, CPFT_EDIT_TEXT,     const_cast<LPWSTR>(L"Domäne (z. B. corp-b.local)"),GUID_NULL },
    { FID_USERNAME,      CPFT_EDIT_TEXT,     const_cast<LPWSTR>(L"Benutzername oder UPN"),      CPFG_LOGON_USERNAME },
    { FID_PASSWORD,      CPFT_PASSWORD_TEXT, const_cast<LPWSTR>(L"Passwort"),                   CPFG_LOGON_PASSWORD },
    { FID_SUBMIT,        CPFT_SUBMIT_BUTTON, const_cast<LPWSTR>(L"Anmelden"),                   GUID_NULL }
};

static const wchar_t* const OTHER_DOMAIN_LABEL = L"Andere Domäne (manuell eingeben)...";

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

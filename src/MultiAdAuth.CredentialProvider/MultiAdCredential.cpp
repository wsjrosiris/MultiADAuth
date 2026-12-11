#include "MultiAdCredential.h"
#include "Guids.h"
#include "resource.h"
#include <wincred.h>

extern HINSTANCE g_hInst;

namespace
{
    HRESULT RetrieveNegotiateAuthPackage(ULONG* pulAuthPackage)
    {
        HANDLE hLsa = nullptr;
        NTSTATUS status = LsaConnectUntrusted(&hLsa);
        if (status != 0)
            return HRESULT_FROM_NT(status);

        LSA_STRING pkgName;
        char nameBuf[] = "Negotiate";
        pkgName.Buffer = nameBuf;
        pkgName.Length = static_cast<USHORT>(strlen(nameBuf));
        pkgName.MaximumLength = pkgName.Length + 1;

        status = LsaLookupAuthenticationPackage(hLsa, &pkgName, pulAuthPackage);
        LsaDeregisterLogonProcess(hLsa);
        return (status == 0) ? S_OK : HRESULT_FROM_NT(status);
    }

    std::wstring GetLocalComputerName()
    {
        wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1] = {};
        DWORD len = MAX_COMPUTERNAME_LENGTH + 1;
        if (GetComputerNameW(buf, &len))
            return std::wstring(buf, len);
        return L".";
    }
}

CMultiAdCredential::CMultiAdCredential()
{
    DllAddRef();
}

CMultiAdCredential::~CMultiAdCredential()
{
    ZeroAndClear(_password);
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }
    DllRelease();
}

HRESULT CMultiAdCredential::Initialize(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    const std::vector<std::wstring>& domains)
{
    _cpus = cpus;
    _isGerman = ServiceIpcClient::IsGermanLanguage();
    _comboItems = domains;
    _comboItems.emplace_back(GetOtherDomainLabel(_isGerman));
    _selectedDomainIdx = 0;
    return S_OK;
}

ULONG CMultiAdCredential::AddRef()
{
    return InterlockedIncrement(&_cRef);
}

ULONG CMultiAdCredential::Release()
{
    LONG cRef = InterlockedDecrement(&_cRef);
    if (cRef == 0)
        delete this;
    return static_cast<ULONG>(cRef);
}

HRESULT CMultiAdCredential::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (IsEqualIID(riid, IID_IUnknown) ||
        IsEqualIID(riid, IID_ICredentialProviderCredential))
    {
        *ppv = static_cast<ICredentialProviderCredential*>(this);
        AddRef();
        return S_OK;
    }

    return E_NOINTERFACE;
}

HRESULT CMultiAdCredential::Advise(ICredentialProviderCredentialEvents* pcpce)
{
    if (_pCredProvCredentialEvents)
        _pCredProvCredentialEvents->Release();
    _pCredProvCredentialEvents = pcpce;
    if (_pCredProvCredentialEvents)
        _pCredProvCredentialEvents->AddRef();
    return S_OK;
}

HRESULT CMultiAdCredential::UnAdvise()
{
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->Release();
        _pCredProvCredentialEvents = nullptr;
    }
    return S_OK;
}

HRESULT CMultiAdCredential::SetSelected(BOOL* pbAutoLogon)
{
    if (pbAutoLogon)
        *pbAutoLogon = FALSE;
    return S_OK;
}

HRESULT CMultiAdCredential::SetDeselected()
{
    return S_OK;
}

bool CMultiAdCredential::IsCustomDomainSelected() const
{
    return _comboItems.empty() || (_selectedDomainIdx + 1 >= _comboItems.size());
}

std::wstring CMultiAdCredential::GetEffectiveDomain() const
{
    if (IsCustomDomainSelected())
        return _customDomain;
    if (_selectedDomainIdx < _comboItems.size())
        return _comboItems[_selectedDomainIdx];
    return {};
}

HRESULT CMultiAdCredential::GetFieldState(
    DWORD dwFieldID,
    CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    if (!pcpfs || !pcpfis) return E_POINTER;

    *pcpfis = CPFIS_NONE;
    switch (dwFieldID)
    {
    case FID_TILEIMAGE:
    case FID_LARGE_TEXT:
        *pcpfs = CPFS_DISPLAY_IN_BOTH;
        return S_OK;

    case FID_SMALL_TEXT:
    case FID_DOMAIN_COMBO:
    case FID_USERNAME:
    case FID_PASSWORD:
    case FID_SUBMIT:
        *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        if (dwFieldID == FID_USERNAME)
            *pcpfis = CPFIS_FOCUSED;
        return S_OK;

    case FID_CUSTOM_DOMAIN:
        *pcpfs = IsCustomDomainSelected() ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
        return S_OK;

    default:
        return E_INVALIDARG;
    }
}

HRESULT CMultiAdCredential::GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz)
{
    switch (dwFieldID)
    {
    case FID_LARGE_TEXT:
        return DupCoTaskString(_isGerman ? L"Multi-AD Anmeldung" : L"Multi-AD Sign-in", ppwsz);
    case FID_SMALL_TEXT:
        return DupCoTaskString(_isGerman
            ? L"Active Directory auswählen oder UPN eingeben"
            : L"Select Active Directory or enter UPN", ppwsz);
    case FID_CUSTOM_DOMAIN:
        return DupCoTaskString(_customDomain.c_str(), ppwsz);
    case FID_USERNAME:
        return DupCoTaskString(_username.c_str(), ppwsz);
    case FID_PASSWORD:
        return DupCoTaskString(_password.c_str(), ppwsz);
    case FID_SUBMIT:
        return DupCoTaskString(_isGerman ? L"Anmelden" : L"Sign in", ppwsz);
    default:
        return E_INVALIDARG;
    }
}

HRESULT CMultiAdCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp)
{
    if (!phbmp) return E_POINTER;
    *phbmp = nullptr;
    if (dwFieldID != FID_TILEIMAGE)
        return E_INVALIDARG;

    HBITMAP hbmRes = static_cast<HBITMAP>(
        LoadImageW(g_hInst, MAKEINTRESOURCEW(IDB_TILE_IMAGE), IMAGE_BITMAP, 128, 128, LR_CREATEDIBSECTION));
    if (hbmRes)
    {
        *phbmp = hbmRes;
        return S_OK;
    }

    // Fallback: Create a clean 128x128 32-bit DIB shield tile bitmap
    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 128;
    bmi.bmiHeader.biHeight = -128;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    void* pvBits = nullptr;
    HDC hdcScreen = GetDC(nullptr);
    HDC hdcMem = CreateCompatibleDC(hdcScreen);
    HBITMAP hbm = CreateDIBSection(hdcScreen, &bmi, DIB_RGB_COLORS, &pvBits, nullptr, 0);
    if (hbm && hdcMem)
    {
        HGDIOBJ hOld = SelectObject(hdcMem, hbm);
        RECT rc = { 0, 0, 128, 128 };
        HBRUSH hBrush = CreateSolidBrush(RGB(28, 72, 130));
        FillRect(hdcMem, &rc, hBrush);
        DeleteObject(hBrush);
        HICON hIcon = LoadIconW(nullptr, IDI_SHIELD);
        if (hIcon)
            DrawIconEx(hdcMem, 32, 32, hIcon, 64, 64, 0, nullptr, DI_NORMAL);
        SelectObject(hdcMem, hOld);
        *phbmp = hbm;
    }
    else if (hbm)
    {
        DeleteObject(hbm);
    }
    if (hdcMem) DeleteDC(hdcMem);
    if (hdcScreen) ReleaseDC(nullptr, hdcScreen);
    return (*phbmp) ? S_OK : E_FAIL;
}

HRESULT CMultiAdCredential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*)
{
    return E_NOTIMPL;
}

HRESULT CMultiAdCredential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo)
{
    if (!pdwAdjacentTo) return E_POINTER;
    if (dwFieldID == FID_SUBMIT)
    {
        *pdwAdjacentTo = FID_PASSWORD;
        return S_OK;
    }
    return E_INVALIDARG;
}

HRESULT CMultiAdCredential::GetComboBoxValueCount(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem)
{
    if (!pcItems || !pdwSelectedItem) return E_POINTER;
    if (dwFieldID != FID_DOMAIN_COMBO) return E_INVALIDARG;
    *pcItems = static_cast<DWORD>(_comboItems.size());
    *pdwSelectedItem = _selectedDomainIdx;
    return S_OK;
}

HRESULT CMultiAdCredential::GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, LPWSTR* ppwszItem)
{
    if (dwFieldID != FID_DOMAIN_COMBO) return E_INVALIDARG;
    if (dwItem >= _comboItems.size()) return E_INVALIDARG;
    return DupCoTaskString(_comboItems[dwItem].c_str(), ppwszItem);
}

HRESULT CMultiAdCredential::SetStringValue(DWORD dwFieldID, LPCWSTR pwz)
{
    std::wstring val = pwz ? pwz : L"";
    switch (dwFieldID)
    {
    case FID_CUSTOM_DOMAIN:
        _customDomain = std::move(val);
        return S_OK;
    case FID_USERNAME:
        _username = std::move(val);
        return S_OK;
    case FID_PASSWORD:
        ZeroAndClear(_password);
        _password = val;
        ZeroAndClear(val);
        return S_OK;
    default:
        return E_INVALIDARG;
    }
}

HRESULT CMultiAdCredential::SetCheckboxValue(DWORD, BOOL)
{
    return E_NOTIMPL;
}

HRESULT CMultiAdCredential::SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem)
{
    if (dwFieldID != FID_DOMAIN_COMBO || dwSelectedItem >= _comboItems.size())
        return E_INVALIDARG;

    _selectedDomainIdx = dwSelectedItem;
    if (_pCredProvCredentialEvents)
    {
        _pCredProvCredentialEvents->SetFieldState(
            this,
            FID_CUSTOM_DOMAIN,
            IsCustomDomainSelected() ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN);
    }
    return S_OK;
}

HRESULT CMultiAdCredential::CommandLinkClicked(DWORD)
{
    return E_NOTIMPL;
}

HRESULT CMultiAdCredential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    LPWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (!pcpgsr || !pcpcs) return E_POINTER;

    *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
    ZeroMemory(pcpcs, sizeof(*pcpcs));
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (_username.empty() || _password.empty())
    {
        if (ppwszOptionalStatusText)
            DupCoTaskString(_isGerman
                ? L"Bitte Benutzername und Passwort eingeben."
                : L"Please enter username and password.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    std::wstring effectiveDomain = GetEffectiveDomain();
    if (effectiveDomain.empty() && _username.find(L'@') == std::wstring::npos && _username.find(L'\\') == std::wstring::npos)
    {
        if (ppwszOptionalStatusText)
            DupCoTaskString(_isGerman
                ? L"Bitte eine AD-Domäne auswählen/eingeben oder als UPN (user@domain) anmelden."
                : L"Please select/enter an AD domain or sign in using a UPN (user@domain).", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_WARNING;
        return S_OK;
    }

    auto authResp = ServiceIpcClient::AuthenticateForLogon(
        effectiveDomain,
        _username,
        _password,
        _cpus == CPUS_UNLOCK_WORKSTATION);

    if (!authResp.success)
    {
        if (ppwszOptionalStatusText)
        {
            const wchar_t* msg = authResp.message.empty()
                ? (_isGerman ? L"AD-Anmeldung fehlgeschlagen." : L"AD sign-in failed.")
                : authResp.message.c_str();
            DupCoTaskString(msg, ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    ULONG authPkg = 0;
    HRESULT hr = RetrieveNegotiateAuthPackage(&authPkg);
    if (FAILED(hr))
    {
        if (!authResp.localPassword.empty())
            SecureZeroMemory(authResp.localPassword.data(), authResp.localPassword.size() * sizeof(wchar_t));
        if (ppwszOptionalStatusText)
            DupCoTaskString(_isGerman
                ? L"Negotiate Auth-Paket konnte nicht geladen werden."
                : L"Failed to load Negotiate authentication package.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return hr;
    }

    std::wstring localDomain = (authResp.localDomain == L"." || authResp.localDomain.empty())
        ? GetLocalComputerName()
        : authResp.localDomain;
    std::wstring qualifiedLocalUser = localDomain + L"\\" + authResp.localUsername;

    DWORD cbPacked = 0;
    CredPackAuthenticationBufferW(
        0,
        const_cast<LPWSTR>(qualifiedLocalUser.c_str()),
        const_cast<LPWSTR>(authResp.localPassword.c_str()),
        nullptr,
        &cbPacked);

    if (cbPacked == 0)
    {
        ZeroAndClear(authResp.localPassword);
        if (ppwszOptionalStatusText)
            DupCoTaskString(_isGerman
                ? L"Anmeldedaten konnten nicht verpackt werden."
                : L"Failed to pack credentials for Windows logon.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    BYTE* pPacked = static_cast<BYTE*>(CoTaskMemAlloc(cbPacked));
    if (!pPacked)
    {
        ZeroAndClear(authResp.localPassword);
        return E_OUTOFMEMORY;
    }

    BOOL packedOk = CredPackAuthenticationBufferW(
        0,
        const_cast<LPWSTR>(qualifiedLocalUser.c_str()),
        const_cast<LPWSTR>(authResp.localPassword.c_str()),
        pPacked,
        &cbPacked);

    ZeroAndClear(authResp.localPassword);

    if (!packedOk)
    {
        CoTaskMemFree(pPacked);
        if (ppwszOptionalStatusText)
            DupCoTaskString(_isGerman
                ? L"Anmeldedaten konnten nicht verpackt werden."
                : L"Failed to pack credentials for Windows logon.", ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
        return S_OK;
    }

    pcpcs->ulAuthenticationPackage = authPkg;
    pcpcs->clsidCredentialProvider = CLSID_MultiAdCredentialProvider;
    pcpcs->cbSerialization = cbPacked;
    pcpcs->rgbSerialization = pPacked;
    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;

    // Clear plaintext AD password from field memory once serialized
    ZeroAndClear(_password);

    return S_OK;
}

HRESULT CMultiAdCredential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS ntsSubstatus,
    LPWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    if (ppwszOptionalStatusText) *ppwszOptionalStatusText = nullptr;
    if (pcpsiOptionalStatusIcon) *pcpsiOptionalStatusIcon = CPSI_NONE;

    if (ntsStatus != 0 && ppwszOptionalStatusText)
    {
        wchar_t buf[256];
        swprintf_s(buf,
            _isGerman
                ? L"Windows-Anmeldung fehlgeschlagen (Status 0x%08X / 0x%08X)."
                : L"Windows sign-in failed (Status 0x%08X / 0x%08X).",
            static_cast<unsigned int>(ntsStatus),
            static_cast<unsigned int>(ntsSubstatus));
        DupCoTaskString(buf, ppwszOptionalStatusText);
        if (pcpsiOptionalStatusIcon)
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
    }

    return S_OK;
}

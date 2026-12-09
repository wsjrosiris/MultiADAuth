#include "MultiAdProvider.h"
#include "ServiceIpcClient.h"

CMultiAdProvider::CMultiAdProvider() = default;

CMultiAdProvider::~CMultiAdProvider()
{
    ReleaseCredential();
}

void CMultiAdProvider::ReleaseCredential()
{
    if (_pCredential)
    {
        _pCredential->Release();
        _pCredential = nullptr;
    }
}

ULONG CMultiAdProvider::AddRef()
{
    return InterlockedIncrement(&_cRef);
}

ULONG CMultiAdProvider::Release()
{
    LONG cRef = InterlockedDecrement(&_cRef);
    if (cRef == 0)
        delete this;
    return static_cast<ULONG>(cRef);
}

HRESULT CMultiAdProvider::QueryInterface(REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_ICredentialProvider))
    {
        *ppv = static_cast<ICredentialProvider*>(this);
        AddRef();
        return S_OK;
    }

    if (IsEqualIID(riid, IID_ICredentialProviderSetUserArray))
    {
        *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
        AddRef();
        return S_OK;
    }

    return E_NOINTERFACE;
}

HRESULT CMultiAdProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
{
    if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION)
        return E_NOTIMPL;

    _cpus = cpus;
    ReleaseCredential();

    bool enabled = true;
    auto domains = ServiceIpcClient::ReadConfiguredDomains(enabled);
    _enabled = enabled;
    if (!_enabled)
        return S_OK;

    auto* pCred = new (std::nothrow) CMultiAdCredential();
    if (!pCred)
        return E_OUTOFMEMORY;

    HRESULT hr = pCred->Initialize(cpus, domains);
    if (FAILED(hr))
    {
        pCred->Release();
        return hr;
    }

    _pCredential = pCred;
    return S_OK;
}

HRESULT CMultiAdProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
{
    return E_NOTIMPL;
}

HRESULT CMultiAdProvider::Advise(ICredentialProviderEvents*, UINT_PTR)
{
    return S_OK;
}

HRESULT CMultiAdProvider::UnAdvise()
{
    return S_OK;
}

HRESULT CMultiAdProvider::GetFieldDescriptorCount(DWORD* pdwCount)
{
    if (!pdwCount) return E_POINTER;
    *pdwCount = FID_NUM_FIELDS;
    return S_OK;
}

HRESULT CMultiAdProvider::GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
{
    if (!ppcpfd) return E_POINTER;
    *ppcpfd = nullptr;

    if (dwIndex >= FID_NUM_FIELDS)
        return E_INVALIDARG;

    auto* pDesc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
        CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
    if (!pDesc)
        return E_OUTOFMEMORY;

    pDesc->dwFieldID = s_rgCredProvFieldDescriptors[dwIndex].dwFieldID;
    pDesc->cpft = s_rgCredProvFieldDescriptors[dwIndex].cpft;
    pDesc->guidFieldType = s_rgCredProvFieldDescriptors[dwIndex].guidFieldType;

    bool isGerman = ServiceIpcClient::IsGermanLanguage();
    HRESULT hr = DupCoTaskString(GetLocalizedFieldLabel(dwIndex, isGerman), &pDesc->pszLabel);
    if (FAILED(hr))
    {
        CoTaskMemFree(pDesc);
        return hr;
    }

    *ppcpfd = pDesc;
    return S_OK;
}

HRESULT CMultiAdProvider::GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault)
{
    if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault)
        return E_POINTER;

    *pdwCount = (_enabled && _pCredential) ? 1 : 0;
    *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
    *pbAutoLogonWithDefault = FALSE;
    return S_OK;
}

HRESULT CMultiAdProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc)
{
    if (!ppcpc) return E_POINTER;
    *ppcpc = nullptr;

    if (!_enabled || !_pCredential || dwIndex != 0)
        return E_INVALIDARG;

    return _pCredential->QueryInterface(IID_PPV_ARGS(ppcpc));
}

HRESULT CMultiAdProvider::SetUserArray(ICredentialProviderUserArray*)
{
    return S_OK;
}

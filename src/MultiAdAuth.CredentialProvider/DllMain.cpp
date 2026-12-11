#include <initguid.h>
#include "Common.h"
#include "Guids.h"
#include "MultiAdProvider.h"

HINSTANCE g_hInst = nullptr;
static LONG g_cDllRef = 0;

void DllAddRef() { InterlockedIncrement(&g_cDllRef); }
void DllRelease() { InterlockedDecrement(&g_cDllRef); }

class CClassFactory final : public IClassFactory
{
public:
    CClassFactory() { DllAddRef(); }

    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&_cRef); }
    IFACEMETHODIMP_(ULONG) Release() override
    {
        LONG c = InterlockedDecrement(&_cRef);
        if (c == 0) delete this;
        return static_cast<ULONG>(c);
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory))
        {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override
    {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* pProvider = new (std::nothrow) CMultiAdProvider();
        if (!pProvider) return E_OUTOFMEMORY;
        HRESULT hr = pProvider->QueryInterface(riid, ppv);
        pProvider->Release();
        return hr;
    }

    IFACEMETHODIMP LockServer(BOOL fLock) override
    {
        if (fLock) DllAddRef();
        else DllRelease();
        return S_OK;
    }

private:
    ~CClassFactory() { DllRelease(); }
    LONG _cRef = 1;
};

BOOL APIENTRY DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID)
{
    if (dwReason == DLL_PROCESS_ATTACH)
    {
        g_hInst = hInstance;
        DisableThreadLibraryCalls(hInstance);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow()
{
    return (g_cDllRef == 0) ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (!IsEqualCLSID(rclsid, CLSID_MultiAdCredentialProvider))
        return CLASS_E_CLASSNOTAVAILABLE;

    auto* pFactory = new (std::nothrow) CClassFactory();
    if (!pFactory) return E_OUTOFMEMORY;

    HRESULT hr = pFactory->QueryInterface(riid, ppv);
    pFactory->Release();
    return hr;
}

namespace
{
    constexpr wchar_t ProviderGuidStr[] = L"{8F4B3B21-6E9A-4D7F-9B12-7A4C8E51A901}";
    constexpr wchar_t ProviderName[] = L"MultiAdCredentialProvider";
}

STDAPI DllRegisterServer()
{
    wchar_t modulePath[MAX_PATH] = {};
    DWORD modLen = GetModuleFileNameW(g_hInst, modulePath, MAX_PATH);
    if (modLen == 0)
        return HRESULT_FROM_WIN32(GetLastError());
    if (modLen >= MAX_PATH)
        return HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER);

    std::wstring clsidKey = std::wstring(L"CLSID\\") + ProviderGuidStr;
    HKEY hClsid = nullptr;
    LSTATUS st = RegCreateKeyExW(HKEY_CLASSES_ROOT, clsidKey.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &hClsid, nullptr);
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    st = RegSetValueExW(hClsid, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(ProviderName), sizeof(ProviderName));
    if (st != ERROR_SUCCESS)
    {
        RegCloseKey(hClsid);
        return HRESULT_FROM_WIN32(st);
    }

    HKEY hInproc = nullptr;
    st = RegCreateKeyExW(hClsid, L"InprocServer32", 0, nullptr, 0, KEY_WRITE, nullptr, &hInproc, nullptr);
    if (st == ERROR_SUCCESS)
    {
        DWORD pathBytes = static_cast<DWORD>((wcslen(modulePath) + 1) * sizeof(wchar_t));
        st = RegSetValueExW(hInproc, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(modulePath), pathBytes);
        if (st == ERROR_SUCCESS)
        {
            constexpr wchar_t threadingModel[] = L"Apartment";
            st = RegSetValueExW(hInproc, L"ThreadingModel", 0, REG_SZ, reinterpret_cast<const BYTE*>(threadingModel), sizeof(threadingModel));
        }
        RegCloseKey(hInproc);
    }
    RegCloseKey(hClsid);
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    std::wstring credProvKey = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + ProviderGuidStr;
    HKEY hCredProv = nullptr;
    st = RegCreateKeyExW(HKEY_LOCAL_MACHINE, credProvKey.c_str(), 0, nullptr, 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &hCredProv, nullptr);
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    st = RegSetValueExW(hCredProv, nullptr, 0, REG_SZ, reinterpret_cast<const BYTE*>(ProviderName), sizeof(ProviderName));
    RegCloseKey(hCredProv);
    if (st != ERROR_SUCCESS) return HRESULT_FROM_WIN32(st);

    return S_OK;
}

STDAPI DllUnregisterServer()
{
    std::wstring credProvKey = std::wstring(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\") + ProviderGuidStr;
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, credProvKey.c_str());

    std::wstring clsidKey = std::wstring(L"CLSID\\") + ProviderGuidStr;
    RegDeleteTreeW(HKEY_CLASSES_ROOT, clsidKey.c_str());

    return S_OK;
}

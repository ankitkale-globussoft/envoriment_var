#include <windows.h>
#include <iostream>
#include <string>
#include <vector>
#include <lm.h>
#include <sddl.h>
#include <shellapi.h>

#pragma comment(lib, "netapi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

using namespace std;

const char* SYSTEM_ENV_KEY = "System\\CurrentControlSet\\Control\\Session Manager\\Environment";

// Redefine necessary types and constants since headers might be missing
typedef struct _CREDUI_INFOA {
    DWORD cbSize;
    HWND hwndParent;
    LPCSTR pszMessageText;
    LPCSTR pszCaptionText;
    HBITMAP hbmBanner;
} CREDUI_INFOA, *PCREDUI_INFOA;

typedef struct _PROFILEINFOA {
    DWORD dwSize;
    DWORD dwFlags;
    LPSTR lpUserName;
    LPSTR lpProfilePath;
    LPSTR lpDefaultPath;
    LPSTR lpServerName;
    LPSTR lpPolicyPath;
    HANDLE hProfile;
} PROFILEINFOA, *LPPROFILEINFOA;

#define LOGON32_LOGON_INTERACTIVE 2
#define LOGON32_PROVIDER_DEFAULT 0

typedef DWORD (WINAPI *CredUIPromptForWindowsCredentialsA_t)(PCREDUI_INFOA, DWORD, LPDWORD, LPCVOID, ULONG, LPVOID*, ULONG*, PBOOL, DWORD);
typedef BOOL (WINAPI *CredUnPackAuthenticationBufferA_t)(DWORD, LPVOID, DWORD, LPSTR, LPDWORD, LPSTR, LPDWORD, LPSTR, LPDWORD);
typedef BOOL (WINAPI *LoadUserProfileA_t)(HANDLE, LPPROFILEINFOA);
typedef BOOL (WINAPI *UnloadUserProfile_t)(HANDLE, HANDLE);

struct UserInfo {
    string name;
    string sid;
};

HANDLE g_hToken = NULL;
PROFILEINFOA g_profileInfo = { 0 };

bool IsRunAsAdmin() {
    BOOL fIsRunAsAdmin = FALSE;
    PSID AdminGroupSid = NULL;
    SID_IDENTIFIER_AUTHORITY NtAuthority = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &AdminGroupSid)) {
        CheckTokenMembership(NULL, AdminGroupSid, &fIsRunAsAdmin);
        FreeSid(AdminGroupSid);
    }
    return fIsRunAsAdmin == TRUE;
}

void ElevateMe() {
    char szPath[MAX_PATH];
    if (GetModuleFileNameA(NULL, szPath, MAX_PATH)) {
        SHELLEXECUTEINFOA sei = { sizeof(sei) };
        sei.lpVerb = "runas"; sei.lpFile = szPath; sei.hwnd = NULL; sei.nShow = SW_NORMAL;
        if (!ShellExecuteExA(&sei)) cout << "[!] Elevation failed." << endl;
        else exit(0);
    }
}

void NotifySettingsChange() {
    DWORD_PTR dwResult;
    SendMessageTimeoutA(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)"Environment", SMTO_ABORTIFHUNG, 5000, &dwResult);
}

string GetUserSID(const string& userName) {
    DWORD sidSize = 0; char domainName[256]; DWORD domainSize = sizeof(domainName); SID_NAME_USE snu;
    LookupAccountNameA(NULL, userName.c_str(), NULL, &sidSize, domainName, &domainSize, &snu);
    if (sidSize == 0) return "";
    PSID pSid = (PSID)malloc(sidSize);
    if (LookupAccountNameA(NULL, userName.c_str(), pSid, &sidSize, domainName, &domainSize, &snu)) {
        LPSTR pStringSid = NULL;
        if (ConvertSidToStringSidA(pSid, &pStringSid)) {
            string result = pStringSid; LocalFree(pStringSid); free(pSid); return result;
        }
    }
    if (pSid) free(pSid);
    return "";
}

vector<UserInfo> ListAllUsers() {
    vector<UserInfo> users;
    HKEY hKey;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList", 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        char sidName[256];
        DWORD sidSize = sizeof(sidName);
        for (DWORD i = 0; RegEnumKeyExA(hKey, i, sidName, &sidSize, NULL, NULL, NULL, NULL) == ERROR_SUCCESS; i++, sidSize = sizeof(sidName)) {
            // Filter out system accounts (typically short SIDs like S-1-5-18)
            if (strlen(sidName) > 15) {
                PSID pSid = NULL;
                if (ConvertStringSidToSidA(sidName, &pSid)) {
                    char name[256], domain[256];
                    DWORD nameSize = sizeof(name), domainSize = sizeof(domain);
                    SID_NAME_USE snu;
                    if (LookupAccountSidA(NULL, pSid, name, &nameSize, domain, &domainSize, &snu)) {
                        string fullName = string(domain) + "\\" + string(name);
                        users.push_back({fullName, sidName});
                    }
                    LocalFree(pSid);
                }
            }
        }
        RegCloseKey(hKey);
    }
    return users;
}

bool EnablePrivilege(LPCTSTR lpszPrivilege) {
    HANDLE hToken;
    TOKEN_PRIVILEGES tp;
    LUID luid;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) return false;
    if (!LookupPrivilegeValue(NULL, lpszPrivilege, &luid)) { CloseHandle(hToken); return false; }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) { CloseHandle(hToken); return false; }
    if (GetLastError() == ERROR_NOT_ALL_ASSIGNED) { CloseHandle(hToken); return false; }
    CloseHandle(hToken);
    return true;
}

HKEY LoadProfileAndGetRegistryKey(const string& userName) {
    if (!IsRunAsAdmin()) {
        cout << "[!] Loading inactive user profiles requires Administrator privileges. Elevating..." << endl;
        ElevateMe();
        return NULL; // If elevation is rejected
    }

    if (!EnablePrivilege(SE_RESTORE_NAME) || !EnablePrivilege(SE_BACKUP_NAME)) {
        cout << "[!] Warning: Could not enable SE_RESTORE_NAME or SE_BACKUP_NAME. LoadUserProfile might fail." << endl;
    }

    HMODULE hCredUI = LoadLibraryA("credui.dll");
    HMODULE hUserEnv = LoadLibraryA("userenv.dll");
    if (!hCredUI || !hUserEnv) return NULL;

    CredUIPromptForWindowsCredentialsA_t pCredPrompt = (CredUIPromptForWindowsCredentialsA_t)GetProcAddress(hCredUI, "CredUIPromptForWindowsCredentialsA");
    CredUnPackAuthenticationBufferA_t pUnpack = (CredUnPackAuthenticationBufferA_t)GetProcAddress(hCredUI, "CredUnPackAuthenticationBufferA");
    LoadUserProfileA_t pLoadProfile = (LoadUserProfileA_t)GetProcAddress(hUserEnv, "LoadUserProfileA");

    char pszUserName[256], pszDomain[256], pszPassword[256];
    DWORD dwUserName = 256, dwDomain = 256, dwPassword = 256;
    bool credsAcquired = false;

    if (pCredPrompt && pUnpack) {
        string msg = "Enter credentials for user: " + userName;
        CREDUI_INFOA cui = { 0 };
        cui.cbSize = sizeof(CREDUI_INFOA);
        cui.hwndParent = NULL;
        cui.pszMessageText = msg.c_str();
        cui.pszCaptionText = "User Environment Access";
        
        DWORD authPackage = 0; LPVOID authBuffer = NULL; ULONG authBufferSize = 0; BOOL save = FALSE;
        cout << "[*] Requesting credentials via Windows Popup..." << endl;
        DWORD res = pCredPrompt(&cui, 0, &authPackage, NULL, 0, &authBuffer, &authBufferSize, &save, 0);
        
        if (res == ERROR_SUCCESS) {
            if (pUnpack(0, authBuffer, authBufferSize, pszUserName, &dwUserName, pszDomain, &dwDomain, pszPassword, &dwPassword)) {
                credsAcquired = true;
            }
            HeapFree(GetProcessHeap(), 0, authBuffer);
        } else {
            cout << "[!] Popup failed (Error " << res << "). Falling back to console input..." << endl;
        }
    }

    if (!credsAcquired) {
        cout << "Enter Username [" << userName << "]: "; cin.ignore();
        string inputName; getline(cin, inputName);
        if (inputName.empty()) inputName = userName;

        size_t slashPos = inputName.find('\\');
        if (slashPos != string::npos) {
            strcpy(pszDomain, inputName.substr(0, slashPos).c_str());
            strcpy(pszUserName, inputName.substr(slashPos + 1).c_str());
        } else {
            size_t origSlash = userName.find('\\');
            if (origSlash != string::npos) {
                strcpy(pszDomain, userName.substr(0, origSlash).c_str());
            } else {
                strcpy(pszDomain, ".");
            }
            strcpy(pszUserName, inputName.c_str());
        }

        cout << "Enter Password: ";
        string inputPass;
        getline(cin, inputPass);
        strcpy(pszPassword, inputPass.c_str());
        credsAcquired = true;
    }

    cout << "[*] Attempting logon for: " << pszUserName << " (Domain: " << pszDomain << ")" << endl;
    if (!LogonUserA(pszUserName, pszDomain[0] == '\0' ? NULL : pszDomain, pszPassword, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &g_hToken)) {
        cout << "[!] Logon failed. Error: " << GetLastError() << endl;
        return NULL;
    }

    g_profileInfo.dwSize = sizeof(PROFILEINFOA);
    g_profileInfo.lpUserName = pszUserName;

    if (!pLoadProfile(g_hToken, &g_profileInfo)) {
        cout << "[!] Failed to load user profile. Error: " << GetLastError() << endl;
        CloseHandle(g_hToken); g_hToken = NULL; return NULL;
    }

    return (HKEY)g_profileInfo.hProfile;
}

void UnloadCurrentProfile() {
    if (g_profileInfo.hProfile) {
        HMODULE hUserEnv = GetModuleHandleA("userenv.dll");
        if (hUserEnv) {
            UnloadUserProfile_t pUnload = (UnloadUserProfile_t)GetProcAddress(hUserEnv, "UnloadUserProfile");
            if (pUnload) pUnload(g_hToken, g_profileInfo.hProfile);
        }
        g_profileInfo.hProfile = NULL;
    }
    if (g_hToken) { CloseHandle(g_hToken); g_hToken = NULL; }
}

void ListVariables(HKEY hKeyRoot, const char* subKey, const string& label) {
    HKEY hKey;
    if (RegOpenKeyExA(hKeyRoot, subKey, 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
        cout << "[!] Could not access " << label << " registry." << endl; return;
    }
    cout << "\n--- Variables for " << label << " ---" << endl;
    char name[16383]; unsigned char data[32767]; DWORD nSize, dSize, type;
    for (int i = 0; ; i++) {
        nSize = sizeof(name); dSize = sizeof(data);
        if (RegEnumValueA(hKey, i, name, &nSize, NULL, &type, data, &dSize) != ERROR_SUCCESS) break;
        cout << name << " = " << data << endl;
    }
    RegCloseKey(hKey);
}

bool UpdateVariable(HKEY hKeyRoot, const char* subKey, const string& name, const string& value, bool isDel = false) {
    HKEY hKey;
    if (RegOpenKeyExA(hKeyRoot, subKey, 0, KEY_ALL_ACCESS, &hKey) != ERROR_SUCCESS) {
        if (!IsRunAsAdmin()) { cout << "[!] Elevation needed." << endl; ElevateMe(); }
        return false;
    }
    LONG r = isDel ? RegDeleteValueA(hKey, name.c_str()) : RegSetValueExA(hKey, name.c_str(), 0, REG_SZ, (const BYTE*)value.c_str(), (DWORD)value.length() + 1);
    RegCloseKey(hKey);
    if (r == ERROR_SUCCESS) { cout << "[+] Success." << endl; NotifySettingsChange(); return true; }
    return false;
}

void UserSubMenu(UserInfo user) {
    string envPath = "Environment"; HKEY root = NULL; bool isLoaded = false;
    char curUser[256]; DWORD uSize = sizeof(curUser); GetUserNameA(curUser, &uSize);

    if (user.name == "System") { root = HKEY_LOCAL_MACHINE; envPath = SYSTEM_ENV_KEY; }
    else if (user.name == curUser) { root = HKEY_CURRENT_USER; }
    else {
        string sidPath = user.sid + "\\Environment";
        if (RegOpenKeyExA(HKEY_USERS, sidPath.c_str(), 0, KEY_READ, &root) == ERROR_SUCCESS) {
            RegCloseKey(root); root = HKEY_USERS; envPath = sidPath;
        } else {
            root = LoadProfileAndGetRegistryKey(user.name);
            if (root) isLoaded = true;
            else { cout << "[!] Could not access or load profile for " << user.name << endl; return; }
        }
    }

    while (true) {
        cout << "\n--- Managing: " << user.name << " ---" << endl;
        cout << "1. List\n2. Add/Update\n3. Delete\n4. Back\nChoice: ";
        int c; cin >> c; string n, v;
        if (c == 1) ListVariables(root, envPath.c_str(), user.name);
        else if (c == 2) { cout << "Name: "; cin.ignore(); getline(cin, n); cout << "Value: "; getline(cin, v); UpdateVariable(root, envPath.c_str(), n, v); }
        else if (c == 3) { cout << "Name: "; cin.ignore(); getline(cin, n); UpdateVariable(root, envPath.c_str(), n, "", true); }
        else if (c == 4) break;
    }
    if (isLoaded) UnloadCurrentProfile();
}

int main() {
    while (true) {
        cout << "\n1. System Variables\n2. Select User\n3. Exit\nChoice: ";
        int m; cin >> m;
        if (m == 1) UserSubMenu({"System", ""});
        else if (m == 2) {
            vector<UserInfo> u = ListAllUsers();
            for (size_t i = 0; i < u.size(); i++) cout << i + 1 << ". " << u[i].name << endl;
            cout << u.size() + 1 << ". Back\nIndex: ";
            int i; cin >> i; if (i > 0 && i <= (int)u.size()) UserSubMenu(u[i - 1]);
        } else if (m == 3) break;
    }
    return 0;
}

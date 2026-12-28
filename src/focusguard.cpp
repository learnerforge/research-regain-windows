#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {
constexpr const char* BEGIN = "# BEGIN FOCUSGUARD MANAGED BLOCK";
constexpr const char* END = "# END FOCUSGUARD MANAGED BLOCK";

std::wstring HostsPath() {
    wchar_t win[MAX_PATH]{};
    UINT n = GetWindowsDirectoryW(win, MAX_PATH);
    if (!n || n >= MAX_PATH) return L"";
    return std::wstring(win) + L"\\System32\\drivers\\etc\\hosts";
}
bool ReadAll(const std::wstring& p, std::string& out) {
    HANDLE h=CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
                         nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(h==INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER z{};
    if(!GetFileSizeEx(h,&z)||z.QuadPart<0||z.QuadPart>16*1024*1024){CloseHandle(h);return false;}
    out.assign(static_cast<size_t>(z.QuadPart),'\0');
    DWORD got=0; bool ok=out.empty()||ReadFile(h,out.data(),static_cast<DWORD>(out.size()),&got,nullptr);
    CloseHandle(h); return ok&&got==out.size();
}
bool AtomicWrite(const std::wstring& p,const std::string& data) {
    std::wstring t=p+L".focusguard.tmp."+std::to_wstring(GetCurrentProcessId());
    HANDLE h=CreateFileW(t.c_str(),GENERIC_WRITE,0,nullptr,CREATE_ALWAYS,FILE_ATTRIBUTE_TEMPORARY,nullptr);
    if(h==INVALID_HANDLE_VALUE)return false;
    size_t pos=0; bool ok=true;
    while(pos<data.size()){
        DWORD n=static_cast<DWORD>(std::min<size_t>(data.size()-pos,1024*1024)),w=0;
        if(!WriteFile(h,data.data()+pos,n,&w,nullptr)||w!=n){ok=false;break;} pos+=w;
    }
    if(ok)ok=FlushFileBuffers(h)!=FALSE;
    CloseHandle(h);
    if(!ok||!ReplaceFileW(p.c_str(),t.c_str(),nullptr,REPLACEFILE_WRITE_THROUGH,nullptr,nullptr)){
        DeleteFileW(t.c_str());return false;
    }
    return true;
}
std::string Trim(std::string s) {
    const char* ws=" \t\r\n"; size_t a=s.find_first_not_of(ws);
    if(a==std::string::npos)return ""; return s.substr(a,s.find_last_not_of(ws)-a+1);
}
bool Normalize(const std::wstring& in,std::string& out) {
    if(in.empty()||in.size()>253)return false;
    std::string s; s.reserve(in.size());
    for(wchar_t wc:in){if(wc>127)return false;char c=static_cast<char>(wc);
        if(c>='A'&&c<='Z')c=static_cast<char>(c-'A'+'a');s.push_back(c);}
    while(!s.empty()&&s.back()=='.')s.pop_back();
    if(s.empty()||s.find('.')==std::string::npos)return false;
    size_t a=0;
    while(a<s.size()){
        size_t b=s.find('.',a);if(b==std::string::npos)b=s.size();size_t n=b-a;
        if(!n||n>63||s[a]=='-'||s[b-1]=='-')return false;
        for(size_t i=a;i<b;i++){char c=s[i];if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='-'))return false;}
        a=b+1;
    }
    out=s;return true;
}
bool Parse(const std::string& s,std::set<std::string>& ds,std::string& pre,std::string& post,bool& found){
    size_t b=s.find(BEGIN),e=s.find(END);found=b!=std::string::npos;
    if(!found){pre=s;post.clear();return e==std::string::npos;}
    if(e==std::string::npos||e<b||s.find(BEGIN,b+strlen(BEGIN))!=std::string::npos||
       s.find(END,e+strlen(END))!=std::string::npos)return false;
    if((b>0&&s[b-1]!='\n')||(e+strlen(END)<s.size()&&s[e+strlen(END)]!='\r'&&s[e+strlen(END)]!='\n'))return false;
    size_t nl=s.rfind('\n',b),start=nl==std::string::npos?0:nl+1,finish=e+strlen(END);
    size_t next=s.find('\n',finish);if(next!=std::string::npos)finish=next+1;
    pre=s.substr(0,start);post=s.substr(finish);
    std::istringstream lines(s.substr(b+strlen(BEGIN),e-(b+strlen(BEGIN))));std::string line;
    while(std::getline(lines,line)){line=Trim(line);if(line.empty()||line[0]=='#')continue;
        std::istringstream p(line);std::string ip,d,extra;p>>ip>>d;
        if(ip=="0.0.0.0"&&!d.empty()&&!(p>>extra))ds.insert(d);}
    return true;
}
bool Admin(){
    BOOL yes=FALSE;PSID sid=nullptr;SID_IDENTIFIER_AUTHORITY nt=SECURITY_NT_AUTHORITY;
    if(AllocateAndInitializeSid(&nt,2,SECURITY_BUILTIN_DOMAIN_RID,DOMAIN_ALIAS_RID_ADMINS,
        0,0,0,0,0,0,&sid)){CheckTokenMembership(nullptr,sid,&yes);FreeSid(sid);}
    return yes!=FALSE;
}
void FlushDns(){
    HMODULE m=LoadLibraryW(L"dnsapi.dll");if(!m)return;
    using Fn=BOOL(WINAPI*)();auto f=reinterpret_cast<Fn>(GetProcAddress(m,"DnsFlushResolverCache"));
    if(f)f();FreeLibrary(m);
}
bool Load(std::set<std::string>& ds){
    std::string s,a,b;bool found=false;
    return ReadAll(HostsPath(),s)&&Parse(s,ds,a,b,found);
}
bool Save(const std::set<std::string>& ds){
    auto p=HostsPath();std::string s;if(p.empty()||!ReadAll(p,s))return false;
    std::set<std::string> existing;std::string pre,post;bool found=false;
    if(!Parse(s,existing,pre,post,found)){std::cerr<<"Malformed FocusGuard markers; refusing to edit.\n";return false;}
    std::string out=pre+post;
    if(!ds.empty()){
        if(!out.empty()&&out.back()!='\n')out+="\r\n";
        out+=BEGIN;out+="\r\n";
        for(const auto& d:ds){out+="0.0.0.0 ";out+=d;out+="\r\n:: ";out+=d;out+="\r\n";}
        out+=END;out+="\r\n";
    }
    if(!AtomicWrite(p,out)){std::cerr<<"Hosts-file update failed. Run as Administrator.\n";return false;}
    FlushDns();return true;
}
void Help(){
    std::wcout<<L"FocusGuard native MVP\n"
      <<L"  FocusGuard.exe status | list\n"
      <<L"  FocusGuard.exe add example.com [www.example.com ...]\n"
      <<L"  FocusGuard.exe remove example.com [other.example ...]\n"
      <<L"  FocusGuard.exe clear\n"
      <<L"  FocusGuard.exe self-test\n"
      <<L"Changes require an elevated Terminal. Add subdomains explicitly.\n";
}
int Test(){
    std::string d;if(!Normalize(L"Example.COM",d)||d!="example.com")return 1;
    if(Normalize(L"*.example.com",d)||Normalize(L"bad name.com",d)||Normalize(L"-bad.example",d))return 2;
    std::set<std::string> ds;std::string pre,post;bool f=false;
    std::string sample="127.0.0.1 localhost\r\n# BEGIN FOCUSGUARD MANAGED BLOCK\r\n0.0.0.0 example.com\r\n:: example.com\r\n# END FOCUSGUARD MANAGED BLOCK\r\n";
    if(!Parse(sample,ds,pre,post,f)||!f||!ds.count("example.com")||pre.find("localhost")==std::string::npos||!post.empty())return 3;
    std::cout<<"Self-test passed.\n";return 0;
}
}
int wmain(int argc,wchar_t** argv){
    if(argc<2){Help();return 0;}std::wstring cmd=argv[1];
    if(cmd==L"help"||cmd==L"--help"||cmd==L"-h"){Help();return 0;}
    if(cmd==L"self-test")return Test();
    if(cmd==L"memprobe"){std::cout<<"Idle memory probe running for 15 seconds.\n";Sleep(15000);return 0;}
    if(cmd==L"status"||cmd==L"list"){
        std::set<std::string> ds;if(!Load(ds)){std::cerr<<"Cannot read or parse hosts file.\n";return 2;}
        std::cout<<"Managed domains: "<<ds.size()<<"\n";for(auto& d:ds)std::cout<<"  "<<d<<"\n";return 0;
    }
    if(cmd!=L"add"&&cmd!=L"remove"&&cmd!=L"clear"){std::wcerr<<L"Unknown command. Try help.\n";return 2;}
    if(!Admin()){std::wcerr<<L"Administrator rights required. Reopen Windows Terminal using Run as administrator.\n";return 5;}
    std::set<std::string> ds;if(!Load(ds)){std::cerr<<"Cannot read or parse hosts file.\n";return 2;}
    if(cmd==L"clear")ds.clear();
    else{
        if(argc<3){Help();return 2;}
        for(int i=2;i<argc;i++){std::string d;if(!Normalize(argv[i],d)){
            std::wcerr<<L"Invalid hostname: "<<argv[i]<<L" (ASCII/punycode only; no wildcard or URL path).\n";return 2;}
            if(cmd==L"add")ds.insert(d);else ds.erase(d);}
    }
    if(!Save(ds))return 3;std::cout<<"Hosts file updated. Managed domains: "<<ds.size()<<"\n";return 0;
}

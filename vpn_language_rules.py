#!/usr/bin/env python3
"""Language-specific regex packs for the VPN code export audit.

Each pack targets one programming language.  The category names are shared
across languages so results can be compared, but the regexes are written
against that language's own APIs and idioms.

Patterns are consumed by ripgrep's Rust regex engine: no lookarounds and no
backreferences.  A rule counts matching lines in one export, not individual
matches.
"""

from collections import OrderedDict


CATEGORIES = (
    "memory_management",
    "memory_lifetime",
    "bounds_and_pointer",
    "integer_safety",
    "error_swallowing",
    "diagnostic_suppression",
    "unfinished_code",
    "injection_and_eval",
    "format_string",
    "crypto_weak",
    "crypto_strong",
    "tls_bypass",
    "secret_material",
    "auth_bypass",
    "unsafe_deserialization",
    "filesystem_and_temp",
    "process_and_shell",
    "dynamic_loading",
    "concurrency",
    "network_cleartext",
    "logging_and_telemetry",
    "resource_leaks",
    "installer_and_update",
    "interop_ffi",
    "undefined_behavior",
)


def R(*patterns):
    """Join patterns into one non-capturing alternation."""
    return "|".join(f"(?:{pattern})" for pattern in patterns)


def merge(base, extra):
    """Return a pack with extra alternations appended to matching categories."""
    merged = dict(base)
    for category, pattern in extra.items():
        if category in merged:
            merged[category] = R(merged[category], pattern)
        else:
            merged[category] = pattern
    return {category: merged[category] for category in CATEGORIES if category in merged}


LANGUAGE_NAMES = OrderedDict(
    (
        ("c", "C"),
        ("cpp", "C++"),
        ("csharp", "C#"),
        ("cil", "CIL"),
        ("rust", "Rust"),
        ("go", "Go"),
        ("java", "Java"),
        ("kotlin", "Kotlin"),
        ("python", "Python"),
        ("javascript", "JavaScript"),
        ("typescript", "TypeScript"),
        ("swift", "Swift"),
        ("objc", "Objective-C"),
        ("powershell", "PowerShell"),
        ("shell", "Shell"),
        ("php", "PHP"),
        ("ruby", "Ruby"),
        ("pascal", "Pascal/Delphi/Inno Setup"),
        ("vbnet", "VB.NET"),
        ("asm", "Assembly"),
        ("lua", "Lua"),
        ("generic", "Generic"),
    )
)


RULES = OrderedDict()


RULES["c"] = {
    "memory_management": R(
        r"\b(?:malloc|calloc|realloc|reallocarray|free|alloca|_alloca|strdup|strndup|valloc|memalign|aligned_alloc|HeapAlloc|HeapReAlloc|HeapFree|VirtualAlloc|VirtualFree|LocalAlloc|LocalFree|GlobalAlloc|GlobalFree|ExAllocatePool\w*|ExFreePool\w*|MmAllocate\w*|MmFree\w*|mmap|munmap|MapViewOfFile|UnmapViewOfFile)\s*\(",
        r"\b(?:RtlAllocateHeap|RtlFreeHeap|RtlReAllocateHeap|RtlZeroMemory|RtlCopyMemory|RtlMoveMemory)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:free|HeapFree|VirtualFree|LocalFree|GlobalFree|ExFreePool\w*|munmap|UnmapViewOfFile|CloseHandle|closesocket|fclose|close|dlclose|FreeLibrary)\s*\(",
        r"(?i)\b(?:use.after.free|double.free|dangling|memory.leak|resource.leak|ownership|refcount|reference.count)\b",
        r"\b(?:goto\s+(?:cleanup|out|done|fail|error|exit))\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:strcpy|strcat|sprintf|vsprintf|gets|scanf|sscanf|fscanf|memcpy|memmove|strncpy|strncat|snprintf|vsnprintf|wcscpy|wcscat|_tcscpy|_tcsncpy|lstrcpy|CopyMemory|RtlCopyMemory|RtlMoveMemory)\s*\(",
        r"\b(?:memcpy|memmove|CopyMemory|RtlCopyMemory)\s*\([^,]+,[^,]+,\s*(?:strlen|wcslen)\s*\(",
        r"\b(?:sizeof|ARRAY_SIZE|_countof|RTL_NUMBER_OF)\b",
    ),
    "integer_safety": R(
        r"\b(?:atoi|atol|atoll|strtol|strtoul|strtoll|strtoull|sscanf)\s*\(",
        r"\b(?:malloc|calloc|realloc|alloca|memcpy|memmove|HeapAlloc|VirtualAlloc)\s*\([^;]*\*",
        r"\b(?:INT_MAX|UINT_MAX|SIZE_MAX|MAXDWORD|MAX_PATH|ULONG_MAX)\b",
        r"\b(?:int|long|short|size_t|DWORD|ULONG|UINT|WORD|BYTE)\s+\w+\s*=\s*[^;]*[*/+-][^;]*;",
    ),
    "error_swallowing": R(
        r"(?i)\b(?:ignore|ignored|ignore_error|ignore_errors|best_effort|best-effort|silent|silently|no.?op|swallow|suppress)\b",
        r"\bif\s*\([^)]*\)\s*\{\s*\}",
        r"\b(?:abort|exit|_exit|ExitProcess|TerminateProcess|quick_exit)\s*\(",
        r"\b(?:SetErrorMode|SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX)\b",
        r"\b(?:GetLastError|WSAGetLastError|errno)\b",
        r"\b(?:SUCCEEDED|FAILED|NT_SUCCESS|HRESULT)\b",
    ),
    "diagnostic_suppression": R(
        r"#pragma\s+(?:warning\s*\(\s*disable|GCC\s+diagnostic\s+ignored|clang\s+diagnostic\s+ignored|comment\s*\(\s*lib)",
        r"(?i)\b(?:NOLINT|NOSONAR|coverity|PVS-Studio|__attribute__\s*\(\s*\(\s*unused|UNREFERENCED_PARAMETER|UNUSED|_unused)\b",
        r"#\s*pragma\s+warning",
        r"\b(?:__declspec\s*\(\s*noinline|__attribute__\s*\(\s*\(\s*noinline)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|XXX|HACK|TBD|WIP|stub|not implemented|unimplemented|placeholder)\b",
        r"\b(?:assert\s*\(\s*(?:0|false)\s*\)|abort\s*\(\s*\)|__builtin_unreachable\s*\(\s*\))",
    ),
    "injection_and_eval": R(
        r"\b(?:system|popen|_wsystem|WinExec|ShellExecute\w*|CreateProcess\w*|exec\w*|posix_spawn\w*)\s*\(",
        r"(?i)\b(?:cmd\.exe|powershell(?:\.exe)?|/bin/(?:ba|z|d)?sh|mshta|rundll32|regsvr32|wscript|cscript)\b",
        r"\b(?:Reg(?:Open|Create|Set|Query|Delete)\w*|RegSetValue\w*)\s*\(",
    ),
    "format_string": R(
        r"\b(?:printf|fprintf|sprintf|snprintf|vprintf|vfprintf|vsprintf|vsnprintf|syslog|wprintf|swprintf|_snprintf|_vsnprintf|FormatMessage\w*)\s*\(",
        r"%n",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|MD4|SHA1|DES|TripleDES|RC2|RC4|ARC4|ECB)\b",
        r"\b(?:EVP_md5|EVP_sha1|EVP_des|EVP_rc4|MD5_Init|SHA1_Init|DES_\w+|RC4_\w+)\b",
        r"\b(?:rand|srand|random|srandom|drand48|lrand48)\s*\(",
        r"\b(?:time\s*\(\s*(?:NULL|0)?\s*\)|GetTickCount\w*)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDSA|Ed25519|X25519|ChaCha20|Poly1305|HMAC|SHA256|SHA384|SHA512)\b",
        r"\b(?:EVP_aes|EVP_sha256|EVP_sha384|EVP_sha512|BCrypt|NCrypt|CryptGenRandom|RtlGenRandom|getrandom|arc4random_buf)\b",
    ),
    "tls_bypass": R(
        r"\b(?:SSL_VERIFY_NONE|SSL_CTX_set_verify|CURLOPT_SSL_VERIFYPEER|CURLOPT_SSL_VERIFYHOST|WINHTTP_OPTION_SECURITY_FLAGS|SECURITY_FLAG_IGNORE|SCH_CRED_MANUAL_CRED_VALIDATION|CERT_CHAIN_POLICY_IGNORE|MBEDTLS_SSL_VERIFY_NONE|GNUTLS_VERIFY_NONE)\b",
        r"\b(?:X509_V_FLAG_IGNORE|X509_verify_cert|SSL_get_verify_result|WinVerifyTrust)\b",
        r"\b(?:SSLv2|SSLv3|TLSv1|TLSv1_1|PROTOCOL_SSLv|SECURE_TRANSPORT)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential|connection[_-]?string)\b",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"\b(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|ghp_[0-9A-Za-z]{36})\b",
        r"\b(?:memset|SecureZeroMemory|explicit_bzero)\s*\(",
    ),
    "auth_bypass": R(
        r"\b(?:AccessCheck|SeAccessCheck|PrivilegeCheck|CheckTokenMembership|OpenProcessToken|AdjustTokenPrivileges|Impersonate\w+|RevertToSelf|LogonUser\w*)\b",
        r"(?i)\b(?:allow.?anonymous|skip.?auth|no.?auth|disable.?auth|permit.?all|trust.?all)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:yaml_parse|yaml_load|json_tokener_parse|dun|unserialize|deserialize|pickle|msgpack_unpack|protobuf)\b",
        r"\b(?:XML_ParserCreate|xmlParseMemory|xmlReadMemory|Expat)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempPath\w*|GetTempFileName\w*|tmpnam|tempnam|mkstemp|mkdtemp|fopen|open|CreateFile\w*|MoveFile\w*|CopyFile\w*|DeleteFile\w*|RemoveDirectory\w*|CreateDirectory\w*)\s*\(",
        r"\b(?:chmod|chown|umask|SetNamedSecurityInfo\w*|SetSecurityInfo|SetFileSecurity\w*|InitializeSecurityDescriptor|SetSecurityDescriptorDacl)\s*\(",
        r"(?i)\b(?:\.\./|\.\.\\\\|%2e%2e|zip|unzip|extract)\b",
    ),
    "process_and_shell": R(
        r"\b(?:CreateProcess\w*|ShellExecute\w*|WinExec|system|popen|_spawn\w*|exec\w*|posix_spawn\w*|CreateService\w*|OpenSCManager\w*|StartService\w*|ChangeServiceConfig\w*)\s*\(",
        r"(?i)\b(?:cmd\.exe|powershell|msiexec|rundll32|regsvr32|sc\.exe|net\s+start)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:LoadLibrary\w*|LoadPackagedLibrary|GetProcAddress|GetModuleHandle\w*|FreeLibrary|dlopen|dlsym|dlclose|LdrLoadDll|LdrGetProcedureAddress)\s*\(",
        r"\b(?:SetDllDirectory|SetDefaultDllDirectories|AddDllDirectory)\s*\(",
    ),
    "concurrency": R(
        r"\b(?:pthread_\w+|CreateThread|_beginthreadex|WaitForSingleObject|WaitForMultipleObjects|EnterCriticalSection|LeaveCriticalSection|InitializeCriticalSection|AcquireSRWLock\w*|ReleaseSRWLock\w*|Interlocked\w+|atomic_\w+|__sync_\w+|__atomic_\w+)\b",
        r"\b(?:volatile|mutex|semaphore|condition_variable)\b",
    ),
    "network_cleartext": R(
        r"\b(?:socket|bind|listen|accept|connect|send|recv|sendto|recvfrom|getaddrinfo|gethostbyname|inet_addr|inet_pton|WSAStartup|WSASocket\w*)\s*\(",
        r"\b(?:INADDR_ANY|0\.0\.0\.0)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:syslog|openlog|closelog|OutputDebugString\w*|EventWrite\w*|TraceEvent\w*|WPP_\w+|printf)\b",
        r"(?i)\b(?:log(?:ger)?|telemetry|diagnostics|crashreport|analytics)\b",
    ),
    "resource_leaks": R(
        r"\b(?:fopen|open|CreateFile\w*|socket|closesocket|fclose|close|CloseHandle|free|HeapFree|VirtualFree|UnmapViewOfFile|dlclose|FreeLibrary|ReleaseDC|DeleteObject)\s*\(",
        r"\b(?:goto\s+(?:cleanup|out|done|fail|error))\b",
    ),
    "installer_and_update": R(
        r"\b(?:WinVerifyTrust|CryptQueryObject|CertGetCertificateChain|CertVerifyCertificateChainPolicy|SetupVerifyInfFile|Authenticode|SignerVerify|CheckForUpdate|UpdateDownload|InstallUpdate)\b",
        r"\b(?:CreateProcess\w*|ShellExecute\w*|msiexec|InstallUtil|Bootstrapper)\b",
    ),
    "interop_ffi": R(
        r"\b(?:__declspec\s*\(\s*dllimport|__attribute__\s*\(\s*\(\s*visibility|extern\s+\"C\"|#include\s*<windows\.h>|#include\s*<winsock2\.h>)\b",
        r"\b(?:__stdcall|__cdecl|__fastcall|WINAPI|CALLBACK)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:gets|alloca|setjmp|longjmp)\b",
        r"\b(?:__builtin_unreachable|__assume\s*\(\s*0|unreachable)\b",
        r"\b(?:free\s*\(\s*NULL|realloc\s*\([^,]+,\s*0|memcpy\s*\([^,]+,\s*NULL)\b",
    ),
}


RULES["cpp"] = merge(
    RULES["c"],
    {
        "memory_management": R(
            r"\b(?:new|delete|new\s*\[|delete\s*\[|make_unique|make_shared|unique_ptr|shared_ptr|weak_ptr|auto_ptr|allocator|pmr::)\b",
            r"\b(?:std::(?:malloc|free)|operator\s+new|operator\s+delete)\b",
        ),
        "memory_lifetime": R(
            r"\b(?:std::move|std::forward|unique_ptr|shared_ptr|weak_ptr|RAII|destructor|~[A-Za-z_]\w*|\.reset\s*\(|\.release\s*\(|std::(?:terminate|abort))\b",
            r"(?i)\b(?:dangling|use.after.free|double.free|leak|ownership|borrow)\b",
        ),
        "bounds_and_pointer": R(
            r"\b(?:reinterpret_cast|const_cast|static_cast|dynamic_cast|std::span|std::string_view|\.data\s*\(|\.c_str\s*\(|operator\[\])\b",
            r"\b(?:std::copy|std::copy_n|std::fill|std::transform|std::back_inserter)\b",
        ),
        "error_swallowing": R(
            r"catch\s*\(\s*\.\.\.\s*\)",
            r"catch\s*\([^)]*\)\s*\{\s*\}",
            r"\b(?:noexcept|throw\s*\(\s*\)|std::unexpected)\b",
        ),
        "diagnostic_suppression": R(
            r"#pragma\s+(?:warning\s*\(\s*disable|GCC\s+diagnostic\s+ignored|clang\s+diagnostic\s+ignored)",
            r"\b(?:NOLINT|NOLINTNEXTLINE)\b",
        ),
        "interop_ffi": R(
            r"\b(?:extern\s+\"C\"|__declspec\s*\(\s*(?:dllexport|dllimport)|std::function|boost::)\b",
        ),
        "concurrency": R(
            r"\b(?:std::thread|std::jthread|std::mutex|std::recursive_mutex|std::shared_mutex|std::atomic|std::condition_variable|std::future|std::async|std::promise)\b",
        ),
        "undefined_behavior": R(
            r"(?i)\b(?:undefined|UB|strict.aliasing|reinterpret_cast|std::terminate|std::abort|std::unexpected)\b",
        ),
    },
)


RULES["csharp"] = {
    "memory_management": R(
        r"\b(?:GC\.(?:Collect|SuppressFinalize|ReRegisterForFinalize|AddMemoryPressure|RemoveMemoryPressure|GetTotalMemory|KeepAlive|WaitForPendingFinalizers))\b",
        r"\b(?:Marshal\.(?:AllocHGlobal|FreeHGlobal|AllocCoTaskMem|FreeCoTaskMem|ReAllocHGlobal|DestroyStructure|StructureToPtr|PtrToStructure)|GCHandle\.(?:Alloc|Free)|NativeMemory\.(?:Alloc|Free|AlignedAlloc|AlignedFree)|ArrayPool<|MemoryPool<|stackalloc|Span<|Memory<|Unsafe\.)\b",
        r"\b(?:IDisposable|IAsyncDisposable|Dispose\s*\(|DisposeAsync\s*\(|using\s+var|using\s*\(|~[A-Za-z_]\w*\s*\(|SafeHandle|CriticalFinalizerObject)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:Dispose\s*\(|DisposeAsync\s*\(|Close\s*\(|Flush\s*\(|GC\.SuppressFinalize|GC\.ReRegisterForFinalize|WeakReference|ConditionalWeakTable|DependentHandle)\b",
        r"\b(?:Finalize|finalizer|destructor|ObjectDisposedException|IsDisposed|disposed)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:Marshal\.Copy|Marshal\.(?:Read|Write)\w+|Buffer\.(?:BlockCopy|ByteLength)|MemoryMarshal\.|Unsafe\.(?:Copy|CopyBlock|Read|Write|As|Add|Subtract)|Span<|ReadOnlySpan<|stackalloc|fixed\s*\(|unsafe\s*\{|pointer|IntPtr|UIntPtr)\b",
        r"\b(?:Array\.Copy|Array\.Resize|CopyTo\s*\(|GetUpperBound|GetLowerBound|\.Length)\b",
    ),
    "integer_safety": R(
        r"\b(?:unchecked\s*\(|checked\s*\(|Convert\.To\w+|int\.Parse|int\.TryParse|long\.Parse|uint\.Parse|BigInteger|OverflowException|checked\s*\{)\b",
        r"\b(?:int|long|uint|ulong|short|ushort|byte|sbyte)\s+\w+\s*=\s*[^;]*[*/+-][^;]*;",
    ),
    "error_swallowing": R(
        r"catch\s*(?:\(|\{|$)",
        r"catch\s*\(\s*(?:Exception|SystemException)\b",
        r"catch\s*\{\s*\}",
        r"(?i)\b(?:ignore|swallow|suppress|silently|best.?effort|TrySetException|TrySetCanceled)\b",
        r"\b(?:Task\.Wait|\.Wait\(\)|\.Result\b|GetAwaiter\(\)\.GetResult\(\))",
        r"\b(?:Debug\.Assert|Trace\.Assert|Contract\.Requires|Contract\.Assert|Debugger\.Break)\b",
        r"\b(?:Environment\.Exit|Environment\.FailFast|Thread\.Abort|Thread\.Interrupt)\b",
    ),
    "diagnostic_suppression": R(
        r"#pragma\s+warning\s+disable",
        r"\bSuppressMessage\s*\(",
        r"\b(?:SuppressUnmanagedCodeSecurity|SecurityCritical|SecuritySafeCritical|SecurityTransparent|AllowPartiallyTrustedCallers)\b",
        r"\b(?:DebuggerHidden|DebuggerStepThrough|DebuggerNonUserCode)\b",
        r"\b(?:NoWarn|TreatWarningsAsErrors|WarningsAsErrors)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|TBD|NotImplementedException|NotSupportedException|PlatformNotSupportedException|stub|placeholder)\b",
        r"\bthrow\s+new\s+(?:NotImplemented|NotSupported)\w*",
    ),
    "injection_and_eval": R(
        r"\b(?:Process\.Start|ProcessStartInfo|ShellExecute|CreateProcess|UseShellExecute)\b",
        r"(?i)\b(?:cmd\.exe|powershell(?:\.exe)?|msiexec|rundll32|regsvr32|wscript|cscript)\b",
        r"\b(?:CSharpScript|ScriptEngine|Roslyn|CompileAssemblyFromSource|CodeDomProvider|Assembly\.Load)\b",
        r"\b(?:OdbcCommand|SqlCommand|OracleCommand|MySqlCommand|NpgsqlCommand|ExecuteNonQuery|ExecuteScalar|ExecuteReader|ExecuteXmlReader)\b",
    ),
    "format_string": R(
        r"\b(?:string\.Format|String\.Format|Console\.Write(?:Line)?|Debug\.Write(?:Line)?|Trace\.Write(?:Line)?|ILogger\.\w+|Log\.\w+|WriteLine)\s*\(",
        r"\{[0-9]+\}",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|TripleDES|RC2|RC4|ECB|AesManaged|RijndaelManaged|CryptoStream|Rfc2898DeriveBytes|PasswordDeriveBytes|RNGCryptoServiceProvider|RandomNumberGenerator|ProtectedData|CryptProtectData|BCryptGenRandom)\b",
        r"\b(?:new\s+Random\s*\(|Random\.Next|Guid\.NewGuid)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDsa|ECDiffieHellman|HMACSHA256|HMACSHA512|SHA256|SHA384|SHA512|ChaCha20Poly1305|AesGcm|AesCcm)\b",
    ),
    "tls_bypass": R(
        r"\b(?:ServerCertificateValidationCallback|CertificateValidationCallback|DangerousAcceptAnyServerCertificateValidator|RemoteCertificateValidationCallback|SslPolicyErrors|X509Chain|SSL_VERIFY_NONE|CURLOPT_SSL_VERIFY|WinVerifyTrust)\b",
        r"\b(?:SecurityProtocolType|SslProtocols|SslStream|TLSv1|SSLv[23]|SslMode|UseDefaultCredentials|CheckCertificateRevocation)\b",
        r"\b(?:HttpClientHandler|ServerCertificateCustomValidationCallback|ServicePointManager\.ServerCertificateValidationCallback)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential|connection[_-]?string|securestring|networkcredential)\b",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"(?i)\b(?:password|secret|token|apikey|api_key|clientsecret)\s*=\s*\"[^\"]{4,}\"",
    ),
    "auth_bypass": R(
        r"\b(?:AllowAnonymous|AuthorizeAttribute|AuthorizationHandler|IsAuthorized|CheckTokenMembership|WindowsIdentity|ImpersonateNamedPipeClient|OpenProcessToken|AdjustTokenPrivileges)\b",
        r"\b(?:PrincipalPermission|SecurityPermission|FileIOPermission|RegistryPermission|SuppressUnmanagedCodeSecurity|SecurityCritical|SecuritySafeCritical|AllowPartiallyTrustedCallers)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SoapFormatter|TypeNameHandling|SerializationBinder|DeserializeObject|JsonSerializerSettings|DtdProcessing|XmlResolver|LoadXml|XmlReaderSettings|DataContractSerializer|JavaScriptSerializer)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempFileName|GetTempPath|Path\.GetTempFileName|Path\.GetTempPath|Path\.Combine|File\.(?:Open|Create|Delete|Move|Copy|ReadAll\w+|WriteAll\w+)|Directory\.(?:CreateDirectory|Delete|Move|GetFiles|GetDirectories)|FileStream|StreamWriter|StreamReader)\b",
        r"\b(?:FileSystemAccessRule|DirectorySecurity|FileSecurity|SetAccessControl|WorldSid|BuiltinUsersSid|SetNamedSecurityInfo|SetSecurityDescriptorDacl|SECURITY_ATTRIBUTES|Everyone)\b",
        r"\b(?:ZipFile|ZipArchive|ExtractToFile|ExtractToDirectory|ExtractAll|ZipEntry|DotNetZip)\b",
    ),
    "process_and_shell": R(
        r"\b(?:ProcessStartInfo|Process\.Start|UseShellExecute|ShellExecute|CreateProcess|CreateService|StartService|ServiceController|InstallationArguments)\b",
        r"(?i)\b(?:cmd\.exe|powershell(?:\.exe)?|msiexec|rundll32|regsvr32|installutil)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:Assembly\.(?:Load|LoadFrom|LoadFile|LoadWithPartialName)|Assembly::(?:Load|LoadFrom|LoadFile)|LoadLibrary|GetProcAddress|SetDllDirectory|SetDefaultDllDirectories|AddDllDirectory|DllImport|NativeLibrary\.(?:Load|TryLoad))\b",
        r"\b(?:Type\.GetType|Activator\.CreateInstance|Reflection\.Emit)\b",
    ),
    "concurrency": R(
        r"\b(?:Interlocked|Monitor\.(?:Enter|Exit)|SemaphoreSlim|ReaderWriterLockSlim|ReaderWriterLock|volatile|Mutex|ThreadPool|ConfigureAwait|async\s+void|Task\.Run|Task\.Factory|Parallel\.\w+)\b",
        r"\b(?:ConcurrentDictionary|ConcurrentQueue|ConcurrentBag|BlockingCollection|CancellationToken|CancellationTokenSource|ManualResetEvent|AutoResetEvent)\b",
    ),
    "network_cleartext": R(
        r"\b(?:HttpListener|TcpListener|UdpClient|TcpClient|Socket|IPAddress\.(?:Any|Loopback|IPv6Any)|Dns\.|GetHostAddresses|GetHostEntry|ServicePointManager|HttpClient|WebClient|WebRequest|HttpWebRequest|HubConnection|SignalR)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:ILogger|NLog|Serilog|Sentry|AppCenter|TelemetryClient|EventSource|TraceSource|LogRequest|LogResponse|FileTarget|CrashReport|AppendAllText|WriteAllText)\b",
        r"\b(?:Log(?:Debug|Info|Warn|Error|Trace)|Console\.Write(?:Line)?)\s*\(",
    ),
    "resource_leaks": R(
        r"\b(?:new\s+(?:FileStream|StreamReader|StreamWriter|HttpClient|TcpClient|Socket|Process|RegistryKey|SemaphoreSlim|ManualResetEvent|Timer|FileSystemWatcher))\b",
        r"\b(?:Close|Dispose|DisposeAsync)\s*\(",
    ),
    "installer_and_update": R(
        r"\b(?:WinVerifyTrust|Authenticode|CreateFromSignedFile|SignedCms|VerifySignature|SignatureAlgorithm|CheckSignature|VerifyHash|CheckForUpdate|UpdateDownload|InstallUpdate|ProductVersion)\b",
        r"\b(?:ClickOnce|ApplicationDeployment|Bootstrapper|InstallUtil|msiexec)\b",
    ),
    "interop_ffi": R(
        r"\b(?:DllImport|LibraryImport|MarshalAs|StructLayout|UnmanagedFunctionPointer|SuppressUnmanagedCodeSecurity|unsafe|fixed|IntPtr|UIntPtr)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:unsafe\s*\{|fixed\s*\(|stackalloc|Marshal\.(?:Copy|StructureToPtr|PtrToStructure)|unchecked\s*\(|GCHandle|MemoryMarshal|Unsafe\.)\b",
    ),
}


RULES["cil"] = {
    "memory_management": R(
        r"\b(?:newobj|newarr|initobj|box|unbox(?:\.any)?|castclass|isinst|ldobj|stobj|ldflda|ldsflda|ldelema|localloc|cpblk|initblk|sizeof)\b",
        r"\b(?:call|callvirt|newobj)\s+.*(?:Alloc|Free|Dispose|Finalize|Close|Destroy)",
        r"\b(?:System\.Runtime\.InteropServices\.Marshal|GCHandle|SafeHandle|CriticalFinalizerObject)\b",
    ),
    "memory_lifetime": R(
        r"(?i)\b(?:dispose|finalize|suppressfinalize|gc\.|weakreference|gchandle|safehandle|criticalfinalizer)\b",
        r"\b(?:ldfld|stfld|ldsfld|stsfld)\s+.*(?:handle|ptr|pointer|native|memory)",
    ),
    "bounds_and_pointer": R(
        r"\b(?:ldlen|ldelem|stelem|ldelema|newarr|cpblk|initblk|localloc|conv\.u|conv\.i|conv\.ovf|sizeof|unaligned\.|volatile\.|readonly\.|constrained\.)\b",
        r"\b(?:System\.(?:IntPtr|UIntPtr|Span|Memory|ArraySegment)|Unsafe|Marshal|Buffer)\b",
    ),
    "integer_safety": R(
        r"\b(?:conv\.(?:i1|i2|i4|i8|u1|u2|u4|u8|r4|r8|ovf\.\w+)|add\.ovf|sub\.ovf|mul\.ovf|ckfinite)\b",
    ),
    "error_swallowing": R(
        r"\b(?:catch|endfilter|rethrow)\b",
        r"\b(?:System\.Exception|Exception::|Exception\.)\b",
        r"(?i)\b(?:ignore|swallow|suppress|silently|TrySetException|TrySetCanceled|best.?effort)\b",
    ),
    "diagnostic_suppression": R(
        r"\b(?:SuppressUnmanagedCodeSecurity|SecurityCritical|SecuritySafeCritical|SecurityTransparent|AllowPartiallyTrustedCallers|SuppressMessage|DebuggerHidden|DebuggerStepThrough|CompilerGenerated)\b",
        r"\.custom\s+instance\s+void\s+.*(?:Suppress|Security|Debugger)",
    ),
    "unfinished_code": R(
        r"\b(?:NotImplementedException|NotSupportedException|PlatformNotSupportedException|throw\s+null|TODO|FIXME|HACK|XXX|stub|placeholder)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:Process::Start|Process\.Start|Assembly::Load|Assembly\.Load|Reflection::|Reflection\.|CSharpScript|ScriptEngine|CodeDom|Invoke)\b",
        r"(?i)\b(?:cmd\.exe|powershell|msiexec|rundll32|regsvr32)\b",
    ),
    "format_string": R(
        r"\b(?:System\.String::Format|String\.Format|System\.Console::Write|Console\.Write|System\.IO\.Text|ILogger)\b",
        r"\{[0-9]+\}",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|TripleDES|RC2|RC4|ECB|AesManaged|RijndaelManaged|RNGCryptoServiceProvider|RandomNumberGenerator|Rfc2898DeriveBytes|CryptProtectData)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDsa|ECDiffieHellman|HMACSHA256|HMACSHA512|SHA256|SHA384|SHA512|ChaCha20Poly1305|AesGcm|AesCcm)\b",
    ),
    "tls_bypass": R(
        r"\b(?:ServerCertificateValidationCallback|CertificateValidationCallback|RemoteCertificateValidationCallback|SslPolicyErrors|X509Chain|SSL_VERIFY_NONE|CURLOPT_SSL_VERIFY|WinVerifyTrust)\b",
        r"\b(?:SecurityProtocolType|SslProtocols|SslStream|TLSv1|SSLv[23]|SslMode)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential|connection[_-]?string|securestring)\b",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    ),
    "auth_bypass": R(
        r"\b(?:AllowAnonymous|AuthorizeAttribute|AuthorizationHandler|IsAuthorized|CheckTokenMembership|WindowsIdentity|Impersonate|OpenProcessToken|AdjustTokenPrivileges)\b",
        r"\b(?:PrincipalPermission|SecurityPermission|FileIOPermission|RegistryPermission|Demand|Assert|Deny|PermitOnly)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SoapFormatter|TypeNameHandling|SerializationBinder|DeserializeObject|DtdProcessing|XmlResolver|LoadXml|XmlReaderSettings)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempFileName|GetTempPath|Path::GetTempFileName|Path::GetTempPath|File::|Directory::|FileStream|StreamWriter|StreamReader|ZipFile|ZipArchive|ExtractToFile|ExtractToDirectory)\b",
        r"\b(?:FileSystemAccessRule|DirectorySecurity|FileSecurity|SetAccessControl|WorldSid|BuiltinUsersSid|SetNamedSecurityInfo|SetSecurityDescriptorDacl|SECURITY_ATTRIBUTES|Everyone)\b",
    ),
    "process_and_shell": R(
        r"\b(?:ProcessStartInfo|Process::Start|Process\.Start|UseShellExecute|ShellExecute|CreateProcess|CreateService|StartService|ServiceController|InstallationArguments)\b",
        r"(?i)\b(?:cmd\.exe|powershell|msiexec|rundll32|regsvr32|installutil)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:Assembly::(?:Load|LoadFrom|LoadFile)|Assembly\.(?:Load|LoadFrom|LoadFile)|LoadLibrary|GetProcAddress|SetDllDirectory|DllImport|NativeLibrary)\b",
    ),
    "concurrency": R(
        r"\b(?:Interlocked|Monitor::|Monitor\.|SemaphoreSlim|ReaderWriterLock|volatile|Mutex|ThreadPool|ConfigureAwait|async|Task|CancellationToken|ManualResetEvent|AutoResetEvent|Thread::|Thread\.)\b",
    ),
    "network_cleartext": R(
        r"\b(?:HttpListener|TcpListener|UdpClient|TcpClient|Socket|IPAddress|Dns|HubConnection|SignalR|HttpClient|WebClient|WebRequest)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:ILogger|NLog|Serilog|Sentry|TelemetryClient|EventSource|TraceSource|LogRequest|LogResponse|FileTarget|CrashReport)\b",
    ),
    "resource_leaks": R(
        r"\b(?:Dispose|Close|Finalize|SuppressFinalize|SafeHandle|CriticalFinalizerObject|using)\b",
    ),
    "installer_and_update": R(
        r"\b(?:WinVerifyTrust|Authenticode|SignedCms|VerifySignature|CheckSignature|VerifyHash|CheckForUpdate|UpdateDownload|InstallUpdate|ProductVersion|ClickOnce|ApplicationDeployment)\b",
    ),
    "interop_ffi": R(
        r"\b(?:pinvokeimpl|DllImport|MarshalAs|StructLayout|UnmanagedFunctionPointer|SuppressUnmanagedCodeSecurity|ansi|unicode|auto|winapi|cil\s+unmanagedexp|runtime\s+managed|internalcall|synchronized|noinlining|aggressiveinlining|noreturn)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:unverifiable|unsafe|localloc|cpblk|initblk|unaligned\.|volatile\.|conv\.ovf|calli)\b",
    ),
}


RULES["rust"] = {
    "memory_management": R(
        r"\b(?:Box|Rc|Arc|Vec|CString|OsString|ManuallyDrop|MaybeUninit|NonNull|PhantomData)\b",
        r"\b(?:alloc|dealloc|realloc|alloc_zeroed|from_raw|into_raw|from_raw_parts|into_raw_parts)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:mem::(?:forget|replace|swap|take|transmute|zeroed|uninitialized)|ManuallyDrop|drop\s*\(|Drop\s+for|leak\s*\(|Box::from_raw|Box::into_raw|Vec::from_raw_parts|CString::from_raw|String::from_raw_parts)\b",
        r"(?i)\b(?:use.after.free|double.free|dangling|leak|ownership|borrow)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:unsafe\s*\{|ptr::|slice::from_raw_parts\w*|from_raw_parts_mut|get_unchecked|get_unchecked_mut|set_len|as_ptr|as_mut_ptr|offset|add\s*\(|sub\s*\(|transmute|read_unaligned|write_unaligned)\b",
        r"\b(?:\.get\(|\.get_mut\(|\[[^\]]+\])",
    ),
    "integer_safety": R(
        r"\b(?:as\s+(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)|wrapping_\w+|saturating_\w+|checked_\w+|overflowing_\w+|unchecked)\b",
    ),
    "error_swallowing": R(
        r"\b(?:unwrap|expect|unwrap_or|unwrap_or_else|ok\(\)|err\(\)|is_ok|is_err|panic!|unreachable!|todo!|unimplemented!)\b",
        r"\b(?:let\s+_\s*=|\.ok\(\)\s*;|if\s+let\s+Err\s*\([^)]*\)\s*=\s*[^}]+\{\s*\})",
        r"\b(?:catch_unwind|AssertUnwindSafe)\b",
    ),
    "diagnostic_suppression": R(
        r"#!?\[\s*(?:allow|warn|deny|forbid)\s*\(",
        r"\b(?:allow\(unused|dead_code|unused_variables|unused_mut|unused_imports|non_snake_case|non_camel_case_types)\b",
        r"\b(?:clippy::|rustfmt::skip|cfg_attr)\b",
    ),
    "unfinished_code": R(
        r"\b(?:todo!|unimplemented!|unreachable!|FIXME|TODO|HACK|XXX|panic!\s*\(\s*\"not implemented)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:std::process::Command|Command::new|process::Command|exec\w*|spawn\w*|system\s*\(|popen|sh\s+-c|cmd\s+/c|powershell)\b",
    ),
    "format_string": R(
        r"\b(?:format!|println!|print!|write!|writeln!|eprintln!|panic!|log::\w+!)\b",
    ),
    "crypto_weak": R(
        r"\b(?:md5|sha1|des|rc4|ecb|rand::|thread_rng|StdRng|SmallRng)\b",
        r"\b(?:rand::(?:random|thread_rng)|rand::rngs::)\b",
    ),
    "crypto_strong": R(
        r"\b(?:sha2|sha3|aes|chacha20|poly1305|ring::|rustls|ed25519|curve25519|x25519|OsRng|getrandom)\b",
    ),
    "tls_bypass": R(
        r"\b(?:danger_accept_invalid_certs|danger_accept_invalid_hostnames|dangerous|verify\s*\(\s*false|ssl_verify|accept_invalid|NoCertificateVerification|ServerCertVerifier|ClientCertVerifier)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential)\b",
    ),
    "auth_bypass": R(
        r"(?i)\b(?:allow_anonymous|permit_all|skip_auth|no_auth|disable_auth|insecure|dangerous)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:serde_json::from_str|serde_yaml|bincode|ron::|postcard|rmp_serde|pickle|deserialize)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:std::fs|File::|OpenOptions|tempfile|NamedTempFile|TempDir|create_dir|remove_dir|remove_file|copy|rename|set_permissions|PermissionsExt|chmod|chown)\b",
    ),
    "process_and_shell": R(
        r"\b(?:std::process::Command|Command::new|exec\w*|spawn\w*|system\s*\(|popen|sh\s+-c|cmd\s+/c|powershell)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:libloading|Library::new|dlopen|dlsym|LoadLibrary|GetProcAddress|extern\s+\"C\"|no_mangle)\b",
    ),
    "concurrency": R(
        r"\b(?:std::thread|thread::spawn|Mutex|RwLock|Arc|Atomic\w+|Ordering::|parking_lot|tokio::sync|async\s+fn|await)\b",
    ),
    "network_cleartext": R(
        r"\b(?:TcpListener|TcpStream|UdpSocket|SocketAddr|bind\s*\(|connect\s*\(|reqwest|hyper|rustls|native_tls)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:log::|tracing::|println!|eprintln!|dbg!|sentry|opentelemetry)\b",
    ),
    "resource_leaks": R(
        r"\b(?:Drop\s+for|drop\s*\(|defer|close\s*\(|shutdown\s*\(|flush\s*\(|join\s*\(|abort\s*\()\b",
    ),
    "installer_and_update": R(
        r"\b(?:self_update|update|signature|verify|ed25519|minisign|gpg|checksum|sha256)\b",
    ),
    "interop_ffi": R(
        r"\b(?:extern\s+\"C\"|no_mangle|repr\s*\(\s*C\s*\)|bindgen|cxx::|unsafe\s+extern|libc::)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:unsafe|transmute|mem::zeroed|mem::uninitialized|static\s+mut|union|repr\s*\(\s*packed\s*\)|get_unchecked)\b",
    ),
}


RULES["go"] = {
    "memory_management": R(
        r"\b(?:make\s*\(|new\s*\(|append\s*\(|copy\s*\(|runtime\.(?:GC|SetFinalizer|KeepAlive)|sync\.Pool|unsafe\.Pointer|uintptr)\b",
        r"\b(?:os\.(?:Open|Create|OpenFile)|net\.(?:Dial|Listen)|sql\.(?:Open|DB)|http\.(?:Client|Server)|grpc\.)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:defer\s+|runtime\.SetFinalizer|sync\.Pool|finalizer|Close\s*\(|Flush\s*\(|Stop\s*\(|Shutdown\s*\(|Cancel\s*\()\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:unsafe\.(?:Pointer|Sizeof|Offsetof|Alignof|Slice|String|StringData|SliceData)|uintptr|reflect\.(?:SliceHeader|StringHeader))\b",
        r"\b(?:s\[|b\[|buf\[|data\[|\[\]\w+|\[[^\]]+\]\w+)\b",
    ),
    "integer_safety": R(
        r"\b(?:strconv\.(?:Atoi|ParseInt|ParseUint|ParseFloat)|int\(|int32\(|int64\(|uint\(|uint32\(|uint64\(|byte\(|rune\()\b",
        r"\b(?:math\.(?:Max|Min)\w*|overflow)\b",
    ),
    "error_swallowing": R(
        r"\b(?:err\s*!=\s*nil|err\s*==\s*nil|if\s+err\s*:=|_ = err|_ = \w+\(|panic\s*\(|recover\s*\(|log\.Fatal|os\.Exit)\b",
        r"(?i)\b(?:ignore|nolint|nosec|best.?effort|silently|swallow)\b",
    ),
    "diagnostic_suppression": R(
        r"//\s*(?:nolint|nosec|go:generate|go:build|\+build)",
        r"#\s*(?:nosec|nolint)",
        r"\b(?:lint:ignore|staticcheck|gosec)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|panic\s*\(\s*\"not implemented|not implemented|unimplemented)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:os/exec|exec\.Command|exec\.CommandContext|syscall\.Exec|syscall\.ForkExec|os\.StartProcess|plugin\.Open)\b",
        r"(?i)\b(?:sh\s+-c|bash\s+-c|cmd\s+/c|powershell)\b",
    ),
    "format_string": R(
        r"\b(?:fmt\.(?:Printf|Sprintf|Errorf|Fprintf|Scanf|Sscanf)|log\.(?:Printf|Fatalf)|template\.(?:HTML|JS|URL|CSS))\b",
    ),
    "crypto_weak": R(
        r"\b(?:crypto/md5|crypto/sha1|crypto/des|crypto/rc4|math/rand|rand\.(?:Int|Intn|Float|Read|Seed)|md5\.|sha1\.|des\.|rc4\.)\b",
    ),
    "crypto_strong": R(
        r"\b(?:crypto/aes|crypto/rsa|crypto/ecdsa|crypto/ed25519|crypto/hmac|crypto/sha256|crypto/sha512|crypto/rand|tls\.)\b",
    ),
    "tls_bypass": R(
        r"\b(?:InsecureSkipVerify|VerifyPeerCertificate|VerifyConnection|tls\.Config|MinVersion|MaxVersion|CipherSuites|Renegotiation)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential)\b",
    ),
    "auth_bypass": R(
        r"\b(?:AllowAnonymous|SkipAuth|NoAuth|DisableAuth|permitAll|CheckAuth|Authorize|Authentication|Authorization)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:encoding/gob|gob\.NewDecoder|json\.Unmarshal|yaml\.Unmarshal|xml\.Unmarshal|Deserialize|Unmarshal)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:os\.(?:CreateTemp|MkdirTemp|TempDir|OpenFile|Remove|RemoveAll|Rename|Chmod|Chown)|ioutil\.(?:TempFile|TempDir|ReadFile|WriteFile)|filepath\.(?:Join|Clean|Abs|Walk)|path/filepath|archive/zip|archive/tar|Extract)\b",
    ),
    "process_and_shell": R(
        r"\b(?:os/exec|exec\.|syscall\.Exec|os\.StartProcess|CreateProcess|ShellExecute|system\s*\()\b",
    ),
    "dynamic_loading": R(
        r"\b(?:plugin\.Open|syscall\.LoadDLL|syscall\.NewLazyDLL|syscall\.MustLoadDLL|dlopen|LoadLibrary)\b",
    ),
    "concurrency": R(
        r"\b(?:go\s+func|sync\.(?:Mutex|RWMutex|WaitGroup|Once|Map|Cond)|atomic\.\w+|chan\s+|select\s*\{|context\.(?:WithCancel|WithTimeout|WithDeadline)|time\.After|time\.Tick)\b",
    ),
    "network_cleartext": R(
        r"\b(?:net\.(?:Dial|Listen|ListenPacket)|http\.(?:ListenAndServe|Get|Post|Client|Server)|tls\.)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:log\.|slog\.|zap\.|logrus\.|zerolog\.|opentelemetry|sentry|prometheus|fmt\.Print)\b",
    ),
    "resource_leaks": R(
        r"\b(?:defer\s+\w+\.(?:Close|Flush|Stop|Shutdown|Cancel)|\.Close\(\)|\.Flush\(\))\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|ed25519|minisign|cosign)\b",
    ),
    "interop_ffi": R(
        r"\b(?:import\s+\"C\"|//export|#cgo|cgo|syscall\.|golang\.org/x/sys|unsafe\.Pointer)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:unsafe|uintptr|reflect\.SliceHeader|reflect\.StringHeader|go:nosplit|go:noescape|//go:linkname)\b",
    ),
}


RULES["java"] = {
    "memory_management": R(
        r"\b(?:new\s+\w+|System\.gc|Runtime\.getRuntime\(\)\.(?:gc|freeMemory|totalMemory|maxMemory)|finalize\s*\(|Cleaner|PhantomReference|WeakReference|SoftReference|ReferenceQueue)\b",
        r"\b(?:DirectByteBuffer|ByteBuffer\.allocateDirect|Unsafe|sun\.misc\.Unsafe|allocateMemory|freeMemory|setMemory)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:AutoCloseable|Closeable|try\s*\(|finally\s*\{|\.close\s*\(|finalize\s*\(|Cleaner|ReferenceQueue|WeakReference|PhantomReference)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:Unsafe|ByteBuffer|DirectByteBuffer|arrayBaseOffset|arrayIndexScale|getInt|putInt|getLong|putLong|copyMemory|setMemory|addressSize|pageSize)\b",
        r"\b(?:System\.arraycopy|\.get\(|\.put\(|\[[^\]]+\])\b",
    ),
    "integer_safety": R(
        r"\b(?:Integer\.parseInt|Long\.parseLong|Double\.parseDouble|Math\.(?:addExact|subtractExact|multiplyExact|toIntExact)|NumberFormatException|ArithmeticException|BigInteger|BigDecimal)\b",
    ),
    "error_swallowing": R(
        r"catch\s*\(\s*(?:Exception|Throwable|Error)\b",
        r"catch\s*\([^)]*\)\s*\{\s*\}",
        r"(?i)\b(?:printStackTrace|ignore|silently|swallow|suppress|best.?effort)\b",
        r"\b(?:System\.exit|Runtime\.getRuntime\(\)\.halt|Thread\.stop|Thread\.interrupt)\b",
    ),
    "diagnostic_suppression": R(
        r"@SuppressWarnings",
        r"@SuppressFBWarnings",
        r"@SuppressLint",
        r"//\s*(?:NOSONAR|noinspection|CHECKSTYLE|PMD|findbugs|spotbugs)",
        r"@Generated",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|UnsupportedOperationException|not implemented|stub)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|ProcessHandle|ScriptEngine|ScriptEngineManager|eval\s*\(|javax\.script|GroovyShell|SpelExpression|Ognl|MVEL|ELProcessor|ExpressionFactory)\b",
        r"\b(?:Statement|createStatement|executeQuery|executeUpdate|execute\s*\(|prepareStatement)\b",
        r"(?i)\b(?:cmd\.exe|powershell|/bin/sh|/bin/bash)\b",
    ),
    "format_string": R(
        r"\b(?:String\.format|printf|format\s*\(|MessageFormat|Formatter|log\.(?:info|debug|warn|error|trace))\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA-?1|DES|TripleDES|RC2|RC4|ARCFOUR|ECB|Cipher\.getInstance|MessageDigest\.getInstance|SecureRandom|Random|KeyGenerator|SecretKeySpec|IvParameterSpec)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|EC|Ed25519|X25519|ChaCha20|Poly1305|HMAC|SHA-?256|SHA-?384|SHA-?512|GCM|CCM)\b",
    ),
    "tls_bypass": R(
        r"\b(?:TrustManager|X509TrustManager|HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|SSLContext|SSLSocket|HttpsURLConnection|setHostnameVerifier|setSSLSocketFactory|checkServerTrusted|checkClientTrusted|getAcceptedIssuers)\b",
        r"\b(?:SSLv3|TLSv1|TLSv1\.1)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential|keystore|truststore)\b",
    ),
    "auth_bypass": R(
        r"\b(?:permitAll|denyAll|authenticated|hasRole|hasAuthority|AllowAnonymous|@PreAuthorize|@Secured|@RolesAllowed|@PermitAll|@DenyAll|csrf\(\)\.disable|httpBasic|formLogin|oauth2)\b",
        r"\b(?:setAccessible|AccessController\.doPrivileged|SecurityManager|checkPermission|doPrivileged)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:ObjectInputStream|readObject|readUnshared|XMLDecoder|XStream|fromXML|Yaml|SnakeYAML|Jackson|enableDefaultTyping|activateDefaultTyping|Fastjson|JSON\.parse|JSON\.parseObject|Hessian|Kryo|JavaSerializer)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:File\.createTempFile|Files\.createTempFile|createTempDirectory|Path\.|Paths\.get|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|Files\.(?:copy|move|delete|walk|readAllBytes|write)|ZipInputStream|ZipFile|ZipEntry|TarArchive)\b",
        r"\b(?:setReadable|setWritable|setExecutable|PosixFilePermissions|chmod|chown)\b",
    ),
    "process_and_shell": R(
        r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|ProcessHandle|exec\s*\(|cmd\.exe|powershell|/bin/sh|/bin/bash)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:Class\.forName|ClassLoader|URLClassLoader|loadClass|defineClass|Unsafe\.defineClass|MethodHandles|MethodHandle|invoke\s*\(|Reflection|setAccessible|ServiceLoader)\b",
    ),
    "concurrency": R(
        r"\b(?:synchronized|volatile|Atomic\w+|ReentrantLock|ReentrantReadWriteLock|Semaphore|CountDownLatch|CyclicBarrier|ConcurrentHashMap|ConcurrentLinkedQueue|BlockingQueue|ExecutorService|Executors|CompletableFuture|Thread|Runnable|ForkJoinPool|parallelStream)\b",
    ),
    "network_cleartext": R(
        r"\b(?:ServerSocket|Socket|DatagramSocket|HttpURLConnection|URLConnection|URL|HttpClient|OkHttpClient|WebClient)\b",
        r"\b(?:InetAddress|NetworkInterface|bind\s*\(|connect\s*\()\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:Logger|Log4j|Log4j2|Slf4j|Logback|java\.util\.logging|System\.out\.print|System\.err\.print|printStackTrace|Sentry|OpenTelemetry)\b",
    ),
    "resource_leaks": R(
        r"\b(?:new\s+(?:FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|Socket|ServerSocket|Connection|Statement|ResultSet|PreparedStatement)|try\s*\(|\.close\s*\(|finally)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|jar|JarFile|Manifest|CodeSource|CertPath|PKIX|TrustAnchor)\b",
    ),
    "interop_ffi": R(
        r"\b(?:native\s+\w+|JNI|System\.loadLibrary|System\.load|Runtime\.getRuntime\(\)\.load|Unsafe|MethodHandles|VarHandle)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:Unsafe|sun\.misc|jdk\.internal|--add-opens|setAccessible|illegal|undefined)\b",
    ),
}


RULES["kotlin"] = merge(
    RULES["java"],
    {
        "memory_management": R(
            r"\b(?:lateinit|by\s+lazy|WeakReference|SoftReference|Cleaner|finalize\s*\(|close\s*\(|use\s*\{|AutoCloseable|Disposable|CompositeDisposable|System\.gc|Runtime\.getRuntime)\b",
        ),
        "memory_lifetime": R(
            r"\b(?:use\s*\{|close\s*\(|Disposable|CompositeDisposable|weakRef|WeakReference|finalize|Cleaner)\b",
        ),
        "bounds_and_pointer": R(
            r"\b(?:!!|as\s+\w+|as\?|is\s+\w+|Array<|IntArray|ByteArray|ByteBuffer|Unsafe|nativeHeap|memScoped|CPointer|COpaquePointer|interpret|reinterpret|addressOf)\b",
        ),
        "integer_safety": R(
            r"\b(?:toInt|toLong|toUInt|toULong|toByte|toShort|coerceAtMost|coerceAtLeast|coerceIn|Math\.(?:addExact|multiplyExact)|BigInteger|BigDecimal)\b",
        ),
        "error_swallowing": R(
            r"\b(?:runCatching|Result\.|getOrNull|getOrDefault|onFailure)\b",
            r"catch\s*\(\s*(?:e|ex|t)\s*:\s*(?:Exception|Throwable)\b",
            r"catch\s*\([^)]*\)\s*\{\s*\}",
            r"\b(?:TODO\s*\(|error\s*\(|check\s*\(|require\s*\()",
            r"\b(?:GlobalScope|CoroutineScope|launch\s*\{|async\s*\{|await\s*\(|Job|SupervisorJob)\b",
        ),
        "diagnostic_suppression": R(
            r"@Suppress",
            r"@SuppressWarnings",
            r"@SuppressLint",
            r"//\s*(?:noinspection|NOSONAR|detekt|ktlint)",
            r"@file:Suppress",
        ),
        "unfinished_code": R(
            r"\b(?:TODO|FIXME|HACK|XXX|NotImplementedError|not implemented|stub)\b",
        ),
        "injection_and_eval": R(
            r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|ScriptEngine|eval\s*\(|KotlinScript|GroovyShell|SpelExpression|Ognl)\b",
            r"\b(?:Statement|createStatement|executeQuery|executeUpdate|prepareStatement)\b",
            r"(?i)\b(?:cmd\.exe|powershell|/bin/sh|/bin/bash)\b",
        ),
        "crypto_weak": R(
            r"\b(?:MD5|SHA-?1|DES|TripleDES|RC2|RC4|ECB|Cipher\.getInstance|MessageDigest\.getInstance|SecureRandom|Random\s*\(|KeyGenerator|SecretKeySpec|IvParameterSpec)\b",
        ),
        "tls_bypass": R(
            r"\b(?:TrustManager|X509TrustManager|HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|SSLContext|SSLSocket|HttpsURLConnection|setHostnameVerifier|setSSLSocketFactory|checkServerTrusted|checkClientTrusted)\b",
            r"\b(?:SSLv3|TLSv1|TLSv1\.1)\b",
        ),
        "unsafe_deserialization": R(
            r"\b(?:ObjectInputStream|readObject|XMLDecoder|XStream|fromXML|SnakeYAML|Jackson|enableDefaultTyping|activateDefaultTyping|Fastjson|JSON\.parse|Hessian|Kryo)\b",
        ),
        "filesystem_and_temp": R(
            r"\b(?:createTempFile|createTempDirectory|File\s*\(|Paths\.get|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|Files\.(?:copy|move|delete|walk)|ZipInputStream|ZipFile|ZipEntry)\b",
            r"\b(?:setReadable|setWritable|setExecutable|PosixFilePermissions|chmod|chown)\b",
        ),
        "concurrency": R(
            r"\b(?:synchronized|volatile|Atomic\w+|ReentrantLock|Semaphore|CountDownLatch|ConcurrentHashMap|BlockingQueue|ExecutorService|Executors|CompletableFuture|Thread|Runnable|CoroutineScope|GlobalScope|launch|async|await|Dispatchers|Mutex|withContext)\b",
        ),
        "interop_ffi": R(
            r"\b(?:external\s+fun|@JvmStatic|@JvmField|JNI|System\.loadLibrary|System\.load|Unsafe|CPointer|memScoped|nativeHeap)\b",
        ),
    },
)


RULES["python"] = {
    "memory_management": R(
        r"\b(?:gc\.(?:collect|disable|enable|get_objects|get_referrers|get_referents|freeze|unfreeze|set_threshold)|sys\.getrefcount|weakref|__del__|atexit|mmap|ctypes|PyMem_|PyObject_|tracemalloc)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:__del__|__enter__|__exit__|contextlib|contextmanager|with\s+|close\s*\(|weakref\.|WeakValueDictionary|WeakKeyDictionary|finalize|atexit)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:ctypes|cdll|windll|POINTER|byref|cast|memmove|memset|create_string_buffer|addressof|buffer_info|memoryview|struct\.(?:pack|unpack|calcsize)|mmap|bytearray)\b",
    ),
    "integer_safety": R(
        r"\b(?:int\s*\(|float\s*\(|struct\.(?:pack|unpack)|to_bytes|from_bytes|bit_length|sys\.maxsize|overflow|OverflowError)\b",
    ),
    "error_swallowing": R(
        r"except\s*:",
        r"except\s+(?:Exception|BaseException)\b",
        r"except\s+[^:]+:\s*pass",
        r"\bpass\s*(?:#.*)?$",
        r"\b(?:contextlib\.suppress|suppress\s*\(|warnings\.filterwarnings|logging\.disable|silent|ignore)\b",
        r"\b(?:sys\.exit|os\._exit|raise\s+SystemExit|assert\s+)\b",
    ),
    "diagnostic_suppression": R(
        r"#\s*(?:type:\s*ignore|noqa|pylint:\s*disable|pyright:\s*ignore|mypy:|nosec|pragma:\s*no\s*cover|fmt:\s*off|isort:\s*skip)",
        r"@(?:typing\.no_type_check|no_type_check)",
        r"\b(?:warnings\.filterwarnings|warnings\.simplefilter|logging\.disable)\b",
        r"\b(?:pytest\.mark\.skip|unittest\.skip)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|NotImplementedError|NotImplemented|pass\s*#\s*(?:TODO|stub)|stub)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:eval|exec|compile|__import__|importlib|pickle\.loads?|cPickle|dill\.loads?|marshal\.loads?|yaml\.load|yaml\.unsafe_load|subprocess\.(?:Popen|call|run|check_output|check_call)|os\.(?:system|popen|spawn\w*|exec\w*)|commands\.getoutput|pty\.spawn|sh\.|plumbum)\b",
        r"\b(?:shell\s*=\s*True|cmd\.exe|powershell|/bin/(?:ba)?sh)\b",
    ),
    "format_string": R(
        r"\b(?:%\s*\(?\w+[sdifrx]|\.format\s*\(|f\"|f'|format_map|string\.Template|logging\.(?:debug|info|warning|error|critical|exception))\b",
    ),
    "crypto_weak": R(
        r"\b(?:hashlib\.(?:md5|sha1)|Crypto\.Hash\.MD5|Crypto\.Hash\.SHA1|DES|ARC4|RC4|ECB|random\.(?:random|randint|randrange|choice|shuffle|seed)|uuid\.uuid1)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDSA|Ed25519|X25519|ChaCha20|Poly1305|HMAC|SHA256|SHA384|SHA512|secrets\.|os\.urandom|ssl\.)\b",
    ),
    "tls_bypass": R(
        r"\b(?:verify\s*=\s*False|ssl\._create_unverified_context|CERT_NONE|check_hostname\s*=\s*False|verify_mode|ssl\.wrap_socket|SSLContext|PROTOCOL_SSLv|PROTOCOL_TLSv1|OP_NO_SSLv3|InsecureRequestWarning|urllib3\.disable_warnings)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|shared[_-]?secret|psk|credential|aws_access_key_id|aws_secret_access_key)\b",
    ),
    "auth_bypass": R(
        r"\b(?:permit_all|allow_anonymous|skip_auth|no_auth|disable_auth|login_required|Permission|IsAuthenticated|IsAdminUser|check_password|authenticate\s*\()\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:pickle\.loads?|cPickle\.loads?|dill\.loads?|marshal\.loads?|yaml\.load\s*\(|yaml\.unsafe_load|jsonpickle|shelve\.open|xml\.etree|ElementTree|minidom|lxml\.etree|defusedxml)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:open\s*\(|tempfile\.(?:mkstemp|mkdtemp|NamedTemporaryFile|TemporaryFile|TemporaryDirectory|gettempdir|gettempdirb)|os\.(?:makedirs|mkdir|remove|unlink|rename|replace|chmod|chown)|shutil\.(?:copy|move|rmtree|unpack_archive|make_archive)|zipfile|tarfile|pathlib\.Path)\b",
    ),
    "process_and_shell": R(
        r"\b(?:subprocess\.(?:Popen|call|run|check_output|check_call)|os\.(?:system|popen|spawn\w*|exec\w*)|pty\.spawn|commands\.getoutput)\b",
        r"\b(?:shell\s*=\s*True|cmd\.exe|powershell|/bin/(?:ba)?sh)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:ctypes\.(?:CDLL|WinDLL|cdll|windll|LoadLibrary)|cffi|importlib|__import__|imp\.load|pkgutil|sys\.path|setattr|getattr|globals\s*\(\s*\))\b",
    ),
    "concurrency": R(
        r"\b(?:threading|multiprocessing|concurrent\.futures|asyncio|subprocess|queue\.Queue|Lock\s*\(|RLock|Semaphore|Event\s*\(|Condition|Thread\s*\(|Process\s*\(|Pool\s*\(|create_task|ensure_future|gather|wait_for|run_in_executor)\b",
    ),
    "network_cleartext": R(
        r"\b(?:socket|socketserver|http\.server|http\.client|urllib|requests\.|aiohttp|httpx|ftplib|telnetlib|smtplib|poplib|imaplib|xmlrpc)\b",
        r"\b(?:bind\s*\(|listen\s*\(|connect\s*\(|0\.0\.0\.0|::)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:logging\.|logger\.|loguru|structlog|sentry_sdk|opentelemetry|print\s*\(|traceback\.print_exc|warnings\.warn)\b",
    ),
    "resource_leaks": R(
        r"\b(?:open\s*\(|socket\.socket|subprocess\.Popen|tempfile\.|\.close\s*\(|with\s+open|contextlib\.closing|finally\s*:)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|gpg|minisign|pip|setuptools|wheel|zipfile|tarfile)\b",
    ),
    "interop_ffi": R(
        r"\b(?:ctypes|cffi|CDLL|WinDLL|windll|pybind11|cython|Cython|PyObject|Py_INCREF|Py_DECREF|PyMem_|capsule|buffer)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:ctypes|PyObject|Py_INCREF|Py_DECREF|buffer|memoryview|mmap|unsafe|undefined)\b",
    ),
}


RULES["javascript"] = {
    "memory_management": R(
        r"\b(?:Buffer\.(?:alloc|allocUnsafe|allocUnsafeSlow|from)|new\s+(?:ArrayBuffer|SharedArrayBuffer|Uint8Array|DataView)|ArrayBuffer|WeakMap|WeakSet|FinalizationRegistry|global\.gc|process\.memoryUsage|--max-old-space-size)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:FinalizationRegistry|WeakRef|WeakMap|WeakSet|\.unref\s*\(|\.ref\s*\(|removeEventListener|clearInterval|clearTimeout|AbortController|AbortSignal)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:Buffer\.|ArrayBuffer|DataView|Uint8Array|Int32Array|Float64Array|\.byteLength|\.byteOffset|\.subarray|\.slice|\.set\s*\()\b",
    ),
    "integer_safety": R(
        r"\b(?:parseInt|parseFloat|Number\s*\(|Number\.(?:isSafeInteger|MAX_SAFE_INTEGER|MIN_SAFE_INTEGER|isInteger)|BigInt|Math\.(?:floor|ceil|round|trunc)|\|\s*0|>>>\s*0)\b",
    ),
    "error_swallowing": R(
        r"catch\s*\(\s*\w*\s*\)\s*\{\s*\}",
        r"catch\s*\{",
        r"\.catch\s*\(\s*\(\s*\)\s*=>\s*\{\s*\}\s*\)",
        r"(?i)\b(?:ignore|silently|swallow|noop|no-op|best.?effort)\b",
        r"process\.on\s*\(\s*['\"](?:uncaughtException|unhandledRejection)['\"]",
        r"\b(?:process\.exit|process\.abort|debugger)\b",
    ),
    "diagnostic_suppression": R(
        r"//\s*(?:eslint-disable|eslint-disable-next-line|@ts-ignore|@ts-nocheck|@ts-expect-error|istanbul ignore|nyc ignore|c8 ignore|prettier-ignore|jshint|jslint|flow)",
        r"/\*\s*(?:eslint-disable|istanbul ignore|@ts-ignore|@ts-nocheck)",
        r"\b(?:webpackIgnore|vite-ignore|require\.resolve)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|throw new Error\(['\"]not implemented|stub)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:eval|Function\s*\(|new\s+Function|setTimeout\s*\(\s*['\"]|setInterval\s*\(\s*['\"]|child_process|execSync|execFileSync|spawnSync|exec\s*\(|spawn\s*\(|fork\s*\(|vm\.runIn\w*|vm\.Script|require\s*\(\s*[^'\"])",
        r"\b(?:cmd\.exe|powershell|/bin/(?:ba)?sh|shell\s*:\s*true)\b",
        r"\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|insertAdjacentHTML|srcdoc)\b",
    ),
    "format_string": R(
        r"\b(?:console\.(?:log|error|warn|info|debug)|util\.format|sprintf|printf|format\s*\()\b",
    ),
    "crypto_weak": R(
        r"\b(?:createHash\s*\(\s*['\"](?:md5|sha1)|createCipher\w*\s*\(\s*['\"](?:des|rc4|aes-128-ecb)|Math\.random|Date\.now\(\)|new\s+Date\(\)\.getTime|crypto\.pseudoRandomBytes|uuid)\b",
    ),
    "crypto_strong": R(
        r"\b(?:createHash\s*\(\s*['\"](?:sha256|sha384|sha512)|createHmac|createCipheriv|createDecipheriv|aes-256-gcm|chacha20-poly1305|crypto\.subtle|webcrypto|randomBytes|generateKeyPair)\b",
    ),
    "tls_bypass": R(
        r"\b(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|strictSSL\s*:\s*false|checkServerIdentity|secureProtocol|SSLv3|TLSv1|TLSv1\.1|process\.env\.NODE_TLS_REJECT_UNAUTHORIZED|allowUnauthorized|insecure)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|apikey|private[_-]?key|shared[_-]?secret|psk|credential|connectionstring|authorization|bearer)\b",
    ),
    "auth_bypass": R(
        r"\b(?:allowAnonymous|skipAuth|noAuth|disableAuth|permitAll|isAuthenticated|passport\.authenticate|jwt\.verify|verifyToken|checkAuth|csrf|helmet|cors)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:deserialize|unserialize|node-serialize|serialize-javascript|eval\s*\(|JSON\.parse|yaml\.load|js-yaml|safeLoad|load\s*\(|vm\.runIn|prototype|__proto__|constructor\[)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:fs\.|fs\.promises|readFile|writeFile|appendFile|mkdir|mkdtemp|rmdir|unlink|rename|copyFile|createReadStream|createWriteStream|path\.join|path\.resolve|tmpdir|os\.tmpdir|zip|unzip|tar|extract)\b",
        r"\b(?:chmod|chown|mode\s*:\s*0o?777|0o777|0777)\b",
    ),
    "process_and_shell": R(
        r"\b(?:child_process|execSync|execFileSync|spawnSync|exec\s*\(|spawn\s*\(|fork\s*\(|cmd\.exe|powershell|/bin/(?:ba)?sh|shell\s*:\s*true)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:require\s*\(|import\s*\(|module\.require|process\.binding|node:vm|vm\.|child_process|eval|Function)\b",
    ),
    "concurrency": R(
        r"\b(?:setTimeout|setInterval|setImmediate|queueMicrotask|Promise|async|await|Worker|SharedWorker|Atomics|SharedArrayBuffer|Mutex|Semaphore|AbortController|EventEmitter)\b",
    ),
    "network_cleartext": R(
        r"\b(?:http\.createServer|https\.createServer|net\.createServer|dgram|WebSocket|fetch\s*\(|axios|request\s*\(|listen\s*\(|0\.0\.0\.0|::)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:console\.|winston|pino|bunyan|log4js|sentry|opentelemetry|datadog|newrelic|debug\s*\()\b",
    ),
    "resource_leaks": R(
        r"\b(?:createReadStream|createWriteStream|new\s+(?:WebSocket|Worker|EventSource)|setInterval|setTimeout|addEventListener|\.close\s*\(|\.destroy\s*\(|AbortController)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|npm|yarn|pnpm|electron-updater|autoUpdater|Squirrel)\b",
    ),
    "interop_ffi": R(
        r"\b(?:ffi|node-ffi|napi|process\.binding|node-gyp|WebAssembly|wasm|Buffer|ArrayBuffer|SharedArrayBuffer)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:undefined|null|NaN|==\s*null|!==\s*undefined|typeof|delete\s+|with\s*\(|arguments|eval)\b",
    ),
}


RULES["typescript"] = merge(
    RULES["javascript"],
    {
        "diagnostic_suppression": R(
            r"//\s*(?:@ts-ignore|@ts-nocheck|@ts-expect-error|@ts-check)",
            r"\b(?:as\s+any|as\s+unknown\s+as|declare\s+module|@types)\b",
        ),
        "bounds_and_pointer": R(
            r"(?:[A-Za-z_\]\)]!\s*[.;,\)])",
            r"\b(?:as\s+any|as\s+unknown\s+as|@ts-ignore)\b",
        ),
        "error_swallowing": R(
            r"\b(?:void\s+\w+\(|\?\?|\?\.)",
            r"catch\s*\{\s*\}",
        ),
        "unsafe_deserialization": R(
            r"\b(?:plainToClass|plainToInstance|classToPlain|class-transformer|Object\.assign|__proto__|prototype|JSON\.parse)\b",
        ),
        "interop_ffi": R(
            r"\b(?:any|unknown|declare\s+module|namespace|@types)\b",
        ),
        "undefined_behavior": R(
            r"\b(?:any|undefined|null|NaN|as\s+any|as\s+unknown\s+as|!\s*[.;,\)])\b",
        ),
    },
)


RULES["swift"] = {
    "memory_management": R(
        r"\b(?:UnsafePointer|UnsafeMutablePointer|UnsafeRawPointer|UnsafeMutableRawPointer|Unmanaged|passRetained|passUnretained|takeRetainedValue|takeUnretainedValue|allocate|deallocate|initialize|deinitialize|bindMemory|withUnsafeBytes|withUnsafeMutableBytes|deinit|weak|unowned|autoreleasepool)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:deinit|weak|unowned|autoreleasepool|withExtendedLifetime|Unmanaged|takeRetainedValue|takeUnretainedValue|passRetained|passUnretained)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:UnsafePointer|UnsafeMutablePointer|UnsafeRawPointer|withUnsafeBytes|bindMemory|assumingMemoryBound|load|store|advanced|distance|baseAddress|count)\b",
    ),
    "integer_safety": R(
        r"\b(?:Int\(|UInt\(|Int32\(|Int64\(|UInt32\(|UInt64\(|overflow|addingReportingOverflow|multipliedReportingOverflow|&\s*[+-/*])\b",
    ),
    "error_swallowing": R(
        r"\b(?:try!|try\?|fatalError|preconditionFailure|assertionFailure|assert\s*\(|precondition\s*\(|Result<)\b",
        r"catch\s*\{",
        r"(?i)\b(?:ignore|silently|swallow|best.?effort)\b",
    ),
    "diagnostic_suppression": R(
        r"@(?:available|discardableResult|inline\s*\(\s*__always\s*\))",
        r"#\s*(?:if|warning|error)",
        r"//\s*(?:TODO|FIXME|swiftlint:disable|swiftlint:enable)",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|fatalError\s*\(\s*\"not implemented|notImplemented|stub|unimplemented)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:Process\s*\(|NSTask|launchPath|executableURL|arguments|NSAppleScript|AppleScript|eval|NSClassFromString|NSSelectorFromString|perform\s*\()\b",
    ),
    "format_string": R(
        r"\b(?:String\s*\(\s*format:|print\s*\(|NSLog|os_log|Logger\s*\()\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|RC4|ECB|CC_MD5|CC_SHA1|CCCrypt|SecRandomCopyBytes|arc4random|Int\.random|Bool\.random|SystemRandomNumberGenerator|RandomNumberGenerator)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDSA|Ed25519|X25519|ChaCha20|Poly1305|HMAC|SHA256|SHA384|SHA512|CryptoKit|SecKey|SecCertificate)\b",
    ),
    "tls_bypass": R(
        r"\b(?:SecTrustEvaluate|SecTrustEvaluateWithError|kSecTrustResult|NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads|setAllowsAnyHTTPSCertificate|allowsAnyHTTPSCertificateForHost|URLSession|ServerTrust|URLCredential|TLSMinimumSupportedProtocol|SSLSetSessionOption|kSSLSessionOptionBreakOnServerAuth)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|apiKey|privateKey|sharedSecret|psk|credential|Keychain|SecItem)\b",
    ),
    "auth_bypass": R(
        r"\b(?:LAContext|SecAccessControl|kSecAccessControl|evaluatePolicy|biometry|TouchID|FaceID|isAuthenticated|authorize|permission)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:NSKeyedUnarchiver|unarchiveObject|decodeObject|PropertyListDecoder|JSONDecoder|Codable|NSClassFromString|NSSecureCoding)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:FileManager|NSTemporaryDirectory|temporaryDirectory|createFile|removeItem|copyItem|moveItem|contentsOfDirectory|Data\(contentsOf|write\s*\(|FileHandle|ZipArchive|unzip)\b",
    ),
    "process_and_shell": R(
        r"\b(?:Process\s*\(|NSTask|launchPath|executableURL|NSAppleScript|AppleScript|system\s*\(|popen|exec\w*)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:dlopen|dlsym|dlclose|NSClassFromString|NSSelectorFromString|Bundle\s*\(|load\s*\(|principalClass|@objc)\b",
    ),
    "concurrency": R(
        r"\b(?:DispatchQueue|DispatchGroup|DispatchSemaphore|OperationQueue|NSLock|NSRecursiveLock|os_unfair_lock|pthread_mutex|actor|async|await|Task\s*\{|Task\.detached|Sendable|@MainActor|Atomic)\b",
    ),
    "network_cleartext": R(
        r"\b(?:URLSession|URLRequest|NWConnection|NWListener|Network\.framework|CFStream|Socket)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:print\s*\(|NSLog|os_log|Logger\s*\(|Crashlytics|Sentry|Telemetry|Analytics)\b",
    ),
    "resource_leaks": R(
        r"\b(?:deinit|close\s*\(|invalidate\s*\(|cancel\s*\(|suspend\s*\(|resume\s*\(|URLSession|FileHandle|defer\s*\{)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|CodeSign|SecStaticCode|SecCodeCheckValidity|sparkle|Sparkle)\b",
    ),
    "interop_ffi": R(
        r"\b(?:UnsafePointer|Unmanaged|@_silgen_name|@objc|dynamic|extern|import\s+ObjectiveC|import\s+Darwin)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:UnsafePointer|Unmanaged|try!|as!|precondition|fatalError|unowned|weak)\b",
    ),
}


RULES["objc"] = {
    "memory_management": R(
        r"\b(?:retain|release|autorelease|dealloc|alloc|init|copy|mutableCopy|new\s+|CFRetain|CFRelease|CGRetain|CGRelease|CFBridgingRetain|CFBridgingRelease|__bridge|__bridge_transfer|__bridge_retained|objc_|NSAutoreleasePool|autoreleasepool)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:weak|strong|assign|unsafe_unretained|copy|retain|release|dealloc|autoreleasepool|CFRelease|CFRetain)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:malloc|calloc|realloc|free|memcpy|memmove|strcpy|strcat|sprintf|NSData|NSMutableData|bytes|length|CFData|CFArray|CFDictionary|__unsafe_unretained)\b",
    ),
    "integer_safety": R(
        r"\b(?:NSInteger|NSUInteger|int|long|unsigned|atoi|strtol|NSNumber|CFNumber)\b",
    ),
    "error_swallowing": R(
        r"\b(?:@try|@catch|@finally|NSError|error:|nil|NSAssert|NSCAssert|assert|abort|exit)\b",
    ),
    "diagnostic_suppression": R(
        r"#pragma\s+(?:clang\s+diagnostic\s+ignored|warning|GCC\s+diagnostic)",
        r"\b(?:NS_\w+_DEPRECATED|__attribute__\s*\(\s*\(\s*unused|#warning|#error|NOSONAR|clang-analyzer)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub|placeholder)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:NSTask|NSPipe|launchPath|launch\s*\(|system\s*\(|popen|exec\w*|NSAppleScript|performSelector|objc_msgSend|NSClassFromString|NSSelectorFromString)\b",
    ),
    "format_string": R(
        r"\b(?:NSLog|printf|fprintf|sprintf|NSString\s+stringWithFormat|format\s*:)\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|RC4|ECB|CC_MD5|CC_SHA1|CCCrypt|arc4random|SecRandomCopyBytes|random\s*\()\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDSA|Ed25519|X25519|ChaCha20|Poly1305|HMAC|SHA256|SHA384|SHA512|SecKey|SecCertificate|CommonCrypto)\b",
    ),
    "tls_bypass": R(
        r"\b(?:setAllowsAnyHTTPSCertificate|allowsAnyHTTPSCertificateForHost|NSAllowsArbitraryLoads|NSExceptionAllowsInsecureHTTPLoads|kSecTrustResult|SecTrustEvaluate|SSLSetSessionOption|kSSLSessionOptionBreakOnServerAuth|NSURLSession|willSendRequestForAuthenticationChallenge)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|secret|token|apiKey|privateKey|sharedSecret|psk|credential|Keychain|SecItem)\b",
    ),
    "auth_bypass": R(
        r"\b(?:LAContext|SecAccessControl|evaluatePolicy|biometry|TouchID|FaceID|isAuthenticated|authorize|permission)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:NSKeyedUnarchiver|unarchiveObject|decodeObject|NSSecureCoding|NSClassFromString|JSONDecoder|NSJSONSerialization|propertyList)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:NSTemporaryDirectory|NSSearchPathForDirectoriesInDomains|FileManager|NSFileManager|createFileAtPath|removeItemAtPath|contentsOfDirectoryAtPath|NSData|NSFileHandle|ZipArchive|unzip)\b",
    ),
    "process_and_shell": R(
        r"\b(?:NSTask|NSPipe|launchPath|launch\s*\(|system\s*\(|popen|exec\w*|NSAppleScript)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:dlopen|dlsym|dlclose|NSClassFromString|NSSelectorFromString|NSBundle|load|principalClass|objc_lookUpClass)\b",
    ),
    "concurrency": R(
        r"\b(?:dispatch_async|dispatch_sync|dispatch_queue|dispatch_semaphore|dispatch_group|NSOperationQueue|NSLock|@synchronized|pthread_mutex|os_unfair_lock|atomic|nonatomic)\b",
    ),
    "network_cleartext": R(
        r"\b(?:NSURLSession|NSURLConnection|NSURLRequest|CFStream|CFSocket|NWConnection|socket\s*\()\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:NSLog|os_log|printf|Crashlytics|Sentry|Telemetry|Analytics)\b",
    ),
    "resource_leaks": R(
        r"\b(?:release|autorelease|dealloc|CFRelease|close\s*\(|invalidate\s*\(|cancel\s*\(|defer)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|SecStaticCode|SecCodeCheckValidity|Sparkle)\b",
    ),
    "interop_ffi": R(
        r"\b(?:extern\s+\"C\"|__attribute__|objc_msgSend|NSInvocation|NSMethodSignature|@encode|CFBridging|__bridge)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:__unsafe_unretained|unowned|assign|retain|release|autorelease|objc_msgSend|performSelector|nil)\b",
    ),
}


RULES["powershell"] = {
    "memory_management": R(
        r"\b(?:System\.Runtime\.InteropServices\.Marshal|AllocHGlobal|FreeHGlobal|AllocCoTaskMem|FreeCoTaskMem|GCHandle|SafeHandle|Dispose|Finalize|GC\.)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:Dispose|Close|Flush|using|try|finally|GCHandle|WeakReference)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:IntPtr|Marshal\.Copy|Marshal\.(?:Read|Write)|Add-Type|unsafe|fixed|stackalloc|byte\[\])\b",
    ),
    "integer_safety": R(
        r"\b(?:\[int\]|\[uint|\[long|\[ulong|\[byte|Convert\.To|TryParse|Parse\s*\()\b",
    ),
    "error_swallowing": R(
        r"-ErrorAction\s+(?:SilentlyContinue|Ignore)",
        r"try\s*\{[^}]*\}\s*catch\s*\{\s*\}",
        r"catch\s*\{\s*\}",
        r"trap\s*\{",
        r"\$ErrorActionPreference\s*=\s*['\"]SilentlyContinue",
        r"2>\s*\$null|\|\s*Out-Null",
    ),
    "diagnostic_suppression": R(
        r"#\s*requires\s+-RunAsAdministrator",
        r"Set-StrictMode\s+-Off",
        r"\$(?:Warning|Error)Preference",
        r"#\s*(?:PSAvoid|PSScriptAnalyzer|SuppressMessage)",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub|Write-Warning)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:Invoke-Expression|iex|Invoke-Command|Start-Process|Start-Job|Register-ScheduledTask|schtasks|cmd\.exe|powershell|wmic|mshta|rundll32|regsvr32)\b",
        r"\b(?:Add-Type|System\.Reflection\.Assembly\]::Load|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b",
    ),
    "format_string": R(
        r"\b(?:Write-Host|Write-Output|Write-Verbose|Write-Debug|Write-Error|Write-Warning|Out-File|Add-Content|Set-Content|-f)\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|RC4|TripleDES|ECB|Get-Random|RandomNumberGenerator|RNGCryptoServiceProvider|ProtectedData|ConvertTo-SecureString|ConvertFrom-SecureString)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|SHA256|SHA384|SHA512|RSA|ECDSA|HMAC|AesGcm|CngKey|X509Certificate2)\b",
    ),
    "tls_bypass": R(
        r"\b(?:ServerCertificateValidationCallback|CertificateValidationCallback|RemoteCertificateValidationCallback|SslPolicyErrors|X509Chain|SecurityProtocol|SslProtocols|TLSv1|SSLv[23]|TrustAllCerts|SkipCertificateCheck|CertificateValidation)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|apiKey|privateKey|sharedSecret|psk|credential|PSCredential|SecureString|ConvertTo-SecureString|ConvertFrom-SecureString|Get-Credential)\b",
    ),
    "auth_bypass": R(
        r"\b(?:-ExecutionPolicy\s+Bypass|Set-ExecutionPolicy|Unblock-File|Set-MpPreference|Disable-WindowsOptionalFeature|Disable-NetFirewallRule|Set-NetFirewallProfile|AllowAnonymous|SkipAuth|NoAuth)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:Import-Clixml|Export-Clixml|ConvertFrom-Json|ConvertFrom-Csv|XmlSerializer|BinaryFormatter|LosFormatter|ObjectStateFormatter|Deserialize|Import-Module)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempPath|GetTempFileName|New-TemporaryFile|Temp|Copy-Item|Move-Item|Remove-Item|New-Item|Set-Content|Out-File|Get-Content|Expand-Archive|Compress-Archive|ZipFile|icacls|Set-Acl)\b",
    ),
    "process_and_shell": R(
        r"\b(?:Start-Process|Invoke-Command|Start-Job|Register-ScheduledTask|schtasks|cmd\.exe|powershell|wmic|mshta|rundll32|regsvr32)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:Add-Type|Assembly\]::Load|Assembly\]::LoadFrom|Import-Module|New-Object|Invoke-Expression|iex|Reflection)\b",
    ),
    "concurrency": R(
        r"\b(?:Start-Job|Start-ThreadJob|ForEach-Object\s+-Parallel|Runspace|ThreadJob|Mutex|Semaphore|Monitor|lock|async|Task)\b",
    ),
    "network_cleartext": R(
        r"\b(?:Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|HttpClient|TcpClient|TcpListener|UdpClient|Net\.Sockets|-SkipCertificateCheck)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:Write-Host|Write-Output|Write-Verbose|Write-Debug|Write-Error|Out-File|Start-Transcript|EventLog|Sentry|Telemetry)\b",
    ),
    "resource_leaks": R(
        r"\b(?:Dispose|Close|using|try|finally|Remove-Item|Stop-Process)\b",
    ),
    "installer_and_update": R(
        r"\b(?:msiexec|Install-Module|Install-Package|Update-Module|winget|choco|scoop|Signature|Verify|Checksum|sha256|Get-AuthenticodeSignature)\b",
    ),
    "interop_ffi": R(
        r"\b(?:Add-Type|DllImport|Marshal|IntPtr|SafeHandle|P/Invoke|COMObject|New-Object\s+-ComObject|System\.Runtime\.InteropServices)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:Set-StrictMode\s+-Off|\$null|\[ref\]|Add-Type|Marshal|IntPtr)\b",
    ),
}


RULES["shell"] = {
    "memory_management": R(
        r"\b(?:ulimit|malloc|free|mmap|mktemp|trap)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:trap|EXIT|ERR|RETURN|mktemp|rm\s+-rf|unset|wait)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:awk|sed|cut|dd\s+|head\s+-c|tail\s+-c|xargs)\b",
    ),
    "integer_safety": R(
        r"\b(?:expr|let\s|printf\s+%d|\[\[\s+\w+\s+-[lge]|\$\(\(\()\b",
    ),
    "error_swallowing": R(
        r"set\s+\+e|set\s+\+o\s+errexit|set\s+\+o\s+pipefail",
        r"2>\s*/dev/null|>\s*/dev/null\s+2>&1",
        r"\|\|\s*(?:true|:)",
        r"(?i)\b(?:ignore|silently|swallow|best.?effort)\b",
    ),
    "diagnostic_suppression": R(
        r"#\s*(?:shellcheck\s+disable|shfmt|nosonar|TODO|FIXME)",
        r"set\s+\+x",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:eval|exec|sh\s+-c|bash\s+-c|source\s+|curl\s+[^|]*\|\s*(?:sh|bash)|wget\s+[^|]*\|\s*(?:sh|bash)|nc\s+|ncat|socat|xargs\s+.*sh\s+-c)\b",
        r"\b(?:system\s*\(|popen)\b",
    ),
    "format_string": R(
        r"\b(?:printf|echo|cat\s*<<|logger|syslog)\b",
    ),
    "crypto_weak": R(
        r"\b(?:md5sum|sha1sum|openssl\s+md5|openssl\s+sha1|openssl\s+des|openssl\s+rc4|rand\s*\(|RANDOM|/dev/urandom|/dev/random)\b",
    ),
    "crypto_strong": R(
        r"\b(?:sha256sum|sha512sum|openssl\s+(?:aes|rsa|ecdsa|ed25519|chacha20|sha256|sha512)|gpg)\b",
    ),
    "tls_bypass": R(
        r"(?:--insecure|\s-k\b|CURLOPT_SSL_VERIFYPEER|SSL_VERIFY_NONE|NODE_TLS_REJECT_UNAUTHORIZED|wget\s+--no-check-certificate|curl\s+-k|openssl\s+s_client.*-verify\s+0)",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|psk|credential|export\s+\w*(?:PASS|TOKEN|KEY|SECRET))\b",
    ),
    "auth_bypass": R(
        r"\b(?:sudo|chmod\s+777|chown|setcap|capsh|doas|su\s+-|AllowAnonymous|skip_auth)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:eval|source|curl\s+.*\|\s*sh|wget\s+.*\|\s*sh)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:mktemp|/tmp|/var/tmp|chmod|chown|umask|rm\s+-rf|find\s+.*-delete|tar\s+|unzip|zip\s+|cp\s+|mv\s+|ln\s+-s)\b",
    ),
    "process_and_shell": R(
        r"\b(?:eval|exec|sh\s+-c|bash\s+-c|source\s+|xvfb-run|setsid|nohup)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:LD_PRELOAD|LD_LIBRARY_PATH|dlopen|source\s+|eval)\b",
    ),
    "concurrency": R(
        r"\b(?:wait|jobs|flock|lockfile|parallel|xargs\s+-P|nohup|setsid)\b",
    ),
    "network_cleartext": R(
        r"\b(?:curl|wget|nc|ncat|socat|telnet|ftp|0\.0\.0\.0|::)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:logger|syslog|echo|printf|tee)\b",
    ),
    "resource_leaks": R(
        r"\b(?:trap|wait|exec\s+\d+|rm\s+-rf|mktemp)\b",
    ),
    "installer_and_update": R(
        r"\b(?:curl|wget|apt|apt-get|yum|dnf|pacman|npm|pip|gem|cargo|go\s+install|make\s+install|tar|unzip|sha256sum|gpg)\b",
    ),
    "interop_ffi": R(
        r"\b(?:LD_PRELOAD|dlopen|ctypes|cffi|ffi|compile|gcc|clang|make)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:set\s+-u|set\s+-e|IFS|eval|exec|source)\b",
    ),
}


RULES["php"] = {
    "memory_management": R(
        r"\b(?:memory_get_usage|memory_limit|gc_collect_cycles|gc_enable|gc_disable|unset|__destruct|WeakReference|WeakMap|Closure|SplObjectStorage)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:__destruct|unset|WeakReference|WeakMap|gc_collect_cycles|fclose|mysqli_close|PDO)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:pack|unpack|substr|strlen|str_pad|wordwrap|chunk_split|array_slice|array_splice|mb_substr)\b",
    ),
    "integer_safety": R(
        r"\b(?:intval|floatval|is_numeric|bcadd|bcmul|gmp_|PHP_INT_MAX|PHP_INT_SIZE)\b",
    ),
    "error_swallowing": R(
        r"error_reporting\s*\(\s*0",
        r"ini_set\s*\(\s*['\"]display_errors",
        r"@\w+\s*\(",
        r"catch\s*\([^)]*\)\s*\{\s*\}",
        r"catch\s*\(\s*(?:Exception|Throwable)\b",
        r"\b(?:set_error_handler|set_exception_handler|ignore_user_abort)\b",
    ),
    "diagnostic_suppression": R(
        r"//\s*(?:phpcs:ignore|phpcs:disable|nosemgrep|noinspection|NOSONAR)",
        r"#\s*(?:phpcs|noinspection)",
        r"@\w+",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub|throw\s+new\s+(?:Exception|RuntimeException)\s*\(\s*['\"]not)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:eval|assert\s*\(|create_function|preg_replace\s*\([^)]*/e|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|include|require|include_once|require_once)\b",
        r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)",
    ),
    "format_string": R(
        r"\b(?:printf|sprintf|vsprintf|fprintf|number_format|echo|print\s|error_log)\b",
    ),
    "crypto_weak": R(
        r"\b(?:md5|sha1|crc32|DES|RC4|ECB|mcrypt_|rand\s*\(|mt_rand|uniqid|openssl_random_pseudo_bytes)\b",
        r"openssl_encrypt\s*\([^,]+,\s*['\"](?:des|rc4|aes-128-ecb)",
    ),
    "crypto_strong": R(
        r"\b(?:hash\s*\(\s*['\"]sha256|hash_hmac|sodium_|random_bytes|random_int)\b",
        r"openssl_encrypt.*aes-256-gcm",
    ),
    "tls_bypass": R(
        r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)",
        r"CURLOPT_SSL_VERIFYHOST\s*,\s*(?:false|0)",
        r"\b(?:ssl://|tls://|stream_context_create|verify_peer|verify_peer_name|allow_self_signed|openssl_verify)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential|DB_PASSWORD|SECRET_KEY)\b",
    ),
    "auth_bypass": R(
        r"\b(?:AllowAnonymous|skip_auth|no_auth|permitAll|isAuthenticated|checkPermission|password_verify|hash_equals|session_regenerate_id|csrf)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:unserialize|serialize|igbinary_unserialize|yaml_parse|json_decode|simplexml_load_string|libxml_disable_entity_loader|XXE)\b",
        r"DOMDocument::loadXML",
    ),
    "filesystem_and_temp": R(
        r"\b(?:tempnam|tmpfile|sys_get_temp_dir|fopen|file_get_contents|file_put_contents|unlink|rename|copy|mkdir|rmdir|chmod|chown|umask|ZipArchive|extractTo|Phar)\b",
    ),
    "process_and_shell": R(
        r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:dl\s*\(|extension_loaded|class_exists|function_exists|ReflectionClass|ReflectionFunction|call_user_func|call_user_func_array|create_function|eval)\b",
    ),
    "concurrency": R(
        r"\b(?:pcntl_fork|pcntl_wait|pcntl_signal|parallel|pthreads|Thread|Worker|Mutex|sem_acquire|flock|curl_multi)\b",
    ),
    "network_cleartext": R(
        r"\b(?:curl_|fsockopen|stream_socket_client|socket_create|0\.0\.0\.0|localhost)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:error_log|syslog|openlog|Monolog|Logger|Sentry|Telemetry|var_dump|print_r)\b",
    ),
    "resource_leaks": R(
        r"\b(?:fclose|mysqli_close|PDO|curl_close|socket_close|unset|__destruct|try|finally)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|composer|phar|ZipArchive|extractTo)\b",
    ),
    "interop_ffi": R(
        r"\b(?:FFI|ffi|dl\s*\(|exec|shell_exec|proc_open|pcntl_exec)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:@\w+|eval|extract|parse_str|register_globals|magic_quotes)\b",
    ),
}


RULES["ruby"] = {
    "memory_management": R(
        r"\b(?:ObjectSpace|GC\.(?:start|disable|enable|stat|count)|WeakRef|WeakMap|finalize|define_finalizer|__id__|freeze|dup|clone)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:ObjectSpace|WeakRef|WeakMap|finalize|define_finalizer|File\.open|Tempfile|ensure|begin|rescue)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:pack|unpack|byteslice|force_encoding|encode|slice|length|size)\b",
    ),
    "integer_safety": R(
        r"\b(?:Integer\(|Float\(|to_i|to_f|to_r|to_c|BigDecimal|Rational|bit_length)\b",
    ),
    "error_swallowing": R(
        r"rescue\s*$",
        r"rescue\s*=>",
        r"rescue\s+(?:Exception|StandardError)\b",
        r"catch\s*\(",
        r"\b(?:raise|abort\s*\(|exit\s*\()",
    ),
    "diagnostic_suppression": R(
        r"#\s*(?:rubocop:disable|rubocop:todo|nosec|noinspection|NOSONAR)",
        r"#\s*(?:frozen_string_literal|encoding)",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub|raise\s+NotImplementedError)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:eval|instance_eval|class_eval|module_eval|binding|send\s*\(|public_send|__send__|system\s*\(|exec\s*\(|spawn\s*\(|popen|Open3|IO\.popen|Kernel\.)\b",
        r"%x\{|`",
    ),
    "format_string": R(
        r"\b(?:printf|sprintf|format\s*\(|puts|print|warn|logger|Logger)\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|RC4|ECB|Digest::MD5|Digest::SHA1|OpenSSL::Cipher|rand\s*\(|Random\.rand|SecureRandom)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDSA|Ed25519|X25519|ChaCha20|Poly1305|HMAC|SHA256|SHA384|SHA512|OpenSSL::)\b",
    ),
    "tls_bypass": R(
        r"\b(?:VERIFY_NONE|verify_callback|ssl_version|min_version|max_version|OpenSSL::SSL)\b",
        r"verify_mode\s*=\s*OpenSSL::SSL::VERIFY_NONE",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|shared[_-]?secret|psk|credential)\b",
    ),
    "auth_bypass": R(
        r"\b(?:skip_before_action|skip_after_action|skip_authorization|allow_anonymous|permit_all|authenticate|authorize|current_user|CanCan)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:Marshal\.load|YAML\.load|Psych\.load|Oj\.load|JSON\.parse|JSON\.load|unsafe_load|safe_load|ActiveSupport::JSON)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:Tempfile|Dir\.mktmpdir|File\.(?:open|read|write|delete|rename|chmod|chown)|FileUtils|Pathname|glob|Zip|Archive)\b",
    ),
    "process_and_shell": R(
        r"\b(?:system\s*\(|exec\s*\(|spawn\s*\(|popen|Open3|IO\.popen|Kernel\.)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:require|require_relative|load|autoload|const_get|Object\.const_get|send|public_send|instance_eval|class_eval)\b",
    ),
    "concurrency": R(
        r"\b(?:Thread\.new|Thread\.start|Mutex|Monitor|Queue|SizedQueue|ConditionVariable|Fiber|Ractor|Async|Concurrent)\b",
    ),
    "network_cleartext": R(
        r"\b(?:TCPSocket|UDPSocket|Socket|WEBrick|Net::HTTP|HTTParty|Faraday|0\.0\.0\.0)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:Logger|puts|print|warn|Rails\.logger|Sentry|Telemetry|NewRelic)\b",
    ),
    "resource_leaks": R(
        r"\b(?:File\.open|Tempfile|ensure|close|unlink|destructor|ObjectSpace)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256|gem|bundler|rubygems|OpenSSL)\b",
    ),
    "interop_ffi": R(
        r"\b(?:FFI|fiddle|dlopen|dlsym|extern|attach_function|Native)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:eval|send|const_get|method_missing|define_method|instance_variable_set|binding)\b",
    ),
}


RULES["pascal"] = {
    "memory_management": R(
        r"\b(?:GetMem|FreeMem|AllocMem|ReallocMem|New\s*\(|Dispose\s*\(|StrAlloc|StrDispose|HeapAlloc|HeapFree|VirtualAlloc|VirtualFree|LocalAlloc|LocalFree|GlobalAlloc|GlobalFree|CoTaskMemAlloc|CoTaskMemFree|TObject|FreeAndNil|Free\b|Destroy)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:FreeAndNil|Free\b|Destroy|Dispose|Release|AddRef|_AddRef|_Release|interface|WeakReference)\b",
        r"try\s+.*finally",
    ),
    "bounds_and_pointer": R(
        r"\b(?:PChar|PAnsiChar|PWideChar|Pointer|Move\s*\(|Copy\s*\(|SetLength|Length\s*\(|StrLCopy|StrPCopy|StrPLCopy|lstrcpy|StrCopy|StrCat)\b",
    ),
    "integer_safety": R(
        r"\b(?:StrToInt|StrToInt64|StrToIntDef|TryStrToInt|IntToStr|Cardinal|Integer|Int64|NativeInt|SizeOf|High\s*\(|Low\s*\()\b",
    ),
    "error_swallowing": R(
        r"try\s+.*except",
        r"except\s+on\s+E:\s+Exception",
        r"except\s+end",
        r"\b(?:raise\s+Exception|Abort|Halt|ExitProcess|ShowMessage|MessageBox)\b",
    ),
    "diagnostic_suppression": R(
        r"\{\$(?:WARNINGS?|HINTS|NOTES)\s+OFF\}",
        r"\{\$(?:IFDEF|DEFINE)\}",
        r"//\s*(?:TODO|FIXME|NOSONAR)",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub|NotImplemented)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:ShellExecute|ShellExec|WinExec|CreateProcess|Exec\s*\(|Execute\s*\(|Run\s*\(|LoadLibrary|GetProcAddress)\b",
        r"(?i)\b(?:cmd\.exe|powershell|msiexec|rundll32|regsvr32)\b",
    ),
    "format_string": R(
        r"\b(?:Format\s*\(|FormatFloat|FormatDateTime|WriteLn|Write\s*\(|OutputDebugString|Log\s*\()\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|RC4|ECB|GetTickCount|Random\s*\(|Randomize|RandSeed)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDSA|SHA256|SHA384|SHA512|HMAC|SecureRandom|CryptGenRandom|BCryptGenRandom)\b",
    ),
    "tls_bypass": R(
        r"\b(?:TLS|SSL|SSLOptions|VerifyPeer|VerifyHost|SslVerification|Certificate|WinVerifyTrust|Schannel|Sspi)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:Password|Passwd|Secret|Token|ApiKey|PrivateKey|SharedSecret|PSK|Credential|ConnectionString)\b",
    ),
    "auth_bypass": R(
        r"\b(?:AllowAnonymous|SkipAuth|NoAuth|IsAuthenticated|CheckPassword|LogonUser|Impersonate|AccessCheck|PrivilegeCheck|CreateProcessAsUser)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:LoadFromStream|ReadComponent|ReadComponentRes|ObjectBinaryToText|ObjectTextToBinary|TStringStream|TMemoryStream|Deserialize|Unmarshal|JSON)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempPath|GetTempFileName|Temp|ExtractFilePath|ExtractFileDir|ExtractFileExt|ExpandFileName|FileExists|FileOpen|FileCreate|FileRead|FileWrite|FileClose|DeleteFile|RemoveDir|CreateDir|ForceDirectories|TFileStream|TStringList|Zip|Unzip)\b",
    ),
    "process_and_shell": R(
        r"\b(?:ShellExecute|ShellExec|WinExec|CreateProcess|Exec\s*\(|Execute\s*\(|Run\s*\()\b",
        r"(?i)\b(?:cmd\.exe|powershell|msiexec|rundll32|regsvr32)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:LoadLibrary|GetProcAddress|FreeLibrary|SafeLoadLibrary|DelayLoad|External|@external)\b",
    ),
    "concurrency": R(
        r"\b(?:TThread|Synchronize|CriticalSection|TCriticalSection|TMonitor|TMutex|TSemaphore|TEvent|Interlocked|Atomic|Queue|ThreadPool)\b",
    ),
    "network_cleartext": R(
        r"\b(?:TcpClient|TcpServer|TIdTCPClient|TIdTCPServer|TIdHTTP|TNetHTTPClient|Indy|Socket|0\.0\.0\.0)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:OutputDebugString|WriteLn|Log\s*\(|Logger|EventLog|Telemetry|Sentry)\b",
    ),
    "resource_leaks": R(
        r"\b(?:Free\b|FreeAndNil|Destroy|Release|Dispose|try|finally|Close)\b",
    ),
    "installer_and_update": R(
        r"\b(?:WinVerifyTrust|Signature|Verify|Checksum|SHA256|Update|Upgrade|Setup|Install|Extract|msiexec)\b",
    ),
    "interop_ffi": R(
        r"\b(?:external|stdcall|cdecl|DllImport|LoadLibrary|GetProcAddress|Pointer|PChar|Marshal|COM)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:Pointer|PChar|GetMem|FreeMem|Move\s*\(|asm|absolute|packed)\b",
    ),
}


RULES["vbnet"] = {
    "memory_management": R(
        r"\b(?:GC\.(?:Collect|SuppressFinalize|ReRegisterForFinalize|WaitForPendingFinalizers|KeepAlive)|Marshal\.(?:AllocHGlobal|FreeHGlobal|AllocCoTaskMem|FreeCoTaskMem)|GCHandle|SafeHandle|IDisposable|Dispose|Finalize|Using)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:Dispose|Finalize|Using|Try|Finally|WeakReference|GC\.)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:Marshal\.Copy|Marshal\.(?:Read|Write)|IntPtr|UIntPtr|Unsafe|stackalloc|Span|Memory|Array\.Copy|ReDim|CopyTo)\b",
    ),
    "integer_safety": R(
        r"\b(?:CInt|CLng|CShort|CByte|CUInt|CULng|CUShort|Convert\.To|Integer\.Parse|Long\.Parse|BigInteger|OverflowException)\b",
    ),
    "error_swallowing": R(
        r"On\s+Error\s+Resume\s+Next",
        r"On\s+Error\s+GoTo",
        r"Catch\s+ex\s+As\s+Exception",
        r"Catch\s*$",
        r"\b(?:Resume\s+Next|Ignore|Silently)\b",
    ),
    "diagnostic_suppression": R(
        r"#Disable\s+Warning|#Enable\s+Warning|#Const|#If",
        r"\b(?:SuppressMessage|@SuppressWarnings|NoWarn)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|NotImplementedException|NotSupportedException|not implemented|stub)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:Process\.Start|ProcessStartInfo|Shell\s*\(|CreateObject|GetObject|Execute\s*\(|Eval\s*\(|ScriptEngine|CodeDom|Assembly\.Load)\b",
        r"(?i)\b(?:cmd\.exe|powershell|msiexec|rundll32)\b",
    ),
    "format_string": R(
        r"\b(?:String\.Format|Console\.Write|Debug\.Write|Trace\.Write|WriteLine|Log\.)\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|TripleDES|RC2|RC4|ECB|AesManaged|RijndaelManaged|Random|RNGCryptoServiceProvider|Rfc2898DeriveBytes)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDsa|SHA256|SHA384|SHA512|HMAC|AesGcm|ChaCha20)\b",
    ),
    "tls_bypass": R(
        r"\b(?:ServerCertificateValidationCallback|CertificateValidationCallback|RemoteCertificateValidationCallback|SslPolicyErrors|X509Chain|SecurityProtocol|SslProtocols|TLSv1|SSLv[23]|TrustAll)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:Password|Passwd|Secret|Token|ApiKey|PrivateKey|SharedSecret|PSK|Credential|ConnectionString|SecureString)\b",
    ),
    "auth_bypass": R(
        r"\b(?:AllowAnonymous|SkipAuth|NoAuth|IsAuthenticated|PrincipalPermission|SecurityPermission|WindowsIdentity|Impersonate|AccessCheck)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter|SoapFormatter|TypeNameHandling|DeserializeObject|XmlResolver|DtdProcessing)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempFileName|GetTempPath|Path\.GetTempFileName|Path\.GetTempPath|File\.|Directory\.|FileStream|StreamWriter|StreamReader|ZipFile|ZipArchive|Extract)\b",
    ),
    "process_and_shell": R(
        r"\b(?:Process\.Start|ProcessStartInfo|Shell\s*\(|Execute\s*\(|CreateObject|cmd\.exe|powershell|msiexec|rundll32)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:Assembly\.Load|Assembly\.LoadFrom|Assembly\.LoadFile|LoadLibrary|GetProcAddress|DllImport|Declare\s+Function|NativeLibrary)\b",
    ),
    "concurrency": R(
        r"\b(?:SyncLock|Interlocked|Monitor|Semaphore|ReaderWriterLock|Mutex|ThreadPool|Async|Await|Task|CancellationToken|Volatile)\b",
    ),
    "network_cleartext": R(
        r"\b(?:HttpListener|TcpListener|UdpClient|TcpClient|Socket|IPAddress|Dns|HttpClient|WebClient|WebRequest)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:ILogger|NLog|Serilog|Sentry|TelemetryClient|TraceSource|LogRequest|LogResponse|Console\.Write|Debug\.Write)\b",
    ),
    "resource_leaks": R(
        r"\b(?:New\s+(?:FileStream|StreamReader|StreamWriter|HttpClient|TcpClient|Socket|Process|RegistryKey|Timer)|Using|Dispose|Close|Finally)\b",
    ),
    "installer_and_update": R(
        r"\b(?:WinVerifyTrust|Authenticode|SignedCms|VerifySignature|CheckForUpdate|UpdateDownload|InstallUpdate|ProductVersion)\b",
    ),
    "interop_ffi": R(
        r"\b(?:DllImport|Declare\s+Function|MarshalAs|StructLayout|UnmanagedFunctionPointer|SuppressUnmanagedCodeSecurity|Unsafe|IntPtr)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:Unsafe|IntPtr|Marshal|stackalloc|Unchecked|On\s+Error\s+Resume\s+Next)\b",
    ),
}


RULES["asm"] = {
    "memory_management": R(
        r"\b(?:VirtualAlloc|VirtualFree|HeapAlloc|HeapFree|malloc|free|LocalAlloc|LocalFree|GlobalAlloc|GlobalFree|mmap|munmap)\b",
        r"\b(?:push|pop|sub\s+esp|add\s+esp|enter|leave)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:call\s+.*(?:free|Free|VirtualFree|HeapFree|CloseHandle|closesocket)|ret\s+[0-9]+|leave)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:movs[bwdq]|stos[bwdq]|lods[bwdq]|scas[bwdq]|cmps[bwdq]|rep\s+(?:movs|stos|lods|scas|cmps)|movzx|movsx)\b",
    ),
    "integer_safety": R(
        r"\b(?:div|idiv|imul|mul|jo|jno|jc|jnc|jz|jnz|adc|sbb)\b",
    ),
    "error_swallowing": R(
        r"\b(?:int\s+3|ud2|hlt|cli|sti|iret|syscall|sysenter|int\s+0x2e)\b",
    ),
    "diagnostic_suppression": R(
        r";.*(?:TODO|FIXME|HACK|XXX|NOLINT|NOSONAR)",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:call\s+(?:WinExec|ShellExecute\w*|CreateProcess\w*|system|LoadLibrary\w*|GetProcAddress)|jmp\s+(?:eax|ebx|ecx|edx|r8|r9))\b",
    ),
    "crypto_weak": R(
        r"\b(?:rand|srand|time|GetTickCount|RDTSC)\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|SHA256|SHA512|ChaCha20|Poly1305|CPUID|RDRAND|RDSEED)\b",
    ),
    "tls_bypass": R(
        r"\b(?:SSL_VERIFY_NONE|WinVerifyTrust|CertVerifyCertificateChainPolicy)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|secret|token|api_key|private_key|psk)\b",
    ),
    "auth_bypass": R(
        r"\b(?:AccessCheck|PrivilegeCheck|OpenProcessToken|AdjustTokenPrivileges|Impersonate)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempPath\w*|GetTempFileName\w*|CreateFile\w*|DeleteFile\w*|MoveFile\w*)\b",
    ),
    "process_and_shell": R(
        r"\b(?:WinExec|ShellExecute\w*|CreateProcess\w*|system|CreateService\w*|StartService\w*)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:LoadLibrary\w*|GetProcAddress|LdrLoadDll|LdrGetProcedureAddress)\b",
    ),
    "concurrency": R(
        r"\b(?:lock|cmpxchg|xchg|mfence|lfence|sfence|pause)\b",
    ),
    "network_cleartext": R(
        r"\b(?:WSAStartup|socket|connect|bind|listen|send|recv|htons|inet_addr)\b",
    ),
    "logging_and_telemetry": R(
        r"\b(?:OutputDebugString\w*|EventWrite\w*)\b",
    ),
    "resource_leaks": R(
        r"\b(?:CloseHandle|closesocket|free|FreeLibrary|VirtualFree|HeapFree)\b",
    ),
    "installer_and_update": R(
        r"\b(?:WinVerifyTrust|CheckForUpdate|msiexec|CreateProcess\w*)\b",
    ),
    "interop_ffi": R(
        r"\b(?:extern|import|proc|endp|public|extrn|dllimport)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:jmp\s+(?:eax|ebx|ecx|edx)|call\s+(?:eax|ebx|ecx|edx)|int\s+3|ud2|cli|sti|hlt)\b",
    ),
}


RULES["lua"] = {
    "memory_management": R(
        r"\b(?:collectgarbage|weak|__gc|newproxy|load|loadstring|dofile|require)\b",
        r"\b(?:ffi\.C\.(?:malloc|free)|ffi\.gc)\b",
    ),
    "memory_lifetime": R(
        r"\b(?:collectgarbage|__gc|weak|newproxy|close|defer)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:string\.sub|string\.byte|table\.concat|table\.unpack|ffi\.cast|ffi\.new|ffi\.sizeof|ffi\.copy|ffi\.fill)\b",
    ),
    "integer_safety": R(
        r"\b(?:tonumber|math\.floor|math\.ceil|math\.tointeger|bit32|bit\.)\b",
    ),
    "error_swallowing": R(
        r"\b(?:pcall|xpcall|error|assert|select|collectgarbage)\b",
        r"(?i)\b(?:ignore|silently|swallow|best.?effort)\b",
    ),
    "diagnostic_suppression": R(
        r"--\s*(?:luacheck:|nolint|TODO|FIXME|NOSONAR)",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|not implemented|stub)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:load|loadstring|dofile|require|os\.execute|io\.popen|package\.loadlib|debug\.)\b",
    ),
    "format_string": R(
        r"\b(?:string\.format|print|io\.write|ngx\.log)\b",
    ),
    "crypto_weak": R(
        r"\b(?:md5|sha1|des|rc4|ecb|math\.random|os\.time)\b",
    ),
    "crypto_strong": R(
        r"\b(?:aes|rsa|sha256|sha512|hmac|chacha20|poly1305|openssl|resty)\b",
    ),
    "tls_bypass": R(
        r"\b(?:ssl_verify|verify_certs|lua_ssl_verify|ssl_verify_client)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|secret|token|api_key|private_key|psk|credential)\b",
    ),
    "auth_bypass": R(
        r"\b(?:allow_anonymous|permit_all|skip_auth|is_authenticated)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:cjson\.decode|load|loadstring|dofile|require|serialize)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:io\.open|os\.tmpname|os\.remove|os\.rename|os\.execute|zip)\b",
    ),
    "process_and_shell": R(
        r"\b(?:os\.execute|io\.popen|posix\.exec)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:load|loadstring|dofile|require|package\.loadlib)\b",
    ),
    "concurrency": R(
        r"\b(?:coroutine|ngx\.thread|ngx\.timer)\b",
    ),
    "network_cleartext": R(
        r"\b(?:socket|ngx\.socket|tcp|udp)\b",
        r"\b(?:http://|ws://)",
    ),
    "logging_and_telemetry": R(
        r"\b(?:print|io\.write|ngx\.log)\b",
    ),
    "resource_leaks": R(
        r"\b(?:close|flush|collectgarbage)\b",
    ),
    "installer_and_update": R(
        r"\b(?:update|upgrade|signature|verify|checksum|sha256)\b",
    ),
    "interop_ffi": R(
        r"\b(?:ffi|ffi\.C|ffi\.load|ffi\.cdef)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:nil|load|loadstring|dofile|ffi)\b",
    ),
}


RULES["generic"] = {
    "memory_management": R(
        r"\b(?:malloc|calloc|realloc|free|new\s+\w+|delete|alloc|dealloc|GC\.|Dispose|Marshal\.(?:Alloc|Free))\b",
    ),
    "memory_lifetime": R(
        r"\b(?:free|delete|Dispose|Close|dealloc|release|drop)\b",
    ),
    "bounds_and_pointer": R(
        r"\b(?:strcpy|strcat|sprintf|memcpy|memmove|gets|scanf|stackalloc|unsafe)\b",
    ),
    "integer_safety": R(
        r"\b(?:atoi|strtol|parseInt|ParseInt|Convert\.To|unchecked|overflow)\b",
    ),
    "error_swallowing": R(
        r"\b(?:catch|except|rescue|ignore|silently|swallow|panic|abort)\b",
    ),
    "diagnostic_suppression": R(
        r"\b(?:NOLINT|noqa|SuppressWarnings|pragma\s+warning|allow\(unused|eslint-disable|ts-ignore)\b",
    ),
    "unfinished_code": R(
        r"(?i)\b(?:TODO|FIXME|HACK|XXX|stub|not implemented|unimplemented)\b",
    ),
    "injection_and_eval": R(
        r"\b(?:eval|exec|system|popen|ShellExecute|CreateProcess|Process\.Start|child_process)\b",
    ),
    "format_string": R(
        r"\b(?:printf|sprintf|format\s*\(|String\.Format|console\.log)\b",
    ),
    "crypto_weak": R(
        r"\b(?:MD5|SHA1|DES|RC4|ECB|Math\.random|rand\s*\(|Random\s*\()\b",
    ),
    "crypto_strong": R(
        r"\b(?:AES|RSA|ECDSA|Ed25519|X25519|ChaCha20|Poly1305|SHA256|SHA512)\b",
    ),
    "tls_bypass": R(
        r"\b(?:VERIFY_NONE|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|danger_accept_invalid|TrustAll)\b",
    ),
    "secret_material": R(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|psk|credential)\b",
    ),
    "auth_bypass": R(
        r"\b(?:AllowAnonymous|permitAll|skip_auth|no_auth|disable_auth)\b",
    ),
    "unsafe_deserialization": R(
        r"\b(?:BinaryFormatter|pickle\.loads?|unserialize|Marshal\.load|ObjectInputStream|readObject|TypeNameHandling)\b",
    ),
    "filesystem_and_temp": R(
        r"\b(?:GetTempPath|tempnam|mkstemp|TemporaryDirectory|os\.tmpdir|/tmp)\b",
    ),
    "process_and_shell": R(
        r"\b(?:system|popen|exec|spawn|CreateProcess|ShellExecute|Process\.Start)\b",
    ),
    "dynamic_loading": R(
        r"\b(?:LoadLibrary|GetProcAddress|dlopen|dlsym|Assembly\.Load|Class\.forName|require\s*\()\b",
    ),
    "concurrency": R(
        r"\b(?:mutex|semaphore|lock|Interlocked|atomic|volatile|Thread|async|await)\b",
    ),
    "network_cleartext": R(
        r"\b(?:http://|ws://|0\.0\.0\.0|INADDR_ANY)\b",
    ),
    "logging_and_telemetry": R(
        r"\b(?:log\.|logger|console\.log|print\s*\(|NSLog|printf)\b",
    ),
    "resource_leaks": R(
        r"\b(?:close|free|Dispose|Release|destroy|delete)\b",
    ),
    "installer_and_update": R(
        r"\b(?:WinVerifyTrust|verify|signature|checksum|sha256|update|upgrade)\b",
    ),
    "interop_ffi": R(
        r"\b(?:DllImport|extern\s+\"C\"|LoadLibrary|dlopen|ctypes|JNI|P/Invoke)\b",
    ),
    "undefined_behavior": R(
        r"\b(?:unsafe|undefined|unchecked|transmute|reinterpret_cast)\b",
    ),
}



"""Plain-English explanations for CVEs, CWEs, and MITRE ATT&CK techniques."""

import re

from translations import (
    ACCESS_TRANSLATIONS,
    ATTACK_TRANSLATIONS,
    CWE_TRANSLATIONS,
    IMPACT_TRANSLATIONS,
)


# (Name, Plain-English Meaning, Recommended Mitigation)
CWE_INFO = {
    "CWE-20": (
        "Improper Input Validation",
        "The software does not properly check data coming from users or external sources, allowing specially crafted input to trigger unexpected or dangerous behavior.",
        "Validate and sanitize all user input on the server side using strict allowlists, and apply the latest vendor patch.",
    ),
    "CWE-22": (
        "Path Traversal",
        "An attacker can use characters like '../' in file paths to escape the intended folder and read or overwrite files elsewhere on the system.",
        "Update the software and ensure file paths are normalized and restricted to an approved directory.",
    ),
    "CWE-23": (
        "Relative Path Traversal",
        "An attacker can manipulate relative file paths to access files outside the intended directory.",
        "Canonicalize paths and enforce strict directory boundaries, and apply vendor updates.",
    ),
    "CWE-59": (
        "Improper Link Resolution (Symlink Attack)",
        "The software follows symbolic links (shortcuts) without checking where they point, letting a local attacker redirect file operations to sensitive files.",
        "Update the software and avoid writing to shared/temp directories without verifying link targets.",
    ),
    "CWE-74": (
        "Injection",
        "Untrusted user input is mixed directly into a command, query, or template, allowing an attacker to alter how the program runs.",
        "Separate user data from commands/queries using safe APIs or parameterized interfaces, and patch the software.",
    ),
    "CWE-77": (
        "Command Injection",
        "An attacker can sneak system commands into an input field so the server executes them.",
        "Avoid passing user input to shell commands; use safe parameterized APIs and update to a patched version.",
    ),
    "CWE-78": (
        "OS Command Injection",
        "An attacker can run operating system commands on the server by sending specially crafted input.",
        "Update the software immediately and avoid invoking OS shell commands with untrusted input.",
    ),
    "CWE-79": (
        "Cross-Site Scripting (XSS)",
        "An attacker can inject malicious JavaScript into a web page so it runs in other users' browsers—potentially stealing logins, cookies, or acting on their behalf.",
        "Update the affected app/plugin, sanitize input, and properly encode output rendered in HTML.",
    ),
    "CWE-80": (
        "Basic Cross-Site Scripting (XSS)",
        "The application fails to neutralize HTML/script tags in user input, letting attackers run scripts in a victim's browser.",
        "Escape HTML output and apply the vendor security patch.",
    ),
    "CWE-88": (
        "Argument Injection",
        "User input is passed into a command as extra flags/arguments, letting an attacker change what the command does.",
        "Validate inputs strictly and separate flags from user-supplied values using `--` or safe APIs.",
    ),
    "CWE-89": (
        "SQL Injection",
        "An attacker can insert malicious database commands into an input field (like a login form or search box) to read, change, or delete database records.",
        "Update the software and use parameterized queries (prepared statements) instead of building SQL strings directly.",
    ),
    "CWE-91": (
        "XML Injection",
        "Untrusted input alters the structure of an XML document, potentially bypassing checks or manipulating backend logic.",
        "Validate XML input against a strict schema and use safe XML serializers.",
    ),
    "CWE-94": (
        "Code Injection",
        "An attacker can supply input that the application executes as program code, potentially taking full control of the application.",
        "Update to a patched version and never evaluate untrusted user input as code.",
    ),
    "CWE-95": (
        "Eval Injection",
        "User input is passed into a dynamic code evaluator (like `eval()`), letting attackers execute arbitrary code.",
        "Remove dynamic code evaluation on user input and apply vendor patches.",
    ),
    "CWE-98": (
        "PHP File Inclusion (LFI/RFI)",
        "An attacker can trick a PHP application into loading and running an unintended local or remote file.",
        "Update the application and never use user input directly inside `include` or `require` statements.",
    ),
    "CWE-113": (
        "HTTP Response Splitting / CRLF Injection",
        "An attacker can inject newline characters into HTTP headers to forge responses or set malicious cookies.",
        "Strip CR/LF characters from header values and update the affected web software.",
    ),
    "CWE-116": (
        "Improper Encoding or Escaping",
        "Data is not properly encoded before being passed to another component, allowing special characters to be misinterpreted.",
        "Apply context-appropriate encoding and update to the fixed release.",
    ),
    "CWE-119": (
        "Memory Buffer Bounds Error",
        "The program reads or writes past the allocated memory buffer, which can crash the program or let an attacker run malicious code.",
        "Apply the vendor security patch to fix the memory bounds checks.",
    ),
    "CWE-120": (
        "Classic Buffer Overflow",
        "The program copies more data into a memory buffer than it can hold, corrupting nearby memory and potentially allowing code execution or crashes.",
        "Update to a patched version that uses bounds-checked memory copy functions.",
    ),
    "CWE-121": (
        "Stack-Based Buffer Overflow",
        "A memory buffer on the program's call stack overflows, often allowing attackers to crash the app or hijack control to run arbitrary code.",
        "Install the vendor patch; modern compiler protections (ASLR/DEP/stack canaries) also reduce exploitation risk.",
    ),
    "CWE-122": (
        "Heap-Based Buffer Overflow",
        "Data overflows a dynamically allocated memory region (the heap), which can corrupt application data, cause crashes, or enable code execution.",
        "Update the affected software with the vendor's security fix.",
    ),
    "CWE-125": (
        "Out-of-Bounds Read",
        "The software reads memory past the end (or before the start) of a buffer, which can leak sensitive memory contents or crash the program.",
        "Update to a patched release that validates buffer sizes before reading.",
    ),
    "CWE-126": (
        "Buffer Over-read",
        "The program reads beyond the end of a memory buffer, risking crashes or disclosure of nearby sensitive data.",
        "Apply the vendor update.",
    ),
    "CWE-129": (
        "Improper Validation of Array Index",
        "An attacker-controlled number is used as an array index without checking bounds, causing crashes or memory corruption.",
        "Validate array indices against the array size and install the security patch.",
    ),
    "CWE-131": (
        "Incorrect Calculation of Buffer Size",
        "The program miscalculates how much memory to allocate, leading to buffer overflows or crashes.",
        "Apply the vendor update.",
    ),
    "CWE-134": (
        "Format String Vulnerability",
        "User input is used directly as a format string (e.g., in `printf`), allowing attackers to read memory, crash the app, or execute code.",
        "Update the software and always use constant format strings.",
    ),
    "CWE-190": (
        "Integer Overflow",
        "A numeric calculation grows larger than the maximum value the variable can hold and wraps around, often leading to undersized memory allocations and buffer overflows.",
        "Apply the vendor patch that adds integer overflow checks.",
    ),
    "CWE-191": (
        "Integer Underflow",
        "A subtraction drops a number below its minimum limit and wraps around to a huge value, causing logic errors or memory corruption.",
        "Apply the vendor patch.",
    ),
    "CWE-200": (
        "Information Exposure (Data Leak)",
        "The software accidentally exposes sensitive information (such as passwords, keys, internal file paths, or private user data) to unauthorized people.",
        "Update the software, restrict access permissions, and remove sensitive details from responses/logs.",
    ),
    "CWE-203": (
        "Observable Discrepancy (Side-Channel Leak)",
        "Differences in error messages or response times reveal sensitive information (for example, whether a username exists).",
        "Use uniform error messages/timing and update to the patched version.",
    ),
    "CWE-209": (
        "Error Message Information Leak",
        "Detailed error messages or stack traces reveal internal paths, database structure, or configuration secrets to attackers.",
        "Disable debug/verbose errors in production and apply the vendor update.",
    ),
    "CWE-250": (
        "Execution with Unnecessary Privileges",
        "The program runs with higher privileges (like admin/root) than needed, increasing the damage if an attacker compromises it.",
        "Run services with least privilege and apply the vendor fix.",
    ),
    "CWE-252": (
        "Unchecked Return Value",
        "The program ignores whether a function succeeded or failed, which can lead to crashes or bypassed security checks.",
        "Apply the vendor update.",
    ),
    "CWE-264": (
        "Permissions / Access Control Weakness",
        "Flaws in how permissions or privileges are managed let unauthorized users access restricted actions or data.",
        "Update the software and review access permissions.",
    ),
    "CWE-266": (
        "Incorrect Privilege Assignment",
        "A user or process is granted more permissions than intended.",
        "Apply the vendor patch and audit user/service roles.",
    ),
    "CWE-269": (
        "Improper Privilege Management",
        "The software fails to safely drop, restrict, or verify privileges, allowing attackers to gain higher access rights.",
        "Apply the vendor update and enforce least-privilege accounts.",
    ),
    "CWE-276": (
        "Incorrect Default Permissions",
        "Files or resources are created with overly open default permissions, letting unauthorized local users read or modify them.",
        "Restrict file/folder permissions and update to the patched version.",
    ),
    "CWE-284": (
        "Improper Access Control",
        "The software does not properly restrict access to a feature, file, or resource, allowing unauthorized users to reach it.",
        "Apply the vendor patch and enforce server-side access checks.",
    ),
    "CWE-285": (
        "Improper Authorization",
        "Even when a user is logged in, the system fails to verify whether they actually have permission for a specific action.",
        "Update the software and enforce role/ownership checks on every protected action.",
    ),
    "CWE-287": (
        "Improper Authentication",
        "The login or identity verification check can be bypassed or tricked, allowing attackers to impersonate legitimate users.",
        "Apply the vendor security patch immediately and enable multi-factor authentication (MFA) where possible.",
    ),
    "CWE-288": (
        "Authentication Bypass Using an Alternate Path",
        "An attacker can skip the normal login screen by using an alternate URL, API endpoint, or hidden parameter.",
        "Apply the vendor update and ensure all endpoints enforce authentication.",
    ),
    "CWE-290": (
        "Authentication Bypass by Spoofing",
        "An attacker can pretend to be a trusted user or server (for example, by forging an IP header or identifier).",
        "Install the vendor patch and do not trust client-supplied headers for authentication.",
    ),
    "CWE-294": (
        "Authentication Bypass by Capture-replay",
        "An attacker can record a valid login token or request and replay it later to gain unauthorized access.",
        "Use HTTPS, one-time nonces/timestamps, and update to a patched version.",
    ),
    "CWE-295": (
        "Improper Certificate Validation",
        "The software fails to properly verify SSL/TLS security certificates, allowing attackers on the network to intercept or tamper with encrypted traffic (Man-in-the-Middle).",
        "Update the software so TLS certificates and hostnames are strictly validated.",
    ),
    "CWE-306": (
        "Missing Authentication for Critical Function",
        "An important or sensitive feature (such as admin settings or password reset) has no login check at all.",
        "Apply the vendor patch and restrict access to sensitive endpoints immediately.",
    ),
    "CWE-307": (
        "Missing Brute-Force Protection",
        "The login or PIN form allows unlimited guesses, making it easy for attackers to crack passwords automatically.",
        "Enable account lockouts, rate limiting, CAPTCHA, or MFA, and update the software.",
    ),
    "CWE-311": (
        "Missing Encryption of Sensitive Data",
        "Sensitive information is stored or sent without encryption, making it readable if intercepted or accessed.",
        "Enable strong encryption (TLS/AES) and update the software.",
    ),
    "CWE-312": (
        "Cleartext Storage of Sensitive Information",
        "Passwords, tokens, or private data are saved in plain readable text instead of encrypted or hashed form.",
        "Apply the vendor update, rotate exposed credentials, and encrypt/hash stored secrets.",
    ),
    "CWE-319": (
        "Cleartext Transmission of Sensitive Information",
        "Sensitive data (like passwords or API keys) is sent over an unencrypted connection (such as plain HTTP) where anyone on the network can eavesdrop.",
        "Switch to HTTPS/TLS and update the software.",
    ),
    "CWE-326": (
        "Inadequate Encryption Strength",
        "The software uses weak encryption algorithms or short keys that attackers can break.",
        "Upgrade to modern encryption standards (e.g., AES-256, TLS 1.2+/1.3) and patch the software.",
    ),
    "CWE-327": (
        "Broken or Risky Cryptographic Algorithm",
        "The software relies on outdated cryptography (such as MD5, SHA-1, or DES/RC4) that attackers can bypass or crack.",
        "Update to a version using modern, approved cryptographic algorithms.",
    ),
    "CWE-330": (
        "Predictable Random Numbers",
        "Security tokens, keys, or session IDs are generated using weak randomness, letting attackers guess them.",
        "Update the software to use a cryptographically secure random number generator.",
    ),
    "CWE-338": (
        "Weak Pseudo-Random Number Generator",
        "Tokens or keys rely on a predictable random generator instead of a security-grade one.",
        "Apply the vendor patch.",
    ),
    "CWE-345": (
        "Insufficient Verification of Data Authenticity",
        "The software accepts updates, tokens, or messages without properly verifying cryptographic signatures.",
        "Apply the vendor update and enforce signature verification.",
    ),
    "CWE-346": (
        "Origin Validation Error",
        "The application fails to check where a web request or message truly came from, allowing unauthorized cross-site actions.",
        "Enforce strict origin/CORS allowlists and update the software.",
    ),
    "CWE-347": (
        "Improper Verification of Cryptographic Signature",
        "The system accepts forged or invalid digital signatures (for example, in JWT tokens or signed updates).",
        "Update the software immediately so signatures are strictly verified.",
    ),
    "CWE-352": (
        "Cross-Site Request Forgery (CSRF)",
        "If a logged-in user visits a malicious website, that site can silently trigger unwanted actions (like changing passwords or transferring settings) on the vulnerable app.",
        "Update the software so state-changing actions require valid anti-CSRF tokens and SameSite cookies.",
    ),
    "CWE-362": (
        "Race Condition",
        "Two operations happen at the exact same time without proper locking, letting attackers exploit the timing gap to bypass checks, corrupt data, or escalate privileges.",
        "Apply the vendor security patch.",
    ),
    "CWE-367": (
        "Time-of-Check to Time-of-Use (TOCTOU) Race Condition",
        "An attacker swaps a file or resource in the tiny window between when the program checks it and when it uses it.",
        "Apply the vendor security patch.",
    ),
    "CWE-369": (
        "Divide By Zero",
        "Specially crafted input causes the software to divide by zero, crashing the application (Denial of Service).",
        "Update to a patched version that checks for zero before dividing.",
    ),
    "CWE-384": (
        "Session Fixation",
        "An attacker can force or predict a user's session ID before login and hijack their account once they sign in.",
        "Update the app so a fresh session ID is always generated upon login.",
    ),
    "CWE-399": (
        "Resource Management Error",
        "Memory, CPU, or file handles are mishandled, causing crashes or service slowdowns.",
        "Apply the vendor update.",
    ),
    "CWE-400": (
        "Uncontrolled Resource Consumption (Denial of Service)",
        "An attacker can make the software consume excessive CPU, memory, or disk space, slowing it down or crashing it for everyone.",
        "Update the software and apply rate limits or input size limits.",
    ),
    "CWE-401": (
        "Memory Leak",
        "The software keeps allocating memory without freeing it, eventually slowing down or crashing the service.",
        "Apply the vendor update and monitor/restart affected services if needed.",
    ),
    "CWE-415": (
        "Double Free",
        "The program frees the same memory twice, corrupting memory and potentially causing crashes or arbitrary code execution.",
        "Install the vendor security patch.",
    ),
    "CWE-416": (
        "Use After Free",
        "The software keeps using memory after it has been freed, which can crash the program or allow an attacker to run malicious code.",
        "Update the software immediately with the vendor patch.",
    ),
    "CWE-426": (
        "Untrusted Search Path",
        "The program looks for libraries or executables in unsafe folders where an attacker could drop a malicious file.",
        "Update the software and avoid running it from untrusted directories.",
    ),
    "CWE-427": (
        "Uncontrolled Search Path Element (DLL Hijacking)",
        "An attacker can place a fake DLL/library in a searched folder so the application loads and runs malicious code.",
        "Apply the vendor patch and lock down directory permissions.",
    ),
    "CWE-428": (
        "Unquoted Search Path",
        "A Windows service path with spaces is missing quotes, letting a local attacker place a malicious executable along the path to gain higher privileges.",
        "Update the software or add quotes around the service executable path.",
    ),
    "CWE-434": (
        "Unrestricted File Upload",
        "The application allows users to upload dangerous file types (such as scripts or executables) without proper checks, potentially letting attackers run code on the server.",
        "Update the software, allow only safe file types, and store uploads outside executable web folders.",
    ),
    "CWE-444": (
        "HTTP Request Smuggling",
        "A proxy and backend server disagree on where one HTTP request ends and the next begins, letting attackers sneak hidden requests past security controls.",
        "Update both web servers and reverse proxies to patched versions.",
    ),
    "CWE-476": (
        "NULL Pointer Dereference",
        "The program tries to use an empty (NULL) memory pointer, causing an immediate crash (Denial of Service).",
        "Apply the vendor update.",
    ),
    "CWE-494": (
        "Download of Code Without Integrity Check",
        "The software downloads updates or plugins without verifying they came from a trusted source and weren't tampered with.",
        "Update the software and verify checksums/digital signatures.",
    ),
    "CWE-497": (
        "Exposure of Sensitive System Information",
        "Internal system details (like file paths, OS versions, or debug info) are revealed to attackers.",
        "Disable verbose system output and apply vendor patches.",
    ),
    "CWE-502": (
        "Deserialization of Untrusted Data",
        "The application reconstructs complex objects from untrusted user input, which attackers can abuse to run arbitrary code on the server.",
        "Update the software and avoid deserializing untrusted data (use safe formats like JSON).",
    ),
    "CWE-521": (
        "Weak Password Requirements",
        "The system allows overly short or simple passwords that attackers can easily guess.",
        "Enforce strong password policies and MFA.",
    ),
    "CWE-522": (
        "Insufficiently Protected Credentials",
        "Usernames, passwords, or API tokens are stored or transmitted weakly, making them easy to steal.",
        "Apply the vendor fix, enforce HTTPS, and rotate exposed credentials.",
    ),
    "CWE-532": (
        "Insertion of Sensitive Information into Log File",
        "Passwords, tokens, or private user data are written into log files where unauthorized users or staff might read them.",
        "Update the software and scrub/rotate affected logs and secrets.",
    ),
    "CWE-538": (
        "Insertion of Sensitive Information into Externally-Accessible File",
        "Temporary, backup, or config files containing sensitive data are left in a publicly reachable folder.",
        "Remove exposed files, restrict directory access, and apply vendor patches.",
    ),
    "CWE-601": (
        "Open Redirect",
        "A trusted website URL can be tricked into redirecting users to a malicious phishing site.",
        "Update the app and validate redirect URLs against an approved domain list.",
    ),
    "CWE-611": (
        "XML External Entity (XXE)",
        "The XML parser processes external entity references from untrusted XML, letting attackers read local server files or probe internal networks.",
        "Disable external entities/DTDs in the XML parser and update the software.",
    ),
    "CWE-613": (
        "Insufficient Session Expiration",
        "Old login sessions remain valid for too long (even after logout or password change), making stolen session tokens useful to attackers.",
        "Update the app and enforce proper session timeouts and invalidation on logout.",
    ),
    "CWE-639": (
        "Authorization Bypass Through User-Controlled Key (IDOR)",
        "An attacker can change an ID or parameter in a URL/request (e.g., `?user_id=102`) to view or edit another user's private data.",
        "Apply the vendor patch so the server verifies ownership on every request.",
    ),
    "CWE-640": (
        "Weak Password Recovery Mechanism",
        "The 'Forgot Password' flow can be bypassed or predicted, allowing attackers to take over user accounts.",
        "Apply the vendor fix and use random, single-use, expiring reset tokens.",
    ),
    "CWE-668": (
        "Exposure of Resource to Wrong Sphere",
        "Internal files, ports, or IPC channels are accidentally exposed to untrusted users or networks.",
        "Update the software and restrict network/file permissions.",
    ),
    "CWE-674": (
        "Uncontrolled Recursion",
        "Crafted input makes a function call itself endlessly until the program runs out of stack memory and crashes.",
        "Apply the vendor patch to limit recursion depth.",
    ),
    "CWE-707": (
        "Improper Neutralization",
        "Special characters in user input are not cleaned or escaped before being passed to a downstream system (such as HTML, SQL, or shell).",
        "Update the software and ensure input is properly escaped for its context.",
    ),
    "CWE-732": (
        "Incorrect Permission Assignment for Critical Resource",
        "Important configuration files, keys, or executables have overly permissive access rights, allowing unauthorized modification or reading.",
        "Tighten file/resource permissions and install the vendor patch.",
    ),
    "CWE-754": (
        "Improper Check for Unusual Conditions",
        "The software mishandles edge cases or errors, leading to crashes or bypassed checks.",
        "Apply the vendor update.",
    ),
    "CWE-755": (
        "Improper Handling of Exceptional Conditions",
        "When an error occurs, the program fails unsafely (e.g., crashing or granting access instead of denying it).",
        "Apply the vendor patch.",
    ),
    "CWE-770": (
        "Allocation of Resources Without Limits",
        "Users can force the server to create unlimited objects, files, or connections, exhausting memory/CPU and causing a Denial of Service.",
        "Update the software and enforce strict resource quotas/rate limits.",
    ),
    "CWE-772": (
        "Missing Release of Resource after Effective Lifetime",
        "The software forgets to free memory or handles after use, eventually causing crashes or slowdowns.",
        "Apply the vendor update.",
    ),
    "CWE-776": (
        "XML Entity Expansion (Billion Laughs Attack)",
        "A tiny crafted XML file expands into gigabytes in memory, crashing the server (Denial of Service).",
        "Disable DTD/entity expansion in the XML parser and update the software.",
    ),
    "CWE-787": (
        "Out-of-Bounds Write",
        "The software writes data outside the bounds of its memory buffer, often causing crashes or allowing attackers to execute arbitrary code.",
        "Install the vendor security update immediately.",
    ),
    "CWE-788": (
        "Access of Memory Location After End of Buffer",
        "The program reads or writes past the end of a memory buffer, causing crashes or security compromises.",
        "Apply the vendor update.",
    ),
    "CWE-798": (
        "Use of Hard-coded Credentials",
        "A fixed default username, password, or secret key is built directly into the code, letting anyone who knows it log in.",
        "Update to a patched version immediately and change/remove any default credentials.",
    ),
    "CWE-824": (
        "Access of Uninitialized Pointer",
        "The software uses a memory pointer before giving it a valid value, leading to crashes or code execution.",
        "Apply the vendor patch.",
    ),
    "CWE-834": (
        "Excessive Iteration",
        "Crafted input forces a loop to run far too many times, slowing down or hanging the application.",
        "Apply the vendor update and set loop/input limits.",
    ),
    "CWE-835": (
        "Infinite Loop",
        "Specially crafted input traps the program in a never-ending loop, freezing the service (Denial of Service).",
        "Apply the vendor update.",
    ),
    "CWE-840": (
        "Business Logic Error",
        "A flaw in the application's workflow logic lets users abuse features (like skipping payment or repeating a one-time reward).",
        "Update the software to enforce proper workflow rules on the server.",
    ),
    "CWE-843": (
        "Type Confusion",
        "The program treats a piece of memory as the wrong data type, which can lead to crashes or remote code execution.",
        "Install the vendor security update.",
    ),
    "CWE-862": (
        "Missing Authorization",
        "The software does not check whether a user has permission before letting them perform a restricted action.",
        "Update the software immediately so every sensitive action verifies user permissions.",
    ),
    "CWE-863": (
        "Incorrect Authorization",
        "The software checks permissions, but the check is flawed and lets unauthorized users perform restricted actions anyway.",
        "Apply the vendor update and verify role-based access controls.",
    ),
    "CWE-918": (
        "Server-Side Request Forgery (SSRF)",
        "An attacker can trick the server into making network requests to internal systems (like cloud metadata or private admin panels) that shouldn't be reachable from outside.",
        "Update the software, block requests to private/internal IP ranges, and allowlist permitted destinations.",
    ),
    "CWE-922": (
        "Insecure Storage of Sensitive Information",
        "Private data or secrets are stored without adequate encryption or access protections.",
        "Apply the vendor patch and encrypt stored sensitive data.",
    ),
    "CWE-1021": (
        "Clickjacking (Improper UI Layer Restriction)",
        "An attacker can load the vulnerable site inside an invisible frame and trick users into clicking buttons they didn't mean to click.",
        "Add `X-Frame-Options` or `Content-Security-Policy: frame-ancestors` headers and update the app.",
    ),
    "CWE-1321": (
        "Prototype Pollution",
        "In JavaScript apps, an attacker can inject properties into base object prototypes (`__proto__`), potentially crashing the app or changing program logic.",
        "Update the package and block `__proto__` / `constructor` keys when merging objects.",
    ),
    "CWE-1333": (
        "Inefficient Regular Expression (ReDoS)",
        "A carefully crafted text input makes the regex engine take huge CPU time, freezing the application.",
        "Update the software to use safer regular expressions and limit input length.",
    ),
    "CWE-1336": (
        "Server-Side Template Injection (SSTI)",
        "User input is embedded into a server template and executed, often allowing attackers to run arbitrary code on the server.",
        "Update the software and never pass raw user input directly into template strings.",
    ),
}


# (Technique Name, Tactic / Stage, Plain-English Explanation)
ATTACK_INFO = {
    "T1003": (
        "OS Credential Dumping",
        "Credential Access",
        "Attackers extract saved passwords, hashes, or login tokens directly from the operating system's memory or files.",
    ),
    "T1003.001": (
        "LSASS Memory Credential Dumping",
        "Credential Access",
        "Attackers read Windows LSASS process memory to steal logged-in users' passwords or NTLM hashes.",
    ),
    "T1003.002": (
        "Security Account Manager (SAM) Dumping",
        "Credential Access",
        "Attackers extract local Windows account password hashes from the SAM database.",
    ),
    "T1005": (
        "Data from Local System",
        "Collection",
        "Attackers search and steal files, configurations, or sensitive data stored directly on the compromised machine.",
    ),
    "T1016": (
        "System Network Configuration Discovery",
        "Discovery",
        "Attackers inspect IP addresses, routing tables, or network settings to map the environment.",
    ),
    "T1018": (
        "Remote System Discovery",
        "Discovery",
        "Attackers scan or query the network to find other computers and servers they can target next.",
    ),
    "T1021": (
        "Remote Services",
        "Lateral Movement",
        "Attackers log into other computers on the network using legitimate remote tools (like SSH, RDP, or SMB) with stolen credentials.",
    ),
    "T1021.001": (
        "Remote Desktop Protocol (RDP)",
        "Lateral Movement",
        "Attackers connect to other Windows machines via RDP using stolen or valid logins.",
    ),
    "T1021.004": (
        "SSH Remote Login",
        "Lateral Movement",
        "Attackers move to other Linux/Unix systems over SSH using stolen passwords or keys.",
    ),
    "T1027": (
        "Obfuscated Files or Information",
        "Defense Evasion",
        "Attackers disguise, encrypt, or encode their malware/scripts so antivirus tools and analysts cannot easily recognize them.",
    ),
    "T1033": (
        "System Owner/User Discovery",
        "Discovery",
        "Attackers check who is logged in or which user accounts exist on the machine.",
    ),
    "T1036": (
        "Masquerading",
        "Defense Evasion",
        "Attackers rename malicious files or processes to look like legitimate system programs.",
    ),
    "T1040": (
        "Network Sniffing",
        "Credential Access / Discovery",
        "Attackers listen to network traffic to capture unencrypted passwords, tokens, or sensitive data.",
    ),
    "T1041": (
        "Exfiltration Over C2 Channel",
        "Exfiltration",
        "Attackers steal data by sending it out through the same connection they use to control the compromised machine.",
    ),
    "T1046": (
        "Network Service Discovery",
        "Discovery",
        "Attackers scan ports and services to see what software is running and reachable on the network.",
    ),
    "T1048": (
        "Exfiltration Over Alternative Protocol",
        "Exfiltration",
        "Attackers smuggle stolen data out using a separate protocol (such as DNS, FTP, or a third-party service).",
    ),
    "T1053": (
        "Scheduled Task/Job",
        "Execution / Persistence",
        "Attackers create scheduled tasks or cron jobs so their malicious code runs automatically or survives reboots.",
    ),
    "T1055": (
        "Process Injection",
        "Defense Evasion / Privilege Escalation",
        "Attackers hide malicious code inside another running legitimate program to evade detection or gain its permissions.",
    ),
    "T1056": (
        "Input Capture (e.g., Keylogging)",
        "Credential Access / Collection",
        "Attackers record keystrokes or user input to steal passwords and confidential information.",
    ),
    "T1057": (
        "Process Discovery",
        "Discovery",
        "Attackers list running programs to locate security tools or targets to exploit.",
    ),
    "T1059": (
        "Command and Scripting Interpreter",
        "Execution",
        "Attackers run malicious commands using built-in shells or scripting languages (like Bash, PowerShell, Python, or JavaScript).",
    ),
    "T1059.001": (
        "PowerShell Execution",
        "Execution",
        "Attackers run malicious commands or scripts using Windows PowerShell.",
    ),
    "T1059.003": (
        "Windows Command Shell (cmd.exe)",
        "Execution",
        "Attackers execute commands using the Windows Command Prompt.",
    ),
    "T1059.004": (
        "Unix Shell Execution",
        "Execution",
        "Attackers execute commands through Linux/macOS shells like `sh` or `bash`.",
    ),
    "T1059.005": (
        "Visual Basic Execution",
        "Execution",
        "Attackers run malicious VBScript or VBA macros.",
    ),
    "T1059.006": (
        "Python Execution",
        "Execution",
        "Attackers run malicious Python scripts on the target system.",
    ),
    "T1059.007": (
        "JavaScript Execution",
        "Execution",
        "Attackers run malicious JavaScript (for example, inside a user's web browser via XSS or in Node.js) to steal data or perform unauthorized actions.",
    ),
    "T1068": (
        "Exploitation for Privilege Escalation",
        "Privilege Escalation",
        "Attackers exploit a software bug to upgrade from a normal/low-privilege user to administrator or root control.",
    ),
    "T1070": (
        "Indicator Removal",
        "Defense Evasion",
        "Attackers delete logs, command history, or files to cover their tracks after breaking in.",
    ),
    "T1071": (
        "Application Layer Protocol",
        "Command and Control",
        "Attackers disguise their remote control traffic inside everyday protocols like HTTP/HTTPS or DNS so it blends in.",
    ),
    "T1078": (
        "Valid Accounts",
        "Initial Access / Persistence",
        "Attackers abuse real, existing usernames and passwords (stolen, default, or leaked) to blend in as legitimate users.",
    ),
    "T1082": (
        "System Information Discovery",
        "Discovery",
        "Attackers gather OS version, hardware, and patch details to figure out what other attacks will work.",
    ),
    "T1083": (
        "File and Directory Discovery",
        "Discovery",
        "Attackers browse folders and files on the system to find sensitive data or misconfigurations.",
    ),
    "T1087": (
        "Account Discovery",
        "Discovery",
        "Attackers list local or domain user accounts to identify high-value targets like admins.",
    ),
    "T1090": (
        "Proxy",
        "Command and Control",
        "Attackers bounce traffic through intermediate servers or proxies to hide their real location.",
    ),
    "T1098": (
        "Account Manipulation",
        "Persistence / Privilege Escalation",
        "Attackers modify existing accounts (e.g., adding SSH keys, resetting passwords, or granting admin roles) to keep access.",
    ),
    "T1105": (
        "Ingress Tool Transfer",
        "Command and Control",
        "Attackers download additional malware or hacking tools onto the compromised machine.",
    ),
    "T1110": (
        "Brute Force",
        "Credential Access",
        "Attackers repeatedly try many passwords (or common password lists) until they guess a valid login.",
    ),
    "T1112": (
        "Modify Registry",
        "Defense Evasion",
        "Attackers change Windows Registry settings to hide malware or weaken security controls.",
    ),
    "T1133": (
        "External Remote Services",
        "Initial Access / Persistence",
        "Attackers connect through exposed remote access portals such as VPNs, Citrix, or RDP.",
    ),
    "T1134": (
        "Access Token Manipulation",
        "Privilege Escalation / Defense Evasion",
        "Attackers steal or forge Windows security tokens to act under another user's or admin's identity.",
    ),
    "T1136": (
        "Create Account",
        "Persistence",
        "Attackers create a new backdoor user account so they can log back in later.",
    ),
    "T1189": (
        "Drive-by Compromise",
        "Initial Access",
        "A victim gets compromised simply by visiting a malicious or hacked website using a vulnerable browser or client.",
    ),
    "T1190": (
        "Exploit Public-Facing Application",
        "Initial Access",
        "Attackers break in over the internet by exploiting a flaw in an exposed website, web plugin, API, VPN, or network service.",
    ),
    "T1195": (
        "Supply Chain Compromise",
        "Initial Access",
        "Attackers tamper with third-party software, libraries, or updates before victims install them.",
    ),
    "T1203": (
        "Exploitation for Client Execution",
        "Execution",
        "Attackers exploit a bug in a client program (such as a browser, PDF reader, or media player) so opening a malicious file or link runs their code.",
    ),
    "T1204": (
        "User Execution",
        "Execution",
        "The attack relies on tricking a user into clicking a malicious link or opening an infected file.",
    ),
    "T1210": (
        "Exploitation of Remote Services",
        "Lateral Movement",
        "Attackers exploit a software vulnerability in an internal network service to jump to other machines.",
    ),
    "T1218": (
        "System Binary Proxy Execution",
        "Defense Evasion",
        "Attackers abuse trusted built-in OS tools to run malicious code and bypass application allowlists.",
    ),
    "T1222": (
        "File and Directory Permissions Modification",
        "Defense Evasion",
        "Attackers change file permissions so they can read, edit, or execute protected files.",
    ),
    "T1485": (
        "Data Destruction",
        "Impact",
        "Attackers intentionally wipe or corrupt files and backups to disrupt operations.",
    ),
    "T1486": (
        "Data Encrypted for Impact (Ransomware)",
        "Impact",
        "Attackers lock/encrypt files and demand ransom to restore access.",
    ),
    "T1489": (
        "Service Stop",
        "Impact",
        "Attackers shut down critical applications, databases, or security services.",
    ),
    "T1496": (
        "Resource Hijacking (Cryptojacking)",
        "Impact",
        "Attackers secretly use the victim's CPU/GPU power to mine cryptocurrency or run heavy tasks.",
    ),
    "T1498": (
        "Network Denial of Service",
        "Impact",
        "Attackers flood the network with traffic so legitimate users cannot connect.",
    ),
    "T1499": (
        "Endpoint Denial of Service",
        "Impact",
        "Attackers crash, freeze, or overload the vulnerable application/device so legitimate users cannot use it.",
    ),
    "T1505": (
        "Server Software Component",
        "Persistence",
        "Attackers install malicious extensions, modules, or web shells on a server to keep persistent remote access.",
    ),
    "T1505.003": (
        "Web Shell",
        "Persistence",
        "Attackers upload a hidden script page to a web server so they can run commands remotely through a browser.",
    ),
    "T1518": (
        "Software Discovery",
        "Discovery",
        "Attackers check what applications and security software are installed on the machine.",
    ),
    "T1528": (
        "Steal Application Access Token",
        "Credential Access",
        "Attackers steal OAuth or API tokens to access cloud apps or services without needing a password.",
    ),
    "T1530": (
        "Data from Cloud Storage",
        "Collection",
        "Attackers download sensitive files from misconfigured or compromised cloud buckets/storage.",
    ),
    "T1531": (
        "Account Access Removal",
        "Impact",
        "Attackers delete accounts or change passwords to lock legitimate admins and users out.",
    ),
    "T1539": (
        "Steal Web Session Cookie",
        "Credential Access",
        "Attackers steal browser session cookies so they can hijack a user's already-logged-in session.",
    ),
    "T1543": (
        "Create or Modify System Process",
        "Persistence / Privilege Escalation",
        "Attackers install or hijack background system services/daemons to run automatically with high privileges.",
    ),
    "T1547": (
        "Boot or Logon Autostart Execution",
        "Persistence / Privilege Escalation",
        "Attackers add programs to startup folders or registry keys so malware launches every time the system boots or someone logs in.",
    ),
    "T1548": (
        "Abuse Elevation Control Mechanism",
        "Privilege Escalation / Defense Evasion",
        "Attackers bypass prompts or rules like Windows UAC or Linux `sudo` to gain administrator/root rights.",
    ),
    "T1550": (
        "Use Alternate Authentication Material",
        "Defense Evasion / Lateral Movement",
        "Attackers log in using stolen password hashes, Kerberos tickets, or tokens instead of plain passwords.",
    ),
    "T1552": (
        "Unsecured Credentials",
        "Credential Access",
        "Attackers find passwords, API keys, or secrets left insecurely in files, configs, scripts, or environment variables.",
    ),
    "T1553": (
        "Subvert Trust Controls",
        "Defense Evasion",
        "Attackers bypass code signing or certificate checks so untrusted software appears safe.",
    ),
    "T1555": (
        "Credentials from Password Stores",
        "Credential Access",
        "Attackers extract saved passwords from web browsers, keychains, or password managers.",
    ),
    "T1556": (
        "Modify Authentication Process",
        "Credential Access / Persistence",
        "Attackers tamper with login components to capture passwords or accept a backdoor password.",
    ),
    "T1557": (
        "Adversary-in-the-Middle (MitM)",
        "Credential Access / Collection",
        "Attackers intercept traffic between two parties (e.g., user and server) to spy on data, steal logins, or alter messages.",
    ),
    "T1560": (
        "Archive Collected Data",
        "Collection",
        "Attackers compress and encrypt stolen files into archives (like ZIP/RAR) before stealing them.",
    ),
    "T1562": (
        "Impair Defenses",
        "Defense Evasion",
        "Attackers disable firewalls, antivirus software, or logging so their activity isn't blocked or recorded.",
    ),
    "T1563": (
        "Remote Service Session Hijacking",
        "Lateral Movement",
        "Attackers take over an active SSH or RDP session belonging to another user.",
    ),
    "T1564": (
        "Hide Artifacts",
        "Defense Evasion",
        "Attackers hide files, windows, or user accounts from normal view.",
    ),
    "T1565": (
        "Data Manipulation",
        "Impact",
        "Attackers secretly alter stored or transmitted data to mislead users or corrupt integrity.",
    ),
    "T1566": (
        "Phishing",
        "Initial Access",
        "Attackers send deceptive emails or messages with malicious attachments or links to trick users.",
    ),
    "T1567": (
        "Exfiltration Over Web Service",
        "Exfiltration",
        "Attackers upload stolen data to legitimate cloud/web services (like storage sites or APIs) to blend in.",
    ),
    "T1571": (
        "Non-Standard Port",
        "Command and Control",
        "Attackers communicate over unusual network ports to bypass simple firewall rules.",
    ),
    "T1572": (
        "Protocol Tunneling",
        "Command and Control",
        "Attackers wrap their hidden traffic inside another allowed protocol (like DNS or HTTP) to sneak past firewalls.",
    ),
    "T1573": (
        "Encrypted Channel",
        "Command and Control",
        "Attackers encrypt their remote-control communications so network monitors cannot inspect the commands.",
    ),
    "T1574": (
        "Hijack Execution Flow",
        "Persistence / Privilege Escalation",
        "Attackers trick a legitimate program into loading a malicious DLL, library, or binary instead of the real one.",
    ),
    "T1595": (
        "Active Scanning",
        "Reconnaissance",
        "Attackers scan public IP addresses and websites from outside to look for known vulnerabilities.",
    ),
    "T1606": (
        "Forge Web Credentials",
        "Credential Access",
        "Attackers create fake cookies or SAML tokens using stolen signing keys to impersonate users.",
    ),
    "T1610": (
        "Deploy Container",
        "Execution / Defense Evasion",
        "Attackers spin up malicious containers in Docker/Kubernetes environments.",
    ),
    "T1611": (
        "Escape to Host",
        "Privilege Escalation",
        "Attackers break out of a container or sandbox to gain access to the underlying host server.",
    ),
}


IMPACT_PATTERNS = [
    (
        r"\b(remote code execution|arbitrary code|execute arbitrary|execute code|command execution|os command)\b",
        "rce",
    ),
    (
        r"\b(privilege escalation|elevate privileges|gain privileges|root|administrator|privileged user)\b",
        "privesc",
    ),
    (
        r"\b(denial of service|dos\b|crash|hang|infinite loop|exhaust|resource consumption|freeze)\b",
        "dos",
    ),
    (
        r"\b(information disclosure|information leak|sensitive information|read arbitrary files|leak|disclose|exposure)\b",
        "info_leak",
    ),
    (
        r"\b(cross-site scripting|xss\b|inject.*script)\b",
        "xss",
    ),
    (
        r"\b(sql injection|sqli\b)\b",
        "sqli",
    ),
    (
        r"\b(bypass authentication|authentication bypass|impersonate|without authentication)\b",
        "auth_bypass",
    ),
    (
        r"\b(unauthorized modification|modify data|overwrite|delete files|tamper)\b",
        "modify_data",
    ),
    (
        r"\b(path traversal|directory traversal)\b",
        "path_traversal",
    ),
    (
        r"\b(buffer overflow|out-of-bounds|use[- ]after[- ]free|heap overflow|stack overflow)\b",
        "mem_corrupt",
    ),
]


def _parse_tokens(raw_value):
    """Split semicolon- or comma-separated IDs into a deduplicated uppercase list."""
    if not raw_value:
        return []
    parts = re.split(r"[;,\s]+", str(raw_value).strip().upper())
    seen = []
    for part in parts:
        cleaned = part.strip()
        if cleaned and cleaned not in ("NAN", "NONE", "N/A") and cleaned not in seen:
            seen.append(cleaned)
    return seen


def explain_cwe(cwe_value, lang="en"):
    """Return plain-language explanations for one or more CWE IDs."""
    results = []
    for cwe_id in _parse_tokens(cwe_value):
        if not cwe_id.startswith("CWE-"):
            continue

        if lang in ("hi", "mr") and cwe_id in CWE_TRANSLATIONS and lang in CWE_TRANSLATIONS[cwe_id]:
            name, meaning, mitigation = CWE_TRANSLATIONS[cwe_id][lang]
        elif cwe_id in CWE_INFO:
            en_name, en_meaning, en_mitigation = CWE_INFO[cwe_id]
            if lang == "hi":
                name = en_name
                meaning = f"यह '{en_name}' से जुड़ी सुरक्षा कमज़ोरी है। ({en_meaning})"
                mitigation = "विक्रेता का नवीनतम सुरक्षा पैच इंस्टॉल करें और उचित सुरक्षा जांच लागू करें।"
            elif lang == "mr":
                name = en_name
                meaning = f"ही '{en_name}' शी संबंधित सुरक्षा त्रुटी आहे. ({en_meaning})"
                mitigation = "विक्रेत्याचा नवीनतम सुरक्षा पॅच लावा आणि योग्य सुरक्षा तपासणी करा."
            else:
                name, meaning, mitigation = en_name, en_meaning, en_mitigation
        elif cwe_id == "CWE-OTHER":
            if lang == "hi":
                name = "अन्य / अवर्गीकृत कमज़ोरी"
                meaning = "यह खामी मानक शीर्ष CWE श्रेणियों से बाहर है; नीचे संक्षिप्त विवरण और असर देखें।"
                mitigation = "नवीनतम विक्रेता पैच या सुरक्षा उपाय लागू करें।"
            elif lang == "mr":
                name = "इतर / अवर्गीकृत त्रुटी"
                meaning = "ही त्रुटी मानक शीर्ष CWE प्रकारांबाहेरील आहे; खालील सोपा सारांश आणि परिणाम पहा."
                mitigation = "नवीनतम विक्रेता पॅच किंवा सुरक्षितता उपाय लागू करा."
            else:
                name = "Other / Uncategorized Weakness"
                meaning = "This flaw falls outside standard top-level CWE categories; check the vulnerability summary and impact below."
                mitigation = "Apply the latest vendor patch or workaround."
        else:
            if lang == "hi":
                name = f"सॉफ़्टवेयर कमज़ोरी ({cwe_id})"
                meaning = "Common Weakness Enumeration (CWE) मानक में दर्ज एक विशिष्ट सॉफ़्टवेयर सुरक्षा खामी।"
                mitigation = "विक्रेता की सलाह देखें और अनुशंसित सुरक्षा अपडेट इंस्टॉल करें।"
            elif lang == "mr":
                name = f"सॉफ्टवेअर त्रुटी ({cwe_id})"
                meaning = "Common Weakness Enumeration (CWE) मानकामध्ये नोंदवलेली एक विशिष्ट सुरक्षा त्रुटी."
                mitigation = "विक्रेत्याचा सल्ला तपासा आणि सुचवलेले सुरक्षा अपडेट इंस्टॉल करा."
            else:
                name = f"Software Weakness ({cwe_id})"
                meaning = "A specific software security flaw cataloged under the Common Weakness Enumeration (CWE) standard."
                mitigation = "Check vendor advisories and install the recommended security update."

        results.append(
            {
                "id": cwe_id,
                "name": name,
                "meaning": meaning,
                "mitigation": mitigation,
            }
        )
    return results


def explain_techniques(attack_value, lang="en"):
    """Return plain-language explanations for MITRE ATT&CK technique IDs."""
    results = []
    for token in _parse_tokens(attack_value):
        match = re.fullmatch(r"T\d{4}(?:\.\d{3})?", token)
        if not match:
            continue

        parent = token.split(".")[0]
        lookup_id = token if token in ATTACK_INFO else (parent if parent in ATTACK_INFO else None)
        is_sub_fallback = lookup_id is not None and lookup_id != token

        if lang in ("hi", "mr"):
            trans_id = token if token in ATTACK_TRANSLATIONS else (parent if parent in ATTACK_TRANSLATIONS else None)
            if trans_id is not None:
                entry = ATTACK_TRANSLATIONS[trans_id]
                hi_name, hi_tactic, hi_exp, mr_name, mr_tactic, mr_exp = entry
                name, tactic, explanation = (
                    (hi_name, hi_tactic, hi_exp) if lang == "hi" else (mr_name, mr_tactic, mr_exp)
                )
                if trans_id != token:
                    name = f"{name} ({token})"
                results.append({"id": token, "name": name, "tactic": tactic, "explanation": explanation})
                continue

        if lookup_id is not None:
            en_name, en_tactic, en_explanation = ATTACK_INFO[lookup_id]
            if is_sub_fallback:
                en_name = f"{en_name} ({token})"
            if lang == "hi":
                name = en_name
                tactic = en_tactic
                explanation = f"हमलावर की तकनीक ({en_tactic}): {en_explanation}"
            elif lang == "mr":
                name = en_name
                tactic = en_tactic
                explanation = f"हल्लेखोराचे तंत्र ({en_tactic}): {en_explanation}"
            else:
                name, tactic, explanation = en_name, en_tactic, en_explanation
        else:
            if lang == "hi":
                name = f"MITRE ATT&CK तकनीक {token}"
                tactic = "हमलावर व्यवहार"
                explanation = "MITRE ATT&CK ज्ञानकोश में दर्ज एक हमलावर तरीका जिसका उपयोग लक्ष्य पर हमले के लिए किया जाता है।"
            elif lang == "mr":
                name = f"MITRE ATT&CK तंत्र {token}"
                tactic = "हल्लेखोर पद्धत"
                explanation = "MITRE ATT&CK ज्ञानकोशात नोंदवलेली एक हल्लेखोर पद्धत जी लक्ष्यावर हल्ला करण्यासाठी वापरली जाते."
            else:
                name = f"MITRE ATT&CK Technique {token}"
                tactic = "Attacker Behavior"
                explanation = "A documented attacker method in the MITRE ATT&CK knowledge base used to exploit or move through a target."

        results.append(
            {
                "id": token,
                "name": name,
                "tactic": tactic,
                "explanation": explanation,
            }
        )
    return results


def _extract_product(description):
    """Best-effort extraction of the affected software/product name."""
    if not description:
        return None

    patterns = [
        r"\bvulnerability in (?:the )?([A-Z0-9][A-Za-z0-9 ._\-/]{2,55}?)(?: allows| before| prior to| up to| through| versions?| <|,|\.)",
        r"^(?:The )?([A-Z0-9][A-Za-z0-9 ._\-/]{2,55}?) (?:plugin|theme|module|package|extension|component|service|library|app|application)\b",
        r"\baffects ([A-Z0-9][A-Za-z0-9 ._\-/]{2,55}?)(?::| from| prior| before| up to|\.)",
    ]
    for pattern in patterns:
        match = re.search(pattern, description)
        if match:
            candidate = match.group(1).strip(" .,:;")
            if 3 <= len(candidate) <= 60 and not candidate.lower().startswith(("a ", "an ", "this ", "there ")):
                return candidate
    return None


def _detect_access_requirement(desc_lower, lang="en"):
    """Identify who can trigger the vulnerability in the selected language."""
    if any(term in desc_lower for term in ("unauthenticated", "without authentication", "remote attackers", "without logging in")):
        key = "unauth"
    elif "authenticated" in desc_lower or "logged-in" in desc_lower:
        key = "auth"
    elif any(term in desc_lower for term in ("local user", "local attacker", "local access", "locally")):
        key = "local"
    elif any(term in desc_lower for term in ("user interaction", "tricking a user", "open a crafted", "malicious link", "visiting a")):
        key = "interaction"
    elif "attacker" in desc_lower:
        key = "crafted"
    else:
        key = "unknown"
    return ACCESS_TRANSLATIONS[key].get(lang, ACCESS_TRANSLATIONS[key]["en"])


def _detect_impacts(desc_lower, cwe_details, technique_details, lang="en"):
    """Collect deduplicated plain-language impacts from description, CWE, and ATT&CK."""
    impacts = []
    for pattern, key in IMPACT_PATTERNS:
        if re.search(pattern, desc_lower):
            text = IMPACT_TRANSLATIONS[key].get(lang, IMPACT_TRANSLATIONS[key]["en"])
            if text not in impacts:
                impacts.append(text)

    if not impacts:
        tech_ids = {t["id"].split(".")[0] for t in technique_details}
        fallback_keys = []
        if tech_ids & {"T1499", "T1498", "T1489"}:
            fallback_keys.append("dos")
        if tech_ids & {"T1059", "T1203"}:
            fallback_keys.append("rce")
        if tech_ids & {"T1068", "T1548"}:
            fallback_keys.append("privesc")
        if tech_ids & {"T1005", "T1552", "T1003"}:
            fallback_keys.append("info_leak")
        if "T1190" in tech_ids:
            fallback_keys.append("public_exploit")

        for key in fallback_keys:
            text = IMPACT_TRANSLATIONS[key].get(lang, IMPACT_TRANSLATIONS[key]["en"])
            if text not in impacts:
                impacts.append(text)

    if not impacts and cwe_details:
        impacts.append(cwe_details[0]["meaning"])

    return impacts


def build_simple_explanation(row, lang="en"):
    """Build a beginner-friendly structured breakdown for a dataset record."""
    description = str(row.get("description", "") or "").strip()
    desc_lower = description.lower()

    cwe_details = explain_cwe(row.get("cwe_id", ""), lang=lang)
    technique_details = explain_techniques(row.get("attack_techniques", ""), lang=lang)

    product = _extract_product(description)
    who = _detect_access_requirement(desc_lower, lang=lang)
    impacts = _detect_impacts(desc_lower, cwe_details, technique_details, lang=lang)

    if cwe_details:
        primary_cwe = cwe_details[0]
        if lang == "hi":
            target_phrase = f" (**{product}** में)" if product else ""
            simple_text = f"यह **{primary_cwe['name']}** से जुड़ी सुरक्षा कमज़ोरी है{target_phrase}। {primary_cwe['meaning']}"
        elif lang == "mr":
            target_phrase = f" (**{product}** मध्ये)" if product else ""
            simple_text = f"ही **{primary_cwe['name']}** शी संबंधित सुरक्षा त्रुटी आहे{target_phrase}. {primary_cwe['meaning']}"
        else:
            target_phrase = f" in **{product}**" if product else ""
            simple_text = f"This is a **{primary_cwe['name']}** vulnerability{target_phrase}. {primary_cwe['meaning']}"
    elif description:
        if lang == "hi":
            target_phrase = f" (**{product}** में)" if product else ""
            impact_phrase = impacts[0] if impacts else "सुरक्षा से जुड़ा अनपेक्षित जोखिम पैदा कर सकती है"
            simple_text = f"यह सुरक्षा कमज़ोरी{target_phrase} हमलावर को यह करने दे सकती है: {impact_phrase}।"
        elif lang == "mr":
            target_phrase = f" (**{product}** मध्ये)" if product else ""
            impact_phrase = impacts[0] if impacts else "अनपेक्षित सुरक्षा धोका निर्माण करू शकते"
            simple_text = f"ही सुरक्षा त्रुटी{target_phrase} हल्लेखोराला पुढील गोष्ट करू देऊ शकते: {impact_phrase}."
        else:
            target_phrase = f" in **{product}**" if product else ""
            impact_phrase = impacts[0].lower() if impacts else "cause unintended security behavior"
            simple_text = f"This security flaw{target_phrase} could allow an attacker to {impact_phrase}."
    else:
        if lang == "hi":
            simple_text = "इस डेटासेट रिकॉर्ड में विवरण उपलब्ध नहीं है।"
        elif lang == "mr":
            simple_text = "या डेटासेट नोंदीमध्ये वर्णन उपलब्ध नाही."
        else:
            simple_text = "No description was provided in this dataset record."

    if cwe_details:
        what_to_do = cwe_details[0]["mitigation"]
    elif lang == "hi":
        what_to_do = "प्रभावित सॉफ़्टवेयर को नवीनतम पैच किए गए संस्करण में अपडेट करें और अविश्वसनीय एक्सेस सीमित करें।"
    elif lang == "mr":
        what_to_do = "प्रभावित सॉफ्टवेअर नवीनतम पॅच केलेल्या आवृत्तीवर अपडेट करा आणि अविश्वसनीय प्रवेश मर्यादित करा."
    else:
        what_to_do = "Update the affected software to the latest patched version and restrict untrusted access."

    return {
        "simple_text": simple_text,
        "product": product,
        "who_can_exploit": who,
        "impacts": impacts,
        "what_to_do": what_to_do,
        "cwe_details": cwe_details,
        "technique_details": technique_details,
    }

"""Static PE (Portable Executable) structure analysis.

Parses headers, sections, section entropy and the import table without ever
executing the binary. Degrades gracefully when ``pefile`` is missing or the
target is not a PE file.
"""

try:
    import pefile
except ImportError:  # pragma: no cover - optional dependency
    pefile = None

# A small, well-known set of APIs frequently abused by malware.
SUSPICIOUS_APIS = {
    "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
    "NtUnmapViewOfSection", "QueueUserAPC", "SetWindowsHookExA", "SetWindowsHookExW",
    "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "WinExec",
    "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
    "URLDownloadToFileA", "InternetOpenUrlA", "WinHttpConnect",
    "RegSetValueExA", "RegCreateKeyExA", "CryptEncrypt", "CryptDecrypt",
}

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000
HIGH_ENTROPY = 7.2  # bits/byte; packed/encrypted data trends toward 8.0


def analyze_pe(path):
    if pefile is None:
        return {"available": False, "reason": "pefile not installed"}
    try:
        pe = pefile.PE(path)
    except Exception as exc:  # not a PE / malformed
        return {"available": True, "is_pe": False, "reason": str(exc)}

    info = {"available": True, "is_pe": True}
    try:
        info["timestamp"] = int(pe.FILE_HEADER.TimeDateStamp)
        info["machine"] = hex(pe.FILE_HEADER.Machine)

        sections, wx = [], []
        for sec in pe.sections:
            name = sec.Name.rstrip(b"\x00").decode("ascii", "ignore")
            entropy = round(sec.get_entropy(), 3)
            writable = bool(sec.Characteristics & IMAGE_SCN_MEM_WRITE)
            executable = bool(sec.Characteristics & IMAGE_SCN_MEM_EXECUTE)
            sections.append({
                "name": name,
                "entropy": entropy,
                "virtual_size": int(sec.Misc_VirtualSize),
                "raw_size": int(sec.SizeOfRawData),
                "writable": writable,
                "executable": executable,
            })
            if writable and executable:
                wx.append(name)

        info["sections"] = sections
        info["writable_executable_sections"] = wx
        info["high_entropy_sections"] = [
            s["name"] for s in sections if s["entropy"] >= HIGH_ENTROPY
        ]

        imports, suspicious = [], []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode("ascii", "ignore") if entry.dll else ""
                for imp in entry.imports:
                    if imp.name:
                        fn = imp.name.decode("ascii", "ignore")
                        imports.append(f"{dll}:{fn}")
                        if fn in SUSPICIOUS_APIS:
                            suspicious.append(fn)
        info["import_count"] = len(imports)
        info["imports"] = imports[:500]
        info["suspicious_imports"] = sorted(set(suspicious))
    finally:
        pe.close()
    return info

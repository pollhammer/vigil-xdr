rule vigilyn_lab_canary {
    meta:
        description = "Harmless local integration-test marker; not malware"
    strings:
        $marker = "VIGILYN_LOCAL_DETECTION_CANARY_2026"
    condition:
        $marker
}

rule vigilyn_script_download_exec_indicators {
    meta:
        description = "Dual-use script API names; requires analyst review"
    strings:
        $decode = "FromBase64String" nocase ascii wide
        $download = "DownloadString" nocase ascii wide
        $execute = "Invoke-Expression" nocase ascii wide
    condition:
        all of them
}

rule vigilyn_process_injection_indicators {
    meta:
        description = "Dual-use API combination; not proof of process injection"
    strings:
        $open = "OpenProcess" ascii wide
        $write = "WriteProcessMemory" ascii wide
        $alloc = "VirtualAllocEx" ascii wide
        $thread = "CreateRemoteThread" ascii wide
    condition:
        all of them
}

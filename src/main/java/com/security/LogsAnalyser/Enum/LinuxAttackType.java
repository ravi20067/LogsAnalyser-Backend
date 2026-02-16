package com.security.LogsAnalyser.Enum;

public enum LinuxAttackType implements String {

    CRON_JOB_PERSISTENCE("Cron Job Persistence"),
    CRYPTOCURRENCY_MINER_INFECTION("Cryptocurrency Miner Infection"),
    DOCKER_ESCAPE_ATTEMPT("Docker Escape Attempt"),
    LFI_ATTACK("Local File Inclusion Attack"),
    LOG_TAMPERING("Log Tampering"),
    MALWARE_EXECUTION("Malware Execution"),
    PRIVILEGE_ESCALATION_SUDO_ABUSE("Privilege Escalation via Sudo Abuse"),
    REVERSE_SHELL_ATTACK("Reverse Shell Attack"),
    SSH_BRUTE_FORCE("SSH Brute Force"),
    WEBSHELL_UPLOAD("WebShell Upload"),
    UNKNOWN("Unknown Linux Attack");

    private final java.lang.String description;

    LinuxAttackType(java.lang.String description) {
        this.description = description;
    }

    public java.lang.String getDescription() {
        return description;
    }

    @Override
    public java.lang.String getFileName() {
        return "linux/Linux_"+this.name()+".log";
    }

    @Override
    public java.lang.String getDevicePrefix() {
        return "Linux_";
    }
}

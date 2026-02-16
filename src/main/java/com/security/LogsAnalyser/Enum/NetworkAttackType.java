package com.security.LogsAnalyser.Enum;

public enum NetworkAttackType implements String {

    ARP_SPOOFING_MITM("ARP Spoofing / MITM Attack"),
    BRUTE_FORCE("Brute Force Attack"),
    COMMAND_INJECTION("Command Injection Attack"),
    DATA_EXFILTRATION("Data Exfiltration Attack"),
    DDOS("Distributed Denial of Service"),
    DNS_TUNNELING("DNS Tunneling Attack"),
    MALWARE_C2_COMMUNICATION("Malware C2 Communication"),
    PORT_SCANNING("Port Scanning Attack"),
    SQL_INJECTION("SQL Injection Attack"),
    XSS("Cross Site Scripting Attack"),
    UNKNOWN("Unknown Network Attack");

    private final java.lang.String description;

    NetworkAttackType(java.lang.String description) {
        this.description = description;
    }

    public java.lang.String getDescription() {
        return description;
    }

    @Override
    public java.lang.String getFileName() {
        return "network/Network_"+this.name()+".log";
    }

    @Override
    public java.lang.String getDevicePrefix() {
        return "Network_";
    }
}

package com.security.LogsAnalyser.Enum;

public enum AndroidAttackType implements String {

    CREDENTIAL_STUFFING("Credential Stuffing"),
    MALWARE_INFECTION("Malware Infection"),
    MAN_IN_THE_MIDDLE("Man In The Middle Attack"),
    MOBILE_API_ABUSE("Mobile API Abuse"),
    MOBILE_BOTNET_DDOS("Mobile Botnet DDoS"),
    MOBILE_DATA_EXFILTRATION("Mobile Data Exfiltration"),
    PHISHING_BROWSER_SMS("Phishing via Mobile Browser / SMS"),
    REVERSE_ENGINEERING_ATTEMPT("Reverse Engineering Attempt"),
    ROOT_JAILBREAK_BYPASS("Root / Jailbreak Bypass"),
    SIM_SWAP_OTP_ABUSE("SIM Swap OTP Abuse"),
    UNKNOWN("Unknown Mobile Attack");

    private final java.lang.String description;

    AndroidAttackType(java.lang.String description) {
        this.description = description;
    }

    public java.lang.String getDescription() {
        return description;
    }

    @Override
    public java.lang.String getFileName() {
        return "mobile/android/Android_"+this.name()+".log";
    }

    @Override
    public java.lang.String getDevicePrefix() {
        return "Android_";
    }
}

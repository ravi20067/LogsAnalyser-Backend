package com.security.LogsAnalyser.Enum;

public enum WebAttackType implements String {

    BRUTE_FORCE("Brute Force Attack"),
    COMMAND_INJECTION("Command Injection"),
    CSRF("Cross Site Request Forgery"),
    DDOS("Distributed Denial of Service"),
    DIRECTORY_TRAVERSAL("Directory Traversal"),
    FILE_UPLOAD_WEBSHELL("File Upload WebShell"),
    LOCAL_FILE_INCLUSION("Local File Inclusion"),
    SQL_INJECTION("SQL Injection"),
    WEB_SCANNER("Web Scanner Activity"),
    XSS("Cross Site Scripting"),
    UNKNOWN("Unknown Web Attack");

    private final java.lang.String description;

    WebAttackType(java.lang.String description) {
        this.description = description;
    }

    public java.lang.String getDescription() {
        return description;
    }


    @Override
    public java.lang.String getFileName() {
        return "web/Web_"+this.name()+".log";
    }

    @Override
    public java.lang.String getDevicePrefix() {
        return "Web_";
    }
}

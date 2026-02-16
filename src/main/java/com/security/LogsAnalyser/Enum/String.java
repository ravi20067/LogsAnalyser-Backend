package com.security.LogsAnalyser.Enum;

public interface String {
    static String fromDeviceType(DeviceType deviceType, java.lang.String data) {
        java.lang.String v = data.trim().toUpperCase();

        try {
            return LinuxAttackType.valueOf(v);
        } catch (Exception ignored) {}

        try {
            return WebAttackType.valueOf(v);
        } catch (Exception ignored) {}

        try {
            return AndroidAttackType.valueOf(v);
        } catch (Exception ignored) {}

        try {
            return IOSAttackType.valueOf(v);
        } catch (Exception ignored) {}

        try {
            return NetworkAttackType.valueOf(v);
        } catch (Exception ignored) {
            System.out.println(ignored.getMessage());
        }
        return null;
    }

    java.lang.String getFileName();

    java.lang.String getDevicePrefix();
}

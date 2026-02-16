package com.security.LogsAnalyser.Entity;


import com.security.LogsAnalyser.Enum.LinuxAttackType;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "linuxLog")
@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class LinuxLog {
    @Id
    private ObjectId objectId;
    private String date;        // Feb 15
    private String time;        // 13:55:01
    private String host;        // webserver
    private String service;     // sshd[5021]
    private String message;     // full log message

    private String sourceIp;
    private String username;
    private String process;
    private String filePath;

    private LinuxAttackType attackType;

    public LinuxLog(String date, String time, String host,
                    String service, String message,
                    String sourceIp, String username,
                    String process, String filePath,
                    LinuxAttackType attackType) {

        this.date = date;
        this.time = time;
        this.host = host;
        this.service = service;
        this.message = message;
        this.sourceIp = sourceIp;
        this.username = username;
        this.process = process;
        this.filePath = filePath;
        this.attackType = attackType;
    }
}

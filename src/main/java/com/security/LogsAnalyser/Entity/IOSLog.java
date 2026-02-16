package com.security.LogsAnalyser.Entity;


import com.security.LogsAnalyser.Enum.IOSAttackType;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;


@Document(collection = "isoLog")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IOSLog{
    @Id
    private ObjectId objectId;
    private String month;
    private int day;
    private String time;
    private String device;
    private String process;
    private int pid;
    private String level;
    private String message;
    private IOSAttackType attackType;

    public IOSLog(String month, int day, String time, String device, String process, int pid, String level, String message, IOSAttackType attackType) {
        this.month = month;
        this.day = day;
        this.time = time;
        this.device = device;
        this.process = process;
        this.pid = pid;
        this.level = level;
        this.message = message;
        this.attackType = attackType;
    }

}

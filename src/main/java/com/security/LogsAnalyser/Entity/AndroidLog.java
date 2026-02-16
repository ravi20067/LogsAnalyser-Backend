package com.security.LogsAnalyser.Entity;


import com.security.LogsAnalyser.Enum.AndroidAttackType;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "androidLog")
@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class AndroidLog {
    @Id
    private ObjectId id;
    private String date;
    private String time;
    private int pid;
    private int tid;
    private String level;   // I, W, E
    private String tag;     // OkHttp, SecurityMonitor etc
    private String message;
    private AndroidAttackType attackType;


    @Override
    public String toString() {
        return "AndroidLog{" +
                "date='" + date + '\'' +
                ", time='" + time + '\'' +
                ", pid=" + pid +
                ", tid=" + tid +
                ", level='" + level + '\'' +
                ", tag='" + tag + '\'' +
                ", message='" + message + '\'' +
                ", attackType=" + attackType +
                '}';
    }

    public AndroidLog(String date, String level, int pid, String time, int tid, String tag, String message, AndroidAttackType attackType) {
        this.date = date;
        this.level = level;
        this.pid = pid;
        this.time = time;
        this.tid = tid;
        this.tag = tag;
        this.message = message;
        this.attackType = attackType;
    }

}

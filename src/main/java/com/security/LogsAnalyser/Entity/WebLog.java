package com.security.LogsAnalyser.Entity;

import com.security.LogsAnalyser.Enum.WebAttackType;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "webLog")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class WebLog {
    @Id
    private ObjectId objectId;
    private String ip;
    private String timestamp;
    private String method;
    private String url;//main
    private String protocol;
    private int statusCode;
    private int responseSize;
    private String referrer;
    private String userAgent;

    private WebAttackType attackType;  // extra field

    public WebLog(String ip, String timestamp, String method,
                  String url, String protocol,
                  int statusCode, int responseSize,
                  String referrer, String userAgent , WebAttackType type) {

        this.ip = ip;
        this.timestamp = timestamp;
        this.method = method;
        this.url = url;
        this.protocol = protocol;
        this.statusCode = statusCode;
        this.responseSize = responseSize;
        this.referrer = referrer;
        this.userAgent = userAgent;

        this.attackType = type;
    }
}



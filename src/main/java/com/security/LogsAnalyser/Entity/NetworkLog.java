package com.security.LogsAnalyser.Entity;


import com.security.LogsAnalyser.Enum.NetworkAttackType;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "networkLog")
@Data
@AllArgsConstructor
@NoArgsConstructor
@Builder
public class NetworkLog implements BaseLog {
    @Id
    private ObjectId objectId;
    private String date;
    private String time;
    private String device;
    private String service;
    private String message;

    private String sourceIp;
    private String destinationIp;
    private String protocol;
    private String sourcePort;
    private String destinationPort;

    private NetworkAttackType attackType;

    public NetworkLog(String date, String time, String device,
                      String service, String message,
                      String sourceIp, String destinationIp,
                      String protocol, String sourcePort,
                      String destinationPort,
                      NetworkAttackType attackType) {

        this.date = date;
        this.time = time;
        this.device = device;
        this.service = service;
        this.message = message;
        this.sourceIp = sourceIp;
        this.destinationIp = destinationIp;
        this.protocol = protocol;
        this.sourcePort = sourcePort;
        this.destinationPort = destinationPort;
        this.attackType = attackType;
    }
}


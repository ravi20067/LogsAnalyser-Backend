package com.security.LogsAnalyser.Entity;


import java.lang.String;
import java.util.ArrayList;
import java.util.List;

import com.security.LogsAnalyser.AnalyserComponent.AffectedArea;
import com.security.LogsAnalyser.AnalyserComponent.RadarItem;
import com.security.LogsAnalyser.Enum.DeviceType;
import com.security.LogsAnalyser.Enum.LevelOfAttack;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.core.mapping.Document;

@Document(collection = "DeviceResponse")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class DeviceResponse {
    private ObjectId objectId;
    private DeviceType deviceType;
    private String attackType;
    private java.lang.String detailed;
    private LevelOfAttack levelOfAttack;
    private java.lang.String incidentResponse;
    private List<AffectedArea> affectedAreas = new ArrayList<>();
    private List<RadarItem> radarData = new ArrayList<>();

    public DeviceResponse(DeviceType deviceType, String string, java.lang.String detailed, LevelOfAttack levelOfAttack, java.lang.String incidentResponse) {
        this.deviceType = deviceType;
        this.attackType = string;
        this.detailed = detailed;
        this.levelOfAttack = levelOfAttack;
        this.incidentResponse = incidentResponse;
    }
}

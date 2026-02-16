package com.security.LogsAnalyser.Entity;

import com.security.LogsAnalyser.AnalyserComponent.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.bson.types.ObjectId;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.util.ArrayList;
import java.util.List;

@Document(collection = "AnalysisResponse")
@Data
@Builder
@AllArgsConstructor
@NoArgsConstructor
public class AnalysisResponse {

    @Id
    private ObjectId objectId;
    private String attackName;
    private double riskScore;
    private String riskLevel;
    private List<String> mitre = new ArrayList<>();

    private List<KillChainStage> killChainStages = new ArrayList<>();
    private List<AffectedArea> affectedAreas = new ArrayList<>();//
    private List<RadarItem> radarData = new ArrayList<>();//
    private List<TimelineItem> timelineData = new ArrayList<>();
    private List<RiskItem> riskPie = new ArrayList<>();
    private List<Indicator> indicators = new ArrayList<>();

    private List<String> incidentResponse = new ArrayList<>();
    private String sourcefileId;
    private String reportfileId;
    private String email;
}

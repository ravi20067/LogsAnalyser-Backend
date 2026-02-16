package com.security.LogsAnalyser.Model;

import com.security.LogsAnalyser.Entity.AnalysisResponse;
import com.security.LogsAnalyser.Entity.BaseLog;
import com.security.LogsAnalyser.Enum.DeviceType;
import com.security.LogsAnalyser.AnalyserComponent.*;
import com.security.LogsAnalyser.Entity.*;
import com.security.LogsAnalyser.Enum.*;
import com.security.LogsAnalyser.Repository.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.lang.String;
import java.util.*;
import java.util.stream.Collectors;

import java.util.List;
import java.util.function.Function;

import static com.security.LogsAnalyser.Enum.LevelOfAttack.CRITICAL;
import static com.security.LogsAnalyser.Enum.LevelOfAttack.MEDIUM;

@Service
public class AnalyzeLogs {

//    @Autowired
//    private DeviceResponseRepo deviceResponseRepo;
//
//    private final double SCORE_CRITICAL = 98;
//    private final String LABEL_CRITICAL = "CRITICAL";
//    private final double SCORE_HIGH = 85;
//    private final String LABEL_HIGH = "HIGH";
//    private final double SCORE_MEDIUM = 72;
//    private final String LABEL_MEDIUM = "MEDIUM";
//    private final double SCORE_LOW = 50;
//    private final String LABEL_LOW = "LOW";
//    private final String TYPE = "Message";
//
//    public AnalysisResponse networkLogsAnalyzer(List<NetworkLog> networkLogs) {
//        Map<NetworkAttackType, Integer> map = new HashMap<>();
//        for (NetworkLog ng : networkLogs) {
//            if (ng != null) {
//                List<NetworkLog> ngs = networkLogRepo.findByMessage(ng.getMessage());
//                if (!ngs.isEmpty()) {
//                    NetworkAttackType attackType = ngs.getFirst().getAttackType();
//
//                    ng.setAttackType(attackType);
//                    map.put(attackType, map.getOrDefault(attackType, 0) + 1);
//                }
//            }
//        }
//        String attackName;
//        NetworkAttackType highestnetworkattacktype = getHighestFrequencyKey(map);
//        DeviceResponse drForHighestnetworkattacktype = deviceResponseRepo.findByDeviceTypeAndAttackType(DeviceType.NETWORKING, highestnetworkattacktype.name()).orElseThrow();
//        attackName = formatEnumString(drForHighestnetworkattacktype.getAttackType());
//
//        double riskscore = SCORE_LOW;
//        String riskLebel = LABEL_LOW;
//        List<KillChainStage> killChainStages = new ArrayList<>();
//        List<TimelineItem> timelineDatas = new ArrayList<>();
//        List<Indicator> indicators = new ArrayList<>();
//        List<AffectedArea> affectedAreas = new ArrayList<>();//
//        List<RadarItem> radarData = new ArrayList<>();//
//        List<String> incidentResponse = new ArrayList<>();
//        List<String> mitre = new ArrayList<>();
//        List<RiskItem> riskPie = new ArrayList<>();
//        Map<LevelOfAttack, Integer> riskPiework = new HashMap<>();
//
//
//        for (Map.Entry<NetworkAttackType, Integer> entry : map.entrySet()) {
//
//            NetworkAttackType attackType = entry.getKey();
//            mitre.add(formatEnumString(attackType.name()));
//            DeviceResponse deviceResponse = deviceResponseRepo.findByDeviceTypeAndAttackType(DeviceType.NETWORKING, attackType.name()).orElseThrow();
//            LevelOfAttack levelOfAttack = deviceResponse.getLevelOfAttack();
//            riskPiework.put(levelOfAttack, riskPiework.getOrDefault(levelOfAttack, 0) + 1);
//            if (levelOfAttack == CRITICAL && !riskLebel.equals(LABEL_CRITICAL)) {
//                riskLebel = LABEL_CRITICAL;
//                riskscore = SCORE_CRITICAL;
//            } else if (levelOfAttack == LevelOfAttack.HIGH && !riskLebel.equals(LABEL_HIGH)) {
//                riskLebel = LABEL_HIGH;
//                riskscore = SCORE_HIGH;
//            } else if (levelOfAttack == MEDIUM && !riskLebel.equals(LABEL_MEDIUM)) {
//                riskLebel = LABEL_MEDIUM;
//                riskscore = SCORE_MEDIUM;
//            }
//            KillChainStage killChainStage = KillChainStage.builder()
//                    .stage(makeStage(levelOfAttack))
//                    .desc(deviceResponse.getDetailed())
//                    .status(
//                            ((levelOfAttack == CRITICAL)
//                                    || (levelOfAttack == LevelOfAttack.HIGH))
//                                    ? KillChainStatus.CRITICAL
//                                    : KillChainStatus.DETECTED
//                    )
//                    .build();
//            boolean alreadyExists = killChainStages.stream()
//                    .anyMatch(k -> k.getDesc()
//                            .equals(killChainStage.getDesc()));
//            if (!alreadyExists) {
//                killChainStages.add(killChainStage);
//            }
//            String time = "";
//
//            NetworkLog ng = networkLogs.stream()
//                    .filter(log ->
//                            log.getAttackType().name().equals(deviceResponse.getAttackType())
//                    )
//                    .findFirst()
//                    .orElseThrow();
//
//            if (ng != null) {
//                time = ng.getTime();
//            }
//            TimelineItem timelineItem = TimelineItem.builder()
//                    .time(time)
//                    .events(entry.getValue())
//                    .build();
//
//            timelineDatas.add(timelineItem);
//            String value = ng.getMessage();
//            SeverityLevel severity = makeSeverityLevel(levelOfAttack);
//
//            Indicator indicator = Indicator.builder()
//                    .type(TYPE)
//                    .value(value)
//                    .severity(severity)
//                    .build();
//            indicators.add(indicator);
//            affectedAreas.add(deviceResponse.getAffectedAreas().stream().findFirst().orElseThrow());
//            radarData.add(deviceResponse.getRadarData().stream().findFirst().orElseThrow());
//            incidentResponse.add(deviceResponse.getIncidentResponse());
//        }
//        for (Map.Entry<LevelOfAttack, Integer> entry : riskPiework.entrySet()) {
//            RiskItem rs = RiskItem.builder()
//                    .name(formatEnumString(entry.getKey().name()))
//                    .value(entry.getValue())
//                    .color(getcolor(entry.getKey()))
//                    .build();
//            riskPie.add(rs);
//        }
//        return AnalysisResponse.builder()
//                .attackName(attackName)
//                .riskScore(riskscore)
//                .riskLevel(riskLebel)
//                .mitre(mitre)
//                .incidentResponse(incidentResponse)
//                .killChainStages(killChainStages)
//                .affectedAreas(affectedAreas)
//                .radarData(radarData)
//                .timelineData(timelineDatas)
//                .riskPie(riskPie)
//                .indicators(indicators)
//                .build();
//    }
//
//    public <T extends BaseLog> AnalysisResponse analyzeLogs(List<T> logs, DeviceType deviceType, Function<T, String> keyExtractor, Function<T, String> timeExtractor) {
//
//        // ===============================
//        // STEP 1: Validate Input
//        // ===============================
//        if (logs == null || logs.isEmpty()) {
//            throw new RuntimeException("Logs cannot be empty");
//        }
//
//        // ===============================
//        // STEP 2: Fetch Pattern Rules
//        // ===============================
//        List<DeviceResponse> allResponses = deviceResponseRepo.findByDeviceType(deviceType);
//
//        Map<String, DeviceResponse> responseMap = allResponses.stream().collect(Collectors.toMap(DeviceResponse::getAttackType, dr -> dr, (a, b) -> a));
//
//        // ===============================
//        // STEP 3: Classification Maps
//        // ===============================
//        Map<String, Integer> attackFrequencyMap = new HashMap<>();
//        Map<String, T> firstOccurrenceMap = new HashMap<>();
//
//        // ===============================
//        // STEP 4: Classify Logs
//        // ===============================
//        for (T log : logs) {
//
//            if (log == null) continue;
//
//            String key = keyExtractor.apply(log);
//            if (key == null) continue;
//
//            DeviceResponse matched = responseMap.get(key);  // exact match
//
//            if (matched == null) continue;
//
//            attackFrequencyMap.merge(key, 1, Integer::sum);
//            firstOccurrenceMap.putIfAbsent(key, log);
//        }
//
//        if (attackFrequencyMap.isEmpty()) {
//            throw new RuntimeException("No attack patterns detected");
//        }
//
//        // ===============================
//        // STEP 5: Prepare Analysis Containers
//        // ===============================
//        double riskScore = SCORE_LOW;
//        String riskLabel = LABEL_LOW;
//
//        String highestAttackKey = null;
//        LevelOfAttack highestLevel = LevelOfAttack.LOW;
//
//        List<KillChainStage> killChainStages = new ArrayList<>();
//        List<TimelineItem> timelineDatas = new ArrayList<>();
//        List<Indicator> indicators = new ArrayList<>();
//        List<AffectedArea> affectedAreas = new ArrayList<>();
//        List<RadarItem> radarData = new ArrayList<>();
//        List<RiskItem> riskPie = new ArrayList<>();
//
//        Set<String> incidentResponseSet = new LinkedHashSet<>();
//        Set<String> mitreSet = new LinkedHashSet<>();
//        Set<Stage> addedStages = new HashSet<>();
//
//        Map<LevelOfAttack, Integer> riskPieMap = new EnumMap<>(LevelOfAttack.class);
//
//        for (LevelOfAttack level : LevelOfAttack.values()) {
//            riskPieMap.put(level, 0);
//        }
//
//        // ===============================
//        // STEP 6: Build Analysis
//        // ===============================
//        for (Map.Entry<String, Integer> entry : attackFrequencyMap.entrySet()) {
//
//            String attackKey = entry.getKey();
//            int frequency = entry.getValue();
//
//            DeviceResponse deviceResponse = responseMap.get(attackKey);
//            if (deviceResponse == null) continue;
//
//            LevelOfAttack level = deviceResponse.getLevelOfAttack();
//
//            // Risk Aggregation
//            riskPieMap.merge(level, frequency, Integer::sum);
//            mitreSet.add(formatEnumString(attackKey));
//
//            // Determine Highest Attack
//            if (highestAttackKey == null || severityRank(level) > severityRank(highestLevel) || (severityRank(level) == severityRank(highestLevel) && frequency > attackFrequencyMap.get(highestAttackKey))) {
//
//                highestLevel = level;
//                highestAttackKey = attackKey;
//            }
//
//            // Kill Chain
//            Stage stage = makeStage(level);
//            if (!addedStages.contains(stage)) {
//                killChainStages.add(KillChainStage.builder().stage(stage).desc(deviceResponse.getDetailed()).status((level == LevelOfAttack.CRITICAL || level == LevelOfAttack.HIGH) ? KillChainStatus.CRITICAL : KillChainStatus.DETECTED).build());
//                addedStages.add(stage);
//            }
//
//            // Timeline + Indicator
//            T firstLog = firstOccurrenceMap.get(attackKey);
//
//            if (firstLog != null) {
//
//                timelineDatas.add(TimelineItem.builder().time(timeExtractor.apply(firstLog)).events(frequency).build());
//
//                indicators.add(Indicator.builder().type(deviceType.name()).value(keyExtractor.apply(firstLog)).severity(makeSeverityLevel(level)).build());
//            }
//
//            if (deviceResponse.getAffectedAreas() != null) affectedAreas.addAll(deviceResponse.getAffectedAreas());
//
//            if (deviceResponse.getRadarData() != null) radarData.addAll(deviceResponse.getRadarData());
//
//            if (deviceResponse.getIncidentResponse() != null)
//                incidentResponseSet.add(deviceResponse.getIncidentResponse());
//        }
//
//        // ===============================
//        // STEP 7: Final Risk Score
//        // ===============================
//        riskLabel = highestLevel.name();
//        riskScore = switch (highestLevel) {
//            case CRITICAL -> SCORE_CRITICAL;
//            case HIGH -> SCORE_HIGH;
//            case MEDIUM -> SCORE_MEDIUM;
//            default -> SCORE_LOW;
//        };
//
//        // ===============================
//        // STEP 8: Sort Timeline
//        // ===============================
//        timelineDatas.sort(Comparator.comparing(TimelineItem::getTime));
//
//        // ===============================
//        // STEP 9: Build Risk Pie
//        // ===============================
//        for (Map.Entry<LevelOfAttack, Integer> entry : riskPieMap.entrySet()) {
//
//            if (entry.getValue() == 0) continue;
//
//            riskPie.add(RiskItem.builder().name(formatEnumString(entry.getKey().name())).value(entry.getValue()).color(getcolor(entry.getKey())).build());
//        }
//
//        // ===============================
//        // STEP 10: Build Final Response
//        // ===============================
//        String attackName = highestAttackKey != null ? formatEnumString(highestAttackKey) : "Unknown Attack";
//
//        return AnalysisResponse.builder().attackName(attackName).riskScore(riskScore).riskLevel(riskLabel).mitre(new ArrayList<>(mitreSet)).incidentResponse(new ArrayList<>(incidentResponseSet)).killChainStages(killChainStages).affectedAreas(affectedAreas).radarData(radarData).timelineData(timelineDatas).riskPie(riskPie).indicators(indicators).build();
//    }
//    private int severityRank(LevelOfAttack level) {
//        return switch (level) {
//            case LOW -> 1;
//            case MEDIUM -> 2;
//            case HIGH -> 3;
//            case CRITICAL -> 4;
//        };
//    }
//    private Stage makeStage(LevelOfAttack level) {
//        return switch (level) {
//            case CRITICAL -> Stage.Post_Exploitation_Maintaining_Access_Objectives;
//            case HIGH -> Stage.Exploitation_Gaining_Access;
//            case MEDIUM -> Stage.Scanning_Vulnerability_Assessment;
//            case LOW -> Stage.Reconnaissance_Information_Gathering;
//        };
//    }
//    private SeverityLevel makeSeverityLevel(LevelOfAttack levelOfAttack) {
//        return switch (levelOfAttack) {
//            case CRITICAL -> SeverityLevel.CRITICAL;
//            case HIGH -> SeverityLevel.HIGH;
//            case MEDIUM -> SeverityLevel.MEDIUM;
//            case LOW -> SeverityLevel.LOW;
//        };
//    }
//    private String getcolor(LevelOfAttack level) {
//        return switch (level) {
//            case CRITICAL -> "#dc2626"; // red
//            case HIGH -> "#f97316";     // orange
//            case MEDIUM -> "#eab308";   // yellow
//            case LOW -> "#22c55e";      // green
//        };
//    }
//    private String formatEnumString(String value) {
//
//        if (value == null || value.isBlank()) return "";
//
//        return Arrays.stream(value.split("_"))
//                .map(word -> word.substring(0, 1).toUpperCase() +
//                        word.substring(1).toLowerCase())
//                .collect(Collectors.joining(" "));
//    }
//
//
//
//
//

}

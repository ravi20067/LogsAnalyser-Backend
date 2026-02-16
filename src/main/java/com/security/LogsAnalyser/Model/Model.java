package com.security.LogsAnalyser.Model;

import com.security.LogsAnalyser.AnalyserComponent.*;
import com.security.LogsAnalyser.Entity.*;
import com.security.LogsAnalyser.Enum.*;
import com.security.LogsAnalyser.Parser.*;
import com.security.LogsAnalyser.Repository.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.lang.String;
import java.util.*;
import java.util.stream.Collectors;

import static com.security.LogsAnalyser.Enum.LevelOfAttack.*;

@Service
public class Model {
    @Autowired
    private LogFileReader logFileReader;
    @Autowired
    private DeviceResponseRepo deviceResponseRepo;


    @Autowired
    private AndroidLogParser androidLogParser;
    @Autowired
    private AndroidLogRepo androidLogRepo;
    @Autowired
    private IOSLogRepo iosLogRepo;
    @Autowired
    private IOSLogParser iosLogParser;
    @Autowired
    private LinuxLogRepo linuxLogRepo;
    @Autowired
    private LinuxLogParser linuxLogParser;
    @Autowired
    private WebLogRepo webLogRepo;
    @Autowired
    private WebLogParser webLogParser;
    @Autowired
    private NetworkLogRepo networkLogRepo;
    @Autowired
    private NetworkLogParser networkLogParser;

    @Autowired
    private AnalysisResponseRepo analysisResponseRepo;

    private final double SCORE_CRITICAL = 98;
    private final String LABEL_CRITICAL = "CRITICAL";
    private final double SCORE_HIGH = 85;
    private final String LABEL_HIGH = "HIGH";
    private final double SCORE_MEDIUM = 72;
    private final String LABEL_MEDIUM = "MEDIUM";
    private final double SCORE_LOW = 50;
    private final String LABEL_LOW = "LOW";
    private final String TYPE = "Message";


    public AnalysisResponse analyzeAndSave(MultipartFile file, String fileId, DeviceType deviceType, String email) throws Exception {
        List<String> lines = logFileReader.readLogFile(file);
        List<IOSLog> iosLogs;
        List<AndroidLog> androidLogs;
        List<LinuxLog> linuxLogs;
        List<NetworkLog> networkLogs;
        List<WebLog> webLogs;
        AnalysisResponse analysisResponse;

        switch (deviceType) {

            case IOS -> {
                iosLogs = iosLogParser.parse(lines, IOSAttackType.UNKNOWN);
                analysisResponse = iosLogsAnalyzerOptimized(iosLogs);
            }

            case ANDROID -> {
                androidLogs = androidLogParser.parse(lines, AndroidAttackType.UNKNOWN);
                analysisResponse = androidLogsAnalyzerOptimized(androidLogs);
            }

            case LINUX -> {
                linuxLogs = linuxLogParser.parse(lines, LinuxAttackType.UNKNOWN);
                analysisResponse = linuxLogsAnalyzerOptimized(linuxLogs);
            }

            case WEB_SERVER -> {
                webLogs = webLogParser.parse(lines, WebAttackType.UNKNOWN);
                analysisResponse = weblogLogsAnalyzerOptimized(webLogs);
            }

            case NETWORKING -> {
                networkLogs = networkLogParser.parse(lines, NetworkAttackType.UNKNOWN);
                analysisResponse = networkLogsAnalyzerOptimized(networkLogs);
            }

            default -> throw new IllegalArgumentException("Unsupported Device Type: " + deviceType);
        }
        analysisResponse.setEmail(email);
        analysisResponse.setSourcefileId(fileId);
        analysisResponseRepo.save(analysisResponse);
        return analysisResponse;
    }


    public AnalysisResponse networkLogsAnalyzerOptimized(List<NetworkLog> networkLogs) {

        if (networkLogs == null || networkLogs.isEmpty()) {
            throw new RuntimeException("Network logs cannot be empty");
        }

        Map<NetworkAttackType, Integer> attackFrequencyMap =
                new EnumMap<>(NetworkAttackType.class);

        Map<NetworkAttackType, NetworkLog> firstOccurrenceMap =
                new EnumMap<>(NetworkAttackType.class);

        Map<String, NetworkLog> messageAttackMap =
                networkLogRepo.findAll().stream()
                        .filter(l -> l.getMessage() != null)
                        .collect(Collectors.toMap(
                                NetworkLog::getMessage,
                                l -> l,
                                (a, b) -> a
                        ));

        // STEP 1: Classification
        for (NetworkLog log : networkLogs) {

            if (log == null || log.getMessage() == null) continue;

            NetworkLog matched = messageAttackMap.get(log.getMessage());
            if (matched == null || matched.getAttackType() == null) continue;

            NetworkAttackType attackType = matched.getAttackType();
            log.setAttackType(attackType);

            attackFrequencyMap.merge(attackType, 1, Integer::sum);
            firstOccurrenceMap.putIfAbsent(attackType, log);
        }

        if (attackFrequencyMap.isEmpty()) {
            throw new RuntimeException("No attack patterns detected");
        }

        List<DeviceResponse> allResponses =
                deviceResponseRepo.findByDeviceType(DeviceType.NETWORKING);

        Map<String, DeviceResponse> responseMap =
                allResponses.stream()
                        .collect(Collectors.toMap(
                                DeviceResponse::getAttackType,
                                dr -> dr,
                                (a, b) -> a
                        ));

        double riskScore = SCORE_LOW;
        String riskLabel = LABEL_LOW;

        NetworkAttackType highestAttack = null;
        LevelOfAttack highestLevel = LevelOfAttack.LOW;

        List<KillChainStage> killChainStages = new ArrayList<>();
        List<TimelineItem> timelineDatas = new ArrayList<>();
        List<Indicator> indicators = new ArrayList<>();
        List<AffectedArea> affectedAreas = new ArrayList<>();
        List<RadarItem> radarData = new ArrayList<>();
        List<RiskItem> riskPie = new ArrayList<>();

        Set<String> incidentResponseSet = new LinkedHashSet<>();
        Set<String> mitreSet = new LinkedHashSet<>();
        Set<Stage> addedStages = new HashSet<>();   // ✅ FIXED HERE

        Map<LevelOfAttack, Integer> riskPieMap =
                new EnumMap<>(LevelOfAttack.class);

        for (LevelOfAttack level : LevelOfAttack.values()) {
            riskPieMap.put(level, 0);
        }

        // STEP 2: Build Analysis
        for (Map.Entry<NetworkAttackType, Integer> entry : attackFrequencyMap.entrySet()) {

            NetworkAttackType attackType = entry.getKey();
            int frequency = entry.getValue();

            DeviceResponse deviceResponse =
                    responseMap.get(attackType.name());
            if (deviceResponse == null) continue;

            LevelOfAttack level = deviceResponse.getLevelOfAttack();

            // Aggregate risk
            riskPieMap.merge(level, frequency, Integer::sum);

            mitreSet.add(formatEnumString(attackType.name()));

            // Determine highest severity attack
            if (highestAttack == null ||
                    severityRank(level) > severityRank(highestLevel) ||
                    (severityRank(level) == severityRank(highestLevel)
                            && frequency > attackFrequencyMap.get(highestAttack))) {

                highestLevel = level;
                highestAttack = attackType;
            }


            // ===== FIXED STAGE LOGIC =====
            Stage stage = makeStage(level);

            if (!addedStages.contains(stage)) {

                killChainStages.add(
                        KillChainStage.builder()
                                .stage(stage)   // ✅ Correct type
                                .desc(deviceResponse.getDetailed())
                                .status(
                                        (level == LevelOfAttack.CRITICAL ||
                                                level == LevelOfAttack.HIGH)
                                                ? KillChainStatus.CRITICAL
                                                : KillChainStatus.DETECTED
                                )
                                .build()
                );

                addedStages.add(stage);  // ✅ Correct type
            }
            // ==============================

            NetworkLog firstLog = firstOccurrenceMap.get(attackType);

            if (firstLog != null) {

                timelineDatas.add(
                        TimelineItem.builder()
                                .time(firstLog.getTime())
                                .events(frequency)
                                .build()
                );

                indicators.add(
                        Indicator.builder()
                                .type(TYPE)
                                .value(firstLog.getMessage())
                                .severity(makeSeverityLevel(level))
                                .build()
                );
            }

            if (deviceResponse.getAffectedAreas() != null)
                affectedAreas.addAll(deviceResponse.getAffectedAreas());

            if (deviceResponse.getRadarData() != null)
                radarData.addAll(deviceResponse.getRadarData());

            if (deviceResponse.getIncidentResponse() != null)
                incidentResponseSet.add(deviceResponse.getIncidentResponse());
        }

        // Final Risk Score
        riskLabel = highestLevel.name();
        riskScore = switch (highestLevel) {
            case CRITICAL -> SCORE_CRITICAL;
            case HIGH -> SCORE_HIGH;
            case MEDIUM -> SCORE_MEDIUM;
            default -> SCORE_LOW;
        };

        // Sort timeline
        timelineDatas.sort(Comparator.comparing(TimelineItem::getTime));

        // Build Risk Pie
        for (Map.Entry<LevelOfAttack, Integer> entry : riskPieMap.entrySet()) {

            if (entry.getValue() == 0) continue;

            riskPie.add(
                    RiskItem.builder()
                            .name(formatEnumString(entry.getKey().name()))
                            .value(entry.getValue())
                            .color(getcolor(entry.getKey()))
                            .build()
            );
        }

        String attackName = highestAttack != null
                ? formatEnumString(highestAttack.name())
                : "Unknown Attack";

        return AnalysisResponse.builder()
                .attackName(attackName)
                .riskScore(riskScore)
                .riskLevel(riskLabel)
                .mitre(new ArrayList<>(mitreSet))
                .incidentResponse(new ArrayList<>(incidentResponseSet))
                .killChainStages(killChainStages)
                .affectedAreas(affectedAreas)
                .radarData(radarData)
                .timelineData(timelineDatas)
                .riskPie(riskPie)
                .indicators(indicators)
                .build();
    }

    public AnalysisResponse linuxLogsAnalyzerOptimized(List<LinuxLog> linuxLogs) {

        if (linuxLogs == null || linuxLogs.isEmpty()) {
            throw new RuntimeException("Linux logs cannot be empty");
        }

        Map<LinuxAttackType, Integer> attackFrequencyMap =
                new EnumMap<>(LinuxAttackType.class);

        Map<LinuxAttackType, LinuxLog> firstOccurrenceMap =
                new EnumMap<>(LinuxAttackType.class);

        // Preload attack pattern DB
        Map<String, LinuxLog> messageAttackMap =
                linuxLogRepo.findAll().stream()
                        .filter(l -> l.getMessage() != null)
                        .collect(Collectors.toMap(
                                LinuxLog::getMessage,
                                l -> l,
                                (a, b) -> a
                        ));

        // ==============================
        // STEP 1: Classification
        // ==============================

        for (LinuxLog log : linuxLogs) {

            if (log == null || log.getMessage() == null) continue;

            LinuxLog matched = messageAttackMap.get(log.getMessage());
            if (matched == null || matched.getAttackType() == null) continue;

            LinuxAttackType attackType = matched.getAttackType();
            log.setAttackType(attackType);

            attackFrequencyMap.merge(attackType, 1, Integer::sum);
            firstOccurrenceMap.putIfAbsent(attackType, log);
        }

        if (attackFrequencyMap.isEmpty()) {
            throw new RuntimeException("No Linux attack patterns detected");
        }

        List<DeviceResponse> allResponses =
                deviceResponseRepo.findByDeviceType(DeviceType.LINUX);

        Map<String, DeviceResponse> responseMap =
                allResponses.stream()
                        .collect(Collectors.toMap(
                                DeviceResponse::getAttackType,
                                dr -> dr,
                                (a, b) -> a
                        ));

        double riskScore = SCORE_LOW;
        String riskLabel = LABEL_LOW;

        LinuxAttackType highestAttack = null;
        LevelOfAttack highestLevel = LevelOfAttack.LOW;

        List<KillChainStage> killChainStages = new ArrayList<>();
        List<TimelineItem> timelineDatas = new ArrayList<>();
        List<Indicator> indicators = new ArrayList<>();
        List<AffectedArea> affectedAreas = new ArrayList<>();
        List<RadarItem> radarData = new ArrayList<>();
        List<RiskItem> riskPie = new ArrayList<>();

        Set<String> incidentResponseSet = new LinkedHashSet<>();
        Set<String> mitreSet = new LinkedHashSet<>();
        Set<Stage> addedStages = new HashSet<>();

        Map<LevelOfAttack, Integer> riskPieMap =
                new EnumMap<>(LevelOfAttack.class);

        for (LevelOfAttack level : LevelOfAttack.values()) {
            riskPieMap.put(level, 0);
        }

        // ==============================
        // STEP 2: Build Analysis
        // ==============================

        for (Map.Entry<LinuxAttackType, Integer> entry : attackFrequencyMap.entrySet()) {

            LinuxAttackType attackType = entry.getKey();
            int frequency = entry.getValue();

            DeviceResponse deviceResponse =
                    responseMap.get(attackType.name());

            if (deviceResponse == null) continue;

            LevelOfAttack level = deviceResponse.getLevelOfAttack();

            // Risk aggregation
            riskPieMap.merge(level, frequency, Integer::sum);

            mitreSet.add(formatEnumString(attackType.name()));

            // Highest severity detection
            if (highestAttack == null ||
                    severityRank(level) > severityRank(highestLevel) ||
                    (severityRank(level) == severityRank(highestLevel)
                            && frequency > attackFrequencyMap.get(highestAttack))) {

                highestLevel = level;
                highestAttack = attackType;
            }

            // Kill chain stage logic
            Stage stage = makeStage(level);

            if (!addedStages.contains(stage)) {

                killChainStages.add(
                        KillChainStage.builder()
                                .stage(stage)
                                .desc(deviceResponse.getDetailed())
                                .status(
                                        (level == LevelOfAttack.CRITICAL ||
                                                level == LevelOfAttack.HIGH)
                                                ? KillChainStatus.CRITICAL
                                                : KillChainStatus.DETECTED
                                )
                                .build()
                );

                addedStages.add(stage);
            }

            LinuxLog firstLog = firstOccurrenceMap.get(attackType);

            if (firstLog != null) {

                timelineDatas.add(
                        TimelineItem.builder()
                                .time(firstLog.getTime())
                                .events(frequency)
                                .build()
                );

                indicators.add(
                        Indicator.builder()
                                .type(TYPE)
                                .value(firstLog.getMessage())
                                .severity(makeSeverityLevel(level))
                                .build()
                );
            }

            if (deviceResponse.getAffectedAreas() != null)
                affectedAreas.addAll(deviceResponse.getAffectedAreas());

            if (deviceResponse.getRadarData() != null)
                radarData.addAll(deviceResponse.getRadarData());

            if (deviceResponse.getIncidentResponse() != null)
                incidentResponseSet.add(deviceResponse.getIncidentResponse());
        }

        // Final risk
        riskLabel = highestLevel.name();

        riskScore = switch (highestLevel) {
            case CRITICAL -> SCORE_CRITICAL;
            case HIGH -> SCORE_HIGH;
            case MEDIUM -> SCORE_MEDIUM;
            default -> SCORE_LOW;
        };

        timelineDatas.sort(Comparator.comparing(TimelineItem::getTime));

        // Risk Pie
        for (Map.Entry<LevelOfAttack, Integer> entry : riskPieMap.entrySet()) {

            if (entry.getValue() == 0) continue;

            riskPie.add(
                    RiskItem.builder()
                            .name(formatEnumString(entry.getKey().name()))
                            .value(entry.getValue())
                            .color(getcolor(entry.getKey()))
                            .build()
            );
        }

        String attackName = highestAttack != null
                ? formatEnumString(highestAttack.name())
                : "Unknown Linux Attack";

        return AnalysisResponse.builder()
                .attackName(attackName)
                .riskScore(riskScore)
                .riskLevel(riskLabel)
                .mitre(new ArrayList<>(mitreSet))
                .incidentResponse(new ArrayList<>(incidentResponseSet))
                .killChainStages(killChainStages)
                .affectedAreas(affectedAreas)
                .radarData(radarData)
                .timelineData(timelineDatas)
                .riskPie(riskPie)
                .indicators(indicators)
                .build();
    }


    public AnalysisResponse weblogLogsAnalyzerOptimized(List<WebLog> webLogs) {

        if (webLogs == null || webLogs.isEmpty()) {
            throw new RuntimeException("Web logs cannot be empty");
        }

        Map<WebAttackType, Integer> attackFrequencyMap =
                new EnumMap<>(WebAttackType.class);

        Map<WebAttackType, WebLog> firstOccurrenceMap =
                new EnumMap<>(WebAttackType.class);

        // 🔥 Match using URL instead of message
        Map<String, WebLog> urlAttackMap =
                webLogRepo.findAll().stream()
                        .filter(l -> l.getUrl() != null)
                        .collect(Collectors.toMap(
                                WebLog::getUrl,
                                l -> l,
                                (a, b) -> a
                        ));

        // ==============================
        // STEP 1: Classification
        // ==============================

        for (WebLog log : webLogs) {

            if (log == null || log.getUrl() == null) continue;

            WebLog matched = urlAttackMap.get(log.getUrl());
            if (matched == null || matched.getAttackType() == null) continue;

            WebAttackType attackType = matched.getAttackType();
            log.setAttackType(attackType);

            attackFrequencyMap.merge(attackType, 1, Integer::sum);
            firstOccurrenceMap.putIfAbsent(attackType, log);
        }

        if (attackFrequencyMap.isEmpty()) {
            throw new RuntimeException("No Web attack patterns detected");
        }

        List<DeviceResponse> allResponses =
                deviceResponseRepo.findByDeviceType(DeviceType.WEB_SERVER);

        Map<String, DeviceResponse> responseMap =
                allResponses.stream()
                        .collect(Collectors.toMap(
                                DeviceResponse::getAttackType,
                                dr -> dr,
                                (a, b) -> a
                        ));

        double riskScore = SCORE_LOW;
        String riskLabel = LABEL_LOW;

        WebAttackType highestAttack = null;
        LevelOfAttack highestLevel = LevelOfAttack.LOW;

        List<KillChainStage> killChainStages = new ArrayList<>();
        List<TimelineItem> timelineDatas = new ArrayList<>();
        List<Indicator> indicators = new ArrayList<>();
        List<AffectedArea> affectedAreas = new ArrayList<>();
        List<RadarItem> radarData = new ArrayList<>();
        List<RiskItem> riskPie = new ArrayList<>();

        Set<String> incidentResponseSet = new LinkedHashSet<>();
        Set<String> mitreSet = new LinkedHashSet<>();
        Set<Stage> addedStages = new HashSet<>();

        Map<LevelOfAttack, Integer> riskPieMap =
                new EnumMap<>(LevelOfAttack.class);

        for (LevelOfAttack level : LevelOfAttack.values()) {
            riskPieMap.put(level, 0);
        }

        // ==============================
        // STEP 2: Build Analysis
        // ==============================

        for (Map.Entry<WebAttackType, Integer> entry : attackFrequencyMap.entrySet()) {

            WebAttackType attackType = entry.getKey();
            int frequency = entry.getValue();

            DeviceResponse deviceResponse =
                    responseMap.get(attackType.name());

            if (deviceResponse == null) continue;

            LevelOfAttack level = deviceResponse.getLevelOfAttack();

            // Risk aggregation
            riskPieMap.merge(level, frequency, Integer::sum);

            mitreSet.add(formatEnumString(attackType.name()));

            // Highest severity detection
            if (highestAttack == null ||
                    severityRank(level) > severityRank(highestLevel) ||
                    (severityRank(level) == severityRank(highestLevel)
                            && frequency > attackFrequencyMap.get(highestAttack))) {

                highestLevel = level;
                highestAttack = attackType;
            }

            // Kill chain stage
            Stage stage = makeStage(level);

            if (!addedStages.contains(stage)) {

                killChainStages.add(
                        KillChainStage.builder()
                                .stage(stage)
                                .desc(deviceResponse.getDetailed())
                                .status(
                                        (level == LevelOfAttack.CRITICAL ||
                                                level == LevelOfAttack.HIGH)
                                                ? KillChainStatus.CRITICAL
                                                : KillChainStatus.DETECTED
                                )
                                .build()
                );

                addedStages.add(stage);
            }

            WebLog firstLog = firstOccurrenceMap.get(attackType);

            if (firstLog != null) {

                timelineDatas.add(
                        TimelineItem.builder()
                                .time(firstLog.getTimestamp())
                                .events(frequency)
                                .build()
                );

                // 🔥 Indicator uses URL
                indicators.add(
                        Indicator.builder()
                                .type("URL")
                                .value(firstLog.getUrl())
                                .severity(makeSeverityLevel(level))
                                .build()
                );
            }

            if (deviceResponse.getAffectedAreas() != null)
                affectedAreas.addAll(deviceResponse.getAffectedAreas());

            if (deviceResponse.getRadarData() != null)
                radarData.addAll(deviceResponse.getRadarData());

            if (deviceResponse.getIncidentResponse() != null)
                incidentResponseSet.add(deviceResponse.getIncidentResponse());
        }

        // Final Risk
        riskLabel = highestLevel.name();

        riskScore = switch (highestLevel) {
            case CRITICAL -> SCORE_CRITICAL;
            case HIGH -> SCORE_HIGH;
            case MEDIUM -> SCORE_MEDIUM;
            default -> SCORE_LOW;
        };

        timelineDatas.sort(Comparator.comparing(TimelineItem::getTime));

        // Risk Pie
        for (Map.Entry<LevelOfAttack, Integer> entry : riskPieMap.entrySet()) {

            if (entry.getValue() == 0) continue;

            riskPie.add(
                    RiskItem.builder()
                            .name(formatEnumString(entry.getKey().name()))
                            .value(entry.getValue())
                            .color(getcolor(entry.getKey()))
                            .build()
            );
        }

        String attackName = highestAttack != null
                ? formatEnumString(highestAttack.name())
                : "Unknown Web Attack";

        return AnalysisResponse.builder()
                .attackName(attackName)
                .riskScore(riskScore)
                .riskLevel(riskLabel)
                .mitre(new ArrayList<>(mitreSet))
                .incidentResponse(new ArrayList<>(incidentResponseSet))
                .killChainStages(killChainStages)
                .affectedAreas(affectedAreas)
                .radarData(radarData)
                .timelineData(timelineDatas)
                .riskPie(riskPie)
                .indicators(indicators)
                .build();
    }


    public AnalysisResponse androidLogsAnalyzerOptimized(List<AndroidLog> androidLogs) {

        if (androidLogs == null || androidLogs.isEmpty()) {
            throw new RuntimeException("Android logs cannot be empty");
        }

        Map<AndroidAttackType, Integer> attackFrequencyMap =
                new EnumMap<>(AndroidAttackType.class);

        Map<AndroidAttackType, AndroidLog> firstOccurrenceMap =
                new EnumMap<>(AndroidAttackType.class);

        // Load attack pattern DB
        Map<String, AndroidLog> messageAttackMap =
                androidLogRepo.findAll().stream()
                        .filter(l -> l.getMessage() != null)
                        .collect(Collectors.toMap(
                                AndroidLog::getMessage,
                                l -> l,
                                (a, b) -> a
                        ));

        // ==============================
        // STEP 1: Classification
        // ==============================

        for (AndroidLog log : androidLogs) {

            if (log == null || log.getMessage() == null) continue;

            AndroidLog matched = messageAttackMap.get(log.getMessage());
            if (matched == null || matched.getAttackType() == null) continue;

            AndroidAttackType attackType = matched.getAttackType();
            log.setAttackType(attackType);

            attackFrequencyMap.merge(attackType, 1, Integer::sum);
            firstOccurrenceMap.putIfAbsent(attackType, log);
        }

        if (attackFrequencyMap.isEmpty()) {
            throw new RuntimeException("No Android attack patterns detected");
        }

        List<DeviceResponse> allResponses =
                deviceResponseRepo.findByDeviceType(DeviceType.ANDROID);

        Map<String, DeviceResponse> responseMap =
                allResponses.stream()
                        .collect(Collectors.toMap(
                                DeviceResponse::getAttackType,
                                dr -> dr,
                                (a, b) -> a
                        ));

        double riskScore = SCORE_LOW;
        String riskLabel = LABEL_LOW;

        AndroidAttackType highestAttack = null;
        LevelOfAttack highestLevel = LevelOfAttack.LOW;

        List<KillChainStage> killChainStages = new ArrayList<>();
        List<TimelineItem> timelineDatas = new ArrayList<>();
        List<Indicator> indicators = new ArrayList<>();
        List<AffectedArea> affectedAreas = new ArrayList<>();
        List<RadarItem> radarData = new ArrayList<>();
        List<RiskItem> riskPie = new ArrayList<>();

        Set<String> incidentResponseSet = new LinkedHashSet<>();
        Set<String> mitreSet = new LinkedHashSet<>();
        Set<Stage> addedStages = new HashSet<>();

        Map<LevelOfAttack, Integer> riskPieMap =
                new EnumMap<>(LevelOfAttack.class);

        for (LevelOfAttack level : LevelOfAttack.values()) {
            riskPieMap.put(level, 0);
        }

        // ==============================
        // STEP 2: Build Analysis
        // ==============================

        for (Map.Entry<AndroidAttackType, Integer> entry : attackFrequencyMap.entrySet()) {

            AndroidAttackType attackType = entry.getKey();
            int frequency = entry.getValue();

            DeviceResponse deviceResponse =
                    responseMap.get(attackType.name());

            if (deviceResponse == null) continue;

            LevelOfAttack level = deviceResponse.getLevelOfAttack();

            // Risk aggregation
            riskPieMap.merge(level, frequency, Integer::sum);

            mitreSet.add(formatEnumString(attackType.name()));

            // Highest severity detection
            if (highestAttack == null ||
                    severityRank(level) > severityRank(highestLevel) ||
                    (severityRank(level) == severityRank(highestLevel)
                            && frequency > attackFrequencyMap.get(highestAttack))) {

                highestLevel = level;
                highestAttack = attackType;
            }

            // Kill chain stage
            Stage stage = makeStage(level);

            if (!addedStages.contains(stage)) {

                killChainStages.add(
                        KillChainStage.builder()
                                .stage(stage)
                                .desc(deviceResponse.getDetailed())
                                .status(
                                        (level == LevelOfAttack.CRITICAL ||
                                                level == LevelOfAttack.HIGH)
                                                ? KillChainStatus.CRITICAL
                                                : KillChainStatus.DETECTED
                                )
                                .build()
                );

                addedStages.add(stage);
            }

            AndroidLog firstLog = firstOccurrenceMap.get(attackType);

            if (firstLog != null) {

                timelineDatas.add(
                        TimelineItem.builder()
                                .time(firstLog.getTime())
                                .events(frequency)
                                .build()
                );

                indicators.add(
                        Indicator.builder()
                                .type(TYPE)
                                .value(firstLog.getMessage())
                                .severity(makeSeverityLevel(level))
                                .build()
                );
            }

            if (deviceResponse.getAffectedAreas() != null)
                affectedAreas.addAll(deviceResponse.getAffectedAreas());

            if (deviceResponse.getRadarData() != null)
                radarData.addAll(deviceResponse.getRadarData());

            if (deviceResponse.getIncidentResponse() != null)
                incidentResponseSet.add(deviceResponse.getIncidentResponse());
        }

        // Final Risk
        riskLabel = highestLevel.name();

        riskScore = switch (highestLevel) {
            case CRITICAL -> SCORE_CRITICAL;
            case HIGH -> SCORE_HIGH;
            case MEDIUM -> SCORE_MEDIUM;
            default -> SCORE_LOW;
        };

        timelineDatas.sort(Comparator.comparing(TimelineItem::getTime));

        // Risk Pie
        for (Map.Entry<LevelOfAttack, Integer> entry : riskPieMap.entrySet()) {

            if (entry.getValue() == 0) continue;

            riskPie.add(
                    RiskItem.builder()
                            .name(formatEnumString(entry.getKey().name()))
                            .value(entry.getValue())
                            .color(getcolor(entry.getKey()))
                            .build()
            );
        }

        String attackName = highestAttack != null
                ? formatEnumString(highestAttack.name())
                : "Unknown Android Attack";

        return AnalysisResponse.builder()
                .attackName(attackName)
                .riskScore(riskScore)
                .riskLevel(riskLabel)
                .mitre(new ArrayList<>(mitreSet))
                .incidentResponse(new ArrayList<>(incidentResponseSet))
                .killChainStages(killChainStages)
                .affectedAreas(affectedAreas)
                .radarData(radarData)
                .timelineData(timelineDatas)
                .riskPie(riskPie)
                .indicators(indicators)
                .build();
    }


    public AnalysisResponse iosLogsAnalyzerOptimized(List<IOSLog> iosLogs) {

        if (iosLogs == null || iosLogs.isEmpty()) {
            throw new RuntimeException("IOS logs cannot be empty");
        }

        Map<IOSAttackType, Integer> attackFrequencyMap =
                new EnumMap<>(IOSAttackType.class);

        Map<IOSAttackType, IOSLog> firstOccurrenceMap =
                new EnumMap<>(IOSAttackType.class);

        // Load attack patterns from DB
        Map<String, IOSLog> messageAttackMap =
                iosLogRepo.findAll().stream()
                        .filter(l -> l.getMessage() != null)
                        .collect(Collectors.toMap(
                                IOSLog::getMessage,
                                l -> l,
                                (a, b) -> a
                        ));

        // ==============================
        // STEP 1: Classification
        // ==============================

        for (IOSLog log : iosLogs) {

            if (log == null || log.getMessage() == null) continue;

            IOSLog matched = messageAttackMap.get(log.getMessage());
            if (matched == null || matched.getAttackType() == null) continue;

            IOSAttackType attackType = matched.getAttackType();
            log.setAttackType(attackType);

            attackFrequencyMap.merge(attackType, 1, Integer::sum);
            firstOccurrenceMap.putIfAbsent(attackType, log);
        }

        if (attackFrequencyMap.isEmpty()) {
            throw new RuntimeException("No IOS attack patterns detected");
        }

        List<DeviceResponse> allResponses =
                deviceResponseRepo.findByDeviceType(DeviceType.IOS);

        Map<String, DeviceResponse> responseMap =
                allResponses.stream()
                        .collect(Collectors.toMap(
                                DeviceResponse::getAttackType,
                                dr -> dr,
                                (a, b) -> a
                        ));

        double riskScore = SCORE_LOW;
        String riskLabel = LABEL_LOW;

        IOSAttackType highestAttack = null;
        LevelOfAttack highestLevel = LevelOfAttack.LOW;

        List<KillChainStage> killChainStages = new ArrayList<>();
        List<TimelineItem> timelineDatas = new ArrayList<>();
        List<Indicator> indicators = new ArrayList<>();
        List<AffectedArea> affectedAreas = new ArrayList<>();
        List<RadarItem> radarData = new ArrayList<>();
        List<RiskItem> riskPie = new ArrayList<>();

        Set<String> incidentResponseSet = new LinkedHashSet<>();
        Set<String> mitreSet = new LinkedHashSet<>();
        Set<Stage> addedStages = new HashSet<>();

        Map<LevelOfAttack, Integer> riskPieMap =
                new EnumMap<>(LevelOfAttack.class);

        for (LevelOfAttack level : LevelOfAttack.values()) {
            riskPieMap.put(level, 0);
        }

        // ==============================
        // STEP 2: Build Analysis
        // ==============================

        for (Map.Entry<IOSAttackType, Integer> entry : attackFrequencyMap.entrySet()) {

            IOSAttackType attackType = entry.getKey();
            int frequency = entry.getValue();

            DeviceResponse deviceResponse =
                    responseMap.get(attackType.name());

            if (deviceResponse == null) continue;

            LevelOfAttack level = deviceResponse.getLevelOfAttack();

            // Risk aggregation
            riskPieMap.merge(level, frequency, Integer::sum);

            mitreSet.add(formatEnumString(attackType.name()));

            // Highest severity detection
            if (highestAttack == null ||
                    severityRank(level) > severityRank(highestLevel) ||
                    (severityRank(level) == severityRank(highestLevel)
                            && frequency > attackFrequencyMap.get(highestAttack))) {

                highestLevel = level;
                highestAttack = attackType;
            }

            // Kill chain stage logic
            Stage stage = makeStage(level);

            if (!addedStages.contains(stage)) {

                killChainStages.add(
                        KillChainStage.builder()
                                .stage(stage)
                                .desc(deviceResponse.getDetailed())
                                .status(
                                        (level == LevelOfAttack.CRITICAL ||
                                                level == LevelOfAttack.HIGH)
                                                ? KillChainStatus.CRITICAL
                                                : KillChainStatus.DETECTED
                                )
                                .build()
                );

                addedStages.add(stage);
            }

            IOSLog firstLog = firstOccurrenceMap.get(attackType);

            if (firstLog != null) {

                timelineDatas.add(
                        TimelineItem.builder()
                                .time(firstLog.getTime())
                                .events(frequency)
                                .build()
                );

                indicators.add(
                        Indicator.builder()
                                .type(TYPE)
                                .value(firstLog.getMessage())
                                .severity(makeSeverityLevel(level))
                                .build()
                );
            }

            if (deviceResponse.getAffectedAreas() != null)
                affectedAreas.addAll(deviceResponse.getAffectedAreas());

            if (deviceResponse.getRadarData() != null)
                radarData.addAll(deviceResponse.getRadarData());

            if (deviceResponse.getIncidentResponse() != null)
                incidentResponseSet.add(deviceResponse.getIncidentResponse());
        }

        // Final Risk
        riskLabel = highestLevel.name();

        riskScore = switch (highestLevel) {
            case CRITICAL -> SCORE_CRITICAL;
            case HIGH -> SCORE_HIGH;
            case MEDIUM -> SCORE_MEDIUM;
            default -> SCORE_LOW;
        };

        timelineDatas.sort(Comparator.comparing(TimelineItem::getTime));

        // Risk Pie
        for (Map.Entry<LevelOfAttack, Integer> entry : riskPieMap.entrySet()) {

            if (entry.getValue() == 0) continue;

            riskPie.add(
                    RiskItem.builder()
                            .name(formatEnumString(entry.getKey().name()))
                            .value(entry.getValue())
                            .color(getcolor(entry.getKey()))
                            .build()
            );
        }

        String attackName = highestAttack != null
                ? formatEnumString(highestAttack.name())
                : "Unknown IOS Attack";

        return AnalysisResponse.builder()
                .attackName(attackName)
                .riskScore(riskScore)
                .riskLevel(riskLabel)
                .mitre(new ArrayList<>(mitreSet))
                .incidentResponse(new ArrayList<>(incidentResponseSet))
                .killChainStages(killChainStages)
                .affectedAreas(affectedAreas)
                .radarData(radarData)
                .timelineData(timelineDatas)
                .riskPie(riskPie)
                .indicators(indicators)
                .build();
    }



    public String formatEnumString(String input) {

        if (input == null || input.isBlank()) {
            return input;
        }

        String lowerCase = input.toLowerCase().replace("_", " ");

        String[] words = lowerCase.split(" ");

        StringBuilder result = new StringBuilder();

        for (String word : words) {
            result.append(Character.toUpperCase(word.charAt(0)))
                    .append(word.substring(1))
                    .append(" ");
        }

        return result.toString().trim();
    }

    private int severityRank(LevelOfAttack level) {
        return switch (level) {
            case LOW -> 1;
            case MEDIUM -> 2;
            case HIGH -> 3;
            case CRITICAL -> 4;
        };
    }


    private String getcolor(LevelOfAttack key) {
        return switch (key) {
            case CRITICAL -> "#ef4444";
            case HIGH -> "#f97316";
            case MEDIUM -> "#eab308";
            case LOW -> "#22c55e";
        };
    }


    private Stage makeStage(LevelOfAttack levelOfAttack) {
        return switch (levelOfAttack) {
            case CRITICAL -> Stage.Post_Exploitation_Maintaining_Access_Objectives;
            case HIGH -> Stage.Exploitation_Gaining_Access;
            case MEDIUM -> Stage.Scanning_Vulnerability_Assessment;
            case LOW -> Stage.Reconnaissance_Information_Gathering;
        };
    }

    private SeverityLevel makeSeverityLevel(LevelOfAttack levelOfAttack) {
        return switch (levelOfAttack) {
            case CRITICAL -> SeverityLevel.CRITICAL;
            case HIGH -> SeverityLevel.HIGH;
            case MEDIUM -> SeverityLevel.MEDIUM;
            case LOW -> SeverityLevel.LOW;
        };
    }
}
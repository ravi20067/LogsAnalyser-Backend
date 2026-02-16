package com.security.LogsAnalyser.Parser;


import com.security.LogsAnalyser.Entity.IOSLog;
import com.security.LogsAnalyser.Enum.IOSAttackType;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class IOSLogParser {

    private final Pattern PATTERN = Pattern.compile(
            "^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\\s+" +
                    "(\\d{1,2})\\s+" +
                    "(\\d{2}:\\d{2}:\\d{2})\\s+" +
                    "([\\w.-]+)\\s+" +
                    "([\\w.$/-]+)\\[(\\d+)]\\s+" +
                    "<(Notice|Info|Warning|Error)>:\\s+" +
                    "(.+)$"
    );

    public List<IOSLog> parse(List<String> lines,
                                     IOSAttackType attackType) {

        List<IOSLog> logs = new ArrayList<>();

        for (String line : lines) {

            Matcher matcher = PATTERN.matcher(line);

            // Use matches() for full validation
            if (matcher.matches()) {

                String month = matcher.group(1);
                int day = Integer.parseInt(matcher.group(2));
                String time = matcher.group(3);
                String device = matcher.group(4);
                String process = matcher.group(5);
                int pid = Integer.parseInt(matcher.group(6));
                String level = matcher.group(7);
                String message = matcher.group(8);

                IOSLog log = new IOSLog(
                        month,
                        day,
                        time,
                        device,
                        process,
                        pid,
                        level,
                        message,
                        attackType
                );

                logs.add(log);
            }
        }

        return logs;
    }
}

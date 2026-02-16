package com.security.LogsAnalyser.Parser;


import com.security.LogsAnalyser.Entity.AndroidLog;
import com.security.LogsAnalyser.Enum.AndroidAttackType;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class AndroidLogParser {

    private final Pattern PATTERN = Pattern.compile(
            "^(\\d{2}-\\d{2})\\s+" +
                    "(\\d{2}:\\d{2}:\\d{2}\\.\\d{3})\\s+" +
                    "(\\d+)\\s+" +
                    "(\\d+)\\s+" +
                    "([VDIWEF])\\s+" +
                    "([\\w.$/-]+):\\s+" +
                    "(.+)$"
    );

    public List<AndroidLog> parse(List<String> lines,
                                         AndroidAttackType attackType) {

        List<AndroidLog> logs = new ArrayList<>();

        for (String line : lines) {

            Matcher matcher = PATTERN.matcher(line);

            // use matches() since we expect full line match
            if (matcher.matches()) {

                String date = matcher.group(1);
                String time = matcher.group(2);
                int pid = Integer.parseInt(matcher.group(3));
                int tid = Integer.parseInt(matcher.group(4));
                String level = matcher.group(5);
                String tag = matcher.group(6);
                String message = matcher.group(7);

                AndroidLog log = new AndroidLog(
                        date,
                        level,
                        pid,
                        time,
                        tid,
                        tag,
                        message,
                        attackType
                );

                logs.add(log);
            }
        }

        return logs;
    }
}

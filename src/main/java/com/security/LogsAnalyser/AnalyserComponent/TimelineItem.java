package com.security.LogsAnalyser.AnalyserComponent;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
public class TimelineItem {
    private String time;
    private int events;
}

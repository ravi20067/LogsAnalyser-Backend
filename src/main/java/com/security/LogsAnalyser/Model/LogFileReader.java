package com.security.LogsAnalyser.Model;

import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

@Service
public class LogFileReader {

    public List<String> readLogFile(MultipartFile file) throws IOException {

        List<String> lines = new ArrayList<>();

        // Optional validation
        if (file == null || file.isEmpty()) {
            throw new IllegalArgumentException("File is empty");
        }

        if (!file.getOriginalFilename().endsWith(".log")) {
            throw new IllegalArgumentException("Only .log files are allowed");
        }

        BufferedReader reader = new BufferedReader(
                new InputStreamReader(file.getInputStream())
        );

        String line;
        while ((line = reader.readLine()) != null) {
            lines.add(line);
        }

        reader.close();

        return lines;
    }
}


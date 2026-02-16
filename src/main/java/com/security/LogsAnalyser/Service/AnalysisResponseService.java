package com.security.LogsAnalyser.Service;

import com.security.LogsAnalyser.Entity.AnalysisResponse;
import com.security.LogsAnalyser.Entity.WebLog;
import com.security.LogsAnalyser.Model.Model;
import com.security.LogsAnalyser.Repository.AnalysisResponseRepo;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

@Service
public class AnalysisResponseService {
    @Autowired
    private AnalysisResponseRepo analysisResponseRepo;

    @Autowired
    private Model model;

    public AnalysisResponse find(String username, String fileid) {
        if ("notselected".equals(fileid)){
            return analysisResponseRepo.findByEmail(username).getFirst();
        }
        return analysisResponseRepo.findByEmailAndSourcefileId(username,fileid).orElseThrow();
    }

    public AnalysisResponse getAnalysis(WebLog webLog) {
        List<WebLog> webLogs = new ArrayList<>();
        webLogs.add(webLog);
        return model.weblogLogsAnalyzerOptimized(webLogs);
    }
}

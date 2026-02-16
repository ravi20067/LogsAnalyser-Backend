package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.AnalysisResponse;
import com.security.LogsAnalyser.Entity.DeviceResponse;
import com.security.LogsAnalyser.Enum.DeviceType;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;
import java.util.Optional;

public interface AnalysisResponseRepo extends MongoRepository<AnalysisResponse, ObjectId> {
    Optional<AnalysisResponse>
    findByEmailAndSourcefileId(String email,String sourcefileId);
    List<AnalysisResponse>
    findByEmail(String email);
}

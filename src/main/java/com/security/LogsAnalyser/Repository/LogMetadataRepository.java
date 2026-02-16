package com.security.LogsAnalyser.Repository;


import com.security.LogsAnalyser.Entity.LogMetadata;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface LogMetadataRepository extends MongoRepository<LogMetadata, String> {

    List<LogMetadata> findByUploadedBy(String email);

}

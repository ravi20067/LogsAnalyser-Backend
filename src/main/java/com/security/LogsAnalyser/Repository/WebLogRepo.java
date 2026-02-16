package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.User;
import com.security.LogsAnalyser.Entity.WebLog;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface WebLogRepo extends MongoRepository<WebLog, ObjectId> {
    boolean existsByIp(String ip);
    boolean existsByTimestamp(String timestamp);
    boolean existsByMethod(String method);
    boolean existsByUrl(String url);
    boolean existsByProtocol(String protocol);
    boolean existsByStatusCode(int statusCode);
    boolean existsByResponseSize(int responseSize);
    boolean existsByReferrer(String referrer);
    boolean existsByUserAgent(String userAgent);

    // FIND
    List<WebLog> findByIp(String ip);
    List<WebLog> findByTimestamp(String timestamp);
    List<WebLog> findByMethod(String method);
    List<WebLog> findByUrl(String url);
    List<WebLog> findByProtocol(String protocol);
    List<WebLog> findByStatusCode(int statusCode);
    List<WebLog> findByResponseSize(int responseSize);
    List<WebLog> findByReferrer(String referrer);
    List<WebLog> findByUserAgent(String userAgent);
}

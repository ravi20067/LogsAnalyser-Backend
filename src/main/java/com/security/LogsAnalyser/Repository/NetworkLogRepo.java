package com.security.LogsAnalyser.Repository;

import com.security.LogsAnalyser.Entity.NetworkLog;
import com.security.LogsAnalyser.Entity.User;
import org.bson.types.ObjectId;
import org.springframework.data.mongodb.repository.MongoRepository;

import java.util.List;

public interface NetworkLogRepo extends MongoRepository<NetworkLog, ObjectId> {
    boolean existsByDate(String date);
    boolean existsByTime(String time);
    boolean existsByDevice(String device);
    boolean existsByService(String service);
    boolean existsByMessage(String message);
    boolean existsBySourceIp(String sourceIp);
    boolean existsByDestinationIp(String destinationIp);
    boolean existsByProtocol(String protocol);
    boolean existsBySourcePort(String sourcePort);
    boolean existsByDestinationPort(String destinationPort);

    // FIND
    List<NetworkLog> findByDate(String date);
    List<NetworkLog> findByTime(String time);
    List<NetworkLog> findByDevice(String device);
    List<NetworkLog> findByService(String service);
    List<NetworkLog> findByMessage(String message);
    List<NetworkLog> findBySourceIp(String sourceIp);
    List<NetworkLog> findByDestinationIp(String destinationIp);
    List<NetworkLog> findByProtocol(String protocol);
    List<NetworkLog> findBySourcePort(String sourcePort);
    List<NetworkLog> findByDestinationPort(String destinationPort);
}

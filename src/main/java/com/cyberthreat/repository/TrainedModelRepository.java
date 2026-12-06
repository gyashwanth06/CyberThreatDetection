package com.cyberthreat.repository;

import com.cyberthreat.entity.TrainedModel;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface TrainedModelRepository extends JpaRepository<TrainedModel, Long> {
    Optional<TrainedModel> findFirstByActiveTrue();

    List<TrainedModel> findAllByOrderByCreatedAtDesc();
}

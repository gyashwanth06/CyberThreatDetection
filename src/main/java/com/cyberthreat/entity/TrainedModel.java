package com.cyberthreat.entity;

import jakarta.persistence.*;

import java.time.LocalDateTime;

/** A trained ANN model with its evaluation results (Module 3). */
@Entity
@Table(name = "trained_models")
public class TrainedModel {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String name;
    private String datasetName;
    private String architecture;
    private int epochs;
    private double learningRate;
    private int batchSize;
    private int trainSize;
    private int testSize;
    private int parameters;
    private long trainingMillis;

    private double accuracy;
    private double precisionScore;
    private double recall;
    private double f1;
    private double auc;

    private boolean active;
    private String trainedBy;
    private LocalDateTime createdAt = LocalDateTime.now();

    /** Detailed metrics (per class, confusion matrix, loss curve, baselines) as JSON. */
    @Lob
    @Column(columnDefinition = "LONGTEXT")
    private String metricsJson;

    /** Network weights, scaler and Bayesian CPTs as JSON. */
    @Lob
    @Column(columnDefinition = "LONGTEXT")
    private String modelJson;

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public String getDatasetName() { return datasetName; }
    public void setDatasetName(String datasetName) { this.datasetName = datasetName; }
    public String getArchitecture() { return architecture; }
    public void setArchitecture(String architecture) { this.architecture = architecture; }
    public int getEpochs() { return epochs; }
    public void setEpochs(int epochs) { this.epochs = epochs; }
    public double getLearningRate() { return learningRate; }
    public void setLearningRate(double learningRate) { this.learningRate = learningRate; }
    public int getBatchSize() { return batchSize; }
    public void setBatchSize(int batchSize) { this.batchSize = batchSize; }
    public int getTrainSize() { return trainSize; }
    public void setTrainSize(int trainSize) { this.trainSize = trainSize; }
    public int getTestSize() { return testSize; }
    public void setTestSize(int testSize) { this.testSize = testSize; }
    public int getParameters() { return parameters; }
    public void setParameters(int parameters) { this.parameters = parameters; }
    public long getTrainingMillis() { return trainingMillis; }
    public void setTrainingMillis(long trainingMillis) { this.trainingMillis = trainingMillis; }
    public double getAccuracy() { return accuracy; }
    public void setAccuracy(double accuracy) { this.accuracy = accuracy; }
    public double getPrecisionScore() { return precisionScore; }
    public void setPrecisionScore(double precisionScore) { this.precisionScore = precisionScore; }
    public double getRecall() { return recall; }
    public void setRecall(double recall) { this.recall = recall; }
    public double getF1() { return f1; }
    public void setF1(double f1) { this.f1 = f1; }
    public double getAuc() { return auc; }
    public void setAuc(double auc) { this.auc = auc; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public String getTrainedBy() { return trainedBy; }
    public void setTrainedBy(String trainedBy) { this.trainedBy = trainedBy; }
    public LocalDateTime getCreatedAt() { return createdAt; }
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }
    public String getMetricsJson() { return metricsJson; }
    public void setMetricsJson(String metricsJson) { this.metricsJson = metricsJson; }
    public String getModelJson() { return modelJson; }
    public void setModelJson(String modelJson) { this.modelJson = modelJson; }
}

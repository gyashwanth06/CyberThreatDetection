package com.cyberthreat.dto;

import com.cyberthreat.ml.ClassificationMetrics;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Detailed evaluation of a trained model, stored as JSON in {@code TrainedModel.metricsJson}. */
public class ModelReport {

    private ClassificationMetrics ann;
    private List<AlgorithmResult> comparison = new ArrayList<>();
    /** Per epoch: train loss, train accuracy, validation loss, validation accuracy. */
    private List<double[]> history = new ArrayList<>();
    private Map<String, Integer> classDistribution = new LinkedHashMap<>();
    /** Binary threat detection quality: ANN alone vs ANN + Bayesian inference. */
    private BinaryResult annOnly;
    private BinaryResult annBayes;
    private List<BayesNode> bayesNodes = new ArrayList<>();

    public static class AlgorithmResult {
        private String algorithm;
        private double accuracy, precision, recall, f1, auc;
        private long trainMillis;

        public AlgorithmResult() {
        }

        public AlgorithmResult(String algorithm, ClassificationMetrics m, long trainMillis) {
            this.algorithm = algorithm;
            this.accuracy = m.getAccuracy();
            this.precision = m.getPrecision();
            this.recall = m.getRecall();
            this.f1 = m.getF1();
            this.auc = m.getAuc();
            this.trainMillis = trainMillis;
        }

        public String getAlgorithm() { return algorithm; }
        public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }
        public double getAccuracy() { return accuracy; }
        public void setAccuracy(double accuracy) { this.accuracy = accuracy; }
        public double getPrecision() { return precision; }
        public void setPrecision(double precision) { this.precision = precision; }
        public double getRecall() { return recall; }
        public void setRecall(double recall) { this.recall = recall; }
        public double getF1() { return f1; }
        public void setF1(double f1) { this.f1 = f1; }
        public double getAuc() { return auc; }
        public void setAuc(double auc) { this.auc = auc; }
        public long getTrainMillis() { return trainMillis; }
        public void setTrainMillis(long trainMillis) { this.trainMillis = trainMillis; }
    }

    public static class BinaryResult {
        private double accuracy, precision, recall, falsePositiveRate;

        public BinaryResult() {
        }

        public BinaryResult(int tp, int fp, int tn, int fn) {
            int n = tp + fp + tn + fn;
            accuracy = n == 0 ? 0 : (double) (tp + tn) / n;
            precision = tp + fp == 0 ? 0 : (double) tp / (tp + fp);
            recall = tp + fn == 0 ? 0 : (double) tp / (tp + fn);
            falsePositiveRate = fp + tn == 0 ? 0 : (double) fp / (fp + tn);
        }

        public double getAccuracy() { return accuracy; }
        public void setAccuracy(double accuracy) { this.accuracy = accuracy; }
        public double getPrecision() { return precision; }
        public void setPrecision(double precision) { this.precision = precision; }
        public double getRecall() { return recall; }
        public void setRecall(double recall) { this.recall = recall; }
        public double getFalsePositiveRate() { return falsePositiveRate; }
        public void setFalsePositiveRate(double falsePositiveRate) { this.falsePositiveRate = falsePositiveRate; }
    }

    public static class BayesNode {
        private String name, description;
        private double pGivenThreat, pGivenSafe, likelihoodRatio;

        public BayesNode() {
        }

        public BayesNode(String name, String description, double pGivenThreat, double pGivenSafe) {
            this.name = name;
            this.description = description;
            this.pGivenThreat = pGivenThreat;
            this.pGivenSafe = pGivenSafe;
            this.likelihoodRatio = pGivenThreat / pGivenSafe;
        }

        public String getName() { return name; }
        public void setName(String name) { this.name = name; }
        public String getDescription() { return description; }
        public void setDescription(String description) { this.description = description; }
        public double getProbThreat() { return pGivenThreat; }
        public void setProbThreat(double v) { this.pGivenThreat = v; }
        public double getProbSafe() { return pGivenSafe; }
        public void setProbSafe(double v) { this.pGivenSafe = v; }
        public double getLikelihoodRatio() { return likelihoodRatio; }
        public void setLikelihoodRatio(double likelihoodRatio) { this.likelihoodRatio = likelihoodRatio; }
    }

    public ClassificationMetrics getAnn() { return ann; }
    public void setAnn(ClassificationMetrics ann) { this.ann = ann; }
    public List<AlgorithmResult> getComparison() { return comparison; }
    public void setComparison(List<AlgorithmResult> comparison) { this.comparison = comparison; }
    public List<double[]> getHistory() { return history; }
    public void setHistory(List<double[]> history) { this.history = history; }
    public Map<String, Integer> getClassDistribution() { return classDistribution; }
    public void setClassDistribution(Map<String, Integer> classDistribution) { this.classDistribution = classDistribution; }
    public BinaryResult getAnnOnly() { return annOnly; }
    public void setAnnOnly(BinaryResult annOnly) { this.annOnly = annOnly; }
    public BinaryResult getAnnBayes() { return annBayes; }
    public void setAnnBayes(BinaryResult annBayes) { this.annBayes = annBayes; }
    public List<BayesNode> getBayesNodes() { return bayesNodes; }
    public void setBayesNodes(List<BayesNode> bayesNodes) { this.bayesNodes = bayesNodes; }
}
